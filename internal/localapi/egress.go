package localapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/egress"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
)

const (
	egressMinInterval = 30 * time.Second
	egressStaleAfter  = 15 * time.Minute
)

// egressRecord holds the only facts retained from an owner-triggered check.
// It is memory-only and bounded to one entry: the raw address is never stored.
type egressRecord struct {
	observedAt time.Time
	family     string
	digest     string // keyed HMAC, see egress.DeriveKey
	comparison string // first, same or changed relative to the previous successful check
	source     string
	profile    string
	// Context captured when the check started; any change makes the evidence stale.
	generation uint64
	epoch      string
}

type egressAttempt struct {
	at     time.Time
	ok     bool
	reason string
	source string
}

type egressState struct {
	mu        sync.Mutex
	running   bool
	lastStart time.Time
	record    *egressRecord
	attempt   *egressAttempt
	// previousDigest survives a failed check so the next success can be compared with it.
	previousDigest string
	// lastKey is a hash of the last completed request's session and idempotency key.
	// It lets a retry return current evidence without probing again or caching a body.
	lastKey string
}

func (s *Server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// egressPath chooses how the probe leaves the process. When the engine is
// running with an enabled plain HTTP or SOCKS inbound, the probe uses that
// inbound on loopback with the controller-only check credential derived from
// the engine API secret. Engine routing sends that credential through the same
// destination policy and direct dial as client traffic but to an uncounted
// outbound, so a check never inflates service statistics. When forwarding is
// desired and enabled but the engine is not running, the check is refused:
// a direct probe would say nothing about the failed engine path. A
// controller-direct probe is made only when no forwarding is desired, or when
// the running engine has no HTTP/SOCKS inbound; it proves phone-direct egress
// only and is labeled as such.
func (s *Server) egressPath(cfg config.Config, snap supervisor.Snapshot) (egress.Path, string) {
	if s.PrivateDir == "" {
		return egress.Path{}, "private-store-unavailable"
	}
	store, e := secrets.Load(s.PrivateDir)
	key := egress.DeriveKey(store.Values["engine-api"])
	if e != nil || key == nil {
		return egress.Path{}, "private-store-unavailable"
	}
	anyEnabled := false
	for _, svc := range cfg.Services {
		anyEnabled = anyEnabled || svc.Enabled
	}
	if anyEnabled && snap.Desired && snap.Observed != "running" {
		return egress.Path{}, "engine-not-running"
	}
	if snap.Observed != "running" {
		return egress.Path{Source: egress.SourceDirect, DigestKey: key}, ""
	}
	for _, id := range []string{"http", "socks"} {
		for _, svc := range cfg.Services {
			if svc.ID != id || !svc.Enabled || svc.Port < 1024 {
				continue
			}
			source := egress.SourceEngineHTTP
			if id == "socks" {
				source = egress.SourceEngineSOCKS
			}
			return egress.Path{Source: source, Port: svc.Port, Username: egress.CheckUser, Password: egress.CheckPassword(store.Values["engine-api"]), DigestKey: key}, ""
		}
	}
	return egress.Path{Source: egress.SourceDirect, DigestKey: key}, ""
}

// egressCheck handles POST /api/v1/egress-check. The caller has already
// authenticated the session, verified Origin/CSRF and validated the
// Idempotency-Key. s.mu is NOT held while the probe runs, so a slow check never
// blocks status polling or other owner actions. Results are deliberately not
// placed in the shared replay cache: single-flight, the rate limit and the
// one-entry lastKey make retries safe, and a retry reports current evidence.
func (s *Server) egressCheck(w http.ResponseWriter, r *http.Request, cacheKey string, body []byte) {
	if len(body) > 0 {
		d := json.NewDecoder(bytes.NewReader(body))
		d.DisallowUnknownFields()
		var empty struct{}
		if d.Decode(&empty) != nil || d.Decode(new(any)) != io.EOF {
			s.fail(w, 400, "invalid-request")
			return
		}
	}
	sum := sha256.Sum256([]byte(cacheKey))
	status, result := s.runEgressCheck(r.Context(), hex.EncodeToString(sum[:]))
	s.json(w, status, result)
}

func (s *Server) runEgressCheck(parent context.Context, keyHash string) (int, map[string]any) {
	now := s.now()
	e := &s.egress
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return 409, map[string]any{"code": "egress-check-in-progress"}
	}
	if e.lastKey == keyHash && e.attempt != nil {
		reason, ok := e.attempt.reason, e.attempt.ok
		e.mu.Unlock()
		if !ok {
			return 502, map[string]any{"code": "egress-check-failed", "reason": reason, "retried": true}
		}
		view, _ := s.egressView(s.currentProfile(), s.Controller.Snapshot())
		return 200, map[string]any{"completed": true, "retried": true, "last_verified_egress": view}
	}
	if !e.lastStart.IsZero() && now.Sub(e.lastStart) < egressMinInterval {
		wait := int((egressMinInterval-now.Sub(e.lastStart))/time.Second) + 1
		e.mu.Unlock()
		return 429, map[string]any{"code": "egress-check-rate-limited", "retry_after_seconds": wait}
	}
	e.running = true
	e.lastStart = now
	e.mu.Unlock()

	finished := false
	defer func() { // panic-safe: a crashed probe must not wedge the single-flight guard
		if !finished {
			e.mu.Lock()
			e.running = false
			e.mu.Unlock()
		}
	}()
	finish := func(rec *egressRecord, source, reason string) {
		e.mu.Lock()
		defer e.mu.Unlock()
		finished = true
		e.running = false
		if rec != nil {
			switch {
			case e.previousDigest == "":
				rec.comparison = "first"
			case e.previousDigest == rec.digest:
				rec.comparison = "same"
			default:
				rec.comparison = "changed"
			}
			e.previousDigest = rec.digest
		}
		e.record = rec // a failed check clears earlier evidence: the path is no longer known-good
		e.attempt = &egressAttempt{at: s.now().UTC(), ok: rec != nil, reason: reason, source: source}
		e.lastKey = keyHash
	}
	raw, _ := s.Controller.Config()
	cfg, err := config.Decode(raw)
	if err != nil {
		finish(nil, "", "stored-config-invalid")
		return 500, map[string]any{"code": "egress-check-failed", "reason": "stored-config-invalid"}
	}
	snap := s.Controller.Snapshot()
	profile, _ := transportStatus(cfg, snap)["profile"].(string)
	path, reason := s.egressPath(cfg, snap)
	if reason != "" {
		finish(nil, "", reason)
		return 502, map[string]any{"code": "egress-check-failed", "reason": reason}
	}
	probe := s.egressProbe
	if probe == nil {
		probe = egress.Probe
	}
	result, err := probe(parent, path)
	if err != nil {
		reason := egress.Code(err)
		finish(nil, path.Source, reason)
		return 502, map[string]any{"code": "egress-check-failed", "reason": reason, "source": path.Source}
	}
	finish(&egressRecord{observedAt: s.now().UTC(), family: result.AddressFamily, digest: result.DigestHMAC, source: path.Source, profile: profile, generation: snap.Generation, epoch: snap.EngineEpoch}, path.Source, "")
	view, _ := s.egressView(profile, s.Controller.Snapshot())
	return 200, map[string]any{"completed": true, "last_verified_egress": view}
}

func (s *Server) currentProfile() string {
	raw, _ := s.Controller.Config()
	cfg, err := config.Decode(raw)
	if err != nil {
		return ""
	}
	profile, _ := transportStatus(cfg, s.Controller.Snapshot())["profile"].(string)
	return profile
}

// egressView renders retained evidence for status. It returns nil when nothing
// is verified, and the second value describes the most recent attempt.
func (s *Server) egressView(profile string, snap supervisor.Snapshot) (any, map[string]any) {
	now := s.now()
	e := &s.egress
	e.mu.Lock()
	defer e.mu.Unlock()
	check := map[string]any{"state": "never", "running": e.running, "min_interval_seconds": int(egressMinInterval / time.Second), "stale_after_seconds": int(egressStaleAfter / time.Second)}
	if !e.lastStart.IsZero() {
		if left := egressMinInterval - now.Sub(e.lastStart); left > 0 {
			check["next_allowed_in_seconds"] = int(left/time.Second) + 1
		}
	}
	if e.attempt != nil {
		check["last_attempt_at"] = e.attempt.at.Format(time.RFC3339)
		if !e.attempt.ok {
			check["state"] = "failed"
			check["reason_code"] = e.attempt.reason
		}
	}
	rec := e.record
	if rec == nil {
		return nil, check
	}
	age := now.Sub(rec.observedAt)
	if age < 0 {
		age = 0
	}
	view := map[string]any{"observed_at": rec.observedAt.UTC().Format(time.RFC3339), "address_family": rec.family, "egress_digest_hmac": rec.digest, "comparison_to_previous": rec.comparison, "source": rec.source, "transport_profile": rec.profile, "age_seconds": int(age / time.Second), "stale": false, "stale_after_seconds": int(egressStaleAfter / time.Second)}
	switch {
	case age > egressStaleAfter:
		view["stale"], view["stale_reason"] = true, "expired"
	case rec.generation != snap.Generation || rec.epoch != snap.EngineEpoch || rec.profile != profile:
		view["stale"], view["stale_reason"] = true, "engine-or-configuration-changed"
	case strings.HasPrefix(rec.source, "engine-") && snap.Observed != "running":
		view["stale"], view["stale_reason"] = true, "engine-not-running"
	}
	check["state"] = "verified"
	if view["stale"] == true {
		check["state"] = "stale"
	}
	return view, check
}
