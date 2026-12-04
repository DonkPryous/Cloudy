// Package localapi provides the authenticated owner interface: loopback-only, or the opt-in TLS remote panel (Remote).
package localapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/egress"
	"github.com/DonkPryous/Cloudy/internal/engine"
	"github.com/DonkPryous/Cloudy/internal/metrics"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type replay struct {
	Hash   string
	Body   []byte
	Status int
	ID     string
	At     time.Time
}

// PanelInfo is what GET /api/v1/panel reports besides whether the server uses TLS.
// Debug only changes how the panel presents itself (raw JSON, diagnostics), never a
// security rule. The fingerprints are the SHA-256 of the panel's server certificate
// (what a browser shows) and of its CA; they are empty without TLS.
type PanelInfo struct {
	Version          string
	Debug            bool
	ServerCertSHA256 string
	CASHA256         string
}

type Server struct {
	Controller   *supervisor.Controller
	OwnerHash    string
	Host         string
	PrivateDir   string
	UI           http.Handler
	Measurements func() any
	// MeasurementsFor, when set, takes precedence and receives the request context so
	// a departed client does not keep an engine read alive.
	MeasurementsFor func(context.Context) any
	// MutateTimeout bounds one state-changing request; zero means 20s.
	MutateTimeout time.Duration
	// Archive is the persisted metrics history; Info describes this panel.
	Archive *metrics.Archive
	Info    PanelInfo
	// Hosts, when set, makes this the remote panel behind TLS (see Remote).
	Hosts    []string
	mu       sync.Mutex
	verify   sync.Mutex                   // one password key derivation at a time
	sessions map[string]session           // keyed by the SHA-256 of the session id
	replays  map[string]map[string]replay // per session id, then Idempotency-Key
	attempts []time.Time
	failures map[string]failure
	started  time.Time
	egress   egressState
	// Unexported test hooks only. The production reflector is a compiled-in constant in internal/egress.
	egressProbe func(context.Context, egress.Path) (egress.Result, error)
	clock       func() time.Time
}

// failure is one remote source's run of wrong passwords; until ends its current backoff.
type failure struct {
	count       int
	last, until time.Time
}

const (
	maxFailureSources = 256
	failureMemory     = time.Hour
	maxBackoffShift   = 8 // 256 s
)

// Remote turns s into the LAN-facing panel served over TLS (the owner's explicit Podroid port
// forward): any source may connect, but only requests whose Host is one of hosts (host:port
// exactly as the browser sends it) are served, the Origin must be that host over https, the
// session cookie is Secure, and every source backs off exponentially after wrong passwords on
// top of the global attempt cap. Without Remote the server stays loopback-only.
func (s *Server) Remote(hosts []string) {
	s.Hosts = hosts
	s.Host = hosts[0]
	s.failures = map[string]failure{}
}
func (s *Server) remote() bool { return len(s.Hosts) > 0 }

// wanted reports whether the request addresses this server, and returns the only Origin it accepts.
func (s *Server) wanted(r *http.Request) (string, bool) {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	if e != nil || ip == nil {
		return "", false
	}
	if s.remote() {
		return "https://" + r.Host, slices.Contains(s.Hosts, r.Host)
	}
	return "http://" + s.Host, ip.IsLoopback() && r.Host == s.Host
}

// backoff is how long a remote source must still wait. It is asked before the password is checked,
// so a source in backoff costs no key derivation. A full table (many distinct sources) waits a minute.
func (s *Server) backoff(source string, now time.Time) time.Duration {
	if !s.remote() {
		return 0
	}
	f, known := s.failures[source]
	if !known && len(s.failures) >= maxFailureSources {
		for k, v := range s.failures {
			if now.Sub(v.last) > failureMemory {
				delete(s.failures, k)
			}
		}
		if len(s.failures) >= maxFailureSources {
			return time.Minute
		}
	}
	return max(0, f.until.Sub(now))
}

// failed records a wrong password: the next attempt of that source waits 1 s, 2 s, 4 s ... up to 256 s.
func (s *Server) failed(source string, now time.Time) {
	if !s.remote() {
		return
	}
	f := s.failures[source]
	if now.Sub(f.last) > failureMemory {
		f.count = 0
	}
	f.count++
	f.last, f.until = now, now.Add(time.Second<<min(f.count-1, maxBackoffShift))
	s.failures[source] = f
}
func New(c *supervisor.Controller, ownerHash, host string, ui http.Handler) *Server {
	return &Server{Controller: c, OwnerHash: ownerHash, Host: host, UI: ui, Archive: metrics.NewArchive(), sessions: map[string]session{}, replays: map[string]map[string]replay{}, started: time.Now()}
}
func (s *Server) json(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Server) fail(w http.ResponseWriter, status int, code string) {
	s.json(w, status, map[string]string{"code": code})
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	want, ok := s.wanted(r)
	if !ok {
		s.fail(w, 403, "local-origin-required")
		return
	}
	origin := r.Header.Get("Origin")
	if origin != "" && origin != want {
		s.fail(w, 403, "origin-denied")
		return
	}
	site := r.Header.Get("Sec-Fetch-Site")
	api := strings.HasPrefix(r.URL.Path, "/api/")
	// Opening the panel from another app or link is a top-level navigation: it reads the static page only
	// (the strict session cookie is not sent cross-site, CSP forbids framing). Everything else stays same-origin.
	opening := !api && (r.Method == "GET" || r.Method == "HEAD") && r.Header.Get("Sec-Fetch-Mode") == "navigate"
	if (site == "cross-site" || site == "same-site") && !opening {
		s.fail(w, 403, "cross-site-denied")
		return
	}
	if !api {
		if r.Method != "GET" && r.Method != "HEAD" {
			s.fail(w, 405, "method-not-allowed")
			return
		}
		s.UI.ServeHTTP(w, r)
		return
	}
	if r.Method != "GET" && r.Method != "POST" && r.Method != "PUT" && r.Method != "DELETE" {
		s.fail(w, 405, "method-not-allowed")
		return
	}
	mutation := r.Method != "GET"
	if mutation && (origin != want || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")) {
		s.fail(w, 403, "json-origin-required")
		return
	}
	if r.URL.Path == "/api/v1/session" && r.Method == "POST" {
		s.login(w, r)
		return
	}
	cookie, e := r.Cookie("cloudy_session")
	if e != nil {
		s.fail(w, 401, "authentication-required")
		return
	}
	sid := digest(cookie.Value)
	// Every call carries the session secret issued once at login (see sessions.go), reads included.
	code, renewed := s.touch(sid, r.Header.Get("X-CSRF-Token"))
	if code == "authentication-required" {
		s.fail(w, 401, code)
		return
	}
	if code != "" {
		s.fail(w, 403, code)
		return
	}
	if renewed {
		http.SetCookie(w, s.sessionCookie(cookie.Value))
	}
	if r.URL.Path == "/api/v1/session" && r.Method == "DELETE" {
		if e := s.revokeSession(sid); e != nil {
			s.fail(w, 500, "session-revocation-write-failed")
			return
		}
		http.SetCookie(w, s.cookie("", -1))
		s.json(w, 200, map[string]bool{"signed_out": true})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/clients/") && r.Method == "POST" {
		s.clientRequest(w, r, sid)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/v1/operations/") && r.Method == "GET" {
		s.operation(w, r, sid)
		return
	}
	if mutation {
		key := r.Header.Get("Idempotency-Key")
		if len(key) < 16 || len(key) > 128 {
			s.fail(w, 400, "idempotency-key-required")
			return
		}
		body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
		if e != nil {
			s.fail(w, 413, "body-too-large")
			return
		}
		sum := sha256.Sum256(append([]byte(r.Method+" "+r.URL.Path+" "+r.Header.Get("If-Match")+" "), body...))
		hash := hex.EncodeToString(sum[:])
		if r.URL.Path == "/api/v1/egress-check" && r.Method == "POST" {
			// Same auth, CSRF, Origin and Idempotency-Key gates as above; the bounded probe must not hold the global mutation lock.
			s.egressCheck(w, r, sid+":"+key, body)
			return
		}
		// Serialize mutations and replay creation, preventing duplicate concurrent actions.
		s.mu.Lock()
		defer s.mu.Unlock()
		if old, found := s.replayOf(sid, key); found {
			if old.Hash != hash {
				s.fail(w, 409, "idempotency-conflict")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(old.Status)
			_, _ = w.Write(old.Body)
			return
		}
		status, result := s.mutate(r.Context(), r.Method, r.URL.Path, r.Header.Get("If-Match"), body)
		id := secrets.Random()
		if m, ok := result.(map[string]any); ok {
			m["operation_id"] = id
		}
		encoded, _ := json.Marshal(result)
		s.remember(sid, key, replay{Hash: hash, Body: encoded, Status: status, ID: id})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(encoded)
		return
	}
	s.read(w, r)
}
func (s *Server) read(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/status":
		s.status(w)
	case "/api/v1/config":
		raw, rev := s.Controller.Config()
		w.Header().Set("ETag", strconv.Quote(strconv.FormatUint(rev, 10)))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(config.Normalize(raw)) // the panel only knows the current format
	case "/api/v1/services":
		raw, _ := s.Controller.Config()
		// Structure only: a rejected stored configuration is still listed so the
		// panel can show it next to the machine-readable controller.config_error.
		c, e := config.Parse(raw)
		snapshot := s.Controller.Snapshot()
		if e != nil {
			// Not even parseable: still 200 so the panel stays signed in and can show the
			// alert next to the raw configuration the owner repairs.
			s.json(w, 200, map[string]any{"services": []config.Service{}, "runtime": snapshot, "config_error": structuralIssue(snapshot)})
			return
		}
		s.json(w, 200, map[string]any{"services": c.Services, "runtime": snapshot})
	case "/api/v1/events":
		s.json(w, 200, s.Controller.Snapshot().Events)
	case "/api/v1/metrics":
		if s.MeasurementsFor != nil {
			s.json(w, 200, freshMeasurements(s.MeasurementsFor(r.Context()), time.Now()))
		} else if s.Measurements != nil {
			s.json(w, 200, freshMeasurements(s.Measurements(), time.Now()))
		} else {
			s.json(w, 200, map[string]any{"samples": []metrics.Sample{metrics.Unavailable("private-counter-source-not-connected")}})
		}
	case "/api/v1/instances":
		s.instances(w)
	case "/api/v1/metrics/summary":
		s.metricsSummary(w, r)
	case "/api/v1/metrics/history":
		s.metricsHistory(w, r)
	case "/api/v1/panel":
		s.json(w, 200, s.panel())
	case "/api/v1/clients":
		s.clientList(w)
	case "/api/v1/cloudflare":
		s.cloudflare(w)
	case "/api/v1/capabilities":
		s.json(w, 200, map[string]any{"supported_schema": []string{"http", "https", "socks", "wireguard", "openvpn-udp", "openvpn-tcp"}, "transport_profiles": []string{"cloudflare-private", "cloudflare-public-wss", "direct-lan", "direct-vps-relay"}, "public_wss_services": []string{"https", "http"}, "public_wss_requires_client_adapter": true, "wireguard_data_listener": map[string]any{"exposure": "wildcard-udp", "os_binding_observed": false, "reason": "Selected userspace engine has no local bind-address setting; LAN exposure requires separate qualification."}, "connection_counts_qualified": false, "connection_counts_qualified_services": engine.ConnectionQualifiedServices, "connection_counts_source": "engine-management-api", "engine_error_counters_available": false, "direct_socks_udp": false, "requires_client_helper": []string{"socks-udp", "wireguard", "openvpn-udp", "openvpn-tcp"}, "disruption_scope": supervisor.DisruptionScope, "ipv6_qualified": false, "oci_qualified": false})
	case "/api/v1/diagnostics":
		s.json(w, 200, map[string]any{"management_binding": "android-host-loopback-required", "management_host": s.Host, "engine_logs": "disabled", "counter_transport": "private-unix-socket-required"})
	default:
		s.fail(w, 404, "not-found")
	}
}
func refuse(status int, code string) (int, any) { return status, map[string]string{"code": code} }

// updateFailure maps a rejected Controller.Update.
func updateFailure(e error) (int, any) {
	if e.Error() == "revision-conflict" {
		return refuse(412, "revision-conflict")
	}
	if code := config.SpecificCode(e); code != "" {
		return refuse(422, code)
	}
	return refuse(422, "configuration-apply-failed")
}

// transitionFailure maps a rejected start, restart or switch of forwarding.
func transitionFailure(e error) (int, any) {
	if errors.Is(e, supervisor.ErrStoredConfigInvalid) {
		return refuse(409, "stored-config-invalid")
	}
	if code := config.SpecificCode(e); code != "" {
		return refuse(422, code)
	}
	return refuse(422, "service-transition-failed")
}

// completed is the success body of a mutation that may have restarted forwarding;
// extra adds the mutation's own fields.
func (s *Server) completed(extra map[string]any) (int, any) {
	out := map[string]any{"completed": true, "state": s.Controller.Snapshot(), "disruption_scope": supervisor.DisruptionScope}
	for k, v := range extra {
		out[k] = v
	}
	return 200, out
}

func (s *Server) mutate(ctx context.Context, method, path, etag string, body []byte) (int, any) {
	if len(body) > 0 && !json.Valid(body) {
		return refuse(400, "invalid-json")
	}
	ctx, cancel := context.WithTimeout(ctx, s.mutateLimit())
	defer cancel()
	switch {
	case path == "/api/v1/config/validate" && method == "POST":
		if e := s.Controller.Validate(ctx, body); e != nil {
			if code := config.SpecificCode(e); code != "" {
				return refuse(422, code)
			}
			return refuse(422, "configuration-validation-failed")
		}
		return 200, map[string]any{"valid": true, "disruption_scope": supervisor.DisruptionScope}
	case path == "/api/v1/config" && method == "PUT":
		rev, e := strconv.ParseUint(strings.Trim(etag, "\""), 10, 64)
		if e != nil {
			return refuse(428, "if-match-required")
		}
		if e = s.Controller.Update(ctx, body, rev); e != nil {
			return updateFailure(e)
		}
	case path == "/api/v1/services/stop-all" && method == "POST":
		if e := s.Controller.Stop(ctx); e != nil {
			return refuse(500, "stop-failed")
		}
	case path == "/api/v1/services/start-all" && method == "POST":
		// Starts the engine with every enabled service; mirrors the per-service start.
		if e := s.Controller.Start(ctx); e != nil {
			return transitionFailure(e)
		}
	case strings.HasPrefix(path, "/api/v1/services/") && method == "POST":
		p := strings.Split(strings.TrimPrefix(path, "/api/v1/services/"), "/")
		if len(p) != 2 {
			return refuse(404, "not-found")
		}
		raw, rev := s.Controller.Config()
		c, e := config.Decode(raw)
		if e != nil {
			// Fail closed: nothing is started or rewritten while the stored
			// configuration is rejected; the owner repairs it with PUT /config.
			return refuse(409, "stored-config-invalid")
		}
		found := false
		for i := range c.Services {
			if c.Services[i].ID == p[0] {
				found = true
				switch p[1] {
				case "start":
					c.Services[i].Enabled = true
				case "stop":
					c.Services[i].Enabled = false
				case "restart":
					if !c.Services[i].Enabled {
						return refuse(409, "service-stopped")
					}
				default:
					return refuse(404, "not-found")
				}
			}
		}
		if !found {
			return refuse(404, "service-not-found")
		}
		if p[1] == "restart" {
			e = s.Controller.Restart(ctx)
		} else {
			candidate, _ := json.Marshal(c)
			if string(candidate) != string(raw) {
				e = s.Controller.Update(ctx, candidate, rev)
			}
			if e == nil && p[1] == "start" {
				e = s.Controller.Start(ctx)
			}
		}
		if e != nil {
			return transitionFailure(e)
		}
	case strings.HasPrefix(path, "/api/v1/transports/") && (method == "PUT" || method == "DELETE"):
		return s.setTransport(ctx, method, strings.TrimPrefix(path, "/api/v1/transports/"), body)
	case strings.HasPrefix(path, "/api/v1/services/") && method == "PUT":
		return s.setService(ctx, strings.TrimPrefix(path, "/api/v1/services/"), body)
	case path == "/api/v1/clients" && method == "POST":
		return s.addClient(ctx, body)
	default:
		return refuse(404, "not-found")
	}
	return s.completed(nil)
}

// mutateLimit bounds one state-changing request (MutateTimeout, default 20 s).
func (s *Server) mutateLimit() time.Duration {
	if s.MutateTimeout <= 0 {
		return 20 * time.Second
	}
	return s.MutateTimeout
}
