package localapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/egress"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"github.com/DonkPryous/Cloudy/web"
)

const (
	rawIPSentinel    = "203.0.113.200"
	secretSentinel   = "egress-secret-sentinel-4f9a"
	engineAPISecret  = "engine-api-fixture-secret-0123456789abcdef"
	digestSentinel   = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12"
	digestOther      = "99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa99aa"
	ownerPasswordFix = "a sufficiently long owner password"
)

type fakeProcess struct{ done chan struct{} }

func (p fakeProcess) Stop(context.Context) error { return nil }
func (p fakeProcess) Done() <-chan struct{}      { return p.done }

// runningBackend starts one fake engine; later starts fail, so a dead engine stays down.
type runningBackend struct {
	starts *atomic.Int64
	died   chan struct{}
}

func (runningBackend) Check(context.Context, []byte) error { return nil }
func (b runningBackend) Start(context.Context, string) (supervisor.Process, error) {
	if b.starts.Add(1) > 1 {
		return nil, fmt.Errorf("fixture engine cannot restart")
	}
	return fakeProcess{b.died}, nil
}

type failingBackend struct{}

func (failingBackend) Check(context.Context, []byte) error { return nil }
func (failingBackend) Start(context.Context, string) (supervisor.Process, error) {
	return nil, fmt.Errorf("fixture engine cannot start")
}

type testClock struct{ now atomic.Int64 }

func newClock() *testClock {
	c := &testClock{}
	c.now.Store(time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC).UnixNano())
	return c
}
func (c *testClock) Now() time.Time          { return time.Unix(0, c.now.Load()).UTC() }
func (c *testClock) Advance(d time.Duration) { c.now.Add(int64(d)) }

func egressHeaders(cookie, csrf, key string) map[string]string {
	h := map[string]string{"Cookie": cookie, "Origin": "http://127.0.0.1:18888", "Content-Type": "application/json", "Idempotency-Key": key}
	if csrf != "" {
		h["X-CSRF-Token"] = csrf
	}
	return h
}

func okProbe(calls *atomic.Int64, seen *egress.Path, digest string) func(context.Context, egress.Path) (egress.Result, error) {
	return func(_ context.Context, p egress.Path) (egress.Result, error) {
		calls.Add(1)
		if seen != nil {
			*seen = p
		}
		return egress.Result{AddressFamily: "ipv4", DigestHMAC: digest}, nil
	}
}

// withStore gives a test server the private store the egress digest key comes from.
func withStore(t *testing.T, s *Server) {
	t.Helper()
	dir := t.TempDir()
	if e := secrets.Save(dir, secrets.Store{OwnerHash: s.OwnerHash, Values: map[string]string{"engine-api": engineAPISecret}}); e != nil {
		t.Fatal(e)
	}
	s.PrivateDir = dir
}

func statusOf(t *testing.T, s *Server, cookie, csrf string) map[string]any {
	t.Helper()
	w := request(s, "GET", "/api/v1/status", "", readHeaders(cookie, csrf))
	if w.Code != 200 {
		t.Fatalf("status %d %s", w.Code, w.Body.String())
	}
	var v map[string]any
	if json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatal("status JSON")
	}
	return v
}

func post(s *Server, cookie, csrf, key string) (int, string) {
	w := request(s, "POST", "/api/v1/egress-check", `{}`, egressHeaders(cookie, csrf, key))
	return w.Code, w.Body.String()
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestEgressCheckAuthenticationBoundary(t *testing.T) {
	s := testServer(t)
	withStore(t, s)
	var calls atomic.Int64
	s.egressProbe = okProbe(&calls, nil, digestSentinel)
	cookie, csrf := login(t, s)
	key := "egress-negative-key-01"
	if w := request(s, "POST", "/api/v1/egress-check", `{}`, map[string]string{"Origin": "http://127.0.0.1:18888", "Content-Type": "application/json", "Idempotency-Key": key}); w.Code != 401 {
		t.Fatalf("unauthenticated accepted: %d", w.Code)
	}
	if w := request(s, "POST", "/api/v1/egress-check", `{}`, egressHeaders(cookie, "", key)); w.Code != 403 || !strings.Contains(w.Body.String(), "csrf-denied") {
		t.Fatalf("CSRF bypass: %d", w.Code)
	}
	if w := request(s, "POST", "/api/v1/egress-check", `{}`, egressHeaders(cookie, "wrong", key)); w.Code != 403 {
		t.Fatal("wrong CSRF accepted")
	}
	h := egressHeaders(cookie, csrf, key)
	h["Origin"] = "https://evil.invalid"
	if w := request(s, "POST", "/api/v1/egress-check", `{}`, h); w.Code != 403 {
		t.Fatal("cross-origin accepted")
	}
	h = egressHeaders(cookie, csrf, key)
	h["Content-Type"] = "text/plain"
	if w := request(s, "POST", "/api/v1/egress-check", `{}`, h); w.Code != 403 {
		t.Fatal("non-JSON accepted")
	}
	h = egressHeaders(cookie, csrf, key)
	h["Sec-Fetch-Site"] = "cross-site"
	if w := request(s, "POST", "/api/v1/egress-check", `{}`, h); w.Code != 403 {
		t.Fatal("cross-site accepted")
	}
	for _, k := range []string{"", "short"} {
		if w := request(s, "POST", "/api/v1/egress-check", `{}`, egressHeaders(cookie, csrf, k)); w.Code != 400 {
			t.Fatalf("idempotency key %q accepted: %d", k, w.Code)
		}
	}
	if w := request(s, "POST", "/api/v1/egress-check", `{"url":"https://evil.invalid/"}`, egressHeaders(cookie, csrf, key)); w.Code != 400 {
		t.Fatalf("body with target accepted: %d", w.Code)
	}
	if w := request(s, "GET", "/api/v1/egress-check", "", readHeaders(cookie, csrf)); w.Code != 404 {
		t.Fatalf("GET exposed: %d", w.Code)
	}
	if calls.Load() != 0 {
		t.Fatal("probe ran for rejected request")
	}
}

func TestEgressCheckDirectEvidenceIsLabeledAndNeverVerifiesTransport(t *testing.T) {
	s := testServer(t)
	withStore(t, s)
	clock := newClock()
	s.clock = clock.Now
	var calls atomic.Int64
	var seen egress.Path
	s.egressProbe = okProbe(&calls, &seen, digestSentinel)
	cookie, csrf := login(t, s)

	if statusOf(t, s, cookie, csrf)["last_verified_egress"] != nil {
		t.Fatal("evidence fabricated before any check")
	}
	code, first := post(s, cookie, csrf, "egress-success-key-01")
	if code != 200 {
		t.Fatalf("check %d %s", code, first)
	}
	if seen.Source != egress.SourceDirect || seen.Password != "" || string(seen.DigestKey) != string(egress.DeriveKey(engineAPISecret)) {
		t.Fatalf("stopped controller must use the labeled direct path with the derived digest key: %+v", seen)
	}
	st := statusOf(t, s, cookie, csrf)
	view, ok := st["last_verified_egress"].(map[string]any)
	if !ok {
		t.Fatalf("no evidence recorded: %v", st["last_verified_egress"])
	}
	if view["observed_at"] != "2026-11-30T12:00:00Z" || view["address_family"] != "ipv4" || view["egress_digest_hmac"] != digestSentinel || view["comparison_to_previous"] != "first" || view["source"] != "controller-direct" || view["transport_profile"] != "none" || view["stale"] != false {
		t.Fatalf("unexpected evidence %v", view)
	}
	allowed := map[string]bool{"observed_at": true, "address_family": true, "egress_digest_hmac": true, "comparison_to_previous": true, "source": true, "transport_profile": true, "age_seconds": true, "stale": true, "stale_after_seconds": true}
	for k := range view {
		if !allowed[k] {
			t.Fatalf("unexpected retained field %q", k)
		}
	}
	if strings.Contains(mustJSON(st), "egress_sha256") {
		t.Fatal("plain sha256 still returned")
	}
	transport := st["transport"].(map[string]any)
	if transport["remote_probe_verified"] != false || transport["local_egress_probe_verified"] != false || transport["verified_source"] != "controller-direct" {
		t.Fatalf("a controller-direct probe must not verify the transport: %v", transport)
	}
	// A retried key probes nothing, caches no frozen body, and reports current evidence.
	if len(s.replays) != 0 {
		t.Fatal("egress result placed in the shared replay cache")
	}
	clock.Advance(15*time.Minute + time.Second)
	code, retry := post(s, cookie, csrf, "egress-success-key-01")
	if code != 200 || calls.Load() != 1 || !strings.Contains(retry, `"retried":true`) || !strings.Contains(retry, `"stale":true`) || strings.Contains(retry, `"stale":false`) {
		t.Fatalf("retry returned frozen or re-ran: %d %s calls=%d", code, retry, calls.Load())
	}
	st = statusOf(t, s, cookie, csrf)
	view, _ = st["last_verified_egress"].(map[string]any)
	if view == nil || view["stale"] != true || view["stale_reason"] != "expired" || st["transport"].(map[string]any)["verified_source"] != "" {
		t.Fatalf("staleness not reported: %v", st)
	}
	for name, body := range map[string]string{"check": first, "status": mustJSON(st), "retry": retry} {
		if strings.Contains(body, rawIPSentinel) || strings.Contains(body, engineAPISecret) {
			t.Fatalf("raw address or secret in %s", name)
		}
	}
}

func TestEgressComparisonAcrossChecks(t *testing.T) {
	s := testServer(t)
	withStore(t, s)
	clock := newClock()
	s.clock = clock.Now
	digest := digestSentinel
	s.egressProbe = func(context.Context, egress.Path) (egress.Result, error) {
		return egress.Result{AddressFamily: "ipv4", DigestHMAC: digest}, nil
	}
	cookie, csrf := login(t, s)
	for i, want := range []string{"first", "same", "changed"} {
		if i == 2 {
			digest = digestOther
		}
		if code, body := post(s, cookie, csrf, fmt.Sprintf("egress-compare-key-%02d", i)); code != 200 || !strings.Contains(body, `"comparison_to_previous":"`+want+`"`) {
			t.Fatalf("check %d: %d %s", i, code, body)
		}
		clock.Advance(31 * time.Second)
	}
}

func TestEgressCheckFailureKeepsNullAndHidesDetails(t *testing.T) {
	s := testServer(t)
	withStore(t, s)
	clock := newClock()
	s.clock = clock.Now
	mode := "ok"
	s.egressProbe = func(context.Context, egress.Path) (egress.Result, error) {
		switch mode {
		case "coded":
			return egress.Result{}, &egress.Error{Code: egress.ReasonTimeout}
		case "raw":
			return egress.Result{}, fmt.Errorf("dial tcp %s: password=%s engine output", rawIPSentinel, secretSentinel)
		}
		return egress.Result{AddressFamily: "ipv4", DigestHMAC: digestSentinel}, nil
	}
	cookie, csrf := login(t, s)
	if code, _ := post(s, cookie, csrf, "egress-fail-key-0001"); code != 200 {
		t.Fatal("setup success failed")
	}
	clock.Advance(31 * time.Second)
	mode = "coded"
	code, body := post(s, cookie, csrf, "egress-fail-key-0002")
	if code != 502 || !strings.Contains(body, `"reason":"timeout"`) {
		t.Fatalf("coded failure %d %s", code, body)
	}
	if retryCode, retry := post(s, cookie, csrf, "egress-fail-key-0002"); retryCode != 502 || !strings.Contains(retry, `"reason":"timeout"`) {
		t.Fatalf("retried failure not reported: %d %s", retryCode, retry)
	}
	st := statusOf(t, s, cookie, csrf)
	if st["last_verified_egress"] != nil {
		t.Fatal("failed check left evidence verified")
	}
	check := st["egress_check"].(map[string]any)
	if check["state"] != "failed" || check["reason_code"] != "timeout" {
		t.Fatalf("failure not reported: %v", check)
	}
	clock.Advance(31 * time.Second)
	mode = "raw"
	code, body = post(s, cookie, csrf, "egress-fail-key-0003")
	st = statusOf(t, s, cookie, csrf)
	for _, text := range []string{body, mustJSON(st)} {
		if strings.Contains(text, rawIPSentinel) || strings.Contains(text, secretSentinel) || strings.Contains(text, "engine output") {
			t.Fatalf("error detail leaked: %s", text)
		}
	}
	if code != 502 || !strings.Contains(body, `"reason":"probe-failed"`) {
		t.Fatalf("uncoded failure %d %s", code, body)
	}
}

func TestEgressCheckRequiresPrivateStore(t *testing.T) {
	s := testServer(t) // no PrivateDir: no digest key can be derived
	var calls atomic.Int64
	s.egressProbe = okProbe(&calls, nil, digestSentinel)
	cookie, csrf := login(t, s)
	code, body := post(s, cookie, csrf, "egress-nostore-key-01")
	if code != 502 || !strings.Contains(body, "private-store-unavailable") || calls.Load() != 0 {
		t.Fatalf("%d %s", code, body)
	}
}

func TestEgressCheckRateLimitAndSingleFlight(t *testing.T) {
	s := testServer(t)
	withStore(t, s)
	clock := newClock()
	s.clock = clock.Now
	var calls atomic.Int64
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	s.egressProbe = func(ctx context.Context, p egress.Path) (egress.Result, error) {
		calls.Add(1)
		started <- struct{}{}
		<-release
		return egress.Result{AddressFamily: "ipv4", DigestHMAC: digestSentinel}, nil
	}
	cookie, csrf := login(t, s)
	done := make(chan int, 1)
	go func() {
		code, _ := post(s, cookie, csrf, "egress-flight-key-01")
		done <- code
	}()
	<-started
	if code, body := post(s, cookie, csrf, "egress-flight-key-02"); code != 409 || !strings.Contains(body, "egress-check-in-progress") {
		t.Fatalf("concurrent check allowed: %d %s", code, body)
	}
	if st := request(s, "GET", "/api/v1/status", "", readHeaders(cookie, csrf)); st.Code != 200 {
		t.Fatal("status blocked by in-flight check")
	}
	close(release)
	if <-done != 200 {
		t.Fatal("first check failed")
	}
	clock.Advance(10 * time.Second)
	if code, body := post(s, cookie, csrf, "egress-flight-key-03"); code != 429 || !strings.Contains(body, "egress-check-rate-limited") {
		t.Fatalf("rate limit missing: %d %s", code, body)
	}
	clock.Advance(21 * time.Second)
	go func() { <-started }()
	if code, _ := post(s, cookie, csrf, "egress-flight-key-04"); code != 200 {
		t.Fatalf("check after interval refused: %d", code)
	}
	if calls.Load() != 2 {
		t.Fatalf("probe calls %d", calls.Load())
	}
}

func TestEgressRunningFlagIsPanicSafe(t *testing.T) {
	s := testServer(t)
	withStore(t, s)
	s.egressProbe = func(context.Context, egress.Path) (egress.Result, error) { panic("fixture probe crash") }
	func() {
		defer func() { _ = recover() }()
		s.runEgressCheck(context.Background(), "key-hash")
	}()
	s.egress.mu.Lock()
	running := s.egress.running
	s.egress.mu.Unlock()
	if running {
		t.Fatal("single-flight guard stayed set after a panic")
	}
}

type engineFixture struct {
	s    *Server
	died chan struct{}
}

func runningServer(t *testing.T, users []config.User, values map[string]string, backend supervisor.Backend) engineFixture {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-token", AccountID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
	for i := range cfg.Services {
		if cfg.Services[i].ID == "http" {
			cfg.Services[i].Enabled = true
			cfg.Services[i].Users = users
		}
	}
	raw, _ := json.Marshal(cfg)
	died := make(chan struct{})
	if backend == nil {
		backend = runningBackend{starts: new(atomic.Int64), died: died}
	}
	c, e := supervisor.New(dir, raw, backend, func(r json.RawMessage) ([]byte, error) { _, e := config.Decode(r); return r, e })
	if e != nil {
		t.Fatal(e)
	}
	_ = c.Start(context.Background())
	t.Cleanup(func() { _ = c.Shutdown(context.Background()) })
	hash, _ := secrets.Hash(ownerPasswordFix)

	values["engine-api"] = engineAPISecret
	if e = secrets.Save(dir, secrets.Store{OwnerHash: hash, Values: values}); e != nil {
		t.Fatal(e)
	}
	s := New(c, hash, "127.0.0.1:18888", web.Handler())
	s.PrivateDir = dir
	return engineFixture{s, died}
}

func TestEgressCheckUsesEngineInboundWithControllerCheckCredential(t *testing.T) {
	users := []config.User{
		{ID: "shared", Username: "shared-user", PasswordRef: "shared-password"},           // never used by the check
		{ID: "retired", Username: "retired-user", PasswordRef: "client-retired-password"}, // revoked: never used
		{ID: "alice", Username: "alice", PasswordRef: "client-alice-password"},            // never used by the check
	}
	f := runningServer(t, users, map[string]string{"shared-password": "shared-" + secretSentinel, "client-retired-password": "revoked-" + secretSentinel, "client-alice-password": secretSentinel, "revoked-client-retired": "1"}, nil)
	s := f.s
	if s.Controller.Snapshot().Observed != "running" {
		t.Fatal("fixture engine not running")
	}
	clock := newClock()
	s.clock = clock.Now
	var calls atomic.Int64
	var seen egress.Path
	s.egressProbe = okProbe(&calls, &seen, digestSentinel)
	cookie, csrf := login(t, s)
	code, body := post(s, cookie, csrf, "egress-engine-key-01")
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if seen.Source != egress.SourceEngineHTTP || seen.Port != 18080 || seen.Username != egress.CheckUser || seen.Password != egress.CheckPassword(engineAPISecret) {
		t.Fatalf("engine path not selected correctly: source=%s port=%d user=%s", seen.Source, seen.Port, seen.Username)
	}
	st := statusOf(t, s, cookie, csrf)
	view := st["last_verified_egress"].(map[string]any)
	transport := st["transport"].(map[string]any)
	if view["source"] != egress.SourceEngineHTTP || view["transport_profile"] != "cloudflare-private" || view["stale"] != false || transport["local_egress_probe_verified"] != true || transport["verified_source"] != egress.SourceEngineHTTP || transport["remote_probe_verified"] != false {
		t.Fatalf("unexpected view %v / %v", view, transport)
	}
	bodies := []string{body, mustJSON(st)}
	for _, path := range []string{"/api/v1/config", "/api/v1/services", "/api/v1/events", "/api/v1/diagnostics", "/api/v1/capabilities", "/api/v1/metrics"} {
		bodies = append(bodies, request(s, "GET", path, "", readHeaders(cookie, csrf)).Body.String())
	}
	plain := sha256.Sum256([]byte(rawIPSentinel))
	for _, b := range bodies {
		if strings.Contains(b, secretSentinel) || strings.Contains(b, egress.CheckPassword(engineAPISecret)) || strings.Contains(b, rawIPSentinel) || strings.Contains(b, engineAPISecret) || strings.Contains(b, hex.EncodeToString(plain[:])) {
			t.Fatal("secret, raw address or plain digest returned")
		}
	}
	// A restart changes the engine epoch; evidence goes stale immediately.
	if e := s.Controller.Restart(context.Background()); e == nil {
		t.Fatal("fixture backend should refuse a second start")
	}
	view = statusOf(t, s, cookie, csrf)["last_verified_egress"].(map[string]any)
	if view["stale"] != true {
		t.Fatalf("evidence survived engine restart: %v", view)
	}
}

func TestEngineEvidenceGoesStaleWhenEngineDies(t *testing.T) {
	users := []config.User{{ID: "alice", Username: "alice", PasswordRef: "client-alice-password"}}
	f := runningServer(t, users, map[string]string{"client-alice-password": secretSentinel}, nil)
	s := f.s
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Controller.Run(ctx)
	s.egressProbe = okProbe(new(atomic.Int64), nil, digestSentinel)
	cookie, csrf := login(t, s)
	if code, body := post(s, cookie, csrf, "egress-death-key-0001"); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if view := statusOf(t, s, cookie, csrf)["last_verified_egress"].(map[string]any); view["stale"] != false {
		t.Fatal("fresh evidence expected")
	}
	close(f.died) // the engine process exits; Generation and EngineEpoch do not change
	deadline := time.Now().Add(5 * time.Second)
	for s.Controller.Snapshot().Observed == "running" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if s.Controller.Snapshot().Observed == "running" {
		t.Fatal("fixture engine death not observed")
	}
	st := statusOf(t, s, cookie, csrf)
	view := st["last_verified_egress"].(map[string]any)
	if view["stale"] != true || view["stale_reason"] != "engine-not-running" {
		t.Fatalf("dead engine still verified: %v", view)
	}
	transport := st["transport"].(map[string]any)
	if transport["local_egress_probe_verified"] != false || transport["verified_source"] != "" {
		t.Fatalf("transport still reported verified: %v", transport)
	}
}

func TestEgressCheckRefusesInsteadOfDirectWhenDesiredEngineIsDown(t *testing.T) {
	users := []config.User{{ID: "alice", Username: "alice", PasswordRef: "client-alice-password"}}
	f := runningServer(t, users, map[string]string{"client-alice-password": secretSentinel}, failingBackend{})
	s := f.s
	if snap := s.Controller.Snapshot(); !snap.Desired || snap.Observed == "running" {
		t.Fatalf("fixture should want forwarding but not run it: %+v", snap)
	}
	var calls atomic.Int64
	s.egressProbe = okProbe(&calls, nil, digestSentinel)
	cookie, csrf := login(t, s)
	code, body := post(s, cookie, csrf, "egress-down-key-0001")
	if code != 502 || !strings.Contains(body, `"reason":"engine-not-running"`) || calls.Load() != 0 {
		t.Fatalf("silently fell back to a direct probe: %d %s", code, body)
	}
	// With forwarding deliberately stopped, the labeled direct probe is allowed again.
	if e := s.Controller.Stop(context.Background()); e != nil {
		t.Fatal(e)
	}
	s.clock = func() time.Time { return time.Now().Add(time.Minute) }
	var seen egress.Path
	s.egressProbe = okProbe(&calls, &seen, digestSentinel)
	if code, body = post(s, cookie, csrf, "egress-down-key-0002"); code != 200 || seen.Source != egress.SourceDirect {
		t.Fatalf("direct probe refused while forwarding is stopped: %d %s", code, body)
	}
}

// Revoked or non-isolated client credentials neither enable nor block the check:
// it uses the controller-only credential, never a client's.
func TestEgressCheckDoesNotUseOrDependOnClientCredentials(t *testing.T) {
	users := []config.User{{ID: "retired", Username: "retired-user", PasswordRef: "client-retired-password"}, {ID: "shared", Username: "shared-user", PasswordRef: "shared-password"}}
	f := runningServer(t, users, map[string]string{"client-retired-password": secretSentinel, "shared-password": secretSentinel, "revoked-client-retired": "1"}, nil)
	s := f.s
	var calls atomic.Int64
	var seen egress.Path
	s.egressProbe = okProbe(&calls, &seen, digestSentinel)
	cookie, csrf := login(t, s)
	code, body := post(s, cookie, csrf, "egress-closed-key-01")
	if code != 200 || calls.Load() != 1 || seen.Source != egress.SourceEngineHTTP || seen.Username != egress.CheckUser || seen.Password == secretSentinel {
		t.Fatalf("check must use the controller credential: %d %s %+v", code, body, seen)
	}
	if strings.Contains(body, secretSentinel) || strings.Contains(body, egress.CheckPassword(engineAPISecret)) {
		t.Fatal("secret returned")
	}
}

func TestEgressProbeHookIsNotAProductionInput(t *testing.T) {
	s := testServer(t)
	if s.egressProbe != nil || s.clock != nil {
		t.Fatal("test hooks must be unset in a production server")
	}
}
