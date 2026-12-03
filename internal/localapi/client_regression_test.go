package localapi

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"github.com/DonkPryous/Cloudy/web"
)

func TestPublicLastClientRevocationSurvivesReload(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.Transports.PublicWSS = config.PublicWSS{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-token", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, Hostname: "proxy.example.com"}
	cfg.Services[1].Enabled = true
	cfg.Services[1].CertificateRef = "tls-cert"
	cfg.Services[1].PrivateKeyRef = "tls-key"
	cfg.Services[1].Users = []config.User{{ID: "alice", Username: "alice", PasswordRef: "client-alice-password"}}
	raw, _ := json.Marshal(cfg)
	prepare := func(r json.RawMessage) ([]byte, error) { _, e := config.Decode(r); return r, e }
	c, e := supervisor.New(dir, raw, backend{}, prepare)
	if e != nil {
		t.Fatal(e)
	}
	hash, e := secrets.Hash("a sufficiently long owner password")
	if e != nil {
		t.Fatal(e)
	}
	if e = secrets.Save(dir, secrets.Store{OwnerHash: hash, Values: map[string]string{"client-alice-password": "client-only-fixture", "engine-api": "admin-sentinel", "cf-token": "provider-sentinel"}}); e != nil {
		t.Fatal(e)
	}
	s := New(c, hash, "127.0.0.1:18888", web.Handler())
	s.PrivateDir = dir
	cookie, csrf := login(t, s)
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": "http://127.0.0.1:18888", "Content-Type": "application/json", "Idempotency-Key": "client-export-fixture-01"}
	body := `{"password":"a sufficiently long owner password"}`
	w := request(s, "POST", "/api/v1/clients/alice/export", body, headers)
	if w.Code != 200 || strings.Contains(w.Body.String(), "sentinel") {
		t.Fatal("isolated export failed or server/provider material leaked")
	}
	if w = request(s, "POST", "/api/v1/clients/alice/export", body, headers); w.Code != 409 {
		t.Fatal("secret export replay retained response")
	}
	headers["Idempotency-Key"] = "client-revoke-fixture-01"
	if w = request(s, "POST", "/api/v1/clients/alice/revoke", body, headers); w.Code != 200 {
		t.Fatalf("revocation failed: %d %s", w.Code, w.Body.String())
	}
	gen := c.Snapshot().Generation
	if w = request(s, "POST", "/api/v1/clients/alice/revoke", body, headers); w.Code != 200 || c.Snapshot().Generation != gen {
		t.Fatal("revocation retry repeated mutation")
	}
	reloaded, e := supervisor.New(dir, raw, backend{}, prepare)
	if e != nil {
		t.Fatal(e)
	}
	current, _ := reloaded.Config()
	after, e := config.Decode(current)
	if e != nil || after.Services[1].Enabled || len(after.Services[1].Users) != 0 || reloaded.Snapshot().Desired {
		t.Fatal("revoked public identity returned after reload")
	}
	stored, e := secrets.Load(dir)
	if e != nil || stored.Values["client-alice-password"] != "" {
		t.Fatal("revoked material retained")
	}
}

// The fresh-authentication password check of an export or revocation is a password oracle for anyone
// holding a session: it shares the login's limits (ten attempts a minute, per-source backoff on the TLS panel)
// and derives one key at a time.
func TestFreshPasswordCheckIsThrottledAndOneAtATime(t *testing.T) {
	s := managedServer(t)
	cookie, csrf := login(t, s) // the login is the first attempt of the minute
	export := func(key, password string) int {
		return request(s, "POST", "/api/v1/clients/alice/export", `{"password":"`+password+`"}`, mutationHeaders(cookie, csrf, key)).Code
	}
	for i := 0; i < 9; i++ {
		if code := export(fmt.Sprintf("wrong-password-key-%03d", i), "not the owner password"); code != 401 {
			t.Fatalf("wrong password %d: %d", i, code)
		}
	}
	if code := export("wrong-password-key-099", goodPassword); code != 429 {
		t.Fatalf("the eleventh attempt of the minute: %d, want 429 even with the right password", code)
	}

	// One derivation at a time: a check waits while another is running.
	s = managedServer(t)
	cookie, csrf = login(t, s)
	s.verify.Lock()
	done := make(chan int, 1)
	go func() { done <- export("serial-verify-key-001", goodPassword) }()
	select {
	case code := <-done:
		t.Fatalf("a password check ran while another key derivation was in progress: %d", code)
	case <-time.After(500 * time.Millisecond):
	}
	s.verify.Unlock()
	if code := <-done; code == 401 || code == 429 {
		t.Fatalf("the right password was refused: %d", code)
	}
}

func TestFreshPasswordCheckFeedsThePerSourceBackoffOfTheTLSPanel(t *testing.T) {
	s, clock := remoteServer(t)
	s.PrivateDir = t.TempDir()
	const lan = "192.168.1.77:51234"
	w := remoteLogin(s, goodPassword, lanHost, lan)
	cookie, csrf := w.Result().Cookies()[0].String(), jsonBody(t, w)["csrf_token"].(string)
	export := func(key, password string) *httptest.ResponseRecorder {
		return remoteRequest(s, "POST", "/api/v1/clients/alice/export", `{"password":"`+password+`"}`, lanHost, lan,
			map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf, "Origin": "https://" + lanHost, "Content-Type": "application/json", "Idempotency-Key": key})
	}
	if w = export("tls-backoff-key-000001", "not the owner password"); w.Code != 401 {
		t.Fatalf("wrong password: %d", w.Code)
	}
	if w = export("tls-backoff-key-000002", goodPassword); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("a wrong fresh password must start the backoff of its source: %d", w.Code)
	}
	clock.Advance(2 * time.Second)
	if w = export("tls-backoff-key-000003", goodPassword); w.Code == 401 || w.Code == 429 {
		t.Fatalf("after the backoff the right password works: %d", w.Code)
	}
}
