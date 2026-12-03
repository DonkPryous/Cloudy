package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"github.com/DonkPryous/Cloudy/web"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type backend struct{}

func (backend) Check(context.Context, []byte) error                       { return nil }
func (backend) Start(context.Context, string) (supervisor.Process, error) { panic("unused backend") }

type startingBackend struct{ backend }

func (startingBackend) Start(context.Context, string) (supervisor.Process, error) {
	return fakeProcess{make(chan struct{})}, nil
}
func testServer(t *testing.T) *Server { return testServerWith(t, backend{}) }
func testServerWith(t *testing.T, b supervisor.Backend) *Server {
	t.Helper()
	raw, _ := json.Marshal(config.Defaults())
	c, e := supervisor.New(t.TempDir(), raw, b, func(r json.RawMessage) ([]byte, error) { _, e := config.Decode(r); return r, e })
	if e != nil {
		t.Fatal(e)
	}
	hash, e := secrets.Hash("a sufficiently long owner password")
	if e != nil {
		t.Fatal(e)
	}
	return New(c, hash, "127.0.0.1:18888", web.Handler())
}
func request(s *Server, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1:18888"+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:43210"
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func login(t *testing.T, s *Server) (string, string) {
	t.Helper()
	w := request(s, "POST", "/api/v1/session", `{"password":"a sufficiently long owner password"}`, map[string]string{"Origin": "http://127.0.0.1:18888", "Content-Type": "application/json"})
	if w.Code != 200 {
		t.Fatalf("login %d %s", w.Code, w.Body.String())
	}
	var v map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	return w.Result().Cookies()[0].String(), v["csrf_token"]
}

// readHeaders is what an API read needs: the session cookie and the session secret returned at login.
func readHeaders(cookie, csrf string) map[string]string {
	return map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
}

func TestOwnerSecurityBoundary(t *testing.T) {
	s := testServer(t)
	if w := request(s, "GET", "/api/v1/status", "", nil); w.Code != 401 {
		t.Fatal("unauthenticated status")
	}
	if w := request(s, "POST", "/api/v1/session", `{"password":"a sufficiently long owner password"}`, map[string]string{"Origin": "https://evil.invalid", "Content-Type": "application/json"}); w.Code != 403 {
		t.Fatal("cross-origin login")
	}
	r := httptest.NewRequest("GET", "http://evil.invalid/api/v1/status", nil)
	r.RemoteAddr = "127.0.0.1:4321"
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("Host attack")
	}
	cookie, csrf := login(t, s)
	headers := map[string]string{"Cookie": cookie, "Origin": "http://127.0.0.1:18888", "Content-Type": "application/json", "Idempotency-Key": "fixture-operation-01"}
	if w := request(s, "POST", "/api/v1/services/stop-all", `{}`, headers); w.Code != 403 {
		t.Fatal("CSRF bypass")
	}
	headers["X-CSRF-Token"] = csrf
	first := request(s, "POST", "/api/v1/services/stop-all", `{}`, headers)
	second := request(s, "POST", "/api/v1/services/stop-all", `{}`, headers)
	if first.Code != 200 || !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatal("idempotency replay differs")
	}
	if w := request(s, "POST", "/api/v1/services/stop-all", `{"different":true}`, headers); w.Code != 409 {
		t.Fatal("conflicting key accepted")
	}
	if w := request(s, "OPTIONS", "/api/v1/status", "", map[string]string{"Cookie": cookie}); w.Code != http.StatusMethodNotAllowed {
		t.Fatal("unsupported method accepted")
	}
}
func TestCrossSiteMayOnlyOpenTheStaticPanel(t *testing.T) {
	s := testServer(t)
	nav := map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
	for _, m := range []string{"GET", "HEAD"} {
		if w := request(s, m, "/", "", nav); w.Code != 200 {
			t.Fatalf("cross-site navigation %s to the panel page: %d %s", m, w.Code, w.Body.String())
		}
	}
	if w := request(s, "GET", "/api/v1/status", "", nav); w.Code != 403 || !strings.Contains(w.Body.String(), "cross-site-denied") {
		t.Fatalf("cross-site navigation to the API: %d", w.Code)
	}
	if w := request(s, "POST", "/", "{}", nav); w.Code != 403 {
		t.Fatalf("cross-site POST to the page: %d", w.Code)
	}
	if w := request(s, "POST", "/api/v1/session", "{}", map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Content-Type": "application/json"}); w.Code != 403 {
		t.Fatalf("cross-site POST to the API: %d", w.Code)
	}
	if w := request(s, "GET", "/app.js", "", map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "script"}); w.Code != 403 {
		t.Fatalf("cross-site subresource load: %d", w.Code)
	}
}

func TestStartAllUsesStopAllAuthRules(t *testing.T) {
	s := testServerWith(t, startingBackend{})
	headers := map[string]string{"Origin": "http://127.0.0.1:18888", "Content-Type": "application/json", "Idempotency-Key": "fixture-start-all-01"}
	if w := request(s, "POST", "/api/v1/services/start-all", `{}`, headers); w.Code != 401 {
		t.Fatalf("unauthenticated start-all %d", w.Code)
	}
	cookie, csrf := login(t, s)
	headers["Cookie"] = cookie
	if w := request(s, "POST", "/api/v1/services/start-all", `{}`, headers); w.Code != 403 {
		t.Fatalf("CSRF bypass %d", w.Code)
	}
	headers["X-CSRF-Token"] = csrf
	first := request(s, "POST", "/api/v1/services/start-all", `{}`, headers)
	if first.Code != 200 || !strings.Contains(first.Body.String(), `"completed":true`) {
		t.Fatalf("start-all %d %s", first.Code, first.Body.String())
	}
	if second := request(s, "POST", "/api/v1/services/start-all", `{}`, headers); !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatal("idempotency replay differs")
	}
	if w := request(s, "POST", "/api/v1/services/start-all", `{"different":true}`, headers); w.Code != 409 {
		t.Fatalf("conflicting key accepted %d", w.Code)
	}
}
func TestNoInventedMetricsOrRawSecrets(t *testing.T) {
	s := testServer(t)
	cookie, csrf := login(t, s)
	w := request(s, "GET", "/api/v1/metrics", "", readHeaders(cookie, csrf))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"upload_bytes":null`) || !strings.Contains(w.Body.String(), "private-counter-source-not-connected") {
		t.Fatal("unavailable counters fabricated")
	}
	cfg := request(s, "GET", "/api/v1/config", "", readHeaders(cookie, csrf))
	if strings.Contains(cfg.Body.String(), s.OwnerHash) || strings.Contains(cfg.Body.String(), "a sufficiently long owner password") {
		t.Fatal("secret returned")
	}
}
