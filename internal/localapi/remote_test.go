package localapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	lanHost  = "192.168.1.20:18893"
	selfHost = "127.0.0.1:18893"
)

func remoteServer(t *testing.T) (*Server, *testClock) {
	t.Helper()
	s := testServer(t)
	s.Remote([]string{selfHost, lanHost})
	clock := newClock()
	s.clock = clock.Now
	return s, clock
}

// remoteRequest sends a request as `from` addressed to Host `host`.
func remoteRequest(s *Server, method, path, body, host, from string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(body))
	r.RemoteAddr = from
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func remoteLogin(s *Server, password, host, from string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"password": password})
	return remoteRequest(s, "POST", "/api/v1/session", string(body), host, from, map[string]string{"Origin": "https://" + host, "Content-Type": "application/json"})
}

const goodPassword = "a sufficiently long owner password"

func TestRemotePanelAcceptsOnlyConfiguredHosts(t *testing.T) {
	s, _ := remoteServer(t)
	lan := "192.168.1.77:51234"
	for _, host := range []string{selfHost, lanHost} {
		if w := remoteRequest(s, "GET", "/api/v1/status", "", host, lan, nil); w.Code != 401 {
			t.Fatalf("configured host %s refused before authentication: %d", host, w.Code)
		}
	}
	for _, host := range []string{"192.168.1.20", "192.168.1.20:18888", "192.168.1.21:18893", "evil.invalid:18893", "127.0.0.1:18888"} {
		if w := remoteRequest(s, "GET", "/api/v1/status", "", host, lan, nil); w.Code != 403 {
			t.Fatalf("Host %q was served: %d", host, w.Code)
		}
		if w := remoteLogin(s, goodPassword, host, lan); w.Code != 403 {
			t.Fatalf("login with Host %q: %d", host, w.Code)
		}
	}
	// A non-loopback source is fine in remote mode and is exactly what the loopback mode refuses.
	plain := testServer(t)
	if w := request(plain, "GET", "/api/v1/status", "", nil); w.Code != 401 {
		t.Fatalf("loopback mode refused its own loopback source: %d", w.Code)
	}
	r := httptest.NewRequest("GET", "http://127.0.0.1:18888/api/v1/status", nil)
	r.RemoteAddr = lan
	w := httptest.NewRecorder()
	plain.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("the default (loopback) server served a LAN source: %d", w.Code)
	}
}

func TestRemotePanelOriginRules(t *testing.T) {
	s, _ := remoteServer(t)
	lan := "192.168.1.77:51234"
	body := `{"password":"` + goodPassword + `"}`
	for _, origin := range []string{"http://" + lanHost, "https://" + selfHost, "https://evil.invalid", "null", ""} {
		h := map[string]string{"Content-Type": "application/json"}
		if origin != "" {
			h["Origin"] = origin
		}
		if w := remoteRequest(s, "POST", "/api/v1/session", body, lanHost, lan, h); w.Code != 403 {
			t.Fatalf("login with Origin %q: %d", origin, w.Code)
		}
	}
	if w := remoteRequest(s, "GET", "/api/v1/status", "", lanHost, lan, map[string]string{"Origin": "https://evil.invalid"}); w.Code != 403 {
		t.Fatalf("a foreign Origin on a read: %d", w.Code)
	}
	if w := remoteRequest(s, "GET", "/api/v1/status", "", lanHost, lan, map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != 403 {
		t.Fatalf("cross-site fetch: %d", w.Code)
	}
	if w := remoteLogin(s, goodPassword, lanHost, lan); w.Code != 200 {
		t.Fatalf("login with the matching https Origin: %d %s", w.Code, w.Body.String())
	}
}

func TestSessionCookieFlags(t *testing.T) {
	s, _ := remoteServer(t)
	w := remoteLogin(s, goodPassword, lanHost, "192.168.1.77:1")
	cookies := w.Result().Cookies()
	if w.Code != 200 || len(cookies) != 1 {
		t.Fatalf("login %d", w.Code)
	}
	if c := cookies[0]; !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/api" {
		t.Fatalf("remote session cookie flags: %+v", c)
	}
	var v map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	out := remoteRequest(s, "DELETE", "/api/v1/session", "", lanHost, "192.168.1.77:1", map[string]string{
		"Cookie": cookies[0].String(), "Origin": "https://" + lanHost, "Content-Type": "application/json", "X-CSRF-Token": v["csrf_token"]})
	del := out.Result().Cookies()
	if out.Code != 200 || len(del) != 1 || !del[0].Secure || !del[0].HttpOnly || del[0].MaxAge != -1 {
		t.Fatalf("sign-out cookie: %d %+v", out.Code, del)
	}
	// The loopback server keeps working over plain http: its cookie cannot be Secure.
	plain := testServer(t)
	cookie, _ := login(t, plain)
	if strings.Contains(cookie, "Secure") || !strings.Contains(cookie, "HttpOnly") || !strings.Contains(cookie, "SameSite=Strict") {
		t.Fatalf("loopback cookie: %s", cookie)
	}
}

func TestLoginBackoffPerSource(t *testing.T) {
	s, clock := remoteServer(t)
	a, b := "192.168.1.50:1000", "192.168.1.51:1000"
	if w := remoteLogin(s, "wrong password, long enough", lanHost, a); w.Code != 401 {
		t.Fatalf("first failure: %d", w.Code)
	}
	// Within the backoff nothing is checked, not even the right password.
	w := remoteLogin(s, goodPassword, lanHost, a)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("attempt during backoff: %d retry-after %q", w.Code, w.Header().Get("Retry-After"))
	}
	// Another source is unaffected (the port of the same source does not matter).
	if w := remoteLogin(s, "wrong password, long enough", lanHost, b); w.Code != 401 {
		t.Fatalf("other source: %d", w.Code)
	}
	if w := remoteLogin(s, "again wrong password", lanHost, "192.168.1.50:2000"); w.Code != 429 {
		t.Fatalf("same source, new port: %d", w.Code)
	}
	// The wait doubles: 1 s, 2 s, 4 s ... and ends exactly.
	want := time.Second
	for i := 0; i < 4; i++ {
		clock.Advance(want - time.Millisecond)
		if w := remoteLogin(s, goodPassword, lanHost, a); w.Code != 429 {
			t.Fatalf("round %d: backoff ended early: %d", i, w.Code)
		}
		clock.Advance(time.Millisecond)
		if i == 3 {
			break
		}
		if w := remoteLogin(s, "wrong password, long enough", lanHost, a); w.Code != 401 {
			t.Fatalf("round %d: failure after the wait: %d", i, w.Code)
		}
		want *= 2
	}
	// After the wait a correct password logs in and clears the record.
	if w := remoteLogin(s, goodPassword, lanHost, a); w.Code != 200 {
		t.Fatalf("login after backoff: %d", w.Code)
	}
	if w := remoteLogin(s, "wrong password, long enough", lanHost, a); w.Code != 401 {
		t.Fatalf("failure after success: %d", w.Code)
	}
	clock.Advance(1001 * time.Millisecond)
	if w := remoteLogin(s, goodPassword, lanHost, a); w.Code != 200 {
		t.Fatalf("the backoff restarted at one second after a success: %d", w.Code)
	}
}

func TestLoginBackoffIsCapped(t *testing.T) {
	s, clock := remoteServer(t)
	src := "192.168.1.50:1"
	for i := 0; i < 20; i++ {
		clock.Advance(time.Hour / 40) // well inside the one-hour memory: the count keeps growing
		s.mu.Lock()
		s.failed(src, clock.Now())
		s.mu.Unlock()
	}
	s.mu.Lock()
	wait := s.backoff(src, clock.Now())
	s.mu.Unlock()
	if wait <= 0 || wait > 256*time.Second {
		t.Fatalf("capped backoff is %s", wait)
	}
}

func TestLoginGlobalCapAndSourceTable(t *testing.T) {
	s, _ := remoteServer(t)
	// Ten attempts per minute across all sources, the pre-existing cap.
	for i := 0; i < 10; i++ {
		if w := remoteLogin(s, "wrong password, long enough", lanHost, fmt.Sprintf("10.0.0.%d:1", i+1)); w.Code != 401 {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	if w := remoteLogin(s, goodPassword, lanHost, "10.0.0.99:1"); w.Code != 429 {
		t.Fatalf("global cap: %d", w.Code)
	}
	// A full table of distinct sources makes a new source wait instead of growing the table.
	full, clock := remoteServer(t)
	full.mu.Lock()
	for i := 0; i < maxFailureSources; i++ {
		full.failures[time.Duration(i).String()] = failure{count: 1, last: clock.Now(), until: clock.Now()}
	}
	wait := full.backoff("203.0.113.9", clock.Now())
	full.mu.Unlock()
	if wait != time.Minute {
		t.Fatalf("new source with a full table waits %s", wait)
	}
	clock.Advance(failureMemory + time.Second)
	full.mu.Lock()
	wait = full.backoff("203.0.113.9", clock.Now())
	size := len(full.failures)
	full.mu.Unlock()
	if wait != 0 || size != 0 {
		t.Fatalf("old sources were not forgotten: wait %s, %d left", wait, size)
	}
}
