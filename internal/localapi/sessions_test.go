package localapi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/web"
)

// restarted is a new Server over the same controller, owner and state directory, as
// after `cloudy restart`: nothing survives in memory.
func restarted(t *testing.T, old *Server, clock *testClock, ownerHash string) *Server {
	t.Helper()
	s := New(old.Controller, ownerHash, "127.0.0.1:18888", web.Handler())
	s.PrivateDir, s.clock = old.PrivateDir, clock.Now
	s.RestoreSessions()
	return s
}

func sessionServer(t *testing.T) (*Server, *testClock) {
	t.Helper()
	s := testServer(t)
	s.PrivateDir = t.TempDir()
	clock := newClock()
	s.clock = clock.Now
	return s, clock
}

func get(s *Server, path, cookie, csrf string) *httptest.ResponseRecorder {
	return request(s, "GET", path, "", readHeaders(cookie, csrf))
}

func TestSessionCookieIsBoundedAndSliding(t *testing.T) {
	s, clock := sessionServer(t)
	w := request(s, "POST", "/api/v1/session", `{"password":"a sufficiently long owner password"}`, map[string]string{"Origin": "http://127.0.0.1:18888", "Content-Type": "application/json"})
	c := w.Result().Cookies()
	if w.Code != 200 || len(c) != 1 || c[0].MaxAge != 7*24*3600 || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode || c[0].Secure {
		t.Fatalf("login cookie %d %+v", w.Code, c)
	}
	cookie, csrf := c[0].String(), jsonBody(t, w)["csrf_token"].(string)
	// Activity within the hour does not rewrite the cookie.
	clock.Advance(30 * time.Minute)
	if w = get(s, "/api/v1/status", cookie, csrf); w.Code != 200 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("status %d cookies %v", w.Code, w.Result().Cookies())
	}
	// After an hour the same session renews its cookie for a full window.
	clock.Advance(31 * time.Minute)
	w = get(s, "/api/v1/status", cookie, csrf)
	if renewed := w.Result().Cookies(); w.Code != 200 || len(renewed) != 1 || renewed[0].MaxAge != 7*24*3600 || renewed[0].Value != c[0].Value {
		t.Fatalf("renewal %d %v", w.Code, renewed)
	}
	// Sliding: six idle days keep it alive each time ...
	for i := 0; i < 4; i++ {
		clock.Advance(6 * 24 * time.Hour)
		if w = get(s, "/api/v1/status", cookie, csrf); w.Code != 200 {
			t.Fatalf("active session expired after %d windows: %d", i, w.Code)
		}
	}
	// ... but 30 days after sign-in it ends however active it was.
	clock.Advance(6 * 24 * time.Hour)
	if w = get(s, "/api/v1/status", cookie, csrf); w.Code != 401 {
		t.Fatalf("session older than 30 days accepted: %d", w.Code)
	}
}

func TestSessionExpiresAfterSevenIdleDays(t *testing.T) {
	s, clock := sessionServer(t)
	cookie, csrf := login(t, s)
	clock.Advance(7*24*time.Hour - time.Minute)
	if w := get(s, "/api/v1/status", cookie, csrf); w.Code != 200 {
		t.Fatalf("still inside the window: %d", w.Code)
	}
	clock.Advance(7*24*time.Hour + time.Minute)
	if w := get(s, "/api/v1/status", cookie, csrf); w.Code != 401 {
		t.Fatalf("idle session accepted: %d", w.Code)
	}
}

func TestLogoutCanRetryAfterPersistenceFailure(t *testing.T) {
	s, clock := sessionServer(t)
	cookie, csrf := login(t, s)
	path := s.sessionPath()
	backup := path + ".backup"
	if err := os.Rename(path, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	headers := mutationHeaders(cookie, csrf, "logout-durable-0001")
	w := request(s, "DELETE", "/api/v1/session", "{}", headers)
	if w.Code != 500 || jsonBody(t, w)["code"] != "session-revocation-write-failed" || len(w.Result().Cookies()) != 0 {
		t.Fatalf("failed sign-out reported success: %d %s", w.Code, w.Body.String())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(backup, path); err != nil {
		t.Fatal(err)
	}
	if w := request(s, "DELETE", "/api/v1/session", "{}", headers); w.Code != 200 {
		t.Fatalf("retry returned %d", w.Code)
	}
	if w := get(restarted(t, s, clock, s.OwnerHash), "/api/v1/status", cookie, csrf); w.Code != 401 {
		t.Fatalf("revoked session was restored: %d", w.Code)
	}
}

func TestSessionSurvivesRestartStoringOnlyHashes(t *testing.T) {
	s, clock := sessionServer(t)
	cookie, csrf := login(t, s)
	id := strings.TrimPrefix(strings.SplitN(cookie, ";", 2)[0], "cloudy_session=")
	raw, e := os.ReadFile(filepath.Join(s.PrivateDir, "sessions.json"))
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{id, csrf, s.OwnerHash, "a sufficiently long owner password"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("the session file holds %q", secret[:6])
		}
	}
	if !strings.Contains(string(raw), digest(id)) || !strings.Contains(string(raw), digest(csrf)) {
		t.Fatalf("session file lacks the digests: %s", raw)
	}
	if st, _ := os.Stat(filepath.Join(s.PrivateDir, "sessions.json")); os.PathSeparator == '/' && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}

	clock.Advance(time.Hour)
	r := restarted(t, s, clock, s.OwnerHash)
	if w := get(r, "/api/v1/status", cookie, csrf); w.Code != 200 {
		t.Fatalf("session lost across the restart: %d", w.Code)
	}
	// The token the page already holds still works (only its hash is known) ...
	headers := mutationHeaders(cookie, csrf, "restart-stop-all-0001")
	if w := request(r, "POST", "/api/v1/services/stop-all", `{}`, headers); w.Code != 200 {
		t.Fatalf("held CSRF token refused after restart: %d %s", w.Code, w.Body.String())
	}
	// ... and nothing hands the page a replacement: only login issues the secret.
	if w := get(r, "/api/v1/session", cookie, csrf); w.Code != 404 {
		t.Fatalf("GET /session answered %d", w.Code)
	}
}

// Cookies are not isolated by port, so another app on 127.0.0.1 can read the session cookie. It must
// not be enough: every call, reads included, needs the secret login returned once, and the cookie alone
// neither reads, writes, signs out, nor keeps the session alive.
func TestStolenCookieAloneIsUseless(t *testing.T) {
	s, clock := sessionServer(t)
	cookie, csrf := login(t, s)
	cookieOnly := map[string]string{"Cookie": cookie}
	for _, wrong := range []map[string]string{cookieOnly, readHeaders(cookie, "not-the-secret")} {
		if w := request(s, "GET", "/api/v1/status", "", wrong); w.Code != 403 || !strings.Contains(w.Body.String(), "csrf-denied") {
			t.Fatalf("read without the secret: %d %s", w.Code, w.Body.String())
		}
		if w := request(s, "GET", "/api/v1/session", "", wrong); w.Code != 403 {
			t.Fatalf("session read without the secret: %d", w.Code)
		}
	}
	if w := request(s, "DELETE", "/api/v1/session", "", map[string]string{"Cookie": cookie, "Origin": "http://127.0.0.1:18888", "Content-Type": "application/json", "Idempotency-Key": "signout-no-secret-01"}); w.Code != 403 {
		t.Fatalf("sign-out without the secret: %d", w.Code)
	}
	// The login response is the only place the secret appears; a read with it works.
	if w := get(s, "/api/v1/status", cookie, csrf); w.Code != 200 {
		t.Fatalf("read with the secret: %d", w.Code)
	}
	// A request without the secret does not slide the session: it still ends 7 idle days after the last real use.
	clock.Advance(6 * 24 * time.Hour)
	request(s, "GET", "/api/v1/status", "", cookieOnly)
	clock.Advance(2 * 24 * time.Hour)
	if w := get(s, "/api/v1/status", cookie, csrf); w.Code != 401 {
		t.Fatalf("a cookie-only request kept the session alive: %d", w.Code)
	}
}
func TestSessionRevokedByLogoutPasswordChangeAndExpiry(t *testing.T) {
	s, clock := sessionServer(t)
	keep, keepCSRF := login(t, s)
	gone, goneCSRF := login(t, s)
	other, otherCSRF := login(t, s)
	out := request(s, "DELETE", "/api/v1/session", "", mutationHeaders(gone, goneCSRF, "logout-session-0001"))
	if out.Code != 200 {
		t.Fatalf("logout %d", out.Code)
	}
	if w := get(s, "/api/v1/status", gone, goneCSRF); w.Code != 401 {
		t.Fatalf("signed-out session accepted: %d", w.Code)
	}
	r := restarted(t, s, clock, s.OwnerHash)
	if w := get(r, "/api/v1/status", gone, goneCSRF); w.Code != 401 {
		t.Fatalf("a signed-out session came back after a restart: %d", w.Code)
	}
	if w := get(r, "/api/v1/status", keep, keepCSRF); w.Code != 200 {
		t.Fatalf("the other session was lost: %d", w.Code)
	}
	// Changing the owner password revokes every session.
	if w := get(restarted(t, s, clock, s.OwnerHash+"x"), "/api/v1/status", other, otherCSRF); w.Code != 401 {
		t.Fatalf("a session survived a password change: %d", w.Code)
	}
	// An expired session is not restored.
	clock.Advance(8 * 24 * time.Hour)
	if w := get(restarted(t, s, clock, s.OwnerHash), "/api/v1/status", keep, keepCSRF); w.Code != 401 {
		t.Fatalf("an expired session was restored: %d", w.Code)
	}
}

func TestSessionFileIsUntrustedInput(t *testing.T) {
	s, clock := sessionServer(t)
	cookie, csrf := login(t, s)
	path := filepath.Join(s.PrivateDir, "sessions.json")
	for _, content := range []string{"", "{", `{"version":2}`, strings.Repeat("a", 1<<17)} {
		if e := os.WriteFile(path, []byte(content), 0o600); e != nil {
			t.Fatal(e)
		}
		if w := get(restarted(t, s, clock, s.OwnerHash), "/api/v1/status", cookie, csrf); w.Code != 401 {
			t.Fatalf("damaged session file %.8q: %d", content, w.Code)
		}
	}
}

func TestPanelAndLoopbackKeepSeparateSessionFiles(t *testing.T) {
	s, _ := remoteServer(t)
	s.PrivateDir = t.TempDir()
	if w := remoteLogin(s, goodPassword, lanHost, "192.168.1.5:1"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if _, e := os.Stat(filepath.Join(s.PrivateDir, "sessions-panel.json")); e != nil {
		t.Fatalf("panel sessions file: %v", e)
	}
	if _, e := os.Stat(filepath.Join(s.PrivateDir, "sessions.json")); e == nil {
		t.Fatal("the TLS panel wrote the loopback session file")
	}
}

// Sixteen forgotten sessions (a phone's browser signs in again after every reload) must not lock the owner
// out for the 7 or 30 days they live: the least recently used one makes room.
func TestLoginEvictsTheLeastRecentlyUsedSession(t *testing.T) {
	s, clock := sessionServer(t)
	for i := 0; i < maxSessions; i++ {
		at := clock.Now().Add(-time.Duration(i+1) * time.Hour)
		s.sessions[digest(fmt.Sprint("forgotten-", i))] = session{CSRFHash: digest("x"), Created: at, Last: at, Renewed: at}
	}
	cookie, csrf := login(t, s)
	if len(s.sessions) != maxSessions {
		t.Fatalf("%d sessions, want %d", len(s.sessions), maxSessions)
	}
	if _, kept := s.sessions[digest("forgotten-0")]; !kept {
		t.Fatal("a recently used session was evicted")
	}
	if _, kept := s.sessions[digest(fmt.Sprint("forgotten-", maxSessions-1))]; kept {
		t.Fatal("the least recently used session was not evicted")
	}
	if w := get(s, "/api/v1/status", cookie, csrf); w.Code != 200 {
		t.Fatalf("the new session: %d", w.Code)
	}
	raw, _ := os.ReadFile(filepath.Join(s.PrivateDir, "sessions.json"))
	if strings.Count(string(raw), `"id"`) != maxSessions {
		t.Fatalf("persisted sessions: %s", raw)
	}
}

// Idempotency records belong to their session, expire, and are capped: a long-lived session can neither
// exhaust a shared cache (which used to refuse every later change) nor keep a record for ever.
func TestReplayCacheIsPerSessionExpiringAndBounded(t *testing.T) {
	s, clock := sessionServer(t)
	cookie, csrf := login(t, s)
	stop := func(c, token, key string) *httptest.ResponseRecorder {
		return request(s, "POST", "/api/v1/services/stop-all", `{}`, mutationHeaders(c, token, key))
	}
	for i := 0; i < 3*maxReplays; i++ {
		if w := stop(cookie, csrf, fmt.Sprintf("bounded-replay-key-%04d", i)); w.Code != 200 {
			t.Fatalf("request %d refused: %d %s", i, w.Code, w.Body.String())
		}
	}
	if n := len(s.replays[digest(strings.TrimPrefix(strings.SplitN(cookie, ";", 2)[0], "cloudy_session="))]); n != maxReplays {
		t.Fatalf("%d records kept, want the cap %d", n, maxReplays)
	}
	// Another session has its own, empty cache.
	other, otherCSRF := login(t, s)
	first := stop(other, otherCSRF, "expiring-replay-key-01")
	if again := stop(other, otherCSRF, "expiring-replay-key-01"); first.Code != 200 || again.Body.String() != first.Body.String() {
		t.Fatal("a retry within the window must replay the answer")
	}
	clock.Advance(replayTTL + time.Second)
	if later := stop(other, otherCSRF, "expiring-replay-key-01"); later.Code != 200 || later.Body.String() == first.Body.String() {
		t.Fatalf("an expired record was replayed: %d %s", later.Code, later.Body.String())
	}
}
