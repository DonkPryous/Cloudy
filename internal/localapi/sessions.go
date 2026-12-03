package localapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// A session lives seven days after its last use (sliding) and thirty days at most.
// The cookie and the persisted record are renewed at most once an hour. Sessions
// survive a controller restart: only the SHA-256 of the session id and of the session
// secret, the times and a fingerprint of the owner password hash are written, to a
// 0600 file in the state directory, so the file cannot be used to sign in.
//
// The cookie alone proves nothing: cookies are not isolated by port, so another app on
// 127.0.0.1 can read it. Login therefore also returns a per-session secret (csrf_token)
// exactly once; the page keeps it in memory only and sends it on every API call, and only
// its hash is stored here. A reloaded page has lost it and signs in again.
const (
	sessionIdle    = 7 * 24 * time.Hour
	sessionMax     = 30 * 24 * time.Hour
	sessionRenew   = time.Hour
	maxSessions    = 16 // the least recently used one makes room for a new login
	sessionsFile   = "sessions.json"
	panelSessions  = "sessions-panel.json"
	sessionsSchema = 1
)

type session struct {
	CSRFHash               string // SHA-256 of the session secret
	Created, Last, Renewed time.Time
}

// storedSession is a session as persisted; ID and CSRF are SHA-256 hex digests.
type storedSession struct {
	ID      string    `json:"id"`
	CSRF    string    `json:"csrf"`
	Created time.Time `json:"created"`
	Last    time.Time `json:"last"`
}

type sessionsDoc struct {
	Version  int             `json:"version"`
	Owner    string          `json:"owner"`
	Sessions []storedSession `json:"sessions"`
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func (s *session) expired(now time.Time) bool {
	return now.Sub(s.Last) > sessionIdle || now.Sub(s.Created) > sessionMax
}

func (s *Server) sessionPath() string {
	if s.PrivateDir == "" {
		return ""
	}
	if s.remote() {
		return filepath.Join(s.PrivateDir, panelSessions)
	}
	return filepath.Join(s.PrivateDir, sessionsFile)
}

// persistSessions writes the live sessions; called with mu held.
func (s *Server) persistSessions() error {
	path := s.sessionPath()
	if path == "" {
		return nil
	}
	doc := sessionsDoc{Version: sessionsSchema, Owner: digest(s.OwnerHash), Sessions: []storedSession{}}
	for id, v := range s.sessions {
		doc.Sessions = append(doc.Sessions, storedSession{ID: id, CSRF: v.CSRFHash, Created: v.Created, Last: v.Renewed})
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return secrets.AtomicWrite(path, raw)
}

// revokeSession keeps the request retryable when durable invalidation fails.
func (s *Server) revokeSession(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous, existed := s.sessions[id]
	delete(s.sessions, id)
	if err := s.persistSessions(); err != nil {
		if existed {
			s.sessions[id] = previous
		}
		return err
	}
	delete(s.replays, id)
	return nil
}

// RestoreSessions reloads the sessions a previous controller run persisted. Nothing
// is restored when the owner password changed, and expired sessions are dropped.
func (s *Server) RestoreSessions() {
	path := s.sessionPath()
	if path == "" {
		return
	}
	raw, e := os.ReadFile(path)
	var doc sessionsDoc
	if e != nil || len(raw) > 1<<16 || json.Unmarshal(raw, &doc) != nil || doc.Version != sessionsSchema || doc.Owner != digest(s.OwnerHash) {
		return
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range doc.Sessions {
		restored := session{CSRFHash: v.CSRF, Created: v.Created, Last: v.Last, Renewed: v.Last}
		if len(v.ID) == sha256.Size*2 && len(s.sessions) < maxSessions && !restored.expired(now) {
			s.sessions[v.ID] = restored
		}
	}
}

// touch authenticates a request by its session id (cookie) and session secret (header). Only a
// request presenting both slides the expiry; it reports whether the cookie and the persisted
// record are due for renewal. An expired session is dropped. A refusal is the error code:
// authentication-required (no such session) or csrf-denied (missing or wrong secret).
func (s *Server) touch(id, secret string) (code string, renewed bool) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[id]
	if ok && sess.expired(now) {
		s.removeSession(id)
		_ = s.persistSessions()
		ok = false
	}
	if !ok {
		return "authentication-required", false
	}
	if subtle.ConstantTimeCompare([]byte(sess.CSRFHash), []byte(digest(secret))) != 1 {
		return "csrf-denied", false
	}
	sess.Last = now
	if renewed = now.Sub(sess.Renewed) >= sessionRenew; renewed {
		sess.Renewed = now
	}
	s.sessions[id] = sess
	if renewed {
		_ = s.persistSessions()
	}
	return "", renewed
}

// removeSession is called while mu is held, and removes its replay storage too.
func (s *Server) removeSession(id string) {
	delete(s.sessions, id)
	delete(s.replays, id)
}

// An idempotency record answers a retry of the same request. Each session keeps its own, for
// replayTTL and at most maxReplays: one busy session can neither exhaust a shared cache nor lock the
// owner out, and nothing stays for ever.
const (
	replayTTL  = time.Hour
	maxReplays = 128
)

// replayOf returns the live record of this session's request with that key; called with mu held.
func (s *Server) replayOf(sessionID, key string) (replay, bool) {
	r, ok := s.replays[sessionID][key]
	if ok && s.now().Sub(r.At) > replayTTL {
		delete(s.replays[sessionID], key)
		return replay{}, false
	}
	return r, ok
}

// remember stores a record, first dropping expired ones and, at the cap, the oldest; called with mu held.
func (s *Server) remember(sessionID, key string, r replay) {
	now := s.now()
	records := s.replays[sessionID]
	if records == nil {
		records = map[string]replay{}
		s.replays[sessionID] = records
	}
	oldest := ""
	for k, v := range records {
		if now.Sub(v.At) > replayTTL {
			delete(records, k)
		} else if oldest == "" || v.At.Before(records[oldest].At) {
			oldest = k
		}
	}
	if len(records) >= maxReplays {
		delete(records, oldest)
	}
	r.At = now
	records[key] = r
}

// evictOldestSession makes room for a new login; called with mu held. Signing in must never be
// refused because of old sessions, so the least recently used one goes.
func (s *Server) evictOldestSession() {
	oldest := ""
	for id, v := range s.sessions {
		if oldest == "" || v.Last.Before(s.sessions[oldest].Last) {
			oldest = id
		}
	}
	s.removeSession(oldest)
}

func (s *Server) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: "cloudy_session", Value: value, Path: "/api", HttpOnly: true, Secure: s.remote(), SameSite: http.SameSiteStrictMode, MaxAge: maxAge}
}

// sessionCookie is the cookie for a live session: its Max-Age is the idle window.
func (s *Server) sessionCookie(value string) *http.Cookie {
	return s.cookie(value, int(sessionIdle.Seconds()))
}

// ownerPassword checks the owner password in the request body ({"password": ...}). It is the one gate for
// signing in and for the fresh authentication of a client export or revocation: a remote source in
// backoff waits, at most ten attempts a minute, one key derivation at a time, and a wrong password feeds
// the per-source backoff. It answers the request itself (429 throttled, 401 with the code wrong) when the
// password is not accepted. The source is the peer address, so under Podroid NAT every LAN client may
// share one source, and so one backoff.
func (s *Server) ownerPassword(w http.ResponseWriter, r *http.Request, wrong string) bool {
	attemptAt := time.Now()
	now := s.now()
	s.mu.Lock()
	recent := s.attempts[:0]
	for _, t := range s.attempts {
		if attemptAt.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	s.attempts = recent
	source, _, _ := net.SplitHostPort(r.RemoteAddr)
	if wait := s.backoff(source, now); wait > 0 {
		s.mu.Unlock()
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		s.fail(w, 429, "login-rate-limited")
		return false
	}
	if len(recent) >= 10 {
		s.mu.Unlock()
		s.fail(w, 429, "login-rate-limited")
		return false
	}
	s.attempts = append(s.attempts, attemptAt)
	s.mu.Unlock()
	var body struct {
		Password string `json:"password"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	decoded := d.Decode(&body) == nil && d.Decode(new(any)) == io.EOF
	s.verify.Lock()
	right := decoded && secrets.Verify(s.OwnerHash, body.Password)
	s.verify.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !right {
		s.failed(source, s.now())
		s.fail(w, 401, wrong)
		return false
	}
	delete(s.failures, source)
	return true
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.ownerPassword(w, r, "invalid-credentials") {
		return
	}
	now := s.now()
	id, secret := secrets.Random(), secrets.Random()
	s.mu.Lock()
	for old, v := range s.sessions {
		if v.expired(now) {
			s.removeSession(old)
		}
	}
	if len(s.sessions) >= maxSessions {
		s.evictOldestSession()
	}
	s.sessions[digest(id)] = session{CSRFHash: digest(secret), Created: now, Last: now, Renewed: now}
	_ = s.persistSessions()
	s.mu.Unlock()
	http.SetCookie(w, s.sessionCookie(id))
	s.json(w, 200, map[string]string{"csrf_token": secret})
}
