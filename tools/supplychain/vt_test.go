package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type fakeVT struct {
	mu        sync.Mutex
	srv       *httptest.Server
	known     map[string]string // sha -> verdict kind: clean|malicious
	uploads   []string          // sha of uploaded payloads
	analyses  map[string]string // analysis id -> sha
	polls     map[string]int
	throttle  int // number of initial 429s
	reqs      int
	badHeader int
	large     bool
}

func newFakeVT(t *testing.T) *fakeVT {
	f := &fakeVT{known: map[string]string{}, analyses: map[string]string{}, polls: map[string]int{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.reqs++
		if r.Header.Get("x-apikey") != testKey {
			f.badHeader++
		}
		if strings.Contains(r.URL.RawQuery, testKey) || strings.Contains(r.URL.Path, testKey) {
			f.badHeader++
		}
		if f.throttle > 0 {
			f.throttle--
			w.WriteHeader(429)
			io.WriteString(w, `{"error":{"code":"TooManyRequestsError"}}`)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	mux.HandleFunc("/api/v3/files/upload_url", func(w http.ResponseWriter, r *http.Request) {
		f.large = true
		fmt.Fprintf(w, `{"data":%q}`, f.srv.URL+"/upload-big")
	})
	up := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sha := sha256Bytes(extractPayload(string(body)))
		f.uploads = append(f.uploads, sha)
		id := "analysis-" + sha[:8]
		f.analyses[id] = sha
		fmt.Fprintf(w, `{"data":{"type":"analysis","id":%q}}`, id)
	}
	mux.HandleFunc("/api/v3/files", up)
	mux.HandleFunc("/upload-big", up)
	mux.HandleFunc("/api/v3/files/", func(w http.ResponseWriter, r *http.Request) {
		sha := strings.TrimPrefix(r.URL.Path, "/api/v3/files/")
		kind, ok := f.known[sha]
		if !ok {
			w.WriteHeader(404)
			io.WriteString(w, `{"error":{"code":"NotFoundError"}}`)
			return
		}
		io.WriteString(w, fileJSON(kind))
	})
	mux.HandleFunc("/api/v3/analyses/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/v3/analyses/")
		f.polls[id]++
		if f.polls[id] < 2 {
			io.WriteString(w, `{"data":{"attributes":{"status":"queued","stats":{}}}}`)
			return
		}
		io.WriteString(w, `{"data":{"attributes":{"status":"completed","date":1764547200,"stats":{"malicious":0,"suspicious":0,"undetected":60,"harmless":5},"results":{}}}}`)
	})
	return f
}

func extractPayload(body string) []byte {
	i := strings.Index(body, "\r\n\r\n")
	j := strings.LastIndex(body, "\r\n--")
	if i < 0 || j < i {
		return nil
	}
	return []byte(body[i+4 : j])
}

func fileJSON(kind string) string {
	mal := 0
	res := `{}`
	if kind == "malicious" {
		mal = 3
		res = `{"EngineX":{"category":"malicious","result":"Trojan.Test"},"EngineY":{"category":"undetected","result":null}}`
	}
	return fmt.Sprintf(`{"data":{"attributes":{"last_analysis_date":1764547200,"last_analysis_stats":{"malicious":%d,"suspicious":0,"undetected":60,"harmless":5},"last_analysis_results":%s}}}`, mal, res)
}

func testClient(f *fakeVT, state *vtState) (*vtClient, *[]time.Duration) {
	c := newVTClient([]byte(testKey), state, 100)
	c.base = f.srv.URL + "/api/v3"
	c.http = f.srv.Client()
	var slept []time.Duration
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return clock }
	c.sleep = func(ctx context.Context, d time.Duration) error {
		if d > 0 {
			slept = append(slept, d)
			clock = clock.Add(d)
		}
		return ctx.Err()
	}
	return c, &slept
}

func TestLookupVerdictsAndRateLimit(t *testing.T) {
	f := newFakeVT(t)
	defer f.srv.Close()
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	f.known[a], f.known[b] = "clean", "malicious"
	st, _ := loadVTState(filepath.Join(t.TempDir(), "s.json"))
	c, slept := testClient(f, st)
	va, found, err := c.lookup(context.Background(), a)
	if err != nil || !found || va.Status != VTClean || va.Stats.Undetected != 60 {
		t.Fatalf("clean lookup: %+v %v %v", va, found, err)
	}
	vb, _, err := c.lookup(context.Background(), b)
	if err != nil || vb.Status != VTMalicious || len(vb.Flagged) != 1 || vb.Flagged[0].Engine != "EngineX" {
		t.Fatalf("malicious lookup: %+v %v", vb, err)
	}
	if _, found, err := c.lookup(context.Background(), strings.Repeat("c", 64)); err != nil || found {
		t.Fatalf("unknown must be not-found: %v %v", found, err)
	}
	if len(*slept) < 2 || (*slept)[0] != vtMinInterval {
		t.Fatalf("expected rate limiting sleeps, got %v", *slept)
	}
	if f.badHeader != 0 {
		t.Fatal("API key must travel only in the x-apikey header")
	}
	if st.Count != 3 {
		t.Fatalf("daily counter %d", st.Count)
	}
}

func TestBackoffOn429(t *testing.T) {
	f := newFakeVT(t)
	defer f.srv.Close()
	f.throttle = 2
	st, _ := loadVTState(filepath.Join(t.TempDir(), "s.json"))
	c, slept := testClient(f, st)
	if _, found, err := c.lookup(context.Background(), strings.Repeat("d", 64)); err != nil || found {
		t.Fatalf("%v %v", found, err)
	}
	backoffs := 0
	for _, d := range *slept {
		if d >= 60*time.Second {
			backoffs++
		}
	}
	if backoffs < 2 || f.reqs != 3 {
		t.Fatalf("backoffs=%d reqs=%d slept=%v", backoffs, f.reqs, *slept)
	}
}

func TestDailyBudgetStopsAndPersists(t *testing.T) {
	f := newFakeVT(t)
	defer f.srv.Close()
	p := filepath.Join(t.TempDir(), "s.json")
	st, _ := loadVTState(p)
	c, _ := testClient(f, st)
	c.budget = 2
	for i := 0; i < 2; i++ {
		if _, _, err := c.lookup(context.Background(), strings.Repeat("e", 64)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := c.lookup(context.Background(), strings.Repeat("e", 64)); err != errQuotaDay {
		t.Fatalf("want quota error, got %v", err)
	}
	st2, _ := loadVTState(p)
	c2, _ := testClient(f, st2)
	c2.budget = 2
	if _, _, err := c2.lookup(context.Background(), strings.Repeat("e", 64)); err != errQuotaDay {
		t.Fatalf("budget must persist across restarts: %v", err)
	}
	c2.now = func() time.Time { return time.Date(2026, 12, 2, 0, 1, 0, 0, time.UTC) }
	if _, _, err := c2.lookup(context.Background(), strings.Repeat("e", 64)); err != nil {
		t.Fatalf("new day: %v", err)
	}
}

func TestUnauthorized(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	st, _ := loadVTState(filepath.Join(t.TempDir(), "s.json"))
	c := newVTClient([]byte(testKey), st, 10)
	c.base, c.http = srv.URL, srv.Client()
	c.sleep = func(context.Context, time.Duration) error { return nil }
	if _, _, err := c.lookup(context.Background(), strings.Repeat("f", 64)); err != errUnauthorized {
		t.Fatalf("got %v", err)
	}
}

type fakeStager struct {
	files   map[string][]byte
	dir     string
	checked int
}

func (s *fakeStager) stage(ctx context.Context, a *Artifact) (string, error) {
	p := filepath.Join(s.dir, a.SHA256)
	return p, os.WriteFile(p, s.files[a.SHA256], 0o600)
}

func (s *fakeStager) sandbox(ctx context.Context, path, sha string) error {
	s.checked++
	b, _ := os.ReadFile(path)
	if sha256Bytes(b) != sha {
		return fmt.Errorf("sandbox hash mismatch")
	}
	return nil
}

func TestScannerUploadsPublicOnlyAndResumes(t *testing.T) {
	f := newFakeVT(t)
	defer f.srv.Close()
	dir := t.TempDir()
	payloadUnknown := []byte("public module zip bytes")
	payloadKnown := []byte("already known")
	payloadPrivate := []byte("cloudy private binary")
	shaU, shaK, shaP := sha256Bytes(payloadUnknown), sha256Bytes(payloadKnown), sha256Bytes(payloadPrivate)
	f.known[shaK] = "clean"
	lock := newLock()
	lock.Artifacts = []Artifact{
		{ID: "go-module:x@v1", Kind: KindGoModule, SHA256: shaU, Submit: SubmitPublic, Scope: ScopeRelease, Profiles: []string{"controller"}, VT: VT{Status: VTUnscanned}, Size: int64(len(payloadUnknown))},
		{ID: "go-module:y@v1", Kind: KindGoModule, SHA256: shaK, Submit: SubmitPublic, Scope: ScopeRelease, Profiles: []string{"controller"}, VT: VT{Status: VTUnscanned}},
		{ID: "private-build:dist/cloudy@1", Kind: KindPrivate, SHA256: shaP, Submit: SubmitLookupOnly, Scope: ScopeRelease, Profiles: []string{"private-builds"}, VT: VT{Status: VTUnscanned}},
	}
	lockPath := filepath.Join(dir, "lock.json")
	stPath := filepath.Join(dir, "state.json")
	st, _ := loadVTState(stPath)
	c, _ := testClient(f, st)
	fs := &fakeStager{files: map[string][]byte{shaU: payloadUnknown, shaP: payloadPrivate}, dir: dir}
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	s := &scanner{lock: lock, lockPath: lockPath, exc: &Exceptions{}, vt: c, state: st, stager: fs, logf: t.Logf,
		now: func() time.Time { clock = clock.Add(2 * time.Minute); return clock }, pollWait: time.Minute, maxPolls: 5}
	sum, err := s.run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(f.uploads) != 1 || f.uploads[0] != shaU {
		t.Fatalf("only the unknown public artifact may be uploaded, got %v", f.uploads)
	}
	if fs.checked != 1 {
		t.Fatalf("sandbox must run before every upload, ran %d times", fs.checked)
	}
	want := map[string]string{"go-module:x@v1": VTClean, "go-module:y@v1": VTClean, "private-build:dist/cloudy@1": VTNotSubmittedPrivate}
	for _, a := range lock.Artifacts {
		if a.VT.Status != want[a.ID] {
			t.Errorf("%s: %s want %s", a.ID, a.VT.Status, want[a.ID])
		}
	}
	if sum.Uploads != 1 || sum.StillPending != 0 {
		t.Fatalf("summary %+v", sum)
	}
	b, _ := os.ReadFile(lockPath)
	sb, _ := os.ReadFile(stPath)
	if strings.Contains(string(b), testKey) || strings.Contains(string(sb), testKey) {
		t.Fatal("API key leaked into lock or state")
	}
	if f.badHeader != 0 {
		t.Fatal("key must only be sent in the header")
	}
	var again Lock
	if err := json.Unmarshal(b, &again); err != nil {
		t.Fatal(err)
	}
}

func TestScannerResumesPendingAnalysisWithoutReupload(t *testing.T) {
	f := newFakeVT(t)
	defer f.srv.Close()
	dir := t.TempDir()
	sha := sha256Bytes([]byte("zip"))
	lock := newLock()
	lock.Artifacts = []Artifact{{ID: "go-module:x@v1", Kind: KindGoModule, SHA256: sha, Submit: SubmitPublic, Profiles: []string{"controller"}, VT: VT{Status: VTPending}}}
	st, _ := loadVTState(filepath.Join(dir, "state.json"))
	st.Pending[sha] = pendingUpload{AnalysisID: "analysis-resume", UploadedAt: "2026-11-30T00:00:00Z"}
	c, _ := testClient(f, st)
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	s := &scanner{lock: lock, lockPath: filepath.Join(dir, "lock.json"), exc: &Exceptions{}, vt: c, state: st, stager: &fakeStager{dir: dir}, logf: t.Logf,
		now: func() time.Time { clock = clock.Add(time.Minute * 2); return clock }, pollWait: time.Minute, maxPolls: 5}
	if _, err := s.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.uploads) != 0 {
		t.Fatalf("a resumed analysis must not be uploaded again: %v", f.uploads)
	}
	if lock.Artifacts[0].VT.Status != VTClean {
		t.Fatalf("status %s", lock.Artifacts[0].VT.Status)
	}
}

func TestLargeUploadUsesUploadURL(t *testing.T) {
	f := newFakeVT(t)
	defer f.srv.Close()
	dir := t.TempDir()
	p := filepath.Join(dir, "big")
	fh, _ := os.Create(p)
	fh.Truncate(vtSmallLimit + 1)
	fh.Close()
	st, _ := loadVTState(filepath.Join(dir, "s.json"))
	c, _ := testClient(f, st)
	if _, err := c.upload(context.Background(), p, "x.tar.gz"); err != nil {
		t.Fatal(err)
	}
	if !f.large || len(f.uploads) != 1 {
		t.Fatalf("large=%v uploads=%d", f.large, len(f.uploads))
	}
}
