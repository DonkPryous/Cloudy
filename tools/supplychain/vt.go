package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	vtBase          = "https://www.virustotal.com/api/v3"
	vtSmallLimit    = 32 << 20  // direct upload limit
	vtLargeLimit    = 650 << 20 // upload_url limit
	vtMinInterval   = 16 * time.Second
	vtDefaultBudget = 480 // of 500/day; headroom for manual use
)

var (
	errQuotaDay     = errors.New("virustotal daily request budget exhausted; resume after 00:00 UTC")
	errNotFound     = errors.New("not found")
	errUnauthorized = errors.New("virustotal rejected the API key")
)

// vtState is the resumable scanner state. It contains no credentials.
type vtState struct {
	mu          sync.Mutex
	path        string
	Day         string                   `json:"day"`
	Count       int                      `json:"requests_today"`
	LastRequest int64                    `json:"last_request_unix_ms"`
	Pending     map[string]pendingUpload `json:"pending"`
}

type pendingUpload struct {
	AnalysisID string `json:"analysis_id"`
	UploadedAt string `json:"uploaded_at"`
	Polls      int    `json:"polls"`
	LastPoll   string `json:"last_poll,omitempty"`
}

func loadVTState(path string) (*vtState, error) {
	s := &vtState{path: path, Pending: map[string]pendingUpload{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("vt state %s: %w", path, err)
	}
	if s.Pending == nil {
		s.Pending = map[string]pendingUpload{}
	}
	return s, nil
}

func (s *vtState) save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// vtClient talks to the VirusTotal v3 API. The key is held only here and is
// only ever written into the x-apikey request header.
type vtClient struct {
	base     string
	key      []byte
	http     *http.Client
	state    *vtState
	budget   int
	interval time.Duration
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
	logf     func(string, ...any)
	retries  int
}

func newVTClient(key []byte, state *vtState, budget int) *vtClient {
	return &vtClient{
		base:     vtBase,
		key:      key,
		http:     &http.Client{Timeout: 45 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		state:    state,
		budget:   budget,
		interval: vtMinInterval,
		now:      time.Now,
		sleep:    sleepCtx,
		logf:     func(string, ...any) {},
		retries:  6,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// acquire blocks until the next request may be sent (4/min) and counts it
// against the daily budget. State is persisted so a restart keeps both.
func (c *vtClient) acquire(ctx context.Context) error {
	st := c.state
	st.mu.Lock()
	day := c.now().UTC().Format("2006-01-02")
	if st.Day != day {
		st.Day, st.Count = day, 0
	}
	if st.Count >= c.budget {
		st.mu.Unlock()
		return errQuotaDay
	}
	wait := time.Duration(0)
	if st.LastRequest != 0 {
		next := time.UnixMilli(st.LastRequest).Add(c.interval)
		wait = next.Sub(c.now())
	}
	st.mu.Unlock()
	if err := c.sleep(ctx, wait); err != nil {
		return err
	}
	st.mu.Lock()
	st.Count++
	st.LastRequest = c.now().UnixMilli()
	st.mu.Unlock()
	return st.save()
}

type vtAPIError struct {
	HTTP int
	Code string
}

func (e *vtAPIError) Error() string { return fmt.Sprintf("virustotal HTTP %d %s", e.HTTP, e.Code) }

// do performs one logical API call with rate limiting and retries (429 and
// 5xx with exponential backoff, network errors). mk builds a fresh request.
func (c *vtClient) do(ctx context.Context, mk func() (*http.Request, error)) ([]byte, int, error) {
	backoff := 60 * time.Second
	var last error
	for attempt := 0; attempt <= c.retries; attempt++ {
		if err := c.acquire(ctx); err != nil {
			return nil, 0, err
		}
		req, err := mk()
		if err != nil {
			return nil, 0, err
		}
		req = req.WithContext(ctx)
		req.Header.Set("x-apikey", string(c.key))
		req.Header.Set("accept", "application/json")
		req.Header.Set("user-agent", "supplychain-scan/1")
		resp, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, 0, ctx.Err()
			}
			last = fmt.Errorf("network error: %s", sanitizeErr(err))
			c.logf("vt: %v; retry in %s", last, backoff)
			if err := c.sleep(ctx, backoff); err != nil {
				return nil, 0, err
			}
			backoff = minDur(backoff*2, 15*time.Minute)
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if rerr != nil {
			last = fmt.Errorf("read error: %s", sanitizeErr(rerr))
			if err := c.sleep(ctx, backoff); err != nil {
				return nil, 0, err
			}
			continue
		}
		code := errorCode(body)
		switch {
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			return nil, resp.StatusCode, errUnauthorized
		case resp.StatusCode == http.StatusTooManyRequests:
			if code == "QuotaExceededError" {
				// Daily or monthly quota: stop; the budget guard normally prevents this.
				c.state.mu.Lock()
				c.state.Count = c.budget
				c.state.mu.Unlock()
				_ = c.state.save()
				return nil, resp.StatusCode, errQuotaDay
			}
			wait := backoff
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				var secs int
				if _, err := fmt.Sscanf(ra, "%d", &secs); err == nil && secs > 0 && secs < 3600 {
					wait = time.Duration(secs) * time.Second
				}
			}
			last = &vtAPIError{resp.StatusCode, code}
			c.logf("vt: 429 %s; backing off %s", code, wait)
			if err := c.sleep(ctx, wait); err != nil {
				return nil, 0, err
			}
			backoff = minDur(backoff*2, 15*time.Minute)
			continue
		case resp.StatusCode >= 500:
			last = &vtAPIError{resp.StatusCode, code}
			c.logf("vt: HTTP %d; retry in %s", resp.StatusCode, backoff)
			if err := c.sleep(ctx, backoff); err != nil {
				return nil, 0, err
			}
			backoff = minDur(backoff*2, 15*time.Minute)
			continue
		}
		return body, resp.StatusCode, nil
	}
	return nil, 0, fmt.Errorf("virustotal request failed after retries: %v", last)
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// sanitizeErr strips URLs from transport errors (defence in depth; the API key
// is a header and is never part of an error string).
func sanitizeErr(err error) string {
	s := err.Error()
	if i := strings.Index(s, "http"); i >= 0 {
		s = s[:i] + "<url>"
	}
	return s
}

func errorCode(body []byte) string {
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	return e.Error.Code
}

type vtFileAttrs struct {
	Stats map[string]int `json:"last_analysis_stats"`
	Date  int64          `json:"last_analysis_date"`
	Res   map[string]struct {
		Category string `json:"category"`
		Result   string `json:"result"`
	} `json:"last_analysis_results"`
}

// lookup returns the report for sha256 (found=false when VirusTotal has never
// seen the file). The result is converted to a verdict.
func (c *vtClient) lookup(ctx context.Context, sha string) (VT, bool, error) {
	body, code, err := c.do(ctx, func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, c.base+"/files/"+sha, nil)
	})
	if err != nil {
		return VT{}, false, err
	}
	if code == http.StatusNotFound {
		return VT{}, false, nil
	}
	if code != http.StatusOK {
		return VT{}, false, &vtAPIError{code, errorCode(body)}
	}
	var r struct {
		Data struct {
			Attributes vtFileAttrs `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return VT{}, false, fmt.Errorf("virustotal file report: %w", err)
	}
	a := r.Data.Attributes
	res := map[string]struct{ Category, Result string }{}
	for k, v := range a.Res {
		res[k] = struct{ Category, Result string }{v.Category, v.Result}
	}
	return verdictFrom(sha, a.Stats, a.Date, res, "existing-report", c.now()), true, nil
}

// verdictFrom converts VirusTotal stats into a recorded verdict.
func verdictFrom(sha string, stats map[string]int, date int64, res map[string]struct{ Category, Result string }, via string, now time.Time) VT {
	v := VT{Permalink: "https://www.virustotal.com/gui/file/" + sha, Via: via, Checked: now.UTC().Format("2006-01-02")}
	s := VTStats{Malicious: stats["malicious"], Suspicious: stats["suspicious"], Undetected: stats["undetected"], Harmless: stats["harmless"]}
	v.Stats = &s
	if date > 0 {
		v.LastAnalysisDate = time.Unix(date, 0).UTC().Format(time.RFC3339)
	}
	switch {
	case date == 0 || s.Malicious+s.Suspicious+s.Undetected+s.Harmless == 0:
		v.Status = VTPending
	case s.Malicious > 0:
		v.Status = VTMalicious
	case s.Suspicious > 0:
		v.Status = VTSuspicious
	default:
		v.Status = VTClean
	}
	if s.Malicious > 0 || s.Suspicious > 0 {
		var names []string
		for k, r := range res {
			if r.Category == "malicious" || r.Category == "suspicious" {
				names = append(names, k)
			}
		}
		sort.Strings(names)
		for _, k := range names {
			if len(v.Flagged) >= 12 {
				break
			}
			v.Flagged = append(v.Flagged, VTFlag{Engine: k, Category: res[k].Category, Result: res[k].Result})
		}
	}
	return v
}

// upload submits the file at path (already staged and sandbox-verified) and
// returns the analysis id. Files over 32 MB use a one-time upload URL.
func (c *vtClient) upload(ctx context.Context, path, uploadName string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Size() > vtLargeLimit {
		return "", fmt.Errorf("file exceeds the VirusTotal limit (%d bytes)", fi.Size())
	}
	target := c.base + "/files"
	if fi.Size() > vtSmallLimit {
		body, code, err := c.do(ctx, func() (*http.Request, error) {
			return http.NewRequest(http.MethodGet, c.base+"/files/upload_url", nil)
		})
		if err != nil {
			return "", err
		}
		var u struct {
			Data string `json:"data"`
		}
		if code != http.StatusOK || json.Unmarshal(body, &u) != nil || !strings.HasPrefix(u.Data, "https://") {
			return "", &vtAPIError{code, errorCode(body)}
		}
		target = u.Data
	}
	boundary := make([]byte, 16)
	if _, err := rand.Read(boundary); err != nil {
		return "", err
	}
	bnd := "----supplychain" + hex.EncodeToString(boundary)
	head := []byte("--" + bnd + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + sanitizeFilename(uploadName) + "\"\r\nContent-Type: application/octet-stream\r\n\r\n")
	tail := []byte("\r\n--" + bnd + "--\r\n")
	body, code, err := c.do(ctx, func() (*http.Request, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		rc := &multiCloser{Reader: io.MultiReader(bytes.NewReader(head), f, bytes.NewReader(tail)), c: f}
		req, err := http.NewRequest(http.MethodPost, target, rc)
		if err != nil {
			f.Close()
			return nil, err
		}
		req.ContentLength = int64(len(head)) + fi.Size() + int64(len(tail))
		req.Header.Set("Content-Type", "multipart/form-data; boundary="+bnd)
		return req, nil
	})
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", &vtAPIError{code, errorCode(body)}
	}
	var r struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &r); err != nil || r.Data.ID == "" {
		return "", errors.New("virustotal upload response without analysis id")
	}
	return r.Data.ID, nil
}

type multiCloser struct {
	io.Reader
	c io.Closer
}

func (m *multiCloser) Close() error { return m.c.Close() }

func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_', r == '@', r == '+':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		out = "artifact.bin"
	}
	return out
}

// analysis polls an analysis. done=false while queued or running.
func (c *vtClient) analysis(ctx context.Context, id, sha string) (VT, bool, error) {
	body, code, err := c.do(ctx, func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, c.base+"/analyses/"+id, nil)
	})
	if err != nil {
		return VT{}, false, err
	}
	if code != http.StatusOK {
		return VT{}, false, &vtAPIError{code, errorCode(body)}
	}
	var r struct {
		Data struct {
			Attributes struct {
				Status string         `json:"status"`
				Stats  map[string]int `json:"stats"`
				Date   int64          `json:"date"`
				Res    map[string]struct {
					Category string `json:"category"`
					Result   string `json:"result"`
				} `json:"results"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return VT{}, false, fmt.Errorf("virustotal analysis: %w", err)
	}
	a := r.Data.Attributes
	if a.Status != "completed" {
		return VT{}, false, nil
	}
	res := map[string]struct{ Category, Result string }{}
	for k, v := range a.Res {
		res[k] = struct{ Category, Result string }{v.Category, v.Result}
	}
	return verdictFrom(sha, a.Stats, a.Date, res, "uploaded-after-sandbox", c.now()), true, nil
}
