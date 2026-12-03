package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func get(t *testing.T, path string) string {
	t.Helper()
	w := httptest.NewRecorder()
	Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s: status %d", path, w.Code)
	}
	b, _ := io.ReadAll(w.Body)
	return string(b)
}

// The panel is served under a CSP of script-src 'self' and style-src 'self': the page may only load its one
// script and its one stylesheet from the same origin, with no inline code, no inline style and no other host.
func TestEmbeddedPanelFitsTheStrictContentSecurityPolicy(t *testing.T) {
	index := get(t, "/")
	if !strings.Contains(index, `<script src="/app.js"`) || !strings.Contains(index, `href="/style.css"`) {
		t.Fatal("index.html must load /app.js and /style.css")
	}
	if regexp.MustCompile(`<script(?:\s[^>]*)?>\s*[^<\s]`).MatchString(index) || strings.Contains(index, " style=") || regexp.MustCompile(`\son[a-z]+=`).MatchString(index) {
		t.Fatal("index.html contains inline script, style or event handlers")
	}
	if regexp.MustCompile(`(?i)(?:src|href)="(?:https?:)?//`).MatchString(index) {
		t.Fatal("index.html loads something from another origin")
	}
	for _, asset := range []string{"/app.js", "/style.css"} {
		body := get(t, asset)
		if len(body) < 1000 {
			t.Fatalf("%s is missing or empty; rebuild with tools/web/build.py", asset)
		}
		if strings.Contains(body, "innerHTML") || strings.Contains(body, "eval(") {
			t.Fatalf("%s uses innerHTML or eval", asset)
		}
	}
}
