package main

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeZip(t *testing.T, mod, ver, body string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create(mod + "@" + ver + "/main.go")
	w.Write([]byte(body))
	zw.Close()
	return buf.Bytes()
}

func TestFetchModulesVerifiesBeforeWriting(t *testing.T) {
	const mod, ver = "example.com/Mod", "v1.2.3"
	good := makeZip(t, mod, ver, "package m\n")
	goodPath := filepath.Join(t.TempDir(), "g.zip")
	os.WriteFile(goodPath, good, 0o644)
	h1, err := zipH1(goodPath)
	if err != nil {
		t.Fatal(err)
	}
	modFile := []byte("module example.com/Mod\n")
	serve := good
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".zip"):
			w.Write(serve)
		case strings.HasSuffix(r.URL.Path, ".mod"):
			w.Write(modFile)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	old := proxyBase
	proxyBase = srv.URL + "/"
	defer func() { proxyBase = old }()

	lock := newLock()
	lock.Artifacts = []Artifact{{ID: artifactID(KindGoModule, mod, ver), Kind: KindGoModule, Name: mod, Version: ver, SHA256: sha256Bytes(good), H1: h1, Published: "2026-10-01T00:00:00Z"}}
	lock.Profiles["controller"] = ProfileLock{Modules: []string{lock.Artifacts[0].ID}}
	lock.GoModFile[mod+"@"+ver] = ModFile{SHA256: sha256Bytes(modFile), H1: modH1(modFile)}

	cache := t.TempDir()
	if err := fetchModules(context.Background(), lock, []string{"controller"}, cache, t.Logf); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cache, "cache", "download", "example.com", "!mod", "@v")
	for _, f := range []string{"v1.2.3.zip", "v1.2.3.mod", "v1.2.3.info"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s in the module cache layout: %v", f, err)
		}
	}

	if b, err := os.ReadFile(filepath.Join(dir, "list")); err != nil || string(b) != "v1.2.3\n" {
		t.Errorf("version list for the file:// proxy: %q %v", b, err)
	}

	// A proxy that serves different bytes must be refused and leave nothing behind.
	serve = makeZip(t, mod, ver, "package evil\n")
	cache2 := t.TempDir()
	if err := fetchModules(context.Background(), lock, []string{"controller"}, cache2, t.Logf); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("tampered zip must be refused, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(cache2, "cache", "download", "example.com", "!mod", "@v", "v1.2.3.zip")); err == nil {
		t.Fatal("tampered zip was written to the cache")
	}
}
