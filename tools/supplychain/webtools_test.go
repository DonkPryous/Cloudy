package main

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func npmServer(t *testing.T, tarball []byte, deps string, integrity string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".tgz") {
			w.Write(tarball)
			return
		}
		fmt.Fprintf(w, `{"time":{"1.2.3":"2026-04-16T23:38:27.905Z"},"versions":{"1.2.3":{%s"dist":{"tarball":%q,"integrity":%q}}}}`,
			deps, srv.URL+"/pkg/-/pkg-1.2.3.tgz", integrity)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestNPMTarballClaimChecksPinAndIntegrity(t *testing.T) {
	tgz := []byte("tarball bytes")
	sum := sha512.Sum512(tgz)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	d := newDirs(t.TempDir())
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	old := npmRegistry
	defer func() { npmRegistry = old }()

	srv := npmServer(t, tgz, "", integrity)
	npmRegistry = srv.URL + "/"
	a, err := npmTarballClaim(context.Background(), d, "pkg", "1.2.3", sha256Bytes(tgz), now)
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != KindNPMTarball || a.SHA256 != sha256Bytes(tgz) || a.Published != "2026-04-16T23:38:27Z" || a.Family.Major != 1 {
		t.Fatalf("unexpected claim %+v", a)
	}
	if _, err := npmTarballClaim(context.Background(), d, "pkg", "1.2.3", sha256Bytes([]byte("other")), now); err == nil {
		t.Fatal("a tarball that differs from the pinned sha256 must be refused")
	}

	srv = npmServer(t, tgz, `"dependencies":{"x":"1"},`, integrity)
	npmRegistry = srv.URL + "/"
	if _, err := npmTarballClaim(context.Background(), d, "pkg", "1.2.3", sha256Bytes(tgz), now); err == nil || !strings.Contains(err.Error(), "dependencies") {
		t.Fatalf("a package with dependencies must be refused, got %v", err)
	}

	srv = npmServer(t, tgz, "", "sha512-AAAA")
	npmRegistry = srv.URL + "/"
	if _, err := npmTarballClaim(context.Background(), newDirs(t.TempDir()), "pkg", "1.2.3", sha256Bytes(tgz), now); err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatalf("a registry integrity mismatch must be refused, got %v", err)
	}
}

func TestFetchWebToolsVerifiesBeforeWritingAndListsSums(t *testing.T) {
	good := []byte("tool bytes")
	serve := good
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(serve) }))
	defer srv.Close()
	lock := newLock()
	a := Artifact{ID: artifactID(KindNPMTarball, "pkg", "1.2.3"), Kind: KindNPMTarball, Name: "pkg", Version: "1.2.3", Source: srv.URL + "/pkg/-/pkg-1.2.3.tgz", SHA256: sha256Bytes(good)}
	lock.Artifacts = []Artifact{a}
	lock.Profiles[webToolsProfile] = ProfileLock{Modules: []string{a.ID}}

	dir := t.TempDir()
	if err := fetchWebTools(context.Background(), lock, []string{webToolsProfile}, dir, t.Logf); err != nil {
		t.Fatal(err)
	}
	sums, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if string(sums) != sha256Bytes(good)+"  pkg-1.2.3.tgz\n" {
		t.Fatalf("SHA256SUMS = %q", sums)
	}
	serve = []byte("tampered")
	bad := t.TempDir()
	if err := fetchWebTools(context.Background(), lock, []string{webToolsProfile}, bad, t.Logf); err == nil {
		t.Fatal("bytes that differ from the lock must never be written")
	}
	if _, err := os.Stat(filepath.Join(bad, "pkg-1.2.3.tgz")); err == nil {
		t.Fatal("a tampered download was left behind")
	}
}
