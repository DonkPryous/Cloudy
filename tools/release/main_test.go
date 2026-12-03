package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func fixture(t *testing.T) (string, string, string, string) {
	t.Helper()
	d := t.TempDir()
	src := filepath.Join(d, "src")
	if e := os.Mkdir(src, 0700); e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{"cloudy", "cloudy-net"} {
		if e := os.WriteFile(filepath.Join(src, n), []byte("test fixture "+n), 0700); e != nil {
			t.Fatal(e)
		}
	}
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	private := filepath.Join(d, "signing.key")
	public := filepath.Join(d, "verify.pub")
	if e = os.WriteFile(private, priv, 0600); e != nil {
		t.Fatal(e)
	}
	protectTestKey(t, private)
	if e = os.WriteFile(public, pub, 0600); e != nil {
		t.Fatal(e)
	}
	return d, src, private, public
}
func TestInstallUpdateRollbackPreservesState(t *testing.T) {
	d, src, priv, pub := fixture(t)
	root := filepath.Join(d, "install")
	for _, version := range []string{"0.1.0", "0.2.0"} {
		a := filepath.Join(d, version+".tar.gz")
		if e := pack(src, a, priv, version, runtime.GOOS, runtime.GOARCH); e != nil {
			t.Fatal(e)
		}
		if e := install(root, a, pub, false); e != nil {
			t.Fatal(e)
		}
	}
	if got, _ := pointer(root, "CURRENT"); got != "0.2.0" {
		t.Fatal(got)
	}
	state := filepath.Join(root, "state")
	if e := os.MkdirAll(state, 0700); e != nil {
		t.Fatal(e)
	}
	sentinel := filepath.Join(state, "revoked-client")
	if e := os.WriteFile(sentinel, []byte("revoked"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := rollback(root); e != nil {
		t.Fatal(e)
	}
	if got, _ := pointer(root, "CURRENT"); got != "0.1.0" {
		t.Fatal(got)
	}
	if e := uninstall(root); e != nil {
		t.Fatal(e)
	}
	if b, e := os.ReadFile(sentinel); e != nil || string(b) != "revoked" {
		t.Fatal("state lost", e)
	}
}

// A SIGKILLed install left an O_EXCL .release-lock and .staging-* directories
// on the phone; the next install must recover without manual cleanup.
func TestInterruptedOperationDebrisDoesNotBlockInstall(t *testing.T) {
	d, src, priv, pub := fixture(t)
	root := filepath.Join(d, "install")
	a := filepath.Join(d, "a.tar.gz")
	if e := pack(src, a, priv, "0.1.0", runtime.GOOS, runtime.GOARCH); e != nil {
		t.Fatal(e)
	}
	if e := install(root, a, pub, false); e != nil {
		t.Fatal(e)
	}
	staging := filepath.Join(root, "releases", ".staging-123")
	if e := os.MkdirAll(filepath.Join(staging, "partial"), 0700); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{filepath.Join(root, ".release-lock"), filepath.Join(root, ".pointer-456")} {
		if e := os.WriteFile(p, []byte("x"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	foreign := filepath.Join(root, "releases", "keep-me")
	if e := os.Mkdir(foreign, 0700); e != nil {
		t.Fatal(e)
	}
	b := filepath.Join(d, "b.tar.gz")
	if e := pack(src, b, priv, "0.2.0", runtime.GOOS, runtime.GOARCH); e != nil {
		t.Fatal(e)
	}
	if e := install(root, b, pub, false); e != nil {
		t.Fatal("stale lock or debris blocked install:", e)
	}
	if got, _ := pointer(root, "CURRENT"); got != "0.2.0" {
		t.Fatal(got)
	}
	for _, p := range []string{staging, filepath.Join(root, ".pointer-456")} {
		if _, e := os.Lstat(p); !os.IsNotExist(e) {
			t.Fatal("debris retained:", p)
		}
	}
	if _, e := os.Stat(foreign); e != nil {
		t.Fatal("unrelated path removed")
	}
}

// A kill after the rename but before CURRENT leaves an unpointed release; a
// retry with the same signed bundle must finish the switch, while a modified
// directory must still be refused.
func TestInstallResumesAfterKillBetweenRenameAndPointer(t *testing.T) {
	d, src, priv, pub := fixture(t)
	root := filepath.Join(d, "install")
	donor := filepath.Join(d, "donor")
	a := filepath.Join(d, "a.tar.gz")
	b := filepath.Join(d, "b.tar.gz")
	if e := pack(src, a, priv, "0.1.0", runtime.GOOS, runtime.GOARCH); e != nil {
		t.Fatal(e)
	}
	if e := pack(src, b, priv, "0.2.0", runtime.GOOS, runtime.GOARCH); e != nil {
		t.Fatal(e)
	}
	if e := install(root, a, pub, false); e != nil {
		t.Fatal(e)
	}
	if e := install(donor, b, pub, false); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(filepath.Join(donor, "releases", "0.2.0"), filepath.Join(root, "releases", "0.2.0")); e != nil {
		t.Fatal(e)
	}
	if e := install(root, b, pub, false); e != nil {
		t.Fatal("retry after interrupted switch failed:", e)
	}
	if cur, _ := pointer(root, "CURRENT"); cur != "0.2.0" {
		t.Fatal(cur)
	}
	if prev, _ := pointer(root, "PREVIOUS"); prev != "0.1.0" {
		t.Fatal(prev)
	}
	if e := install(root, b, pub, false); e == nil {
		t.Fatal("reinstalled the current release")
	}
	// A modified unpointed directory is never adopted.
	tampered := filepath.Join(d, "tampered")
	if e := install(tampered, a, pub, false); e != nil {
		t.Fatal(e)
	}
	c := filepath.Join(d, "c.tar.gz")
	if e := pack(src, c, priv, "0.3.0", runtime.GOOS, runtime.GOARCH); e != nil {
		t.Fatal(e)
	}
	other := filepath.Join(d, "other")
	if e := install(other, c, pub, false); e != nil {
		t.Fatal(e)
	}
	moved := filepath.Join(tampered, "releases", "0.3.0")
	if e := os.Rename(filepath.Join(other, "releases", "0.3.0"), moved); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(moved, "cloudy"), []byte("evil"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := install(tampered, c, pub, false); e == nil {
		t.Fatal("adopted a modified release directory")
	}
	if cur, _ := pointer(tampered, "CURRENT"); cur != "0.1.0" {
		t.Fatal(cur)
	}
}
func TestWrongSigningKeyAndTargetRejected(t *testing.T) {
	d, src, priv, pub := fixture(t)
	a := filepath.Join(d, "v.tar.gz")
	if e := pack(src, a, priv, "0.1.0", runtime.GOOS, runtime.GOARCH); e != nil {
		t.Fatal(e)
	}
	other, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(pub, other, 0600); e != nil {
		t.Fatal(e)
	}
	if e = install(filepath.Join(d, "install"), a, pub, false); e == nil {
		t.Fatal("wrong signature accepted")
	}
	if _, e = os.Stat(filepath.Join(d, "install", "CURRENT")); !os.IsNotExist(e) {
		t.Fatal("activated invalid release")
	}
}
func TestImmutableReleaseAndActiveControllerGuard(t *testing.T) {
	d, src, priv, pub := fixture(t)
	a := filepath.Join(d, "v.tar.gz")
	root := filepath.Join(d, "install")
	if e := pack(src, a, priv, "0.1.0", runtime.GOOS, runtime.GOARCH); e != nil {
		t.Fatal(e)
	}
	if e := install(root, a, pub, false); e != nil {
		t.Fatal(e)
	}
	if e := install(root, a, pub, false); e == nil {
		t.Fatal("overwrote immutable release")
	}
	if e := os.MkdirAll(filepath.Join(root, "state"), 0700); e != nil {
		t.Fatal(e)
	}
	unlock, e := lockFile(filepath.Join(root, "state", "controller.lock"))
	if e != nil {
		t.Fatal(e)
	}
	defer unlock()
	if e := uninstall(root); e == nil {
		t.Fatal("changed active installation")
	}
}
func TestRejectUnsafeVersionAndSymlinks(t *testing.T) {
	d, src, priv, pub := fixture(t)
	a := filepath.Join(d, "v.tar.gz")
	if e := pack(src, a, priv, "../outside", runtime.GOOS, runtime.GOARCH); e == nil {
		t.Fatal("accepted traversal")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if e := os.Symlink(priv, filepath.Join(src, "secret-link")); e != nil {
		t.Fatal(e)
	}
	if e := pack(src, a, priv, "0.1.0", runtime.GOOS, runtime.GOARCH); e == nil {
		t.Fatal("bundled symlink")
	}
	_ = pub
}

func TestReleaseOrder(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"0.2.3-0e5ce9a", "0.2.2-2dfffbe", 1},
		{"0.2.3-0e5ce9a", "0.2.3-aaaaaaa", 0}, // the commit does not order releases
		{"0.10.0-1111111", "0.9.9-2222222", 1},
		{"0.4.0-rc1-0f55208", "0.4.0-1111111", -1}, // a prerelease precedes its release
		{"0.4.0-rc2-0f55208", "0.4.0-rc1-1111111", 1},
		{"0.4.0-rc10-0f55208", "0.4.0-rc9-1111111", -1}, // alphanumeric parts compare as text, like semver
		{"0.4.0-beta.2", "0.4.0-beta.11", -1},
		{"0.4.0-1.2", "0.4.0-alpha", -1},
		{"1.0.0-1111111", "0.99.99-2222222", 1},
	} {
		if got, e := releaseOrder(c.a, c.b); e != nil || got != c.want {
			t.Errorf("releaseOrder(%s, %s) = %d, %v; want %d", c.a, c.b, got, e, c.want)
		}
		if got, _ := releaseOrder(c.b, c.a); got != -c.want {
			t.Errorf("releaseOrder(%s, %s) is not the opposite", c.b, c.a)
		}
	}
	for _, bad := range []string{"", "latest", "1.2", "v1.2.3", "1.2.3.4"} {
		if _, e := releaseOrder(bad, "1.2.3"); e == nil {
			t.Errorf("%q compared", bad)
		}
	}
}

// Installing any different signed release used to be accepted; an older one now needs --allow-downgrade,
// and rolling back stays possible.
func TestInstallRefusesAnOlderReleaseUnlessAllowed(t *testing.T) {
	d, src, priv, pub := fixture(t)
	root := filepath.Join(d, "install")
	bundle := map[string]string{}
	for _, version := range []string{"0.2.0-1111111", "0.1.0-2222222", "0.3.0-rc1-3333333"} {
		bundle[version] = filepath.Join(d, version+".tar.gz")
		if e := pack(src, bundle[version], priv, version, runtime.GOOS, runtime.GOARCH); e != nil {
			t.Fatal(e)
		}
	}
	if e := install(root, bundle["0.2.0-1111111"], pub, false); e != nil {
		t.Fatal(e)
	}
	if e := install(root, bundle["0.1.0-2222222"], pub, false); e == nil || !strings.Contains(e.Error(), "--allow-downgrade") {
		t.Fatalf("an older release was installed: %v", e)
	}
	if cur, _ := pointer(root, "CURRENT"); cur != "0.2.0-1111111" {
		t.Fatalf("a refused install moved CURRENT to %s", cur)
	}
	if _, e := os.Lstat(filepath.Join(root, "releases", "0.1.0-2222222")); e == nil {
		t.Fatal("a refused install left a release directory")
	}
	if e := install(root, bundle["0.3.0-rc1-3333333"], pub, false); e != nil {
		t.Fatalf("a newer prerelease was refused: %v", e)
	}
	if e := rollback(root); e != nil {
		t.Fatalf("rollback must keep working: %v", e)
	}
	if cur, _ := pointer(root, "CURRENT"); cur != "0.2.0-1111111" {
		t.Fatal(cur)
	}
	if e := install(root, bundle["0.1.0-2222222"], pub, true); e != nil {
		t.Fatalf("--allow-downgrade: %v", e)
	}
	if cur, _ := pointer(root, "CURRENT"); cur != "0.1.0-2222222" {
		t.Fatal(cur)
	}
	// The installers ask the new verifier before they activate anything.
	if e := run([]string{"check-upgrade", "--installed", "0.2.0-1111111", "--version", "0.1.0-2222222"}); e == nil {
		t.Fatal("check-upgrade accepted a downgrade")
	}
	if e := run([]string{"check-upgrade", "--installed", "0.2.0-1111111", "--version", "0.1.0-2222222", "--allow-downgrade"}); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"check-upgrade", "--version", "0.1.0-2222222"}); e != nil {
		t.Fatalf("nothing installed: %v", e)
	}
	if e := run([]string{"check-upgrade", "--installed", "0.2.0-1111111", "--version", "latest"}); e == nil {
		t.Fatal("an uncomparable release passed")
	}
}
