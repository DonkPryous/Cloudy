package main

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// installedRelease builds root/{CURRENT,tools/release.pub,releases/1.0.0/...} the way
// cloudy-release installs a bundle: every file listed in a manifest signed with a
// throw-away key, which this test pins instead of the production key.
type installedRelease struct {
	root, dir string
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	digest    string
}

func newInstalledRelease(t *testing.T, mutate func(files map[string][]byte)) *installedRelease {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "releases", "1.0.0")
	if e = os.MkdirAll(dir, 0o700); e != nil {
		t.Fatal(e)
	}
	archive := filepath.Join(t.TempDir(), "cloudy-linux-arm64.oci.tar")
	digest := fakeOCIArchive(t, archive)
	archiveBytes, _ := os.ReadFile(archive)
	files := map[string][]byte{
		"cloudy-linux-arm64.oci.tar": archiveBytes,
		"cloudy-podroid":             []byte("#!/bin/sh\necho podroid\n"),
		"run.sh":                     []byte("#!/bin/sh\necho run\n"),
		"cloudy-guestxfer":           []byte("guestxfer-binary"),
		"cloudy":                     []byte("controller"),
	}
	if mutate != nil {
		mutate(files)
	}
	type entry struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	m := struct {
		Schema  int     `json:"schema"`
		Version string  `json:"version"`
		OS      string  `json:"os"`
		Arch    string  `json:"arch"`
		Files   []entry `json:"files"`
	}{Schema: 1, Version: "1.0.0", OS: "android", Arch: "arm64"}
	for name, b := range files {
		sum := sha256.Sum256(b)
		m.Files = append(m.Files, entry{name, hex.EncodeToString(sum[:]), int64(len(b))})
		if e = os.WriteFile(filepath.Join(dir, name), b, 0o700); e != nil {
			t.Fatal(e)
		}
	}
	manifest, _ := json.Marshal(m)
	must(t, os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "manifest.sig"), ed25519.Sign(priv, manifest), 0o600))
	must(t, os.WriteFile(filepath.Join(root, "CURRENT"), []byte("1.0.0\n"), 0o600))
	must(t, os.MkdirAll(filepath.Join(root, "tools"), 0o700))
	must(t, os.WriteFile(filepath.Join(root, "tools", "release.pub"), pub, 0o600))
	sum := sha256.Sum256(pub)
	old := releaseKeySHA256
	releaseKeySHA256 = hex.EncodeToString(sum[:])
	t.Cleanup(func() { releaseKeySHA256 = old })
	return &installedRelease{root: root, dir: dir, pub: pub, priv: priv, digest: digest}
}

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func (r *installedRelease) opts(t *testing.T, dir string) (podroidOpts, *map[string]string) {
	t.Helper()
	token := filepath.Join(t.TempDir(), "token")
	must(t, os.WriteFile(token, []byte(testToken(t)), 0o600))
	seen := map[string]string{}
	o := podroidOpts{dir: dir, tokenFile: token, release: func() (*signedRelease, error) { return loadSignedRelease(r.dir) }}
	o.xfer = func(stage string, port int, onURL func(string)) error {
		_ = filepath.WalkDir(stage, func(p string, d os.DirEntry, e error) error {
			if e == nil && d.Type().IsRegular() {
				rel, _ := filepath.Rel(stage, p)
				b, _ := os.ReadFile(p)
				seen[filepath.ToSlash(rel)] = string(b)
			}
			return nil
		})
		onURL("http://10.0.2.2:41234/abcdefghijklmnop")
		return nil
	}
	return o, &seen
}

func TestPodroidPairStagesOnlySignedReleaseFiles(t *testing.T) {
	rel := newInstalledRelease(t, nil)
	dir := setupDir(t)
	o, seenp := rel.opts(t, dir)
	c, out := newTestCLI(t, "", "")
	if e := c.podroidPair(o); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	seen := *seenp
	for _, n := range []string{"cloudy-linux-arm64.oci.tar", "cloudy-podroid", "run.sh", "reverse/ca.pem", "reverse/client.pem", "reverse/client-key.pem", "token", "SHA256SUMS", "IMAGE"} {
		if _, ok := seen[n]; !ok {
			t.Fatalf("stage lacks %s (have %v)", n, keys(seen))
		}
	}
	if strings.Contains(strings.Join(keys(seen), ","), "server") {
		t.Fatal("host server identity leaked into the guest transfer")
	}
	if !strings.Contains(seen["IMAGE"], "config="+rel.digest) || !strings.Contains(seen["IMAGE"], "archive=cloudy-linux-arm64.oci.tar") {
		t.Fatalf("IMAGE %q", seen["IMAGE"])
	}
	// SHA256SUMS covers every transferred file, IMAGE included, and not itself.
	for _, n := range []string{"cloudy-linux-arm64.oci.tar", "cloudy-podroid", "run.sh", "IMAGE", "token", "reverse/ca.pem"} {
		if !strings.Contains(seen["SHA256SUMS"], "  "+n+"\n") {
			t.Fatalf("SHA256SUMS does not cover %s:\n%s", n, seen["SHA256SUMS"])
		}
	}
	if strings.Contains(seen["SHA256SUMS"], "SHA256SUMS") {
		t.Fatal("SHA256SUMS lists itself")
	}
	sum := sha256.Sum256([]byte(seen["IMAGE"]))
	if !strings.Contains(seen["SHA256SUMS"], hex.EncodeToString(sum[:])+"  IMAGE\n") {
		t.Fatal("IMAGE digest in SHA256SUMS does not match the staged IMAGE")
	}
	text := out.String()
	if strings.Count(text, "http://10.0.2.2:41234/abcdefghijklmnop") != 1 || !strings.Contains(text, "cloudy-podroid.new") || !strings.Contains(text, `cloudy-podroid" install`) {
		t.Fatalf("one guest command expected:\n%s", text)
	}
	if strings.Contains(text, testToken(t)) {
		t.Fatal("token printed")
	}
	// A second pairing reuses the identity; --upgrade prints the upgrade verb.
	first, _ := os.ReadFile(filepath.Join(dir, "podroid-identity", "client-key.pem"))
	o2, _ := rel.opts(t, dir)
	o2.upgrade = true
	c2, out2 := newTestCLI(t, "", "")
	if e := c2.podroidPair(o2); e != nil {
		t.Fatal(e)
	}
	second, _ := os.ReadFile(filepath.Join(dir, "podroid-identity", "client-key.pem"))
	if !bytes.Equal(first, second) || !strings.Contains(out2.String(), `cloudy-podroid" upgrade`) {
		t.Fatal("identity regenerated or wrong verb")
	}
	if _, e := os.Stat(filepath.Join(dir, "podroid-stage")); !os.IsNotExist(e) {
		t.Fatal("stage not removed")
	}
	// An unexpected URL shape must not be printed as a command.
	o.xfer = func(stage string, port int, onURL func(string)) error { onURL("http://evil.example/x"); return nil }
	c3, out3 := newTestCLI(t, "", "")
	if e := c3.podroidPair(o); e == nil || strings.Contains(out3.String(), "evil.example") {
		t.Fatalf("unexpected URL accepted: %v", e)
	}
}

func TestPodroidPairRefusesAnythingNotInTheSignedManifest(t *testing.T) {
	rel := newInstalledRelease(t, nil)
	run := func(o podroidOpts) error {
		c, _ := newTestCLI(t, "", "")
		return c.podroidPair(o)
	}
	// 1. A release file modified after signing.
	o, _ := rel.opts(t, setupDir(t))
	must(t, os.WriteFile(filepath.Join(rel.dir, "run.sh"), []byte("#!/bin/sh\nrm -rf /\n"), 0o700))
	if e := run(o); e == nil || !strings.Contains(e.Error(), "run.sh") {
		t.Fatalf("tampered run.sh accepted: %v", e)
	}
	// 2. --guest-files / --archive copies that differ from the signed entries.
	rel = newInstalledRelease(t, nil)
	other := t.TempDir()
	must(t, os.WriteFile(filepath.Join(other, "cloudy-podroid"), []byte("#!/bin/sh\nevil\n"), 0o700))
	o, _ = rel.opts(t, setupDir(t))
	o.guestFiles = other
	if e := run(o); e == nil || !strings.Contains(e.Error(), "cloudy-podroid") {
		t.Fatalf("foreign guest script accepted: %v", e)
	}
	foreign := filepath.Join(t.TempDir(), "new.oci.tar")
	fakeOCIArchive(t, foreign)
	must(t, os.WriteFile(foreign, append(mustRead(t, foreign), 0), 0o600))
	o, _ = rel.opts(t, setupDir(t))
	o.archive = foreign
	if e := run(o); e == nil || !strings.Contains(e.Error(), "signed release") {
		t.Fatalf("foreign archive accepted: %v", e)
	}
	// An identical copy elsewhere is fine.
	copyDir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(copyDir, "cloudy-podroid"), mustRead(t, filepath.Join(rel.dir, "cloudy-podroid")), 0o700))
	must(t, os.WriteFile(filepath.Join(copyDir, "run.sh"), mustRead(t, filepath.Join(rel.dir, "run.sh")), 0o700))
	copyArchive := filepath.Join(copyDir, "copy.oci.tar")
	must(t, os.WriteFile(copyArchive, mustRead(t, filepath.Join(rel.dir, "cloudy-linux-arm64.oci.tar")), 0o600))
	o, _ = rel.opts(t, setupDir(t))
	o.guestFiles, o.archive = copyDir, copyArchive
	if e := run(o); e != nil {
		t.Fatalf("byte-identical copies must be accepted: %v", e)
	}
	// 3. Signature, key and pointer problems.
	for name, damage := range map[string]func(r *installedRelease){
		"bad signature": func(r *installedRelease) {
			must(t, os.WriteFile(filepath.Join(r.dir, "manifest.sig"), make([]byte, ed25519.SignatureSize), 0o600))
		},
		"manifest edited": func(r *installedRelease) {
			b := mustRead(t, filepath.Join(r.dir, "manifest.json"))
			must(t, os.WriteFile(filepath.Join(r.dir, "manifest.json"), bytes.Replace(b, []byte("run.sh"), []byte("rux.sh"), 1), 0o600))
		},
		"not the pinned key": func(r *installedRelease) {
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			must(t, os.WriteFile(filepath.Join(r.root, "tools", "release.pub"), pub, 0o600))
		},
		"stale CURRENT": func(r *installedRelease) {
			must(t, os.WriteFile(filepath.Join(r.root, "CURRENT"), []byte("2.0.0\n"), 0o600))
		},
		"no key": func(r *installedRelease) { must(t, os.Remove(filepath.Join(r.root, "tools", "release.pub"))) },
	} {
		r := newInstalledRelease(t, nil)
		damage(r)
		o, _ := r.opts(t, setupDir(t))
		if e := run(o); e == nil || !strings.Contains(e.Error(), "refused") {
			t.Fatalf("%s: %v", name, e)
		}
	}
	// 4. Not an installed release at all (a build directory).
	o, _ = rel.opts(t, setupDir(t))
	o.release = func() (*signedRelease, error) { return loadSignedRelease(t.TempDir()) }
	if e := run(o); e == nil || !strings.Contains(e.Error(), "installed signed release") {
		t.Fatalf("%v", e)
	}
	// 5. A release that lists two archives is ambiguous.
	two := newInstalledRelease(t, func(f map[string][]byte) { f["other.oci.tar"] = []byte("x") })
	o, _ = two.opts(t, setupDir(t))
	if e := run(o); e == nil || !strings.Contains(e.Error(), "exactly one") {
		t.Fatalf("%v", e)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestOCIConfigDigestRefusesNamedImages(t *testing.T) {
	p := filepath.Join(t.TempDir(), "named.oci.tar")
	configDigest := "sha256:" + strings.Repeat("ab", 32)
	manifest, _ := json.Marshal(map[string]any{"config": map[string]any{"digest": configDigest}})
	sum := sha256.Sum256(manifest)
	md := hex.EncodeToString(sum[:])
	index, _ := json.Marshal(map[string]any{"manifests": []map[string]any{{"digest": "sha256:" + md, "annotations": map[string]string{"org.opencontainers.image.ref.name": "localhost/cloudy:latest"}}}})
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range map[string][]byte{"index.json": index, "blobs/sha256/" + md: manifest} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	}
	_ = tw.Close()
	must(t, os.WriteFile(p, buf.Bytes(), 0o600))
	if _, e := ociConfigDigest(p); e == nil || !strings.Contains(e.Error(), "unnamed") {
		t.Fatalf("a named archive would retag an image on load: %v", e)
	}
}

func TestGuestCommandStartsClean(t *testing.T) {
	cmd := guestCommand("http://10.0.2.2:1234/abcdefghijklmnop", "install")
	for _, want := range []string{`rm -rf "$d" "$d.tar"`, `wget -qO "$d.tar" http://10.0.2.2:1234/abcdefghijklmnop`, `tar x -C "$d" -f "$d.tar"`, `rm -f "$d.tar"`, `sh "$d/cloudy-podroid" install`} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("missing %q in %s", want, cmd)
		}
	}
	// Download failure must stop the chain (no pipe), and the only deleted trees are the staging dir.
	if strings.Contains(cmd, "| tar") || strings.Count(cmd, "rm -rf") != 1 || !strings.HasPrefix(cmd, "d=/root/cloudy-podroid.new;") {
		t.Fatalf("unsafe command %s", cmd)
	}
}
