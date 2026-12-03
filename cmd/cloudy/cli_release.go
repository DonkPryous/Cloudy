package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// releaseKeySHA256 is the fingerprint of the pinned production release key. It
// must equal PINNED_KEY_SHA256 in packaging/termux/install-termux.sh and
// packaging/termux/cloudy; a variable only so tests can pin a throw-away key.
var releaseKeySHA256 = "372748f73f30aac26c3c6fa26f62ed155e30b479f8ebe712687bd0af5a04f22d"

// signedRelease is an installed release whose manifest signature was verified
// against the pinned key. Everything the Podroid transfer carries must be proven
// byte-identical to an entry of this manifest.
type signedRelease struct {
	dir     string
	version string
	files   map[string]releaseEntry
}

type releaseEntry struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// loadSignedRelease verifies the installed release in dir (root/releases/VERSION):
// the pinned key under root/tools/release.pub, the Ed25519 signature of
// manifest.json, the CURRENT pointer, and the manifest's own structure. It does
// not trust the other files of dir; use verifyFile for each one that is used.
func loadSignedRelease(dir string) (*signedRelease, error) {
	dir, e := filepath.Abs(dir)
	if e != nil {
		return nil, e
	}
	version := filepath.Base(dir)
	releases := filepath.Dir(dir)
	root := filepath.Dir(releases)
	if filepath.Base(releases) != "releases" {
		return nil, errors.New("not running from an installed signed release (install the bundle with install-termux.sh first)")
	}
	pointer, e := os.ReadFile(filepath.Join(root, "CURRENT"))
	if e != nil || strings.TrimSpace(string(pointer)) != version {
		return nil, errors.New("this cloudy is not the CURRENT installed release; run the command from the installed `cloudy` command")
	}
	key, e := os.ReadFile(filepath.Join(root, "tools", "release.pub"))
	if e != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("pinned release key not found under tools/release.pub; reinstall the signed bundle")
	}
	if sum := sha256.Sum256(key); hex.EncodeToString(sum[:]) != releaseKeySHA256 {
		return nil, errors.New("release key does not match the pinned production key")
	}
	manifest, e := readBounded(filepath.Join(dir, "manifest.json"), 64<<10)
	if e != nil {
		return nil, errors.New("release manifest missing")
	}
	sig, e := readBounded(filepath.Join(dir, "manifest.sig"), ed25519.SignatureSize)
	if e != nil || !ed25519.Verify(ed25519.PublicKey(key), manifest, sig) {
		return nil, errors.New("release manifest signature verification failed")
	}
	var m struct {
		Schema  int    `json:"schema"`
		Version string `json:"version"`
		Files   []struct {
			Name string `json:"name"`
			releaseEntry
		} `json:"files"`
	}
	if json.Unmarshal(manifest, &m) != nil || m.Schema != 1 || m.Version != version {
		return nil, errors.New("release manifest does not describe this release")
	}
	r := &signedRelease{dir: dir, version: version, files: map[string]releaseEntry{}}
	for _, f := range m.Files {
		r.files[f.Name] = f.releaseEntry
	}
	return r, nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("unusable file")
	}
	return os.ReadFile(path)
}

// verifyFile proves that the regular file at path has exactly the digest and size
// the signed manifest lists for name.
func (r *signedRelease) verifyFile(name, path string) error {
	want, ok := r.files[name]
	if !ok {
		return errors.New(name + " is not part of the signed release")
	}
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() != want.Size {
		return errors.New(name + " does not match the signed release")
	}
	f, e := os.Open(path)
	if e != nil {
		return errors.New(name + " cannot be read")
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
		return errors.New(name + " does not match the signed release (sha256 differs)")
	}
	return nil
}

// path returns the release's own copy of name after verifying it. An alternative
// source (an explicit --archive / --guest-files copy) is accepted only when it
// is byte-identical to the signed entry.
func (r *signedRelease) path(name, alternative string) (string, error) {
	p := filepath.Join(r.dir, name)
	if alternative != "" {
		p = alternative
	}
	if e := r.verifyFile(name, p); e != nil {
		return "", e
	}
	return p, nil
}

// ociArchiveName returns the single *.oci.tar the signed manifest lists.
func (r *signedRelease) ociArchiveName() (string, error) {
	var found []string
	for n := range r.files {
		if strings.HasSuffix(n, ".oci.tar") {
			found = append(found, n)
		}
	}
	if len(found) != 1 {
		return "", errors.New("the signed release must list exactly one *.oci.tar (found " + strconv.Itoa(len(found)) + ")")
	}
	return found[0], nil
}
