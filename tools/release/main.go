// cloudy-release builds and verifies signed, immutable local release bundles.
// Signing keys are read from protected files and never printed.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const maxFile = 256 << 20

type Entry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type Manifest struct {
	Schema  int     `json:"schema"`
	Version string  `json:"version"`
	OS      string  `json:"os"`
	Arch    string  `json:"arch"`
	Files   []Entry `json:"files"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "cloudy-release:", err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cloudy-release pack|install|check-upgrade|rollback|uninstall")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	root := f.String("root", "", "private installation root")
	archive := f.String("archive", "", "bundle tar.gz path")
	key := f.String("key-file", "", "raw Ed25519 private/public key file")
	dir := f.String("dir", "", "directory containing release files")
	version := f.String("version", "", "immutable release identifier")
	installed := f.String("installed", "", "check-upgrade: the installed release identifier")
	allowDowngrade := f.Bool("allow-downgrade", false, "install or check an older release than the installed one")
	targetOS := f.String("os", runtime.GOOS, "target OS")
	targetArch := f.String("arch", runtime.GOARCH, "target architecture")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	switch args[0] {
	case "pack":
		return pack(*dir, *archive, *key, *version, *targetOS, *targetArch)
	case "install":
		return install(*root, *archive, *key, *allowDowngrade)
	case "check-upgrade":
		return refuseDowngrade(*installed, *version, *allowDowngrade)
	case "rollback":
		return rollback(*root)
	case "uninstall":
		return uninstall(*root)
	default:
		return errors.New("unknown command")
	}
}
func component(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\:\x00\r\n")
}
func readKey(path string, n int, private bool) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() {
		return nil, errors.New("key must be a regular file")
	}
	if private && runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private signing key must have mode 0600")
	}
	// Windows has no mode bits: refuse a private key whose owner/ACL involves
	// anyone but the current user, SYSTEM and Administrators (metadata only).
	if private && runtime.GOOS == "windows" {
		if e := checkPrivateKeyACL(path); e != nil {
			return nil, e
		}
	}
	b, e := os.ReadFile(path)
	if e != nil || len(b) != n {
		return nil, errors.New("invalid key file")
	}
	return b, nil
}
func pack(dir, out, keyPath, version, targetOS, arch string) error {
	if !component(version) || !component(targetOS) || !component(arch) || dir == "" || out == "" {
		return errors.New("directory, archive and safe version/target identifiers required")
	}
	key, e := readKey(keyPath, ed25519.PrivateKeySize, true)
	if e != nil {
		return e
	}
	items, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	m := Manifest{Schema: 1, Version: version, OS: targetOS, Arch: arch}
	for _, item := range items {
		name := item.Name()
		if !component(name) || name == "manifest.json" || name == "manifest.sig" {
			return errors.New("invalid bundle entry")
		}
		st, e := item.Info()
		if e != nil || !st.Mode().IsRegular() || st.Size() > maxFile {
			return errors.New("only bounded regular files may be bundled")
		}
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			return e
		}
		h := sha256.Sum256(b)
		m.Files = append(m.Files, Entry{name, hex.EncodeToString(h[:]), int64(len(b))})
	}
	if len(m.Files) == 0 || len(m.Files) > 32 {
		return errors.New("bundle must contain 1..32 files")
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Name < m.Files[j].Name })
	manifest, e := json.Marshal(m)
	if e != nil {
		return e
	}
	sig := ed25519.Sign(key, manifest)
	f, e := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(out)
		}
	}()
	g := gzip.NewWriter(f)
	t := tar.NewWriter(g)
	write := func(name string, b []byte) error {
		if e := t.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(b))}); e != nil {
			return e
		}
		_, e := t.Write(b)
		return e
	}
	if e = write("manifest.json", manifest); e != nil {
		return e
	}
	if e = write("manifest.sig", sig); e != nil {
		return e
	}
	for _, entry := range m.Files {
		b, e := os.ReadFile(filepath.Join(dir, entry.Name))
		if e != nil {
			return e
		}
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != entry.SHA256 {
			return errors.New("input changed while packing")
		}
		if e = write(entry.Name, b); e != nil {
			return e
		}
	}
	if e = t.Close(); e != nil {
		return e
	}
	if e = g.Close(); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	ok = true
	return f.Close()
}
func privateDir(path string) error {
	if e := os.MkdirAll(path, 0700); e != nil {
		return e
	}
	st, e := os.Lstat(path)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("installation path must be a real directory")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return errors.New("installation directory must have mode 0700")
	}
	return nil
}
func layout(root string, create bool) (func(), error) {
	if root == "" {
		return nil, errors.New("explicit private --root required")
	}
	abs, e := filepath.Abs(root)
	if e != nil || filepath.Dir(abs) == abs {
		return nil, errors.New("unsafe installation root")
	}
	if create {
		if e = privateDir(root); e != nil {
			return nil, e
		}
	}
	st, e := os.Lstat(root)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("invalid root")
	}
	// Acquire the same OS lock as the controller, and hold it throughout the
	// release mutation. A persistent unlocked lockfile is not a running process.
	if e = privateDir(filepath.Join(root, "state")); e != nil {
		return nil, e
	}
	controllerUnlock, e := lockFile(filepath.Join(root, "state", "controller.lock"))
	if e != nil {
		return nil, errors.New("controller running; stop cloudy before release changes")
	}
	// An OS lock, not an O_EXCL marker: a killed release operation must not
	// leave a lock that blocks every later install (observed on the phone).
	releaseUnlock, e := lockFile(filepath.Join(root, ".release-lock"))
	if e != nil {
		controllerUnlock()
		return nil, errors.New("release operation already active")
	}
	// Holding both locks, no other release operation can be running, so any
	// staging directory or pointer temp file is debris from an interrupted one.
	if e = removeDebris(root); e != nil {
		releaseUnlock()
		controllerUnlock()
		return nil, e
	}
	return func() { releaseUnlock(); controllerUnlock() }, nil
}

// removeDebris deletes only owned leftovers: real directories named
// releases/.staging-* and regular files named .pointer-* in the root.
func removeDebris(root string) error {
	sweep := func(dir, prefix string, wantDir bool) error {
		entries, e := os.ReadDir(dir)
		if os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return e
		}
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Name(), prefix) || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			if wantDir && entry.IsDir() {
				if e = os.RemoveAll(path); e != nil {
					return e
				}
			} else if !wantDir && entry.Type().IsRegular() {
				if e = os.Remove(path); e != nil {
					return e
				}
			}
		}
		return nil
	}
	if e := sweep(filepath.Join(root, "releases"), ".staging-", true); e != nil {
		return e
	}
	return sweep(root, ".pointer-", false)
}
func atomicPointer(root, name, value string) error {
	if !component(value) {
		return errors.New("invalid release pointer")
	}
	f, e := os.CreateTemp(root, ".pointer-")
	if e != nil {
		return e
	}
	temp := f.Name()
	defer os.Remove(temp)
	if e = f.Chmod(0600); e != nil {
		f.Close()
		return e
	}
	if _, e = f.WriteString(value + "\n"); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(temp, filepath.Join(root, name)); e != nil {
		return e
	}
	return syncDir(root)
}
func pointer(root, name string) (string, error) {
	st, e := os.Lstat(filepath.Join(root, name))
	if e != nil {
		return "", e
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("invalid release pointer file")
	}
	b, e := os.ReadFile(filepath.Join(root, name))
	if e != nil {
		return "", e
	}
	s := strings.TrimSpace(string(b))
	if !component(s) {
		return "", errors.New("invalid release pointer")
	}
	return s, nil
}

var (
	commitSuffix   = regexp.MustCompile(`-[0-9a-f]{7}$`)
	releasePattern = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$`)
)

// releaseOrder compares release identifiers, "MAJOR.MINOR.PATCH[-prerelease]-COMMIT" as build_release.py names
// them (the commit does not order releases): -1, 0 or 1. A prerelease sorts before its release, and its
// dot-separated parts compare like semantic versioning's. An identifier of another shape is an error.
func releaseOrder(a, b string) (int, error) {
	parse := func(id string) (core [3]int, pre []string, e error) {
		m := releasePattern.FindStringSubmatch(commitSuffix.ReplaceAllString(id, ""))
		if m == nil {
			return core, nil, errors.New("release " + id + " has no comparable version")
		}
		for i := range core {
			if core[i], e = strconv.Atoi(m[i+1]); e != nil {
				return core, nil, errors.New("release " + id + " has no comparable version")
			}
		}
		if m[4] != "" {
			pre = strings.Split(m[4], ".")
		}
		return core, pre, nil
	}
	ca, pa, e := parse(a)
	if e != nil {
		return 0, e
	}
	cb, pb, e := parse(b)
	if e != nil {
		return 0, e
	}
	for i := range ca {
		if ca[i] != cb[i] {
			return cmpInt(ca[i], cb[i]), nil
		}
	}
	switch {
	case len(pa) == 0 || len(pb) == 0:
		return cmpInt(len(pb), len(pa)), nil // the release outranks its prereleases
	}
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil && na != nb:
			return cmpInt(na, nb), nil
		case ea == nil && eb != nil:
			return -1, nil // numeric parts sort before alphanumeric ones
		case ea != nil && eb == nil:
			return 1, nil
		case ea != nil && eb != nil && pa[i] != pb[i]:
			return strings.Compare(pa[i], pb[i]), nil
		}
	}
	return cmpInt(len(pa), len(pb)), nil
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// refuseDowngrade is the installers' downgrade protection: a release older than the installed one (or one that
// cannot be compared with it) is refused unless --allow-downgrade was passed. `rollback` is not an install and
// stays available.
func refuseDowngrade(installed, candidate string, allow bool) error {
	if installed == "" || installed == candidate || allow {
		return nil
	}
	order, e := releaseOrder(candidate, installed)
	if e != nil {
		return errors.New(e.Error() + "; pass --allow-downgrade to install it anyway")
	}
	if order < 0 {
		return errors.New("refusing to install release " + candidate + " over the newer " + installed + "; pass --allow-downgrade to install it anyway (cloudy rollback returns to the previous release)")
	}
	return nil
}

func install(root, archive, keyPath string, allowDowngrade bool) error {
	key, e := readKey(keyPath, ed25519.PublicKeySize, false)
	if e != nil {
		return e
	}
	unlock, e := layout(root, true)
	if e != nil {
		return e
	}
	defer unlock()
	if e = privateDir(filepath.Join(root, "releases")); e != nil {
		return e
	}
	f, e := os.Open(archive)
	if e != nil {
		return e
	}
	defer f.Close()
	g, e := gzip.NewReader(f)
	if e != nil {
		return errors.New("invalid gzip archive")
	}
	defer g.Close()
	t := tar.NewReader(g)
	read := func(name string, limit int64) ([]byte, error) {
		h, e := t.Next()
		if e != nil || h.Name != name || h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > limit {
			return nil, errors.New("invalid bundle header")
		}
		return io.ReadAll(io.LimitReader(t, limit+1))
	}
	b, e := read("manifest.json", 64<<10)
	if e != nil {
		return e
	}
	sig, e := read("manifest.sig", ed25519.SignatureSize)
	if e != nil {
		return e
	}
	if !ed25519.Verify(key, b, sig) {
		return errors.New("manifest signature verification failed")
	}
	var m Manifest
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e = d.Decode(&m); e != nil {
		return errors.New("invalid manifest")
	}
	if m.Schema != 1 || !component(m.Version) || m.OS != runtime.GOOS || m.Arch != runtime.GOARCH || len(m.Files) == 0 || len(m.Files) > 32 {
		return errors.New("unsupported manifest or target")
	}
	current, e := pointer(root, "CURRENT")
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if e = refuseDowngrade(current, m.Version, allowDowngrade); e != nil {
		return e
	}
	final := filepath.Join(root, "releases", m.Version)
	if _, e = os.Lstat(final); e == nil {
		// An install killed after the rename but before CURRENT was written
		// leaves an unpointed, fully verified release. Finish the pointers only
		// when it is byte-identical to this signed bundle; never overwrite it.
		if current == m.Version {
			return errors.New("release already installed and current")
		}
		if e = verifyInstalled(final, m, b, sig); e != nil {
			return errors.New("release already exists and differs; refusing overwrite")
		}
		return switchTo(root, m.Version)
	} else if !os.IsNotExist(e) {
		return e
	}
	temp, e := os.MkdirTemp(filepath.Join(root, "releases"), ".staging-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(temp)
	seen := map[string]bool{}
	for _, entry := range m.Files {
		if !component(entry.Name) || entry.Name == "manifest.json" || entry.Name == "manifest.sig" || entry.Size < 0 || entry.Size > maxFile || seen[strings.ToLower(entry.Name)] {
			return errors.New("unsafe or duplicate entry")
		}
		seen[strings.ToLower(entry.Name)] = true
		payload, e := read(entry.Name, entry.Size)
		if e != nil {
			return e
		}
		h := sha256.Sum256(payload)
		if int64(len(payload)) != entry.Size || hex.EncodeToString(h[:]) != entry.SHA256 {
			return errors.New("artifact checksum mismatch")
		}
		if e = durableWrite(filepath.Join(temp, entry.Name), payload, 0700); e != nil {
			return e
		}
	}
	if _, e = t.Next(); e != io.EOF {
		return errors.New("unexpected trailing archive entry")
	}
	if e = durableWrite(filepath.Join(temp, "manifest.json"), b, 0600); e != nil {
		return e
	}
	if e = durableWrite(filepath.Join(temp, "manifest.sig"), sig, 0600); e != nil {
		return e
	}
	if e = syncDir(temp); e != nil {
		return e
	}
	if e = os.Rename(temp, final); e != nil {
		return e
	}
	if e = syncDir(filepath.Join(root, "releases")); e != nil {
		return e
	}
	return switchTo(root, m.Version)
}

func switchTo(root, version string) error {
	if old, e := pointer(root, "CURRENT"); e == nil {
		if old != version {
			if e = atomicPointer(root, "PREVIOUS", old); e != nil {
				return e
			}
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	return atomicPointer(root, "CURRENT", version)
}

// verifyInstalled accepts an existing release directory only if its manifest
// and signature equal the verified bundle and every listed file matches.
func verifyInstalled(dir string, m Manifest, manifest, sig []byte) error {
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("invalid release directory")
	}
	for name, want := range map[string][]byte{"manifest.json": manifest, "manifest.sig": sig} {
		got, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil || string(got) != string(want) {
			return errors.New("manifest differs")
		}
	}
	for _, entry := range m.Files {
		if !component(entry.Name) {
			return errors.New("unsafe entry")
		}
		path := filepath.Join(dir, entry.Name)
		if st, e := os.Lstat(path); e != nil || !st.Mode().IsRegular() || st.Size() != entry.Size {
			return errors.New("file differs")
		}
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		h := sha256.New()
		_, e = io.Copy(h, f)
		f.Close()
		if e != nil || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
			return errors.New("file differs")
		}
	}
	return nil
}

func durableWrite(path string, b []byte, mode os.FileMode) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	return f.Sync()
}
func syncDir(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func rollback(root string) error {
	unlock, e := layout(root, false)
	if e != nil {
		return e
	}
	defer unlock()
	old, e := pointer(root, "PREVIOUS")
	if e != nil {
		return e
	}
	st, e := os.Lstat(filepath.Join(root, "releases", old))
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("previous release missing")
	}
	current, e := pointer(root, "CURRENT")
	if e != nil {
		return e
	}
	if e = atomicPointer(root, "CURRENT", old); e != nil {
		return e
	}
	return atomicPointer(root, "PREVIOUS", current)
}
func uninstall(root string) error {
	unlock, e := layout(root, false)
	if e != nil {
		return e
	}
	defer unlock()
	// Only explicitly pointed, manifest-bearing releases are owned. Keep state,
	// backups, unrecognized directories and shared applications untouched.
	seen := map[string]bool{}
	for _, name := range []string{"CURRENT", "PREVIOUS"} {
		id, e := pointer(root, name)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return e
		}
		if !seen[id] {
			p := filepath.Join(root, "releases", id)
			st, e := os.Lstat(p)
			if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
				return errors.New("unsafe owned release")
			}
			if _, e = os.Lstat(filepath.Join(p, "manifest.json")); e != nil {
				return errors.New("unrecognized release")
			}
			if e = os.RemoveAll(p); e != nil {
				return e
			}
			seen[id] = true
		}
		if e = os.Remove(filepath.Join(root, name)); e != nil {
			return e
		}
	}
	return nil
}
