package main

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// escapeModule implements the module cache / proxy path escaping: every upper
// case letter becomes "!" followed by the lower case letter.
func escapeModule(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// GoSum holds the hashes of one go.sum file.
type GoSum struct {
	Zip map[string]string // "path@version" -> h1 of the module zip
	Mod map[string]string // "path@version" -> h1 of go.mod
}

func parseGoSum(path string) (*GoSum, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gs := &GoSum{Zip: map[string]string{}, Mod: map[string]string{}}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 3 || !strings.HasPrefix(fields[2], "h1:") {
			continue
		}
		mod, ver, h1 := fields[0], fields[1], fields[2]
		if strings.HasSuffix(ver, "/go.mod") {
			gs.Mod[mod+"@"+strings.TrimSuffix(ver, "/go.mod")] = h1
		} else {
			gs.Zip[mod+"@"+ver] = h1
		}
	}
	return gs, sc.Err()
}

// hash1 implements golang.org/x/mod/sumdb/dirhash.Hash1 over (name, sha256)
// pairs: h1: + base64(sha256 of "<hex>  <name>\n" lines sorted by name).
func hash1(names []string, open func(string) (io.ReadCloser, error)) (string, error) {
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	h := sha256.New()
	for _, n := range sorted {
		if strings.Contains(n, "\n") {
			return "", fmt.Errorf("file name with newline: %q", n)
		}
		rc, err := open(n)
		if err != nil {
			return "", err
		}
		fh := sha256.New()
		_, err = io.Copy(fh, rc)
		rc.Close()
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%x  %s\n", fh.Sum(nil), n)
	}
	return "h1:" + base64.StdEncoding.EncodeToString(h.Sum(nil)), nil
}

// zipH1 computes the go.sum h1 of a module zip file (dirhash.HashZip).
func zipH1(path string) (string, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return "", err
	}
	defer zr.Close()
	byName := map[string]*zip.File{}
	var names []string
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		byName[f.Name] = f
		names = append(names, f.Name)
	}
	return hash1(names, func(n string) (io.ReadCloser, error) { return byName[n].Open() })
}

// modH1 computes the go.sum h1 of a go.mod file's bytes.
func modH1(b []byte) string {
	h := sha256.Sum256(b)
	line := fmt.Sprintf("%x  go.mod\n", h)
	s := sha256.Sum256([]byte(line))
	return "h1:" + base64.StdEncoding.EncodeToString(s[:])
}

func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func sha256Bytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

var majorSuffix = regexp.MustCompile(`^(.*)/v([0-9]+)$`)
var gopkgSuffix = regexp.MustCompile(`^(gopkg\.in/.*)\.v([0-9]+)(?:-unstable)?$`)

// moduleFamily returns the module path without a major-version suffix and the
// effective major version (path suffix wins over the version's major, and
// +incompatible versions keep their own major).
func moduleFamily(path, version string) Family {
	if m := gopkgSuffix.FindStringSubmatch(path); m != nil {
		n, _ := strconv.Atoi(m[2])
		return Family{Name: m[1], Major: n}
	}
	if m := majorSuffix.FindStringSubmatch(path); m != nil {
		if n, err := strconv.Atoi(m[2]); err == nil && n >= 2 {
			return Family{Name: m[1], Major: n}
		}
	}
	return Family{Name: path, Major: semverMajor(version)}
}

// semverMajor returns the leading numeric major of v1.2.3, 1.2.3 or go1.27.4.
func semverMajor(v string) int {
	v = strings.TrimPrefix(strings.TrimPrefix(v, "go"), "v")
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	n, _ := strconv.Atoi(v[:i])
	return n
}
