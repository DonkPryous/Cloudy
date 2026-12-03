// verifybundle independently checks a cloudy-release bundle against a public
// key: signature over manifest.json, every listed file's size and SHA-256, no
// unlisted entries, and the presence of required files (for example sbom.json).
// It reads only the bundle and the public key (32 raw bytes). It cannot sign.
//
// usage: verifybundle -archive FILE -pubkey FILE [-require name]... [-version V -os OS -arch ARCH]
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
	"strings"
)

type entry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type manifest struct {
	Schema  int     `json:"schema"`
	Version string  `json:"version"`
	OS      string  `json:"os"`
	Arch    string  `json:"arch"`
	Files   []entry `json:"files"`
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "verifybundle:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	f := flag.NewFlagSet("verifybundle", flag.ContinueOnError)
	archive := f.String("archive", "", "bundle tar.gz")
	pub := f.String("pubkey", "", "raw 32-byte Ed25519 public key file")
	version := f.String("version", "", "expected manifest version")
	osName := f.String("os", "", "expected manifest os")
	arch := f.String("arch", "", "expected manifest arch")
	var require listFlag
	f.Var(&require, "require", "file name that must be listed (repeatable)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *archive == "" || *pub == "" || f.NArg() != 0 {
		return errors.New("-archive and -pubkey required")
	}
	key, err := os.ReadFile(*pub)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("invalid public key file")
	}
	fh, err := os.Open(*archive)
	if err != nil {
		return err
	}
	defer fh.Close()
	g, err := gzip.NewReader(fh)
	if err != nil {
		return errors.New("invalid gzip archive")
	}
	t := tar.NewReader(g)
	read := func(name string, limit int64) ([]byte, error) {
		h, err := t.Next()
		if err != nil || h.Name != name || h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > limit {
			return nil, fmt.Errorf("unexpected archive entry (wanted %s)", name)
		}
		return io.ReadAll(io.LimitReader(t, limit+1))
	}
	mb, err := read("manifest.json", 64<<10)
	if err != nil {
		return err
	}
	sig, err := read("manifest.sig", ed25519.SignatureSize)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, mb, sig) {
		return errors.New("manifest signature verification failed")
	}
	var m manifest
	d := json.NewDecoder(strings.NewReader(string(mb)))
	d.DisallowUnknownFields()
	if err = d.Decode(&m); err != nil || m.Schema != 1 {
		return errors.New("invalid manifest")
	}
	if (*version != "" && m.Version != *version) || (*osName != "" && m.OS != *osName) || (*arch != "" && m.Arch != *arch) {
		return errors.New("manifest version/target mismatch")
	}
	listed := map[string]bool{}
	for _, e := range m.Files {
		listed[e.Name] = true
		b, err := read(e.Name, e.Size)
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		if int64(len(b)) != e.Size || hex.EncodeToString(h[:]) != e.SHA256 {
			return fmt.Errorf("checksum mismatch: %s", e.Name)
		}
	}
	if _, err = t.Next(); err != io.EOF {
		return errors.New("unlisted trailing archive entry")
	}
	for _, r := range require {
		if !listed[r] {
			return fmt.Errorf("required file not in signed manifest: %s", r)
		}
	}
	fmt.Printf("ok: %s %s/%s, %d files verified\n", m.Version, m.OS, m.Arch, len(m.Files))
	return nil
}
