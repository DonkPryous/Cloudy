// cloudy-licenses turns SBOM inventories (tools/release/sbom) into the
// shipped license texts, licenses/<escaped-module-path>.txt, and regenerates
// THIRD_PARTY.md. It reads LICENSE files from the local module cache; it does
// no network access and never touches anything outside -out-dir and -third-party.
//
// usage: cloudy-licenses -sbom sbom.json [-sbom more.json]... -modcache DIR
//
//	-out-dir licenses -third-party THIRD_PARTY.md [-apk-db installed]
//
// A module whose license file cannot be found is listed as "unknown" in
// THIRD_PARTY.md and the tool exits non-zero (a release must not ship with
// unreviewed notices) unless -allow-unknown is set.
package main

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DonkPryous/Cloudy/tools/release/licenses/licenseid"
)

//go:embed third_party_header.md
var header string

// overrides holds license texts for modules whose published module zip carries no
// license file but whose upstream repository states one (reviewed by a person).
//
//go:embed overrides/*.txt
var overrides embed.FS

type module struct {
	Path          string  `json:"path"`
	Version       string  `json:"version"`
	Replace       *module `json:"replace"`
	License       string  `json:"license"`
	LicenseSource string  `json:"license_source"`
}
type binary struct {
	Name      string   `json:"name"`
	GoVersion string   `json:"go_version"`
	Main      module   `json:"main_module"`
	Modules   []module `json:"modules"`
}
type document struct {
	Schema   int      `json:"schema"`
	Binaries []binary `json:"binaries"`
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "cloudy-licenses:", err)
		os.Exit(1)
	}
}

// use is one module version and the binaries that link it.
type use struct {
	path, version, license string
	declared               bool // license declared by the release process (main modules)
	lookupPath, lookupVer  string
	binaries               map[string]bool
	files                  []licenseid.File
}

func run(args []string) error {
	f := flag.NewFlagSet("cloudy-licenses", flag.ContinueOnError)
	var sboms listFlag
	f.Var(&sboms, "sbom", "SBOM JSON from cloudy-sbom (repeatable)")
	modcache := f.String("modcache", os.Getenv("GOMODCACHE"), "module cache directory")
	goroot := f.String("goroot", os.Getenv("GOROOT"), "GOROOT (for the Go standard library license)")
	outDir := f.String("out-dir", "licenses", "directory for per-module license texts")
	thirdParty := f.String("third-party", "THIRD_PARTY.md", "THIRD_PARTY.md to regenerate")
	apkDB := f.String("apk-db", "", "optional Alpine /lib/apk/db/installed of the pinned base image")
	allowUnknown := f.Bool("allow-unknown", false, "do not fail when a module license is unknown")
	if err := f.Parse(args); err != nil {
		return err
	}
	if len(sboms) == 0 || *modcache == "" || f.NArg() != 0 {
		return errors.New("usage: cloudy-licenses -sbom FILE... -modcache DIR [-out-dir D] [-third-party FILE] [-apk-db FILE]")
	}
	if *goroot == "" {
		*goroot = "/usr/local/go"
	}
	uses := map[string]*use{}
	for _, p := range sboms {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var doc document
		if err = json.Unmarshal(b, &doc); err != nil || doc.Schema != 1 {
			return fmt.Errorf("%s: unsupported SBOM", p)
		}
		for _, bin := range doc.Binaries {
			for _, m := range append([]module{bin.Main}, bin.Modules...) {
				// The Cloudy main module's license is LICENSE/GPL-3.0.txt; other main
				// modules (sing-box, GOST) are third-party and listed like deps.
				// The main-module version embeds the commit; keep the document stable across commits.
				if m.LicenseSource == "declared" {
					m.Version = "(main module of the binary)"
				}
				key := m.Path + "@" + m.Version
				u := uses[key]
				if u == nil {
					u = &use{path: m.Path, version: m.Version, license: m.License, lookupPath: m.Path, lookupVer: m.Version, binaries: map[string]bool{}}
					if m.Replace != nil {
						u.lookupPath, u.lookupVer = m.Replace.Path, m.Replace.Version
					}
					uses[key] = u
				}
				if m.LicenseSource == "declared" {
					u.declared = true
				}
				u.binaries[bin.Name] = true
			}
		}
	}
	keys := make([]string, 0, len(uses))
	for k := range uses {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var unknown []string
	for _, k := range keys {
		u := uses[k]
		var dir string
		if u.path == "std" {
			dir = *goroot
		} else if u.lookupVer != "" && u.lookupVer != "(devel)" {
			dir = filepath.Join(*modcache, filepath.FromSlash(licenseid.EscapePath(u.lookupPath))+"@"+licenseid.EscapePath(u.lookupVer))
		}
		if dir != "" {
			if files, err := licenseid.Find(dir); err == nil {
				u.files = files
			}
		}
		if len(u.files) == 0 {
			name := strings.NewReplacer("/", "__").Replace(u.path) + ".txt"
			if b, err := overrides.ReadFile("overrides/" + name); err == nil {
				f := licenseid.File{Name: "LICENSE (upstream repository; absent from the published module zip)", Text: string(b), ID: licenseid.Detect(string(b))}
				u.files, u.license = []licenseid.File{f}, f.ID
			}
		}
		if !u.declared && (len(u.files) == 0 || u.license == licenseid.Unknown) {
			unknown = append(unknown, k)
		}
	}
	if err := os.MkdirAll(*outDir, 0755); err != nil {
		return err
	}
	if err := writeTexts(*outDir, uses, keys); err != nil {
		return err
	}
	doc := render(uses, keys, unknown)
	if *apkDB != "" {
		a, err := renderApk(*apkDB)
		if err != nil {
			return err
		}
		doc += a
	}
	if err := os.WriteFile(*thirdParty, []byte(doc), 0644); err != nil {
		return err
	}
	fmt.Printf("modules: %d, unknown licenses: %d\n", len(keys), len(unknown))
	if len(unknown) > 0 {
		for _, k := range unknown {
			fmt.Println("unknown:", k)
		}
		if !*allowUnknown {
			return errors.New("modules with unidentified licenses require manual review")
		}
	}
	return nil
}

// writeTexts writes one file per module path. Distinct texts (by hash) across
// versions are all kept, each under a header naming the versions it applies to.
func writeTexts(dir string, uses map[string]*use, keys []string) error {
	type section struct {
		versions []string
		files    []licenseid.File
	}
	byPath := map[string]map[string]*section{} // path -> hash of all file texts -> section
	for _, k := range keys {
		u := uses[k]
		if len(u.files) == 0 {
			continue
		}
		h := sha256.New()
		for _, f := range u.files {
			h.Write([]byte(f.Name + "\x00" + f.Text + "\x00"))
		}
		hash := hex.EncodeToString(h.Sum(nil))
		if byPath[u.path] == nil {
			byPath[u.path] = map[string]*section{}
		}
		s := byPath[u.path][hash]
		if s == nil {
			s = &section{files: u.files}
			byPath[u.path][hash] = s
		}
		s.versions = append(s.versions, u.version)
	}
	paths := make([]string, 0, len(byPath))
	for p := range byPath {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		var sections []*section
		for _, s := range byPath[p] {
			sort.Strings(s.versions)
			sections = append(sections, s)
		}
		sort.Slice(sections, func(i, j int) bool { return sections[i].versions[0] < sections[j].versions[0] })
		var b strings.Builder
		fmt.Fprintf(&b, "License and notice files for %s\n", p)
		for _, s := range sections {
			fmt.Fprintf(&b, "\n========== versions: %s ==========\n", strings.Join(s.versions, ", "))
			for _, f := range s.files {
				fmt.Fprintf(&b, "\n---------- %s (detected: %s) ----------\n%s", f.Name, f.ID, f.Text)
				if !strings.HasSuffix(f.Text, "\n") {
					b.WriteString("\n")
				}
			}
		}
		name := strings.NewReplacer("/", "__", "\\", "__", ":", "_").Replace(p) + ".txt"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0644); err != nil {
			return err
		}
	}
	return nil
}

func render(uses map[string]*use, keys, unknown []string) string {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString("\n## Go module inventory\n\n")
	b.WriteString("Generated by `tools/release/licenses` from the release SBOM (`debug/buildinfo` of the shipped binaries). License identifiers are a best-effort match of the module's LICENSE files and are not legal advice. The full texts are in `licenses/<module-path>.txt` (path separators replaced by `__`).\n\n")
	b.WriteString("| Module | Version | License | Linked into |\n|---|---|---|---|\n")
	for _, k := range keys {
		u := uses[k]
		var names []string
		for n := range u.binaries {
			names = append(names, n)
		}
		sort.Strings(names)
		lic := u.license
		if !u.declared && (len(u.files) == 0 || lic == licenseid.Unknown) {
			lic = "**unknown (manual review required)**"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", u.path, u.version, lic, strings.Join(names, ", "))
	}
	if len(unknown) > 0 {
		b.WriteString("\nUnidentified licenses at generation time: ")
		b.WriteString(strings.Join(unknown, ", "))
		b.WriteString(".\n")
	}
	return b.String()
}

// renderApk summarizes the pinned Alpine base image's installed packages.
func renderApk(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("\n## Alpine base image packages\n\n")
	b.WriteString("Read from `/lib/apk/db/installed` of the pinned base image. Source for every Alpine package is published by the Alpine Linux project (aports, https://gitlab.alpinelinux.org/alpine/aports; sources https://dl-cdn.alpinelinux.org/alpine/) and is covered by the written offer above.\n\n")
	b.WriteString("| Package | Version | License |\n|---|---|---|\n")
	type pkg struct{ name, ver, lic string }
	var pkgs []pkg
	cur := pkg{}
	flush := func() {
		if cur.name != "" {
			pkgs = append(pkgs, cur)
		}
		cur = pkg{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			flush()
			continue
		}
		if len(line) < 3 || line[1] != ':' {
			continue
		}
		switch line[0] {
		case 'P':
			cur.name = line[2:]
		case 'V':
			cur.ver = line[2:]
		case 'L':
			cur.lic = line[2:]
		}
	}
	flush()
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].name < pkgs[j].name })
	for _, p := range pkgs {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", p.name, p.ver, p.lic)
	}
	return b.String(), nil
}
