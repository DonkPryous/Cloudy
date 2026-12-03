// cloudy-sbom writes a deterministic JSON inventory of the Go modules linked
// into release binaries. It reads only the build information embedded by the Go
// toolchain (debug/buildinfo) and, best effort, LICENSE files from the local
// module cache. It never executes the inspected binaries, reads no secrets and
// performs no network access. The output contains no timestamps, so identical
// inputs yield identical bytes.
//
// usage: cloudy-sbom -out sbom.json [-modcache DIR] [-goroot DIR]
//
//	[-main-license name=SPDX]... name=path...
package main

import (
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DonkPryous/Cloudy/tools/release/licenses/licenseid"
)

const schema = 1

type Module struct {
	Path          string   `json:"path"`
	Version       string   `json:"version"`
	Sum           string   `json:"sum,omitempty"`
	Replace       *Module  `json:"replace,omitempty"`
	License       string   `json:"license"`
	LicenseFiles  []string `json:"license_files,omitempty"`
	LicenseSource string   `json:"license_source"`
}

type Binary struct {
	Name      string            `json:"name"`
	SHA256    string            `json:"sha256"`
	Size      int64             `json:"size"`
	GoVersion string            `json:"go_version"`
	Package   string            `json:"package"`
	Main      Module            `json:"main_module"`
	Settings  map[string]string `json:"build_settings"`
	Modules   []Module          `json:"modules"`
}

type Document struct {
	Schema    int      `json:"schema"`
	Generator string   `json:"generator"`
	Binaries  []Binary `json:"binaries"`
	// Unknown counts modules whose license could not be identified; a human
	// must review them before a release.
	UnknownLicense []string `json:"unknown_license_modules"`
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "cloudy-sbom:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	f := flag.NewFlagSet("cloudy-sbom", flag.ContinueOnError)
	out := f.String("out", "", "output JSON file (must not exist)")
	modcache := f.String("modcache", os.Getenv("GOMODCACHE"), "module cache directory")
	goroot := f.String("goroot", os.Getenv("GOROOT"), "GOROOT for the standard library license")
	var mainLic listFlag
	f.Var(&mainLic, "main-license", "name=SPDX license of that binary's main module (repeatable)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *out == "" || f.NArg() == 0 {
		return errors.New("usage: cloudy-sbom -out FILE [-main-license name=SPDX] name=path...")
	}
	mainLicenses := map[string]string{}
	for _, m := range mainLic {
		name, id, ok := strings.Cut(m, "=")
		if !ok || name == "" || id == "" {
			return errors.New("invalid -main-license")
		}
		mainLicenses[name] = id
	}
	if *modcache == "" {
		home, _ := os.UserHomeDir()
		*modcache = filepath.Join(home, "go", "pkg", "mod")
	}
	if *goroot == "" {
		*goroot = "/usr/local/go"
	}
	cache := newLicenseCache(*modcache)
	doc := Document{Schema: schema, Generator: "cloudy-sbom", UnknownLicense: []string{}}
	unknown := map[string]bool{}
	seenNames := map[string]bool{}
	for _, arg := range f.Args() {
		name, path, ok := strings.Cut(arg, "=")
		if !ok || name == "" || path == "" || !safeName(name) || seenNames[name] {
			return fmt.Errorf("invalid or duplicate input %q (want name=path)", arg)
		}
		seenNames[name] = true
		b, err := inspect(name, path, mainLicenses[name], cache, *goroot)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for _, m := range append([]Module{b.Main}, b.Modules...) {
			if m.License == licenseid.Unknown {
				unknown[m.Path+"@"+m.Version] = true
			}
		}
		doc.Binaries = append(doc.Binaries, b)
	}
	for u := range unknown {
		doc.UnknownLicense = append(doc.UnknownLicense, u)
	}
	sort.Strings(doc.UnknownLicense)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	fh, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	if _, err = fh.Write(data); err != nil {
		fh.Close()
		os.Remove(*out)
		return err
	}
	return fh.Close()
}

func safeName(s string) bool {
	return s != "" && !strings.ContainsAny(s, "/\\:=\x00\r\n") && s != "." && s != ".."
}

func inspect(name, path, mainLicense string, cache *licenseCache, goroot string) (Binary, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return Binary{}, errors.New("input must be a regular file")
	}
	fh, err := os.Open(path)
	if err != nil {
		return Binary{}, err
	}
	h := sha256.New()
	_, err = io.Copy(h, fh)
	fh.Close()
	if err != nil {
		return Binary{}, err
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return Binary{}, fmt.Errorf("no Go build information: %w", err)
	}
	b := Binary{
		Name:      name,
		SHA256:    hex.EncodeToString(h.Sum(nil)),
		Size:      st.Size(),
		GoVersion: info.GoVersion,
		Package:   info.Path,
		Settings:  map[string]string{},
		Main:      Module{Path: info.Main.Path, Version: info.Main.Version, Sum: info.Main.Sum},
	}
	for _, s := range info.Settings {
		b.Settings[s.Key] = s.Value
	}
	if mainLicense != "" {
		b.Main.License, b.Main.LicenseSource = mainLicense, "declared"
	} else {
		b.Main.License, b.Main.LicenseSource = licenseid.Unknown, "unavailable"
	}
	std := Module{Path: "std", Version: info.GoVersion, LicenseSource: "goroot"}
	std.License, std.LicenseFiles = cache.fromDir(filepath.Join(goroot), "LICENSE")
	if std.License == licenseid.Unknown {
		std.LicenseSource = "unavailable"
	}
	b.Modules = append(b.Modules, std)
	for _, d := range info.Deps {
		m := Module{Path: d.Path, Version: d.Version, Sum: d.Sum}
		lookup := d
		if d.Replace != nil {
			r := d.Replace
			m.Replace = &Module{Path: r.Path, Version: r.Version, Sum: r.Sum}
			lookup = r
		}
		m.License, m.LicenseFiles, m.LicenseSource = cache.module(lookup.Path, lookup.Version)
		b.Modules = append(b.Modules, m)
	}
	sort.Slice(b.Modules, func(i, j int) bool {
		if b.Modules[i].Path != b.Modules[j].Path {
			return b.Modules[i].Path < b.Modules[j].Path
		}
		return b.Modules[i].Version < b.Modules[j].Version
	})
	return b, nil
}

type licenseCache struct {
	root string
	memo map[string]cached
}
type cached struct {
	id     string
	files  []string
	source string
}

func newLicenseCache(root string) *licenseCache {
	return &licenseCache{root: root, memo: map[string]cached{}}
}

func (c *licenseCache) module(path, version string) (string, []string, string) {
	key := path + "@" + version
	if v, ok := c.memo[key]; ok {
		return v.id, v.files, v.source
	}
	// Local replacements (directories) have no cache entry.
	if version == "" || version == "(devel)" {
		c.memo[key] = cached{licenseid.Unknown, nil, "not-in-cache"}
		return licenseid.Unknown, nil, "not-in-cache"
	}
	dir := filepath.Join(c.root, filepath.FromSlash(licenseid.EscapePath(path))+"@"+licenseid.EscapePath(version))
	files, err := licenseid.Find(dir)
	v := cached{source: "module-cache"}
	switch {
	case err != nil:
		v = cached{licenseid.Unknown, nil, "not-in-cache"}
	case len(files) == 0:
		v = cached{licenseid.Unknown, nil, "no-license-file"}
	default:
		v.id = licenseid.Combine(files)
		for _, f := range files {
			v.files = append(v.files, f.Name)
		}
	}
	c.memo[key] = v
	return v.id, v.files, v.source
}

func (c *licenseCache) fromDir(dir, name string) (string, []string) {
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return licenseid.Unknown, nil
	}
	return licenseid.Detect(string(b)), []string{name}
}
