package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Toolchain is the parsed tools/engine/toolchain.env (single source of truth).
type Toolchain map[string]string

func parseToolchain(repo string) (Toolchain, error) {
	f, err := os.Open(filepath.Join(repo, "tools", "engine", "toolchain.env"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	t := Toolchain{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		t[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	for _, k := range []string{"GO_VERSION", "GO_LINUX_AMD64_TARBALL_SHA256", "GO_IMAGE", "GOVULNCHECK_VERSION", "ALPINE_BASE", "ESBUILD_VERSION", "TYPESCRIPT_VERSION", "TYPESCRIPT_TGZ_SHA256", "TAILWIND_VERSION", "TAILWIND_LINUX_X64_MUSL_SHA256", "NODE_IMAGE"} {
		if t[k] == "" {
			return nil, fmt.Errorf("toolchain.env is missing %s", k)
		}
	}
	return t, nil
}

// imageRef splits name:tag@sha256:digest.
type imageRef struct{ Repo, Tag, Digest string }

var imageRe = regexp.MustCompile(`^([a-z0-9._/-]+):([A-Za-z0-9._-]+)@(sha256:[0-9a-f]{64})$`)

func parseImageRef(s string) (imageRef, error) {
	m := imageRe.FindStringSubmatch(s)
	if m == nil {
		return imageRef{}, fmt.Errorf("image %q is not name:tag@sha256:digest", s)
	}
	repo := m[1]
	if !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	return imageRef{Repo: repo, Tag: m[2], Digest: m[3]}, nil
}

type listSpec struct {
	OS, Arch, Tags string
	Test           bool
	Pkgs           []string
}

type profileDef struct {
	Name     string
	Kind     string // repo | git | module
	Upstream string // git: https URL
	Repo     string // github owner/name
	CloneDir string // relative to the Cloudy repo
	Tag      string
	Commit   string
	Patches  []string
	Module   string // module profile
	Version  string
	Lists    []listSpec
}

var (
	reTag    = regexp.MustCompile(`(?m)^tag=(\S+)\s*$`)
	reCommit = regexp.MustCompile(`(?m)^commit=([0-9a-f]{40})\s*$`)
)

func pinFromScript(repo, script string) (tag, commit string, err error) {
	b, err := os.ReadFile(filepath.Join(repo, "tools", "engine", script))
	if err != nil {
		return "", "", err
	}
	t := reTag.FindSubmatch(b)
	c := reCommit.FindSubmatch(b)
	if t == nil || c == nil {
		return "", "", fmt.Errorf("%s: cannot read tag/commit pins", script)
	}
	return string(t[1]), string(c[1]), nil
}

// esbuildModule is the Go module the web bundler is built from.
const esbuildModule = "github.com/evanw/esbuild"

const engineTags = "with_gvisor,with_quic,with_wireguard,with_openvpn,with_cloudflared,with_v2ray_api,badlinkname,tfogo_checklinkname0"

// buildProfiles returns the release build profiles. The engine and GOST
// profiles include the owner-approved dependency-security patches.
func buildProfiles(repo string, tc Toolchain) ([]profileDef, error) {
	etag, ecommit, err := pinFromScript(repo, "build.sh")
	if err != nil {
		return nil, err
	}
	gtag, gcommit, err := pinFromScript(repo, "build-gost.sh")
	if err != nil {
		return nil, err
	}
	ctrl := profileDef{Name: "controller", Kind: "repo"}
	for _, t := range [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"android", "arm64"}, {"windows", "amd64"}} {
		ctrl.Lists = append(ctrl.Lists, listSpec{OS: t[0], Arch: t[1], Test: true, Pkgs: []string{"./..."}})
	}
	engine := profileDef{
		Name: "engine", Kind: "git", Upstream: "https://github.com/SagerNet/sing-box.git", Repo: "SagerNet/sing-box",
		CloneDir: ".cache/engine-src/sing-box", Tag: etag, Commit: ecommit,
		Patches: []string{"private-stats-unix.patch", "cloudflared-udp-destination.patch", "deps-security-bump.patch"},
		Lists: []listSpec{
			{OS: "android", Arch: "arm64", Tags: engineTags, Pkgs: []string{"./cmd/sing-box"}},
			{OS: "linux", Arch: "arm64", Tags: engineTags, Pkgs: []string{"./cmd/sing-box"}},
			{OS: "linux", Arch: "amd64", Tags: "with_v2ray_api", Test: true, Pkgs: []string{"./experimental/v2rayapi"}},
		},
	}
	gost := profileDef{
		Name: "gost", Kind: "git", Upstream: "https://github.com/go-gost/gost.git", Repo: "go-gost/gost",
		CloneDir: ".cache/engine-src/gost", Tag: gtag, Commit: gcommit,
		Patches: []string{"gost-deps-security-bump.patch"},
		Lists: []listSpec{
			{OS: "android", Arch: "arm64", Pkgs: []string{"./cmd/gost"}},
			{OS: "linux", Arch: "arm64", Pkgs: []string{"./cmd/gost"}},
		},
	}
	vuln := profileDef{Name: "govulncheck", Kind: "module", Module: "golang.org/x/vuln", Version: tc["GOVULNCHECK_VERSION"],
		Lists: []listSpec{{OS: "linux", Arch: "amd64", Pkgs: []string{"golang.org/x/vuln/cmd/govulncheck"}}}}
	// esbuild is compiled from its locked module (tools/web/build.py); only the web build runs it.
	esbuild := profileDef{Name: "esbuild", Kind: "module", Module: esbuildModule, Version: tc["ESBUILD_VERSION"],
		Lists: []listSpec{{OS: "linux", Arch: "amd64", Pkgs: []string{esbuildModule + "/cmd/esbuild"}}}}
	return []profileDef{ctrl, engine, gost, vuln, esbuild}, nil
}

const listFmt = `{{with .Module}}{{if .Replace}}{{.Replace.Path}} {{.Replace.Version}}{{else}}{{.Path}} {{.Version}}{{end}}{{end}}`

// containerScript renders the sh script that prepares the profile's source
// tree inside the pinned image and lists the modules its build/test/vet load.
// It uses only the profile's pinned inputs; patches are applied exactly like
// tools/engine/build.sh does.
func containerScript(p profileDef) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("set -eu")
	w("out=/src/.cache/supplychain/out")
	w(`mkdir -p "$out"`)
	w(`: > "$out/%s.modules.tmp"`, p.Name)
	w(`list() { os=$1; arch=$2; tags=$3; test=$4; shift 4`)
	w(`  flags="-deps"; [ "$test" = 1 ] && flags="-deps -test"`)
	w(`  GOOS=$os GOARCH=$arch go list $flags ${tags:+-tags "$tags"} -f '%s' "$@" >> "$out/%s.modules.tmp"`, listFmt, p.Name)
	w(`}`)
	switch p.Kind {
	case "repo":
		w("cd /src")
	case "git":
		w("src=/src/%s", p.CloneDir)
		w(`if [ ! -d "$src/.git" ]; then mkdir -p "$(dirname "$src")"; git clone --quiet --depth 1 --branch %s %s "$src"; fi`, p.Tag, p.Upstream)
		w(`[ "$(git -C "$src" rev-parse HEAD)" = %s ] || { echo "upstream commit mismatch" >&2; exit 1; }`, p.Commit)
		w(`[ "$(git -C "$src" rev-parse "%s^{commit}")" = %s ] || { echo "tag does not resolve to the pinned commit" >&2; exit 1; }`, p.Tag, p.Commit)
		w("work=/src/.cache/supplychain/work/%s", p.Name)
		w(`rm -rf "$work"; mkdir -p "$work"`)
		w(`git -C "$src" archive %s | tar -x -C "$work"`, p.Commit)
		w(`git -C "$work" init --quiet`)
		for _, patch := range p.Patches {
			w(`git -C "$work" apply --check /src/engine-patches/%s`, patch)
			w(`git -C "$work" apply /src/engine-patches/%s`, patch)
		}
		w(`cd "$work"`)
	case "module":
		w("work=/src/.cache/supplychain/work/%s", p.Name)
		w(`rm -rf "$work"; mkdir -p "$work"; cd "$work"`)
		w("go mod init supplychain.local/%s >/dev/null 2>&1", p.Name)
		w("GOFLAGS=-mod=mod go get %s@%s", p.Module, p.Version)
		w("export GOFLAGS=-mod=mod")
	}
	for _, l := range p.Lists {
		t := 0
		if l.Test {
			t = 1
		}
		w(`list %s %s '%s' %d %s`, l.OS, l.Arch, l.Tags, t, strings.Join(l.Pkgs, " "))
	}
	w(`grep -E '^[^ ]+ v[0-9]' "$out/%s.modules.tmp" | sort -u > "$out/%s.modules"`, p.Name, p.Name)
	w(`rm -f "$out/%s.modules.tmp"`, p.Name)
	w(`cp go.mod "$out/%s.go.mod"`, p.Name)
	w(`cp go.sum "$out/%s.go.sum"`, p.Name)
	return b.String()
}
