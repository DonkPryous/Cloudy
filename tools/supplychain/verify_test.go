package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureRepo(t *testing.T) string {
	repo := t.TempDir()
	eng := filepath.Join(repo, "tools", "engine")
	os.MkdirAll(eng, 0o755)
	os.WriteFile(filepath.Join(eng, "toolchain.env"), []byte(`GO_VERSION=go1.27.4
GO_LINUX_AMD64_TARBALL_SHA256=`+strings.Repeat("1", 64)+`
GO_IMAGE=golang:1.27.4-bookworm@sha256:`+strings.Repeat("2", 64)+`
GOVULNCHECK_VERSION=v1.9.0
ALPINE_BASE=alpine:3.24.4@sha256:`+strings.Repeat("3", 64)+`
ESBUILD_VERSION=v0.28.2
TYPESCRIPT_VERSION=6.0.3
TYPESCRIPT_TGZ_SHA256=`+strings.Repeat("4", 64)+`
TAILWIND_VERSION=v4.3.5
TAILWIND_LINUX_X64_MUSL_SHA256=`+strings.Repeat("5", 64)+`
NODE_IMAGE=node:24.22.3-alpine3.24@sha256:`+strings.Repeat("6", 64)+`
`), 0o644)
	os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module x\n"), 0o644)
	os.WriteFile(filepath.Join(repo, "go.sum"), []byte("a b h1:c\r\n"), 0o644)
	return repo
}

func goodArtifact(id string) Artifact {
	return Artifact{ID: id, Kind: KindGoModule, Name: "example.com/m", Version: "v1.0.0", SHA256: strings.Repeat("a", 64), H1: "h1:abc",
		Published: "2026-10-01T00:00:00Z", Scope: ScopeRelease, Submit: SubmitPublic,
		VT: VT{Status: VTClean, Stats: &VTStats{Undetected: 60}}}
}

func TestGateFlagsEveryBlocker(t *testing.T) {
	repo := fixtureRepo(t)
	gm, _ := sha256Normalized(filepath.Join(repo, "go.mod"))
	gs, _ := sha256Normalized(filepath.Join(repo, "go.sum"))
	lock := newLock()
	good := goodArtifact("go-module:example.com/good@v1.0.0")
	pending := goodArtifact("go-module:example.com/pending@v1.0.0")
	pending.VT = VT{Status: VTPending}
	mal := goodArtifact("go-module:example.com/mal@v1.0.0")
	mal.VT = VT{Status: VTMalicious, Stats: &VTStats{Malicious: 2}}
	sus := goodArtifact("go-module:example.com/sus@v1.0.0")
	sus.VT = VT{Status: VTSuspicious, Stats: &VTStats{Suspicious: 1}}
	young := goodArtifact("go-module:example.com/young@v1.0.0")
	young.Published = "2026-11-30T00:00:00Z"
	nopub := goodArtifact("go-module:example.com/nopub@v1.0.0")
	nopub.Published = ""
	unscanned := goodArtifact("go-module:example.com/unscanned@v1.0.0")
	unscanned.VT = VT{Status: VTUnscanned}
	lock.Artifacts = []Artifact{good, pending, mal, sus, young, nopub, unscanned}
	var ids []string
	for _, a := range lock.Artifacts {
		ids = append(ids, a.ID)
	}
	lock.Profiles["controller"] = ProfileLock{GoMod: gm, GoSum: gs, Modules: ids}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	r := verifyGate(context.Background(), verifyOpts{Repo: repo, Lock: lock, Exc: &Exceptions{}, Profiles: []string{"controller"}, Now: now, SkipSources: true})
	joined := strings.Join(r.Failures, "\n")
	for _, want := range []string{"pending", "mal@", "sus@", "young@", "nopub@", "unscanned"} {
		if !strings.Contains(joined, want) {
			t.Errorf("gate did not report %s:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "good@") {
		t.Errorf("good artifact must pass:\n%s", joined)
	}
	if r.ok() {
		t.Fatal("gate must fail")
	}

	// A VT owner exception clears only that sha256.
	mal.VT = VT{Status: VTMalicious, Stats: &VTStats{Malicious: 1, Undetected: 53}, Flagged: []VTFlag{{Engine: "CTX", Category: "malicious", Result: "gz.unknown.generic"}}}
	exc := &Exceptions{Exceptions: []Exception{{ID: "V1", Kind: "vt", SHA256: mal.SHA256, Engine: "CTX", Result: "gz.unknown.generic", MaxMalicious: 1, Reason: "false positive", Approver: "owner", Approved: "2026-12-01"}}}
	if err := exc.validate(); err != nil {
		t.Fatal(err)
	}
	lock.Artifacts = []Artifact{mal}
	lock.Profiles["controller"] = ProfileLock{GoMod: gm, GoSum: gs, Modules: []string{mal.ID}}
	r = verifyGate(context.Background(), verifyOpts{Repo: repo, Lock: lock, Exc: exc, Profiles: []string{"controller"}, Now: now, SkipSources: true})
	if !r.ok() || len(r.Warnings) != 1 {
		t.Fatalf("exception should downgrade to a warning: %+v", r)
	}
	// The exception covers one hash and one engine result only.
	second := mal
	second.VT = VT{Status: VTMalicious, Stats: &VTStats{Malicious: 2}, Flagged: []VTFlag{{Engine: "CTX", Category: "malicious", Result: "gz.unknown.generic"}, {Engine: "Other", Category: "malicious", Result: "Trojan.X"}}}
	otherName := mal
	otherName.VT = VT{Status: VTMalicious, Stats: &VTStats{Malicious: 1}, Flagged: []VTFlag{{Engine: "CTX", Category: "malicious", Result: "gz.other"}}}
	suspicious := mal
	suspicious.VT = VT{Status: VTMalicious, Stats: &VTStats{Malicious: 1, Suspicious: 1}, Flagged: mal.VT.Flagged}
	otherHash := mal
	otherHash.SHA256 = strings.Repeat("9", 64)
	for name, a := range map[string]Artifact{"second engine": second, "other detection": otherName, "suspicious too": suspicious, "other sha256": otherHash} {
		lock.Artifacts = []Artifact{a}
		r = verifyGate(context.Background(), verifyOpts{Repo: repo, Lock: lock, Exc: exc, Profiles: []string{"controller"}, Now: now, SkipSources: true})
		if r.ok() {
			t.Errorf("%s must still block", name)
		}
	}
	lock.Artifacts = []Artifact{mal}

	// go.mod change since inventory is detected.
	os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module y\n"), 0o644)
	r = verifyGate(context.Background(), verifyOpts{Repo: repo, Lock: lock, Exc: exc, Profiles: []string{"controller"}, Now: now, SkipSources: true})
	if r.ok() || !strings.Contains(strings.Join(r.Failures, "\n"), "go.mod/go.sum changed") {
		t.Fatalf("fingerprint drift must fail: %+v", r.Failures)
	}
}

func TestGateCRLFNormalised(t *testing.T) {
	repo := fixtureRepo(t)
	a, _ := sha256Normalized(filepath.Join(repo, "go.sum"))
	os.WriteFile(filepath.Join(repo, "go.sum"), []byte("a b h1:c\n"), 0o644)
	b, _ := sha256Normalized(filepath.Join(repo, "go.sum"))
	if a != b {
		t.Fatal("CRLF and LF checkouts must hash the same")
	}
}

func TestSBOMCoverage(t *testing.T) {
	lock := newLock()
	a := goodArtifact("go-module:example.com/m@v1.0.0")
	a.Name, a.Version = "example.com/m", "v1.0.0"
	lock.Artifacts = []Artifact{a}
	dir := t.TempDir()
	write := func(mods []map[string]any) string {
		doc := map[string]any{"binaries": []any{map[string]any{"name": "cloudy", "modules": mods}}}
		b, _ := json.Marshal(doc)
		p := filepath.Join(dir, "sbom.json")
		os.WriteFile(p, b, 0o644)
		return p
	}
	r := &Report{Counts: map[string]int{}}
	checkSBOM(write([]map[string]any{{"path": "example.com/m", "version": "v1.0.0", "sum": "h1:abc"}}), lock, r)
	if !r.ok() {
		t.Fatalf("covered module must pass: %v", r.Failures)
	}
	r = &Report{Counts: map[string]int{}}
	checkSBOM(write([]map[string]any{{"path": "example.com/other", "version": "v1.0.0", "sum": "h1:abc"}, {"path": "example.com/m", "version": "v1.0.0", "sum": "h1:WRONG"}}), lock, r)
	if len(r.Failures) != 2 {
		t.Fatalf("want uncovered + sum mismatch, got %v", r.Failures)
	}
	// replaced module: the replacement is what gets locked
	lock.Artifacts[0].Name, lock.Artifacts[0].ID = "example.com/fork", "go-module:example.com/fork@v1.0.0"
	r = &Report{Counts: map[string]int{}}
	checkSBOM(write([]map[string]any{{"path": "example.com/m", "version": "v1.0.0", "replace": map[string]any{"path": "example.com/fork", "version": "v1.0.0", "sum": "h1:abc"}}}), lock, r)
	if !r.ok() {
		t.Fatalf("replace handling: %v", r.Failures)
	}
}

func TestParseVpnlabPackages(t *testing.T) {
	in := "wireguard-tools 1.0.20210914-1+b1\nopenvpn 2.6.3-1+deb12u3\nbase_image=golang:1.27.3-bookworm@sha256:abc\n--- vpnlab package versions ---\ngo version go1.27.3 linux/amd64\n"
	got := parseVpnlabPackages(in)
	if len(got) != 2 || got[0][0] != "openvpn" || got[1][0] != "wireguard-tools" {
		t.Fatalf("got %v", got)
	}
}

func TestContainerScriptPatchesAndListings(t *testing.T) {
	p := profileDef{Name: "engine", Kind: "git", Upstream: "https://github.com/x/y.git", CloneDir: ".cache/engine-src/y", Tag: "v1", Commit: strings.Repeat("a", 40),
		Patches: []string{"one.patch", "two.patch"}, Lists: []listSpec{{OS: "android", Arch: "arm64", Tags: "a,b", Pkgs: []string{"./cmd/x"}}}}
	s := containerScript(p)
	for _, want := range []string{"git -C \"$work\" apply --check /src/engine-patches/one.patch", "apply /src/engine-patches/two.patch", "list android arm64 'a,b' 0 ./cmd/x", "rev-parse HEAD", "go list"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if strings.Contains(s, "\r") {
		t.Fatal("script must use LF")
	}
}
