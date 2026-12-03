package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// releaseProfiles are the profiles a release build loads or runs.
var releaseProfiles = []string{"controller", "engine", "gost", "govulncheck", "image-golang", "image-alpine", "toolchain"}

type Report struct {
	Failures []string
	Warnings []string
	Checked  int
	Counts   map[string]int // VT status -> artifacts
}

func (r *Report) fail(f string, a ...any) { r.Failures = append(r.Failures, fmt.Sprintf(f, a...)) }
func (r *Report) warn(f string, a ...any) { r.Warnings = append(r.Warnings, fmt.Sprintf(f, a...)) }
func (r *Report) ok() bool                { return len(r.Failures) == 0 }

type verifyOpts struct {
	Repo     string
	Lock     *Lock
	Exc      *Exceptions
	Profiles []string
	SBOM     string // optional generated SBOM to compare against the lock
	Now      time.Time
	// SkipSources avoids touching the upstream clones (unit tests, CI without clones).
	SkipSources bool
}

// verifyGate is the offline policy gate. It makes no network request and
// executes nothing from the artifacts.
func verifyGate(ctx context.Context, o verifyOpts) *Report {
	r := &Report{Counts: map[string]int{}}
	lock, exc := o.Lock, o.Exc
	profiles := o.Profiles
	if len(profiles) == 0 {
		profiles = releaseProfiles
	}
	tc, err := parseToolchain(o.Repo)
	if err != nil {
		r.fail("toolchain.env: %v", err)
		return r
	}
	seen := map[string]bool{}
	for _, pn := range profiles {
		pl, ok := lock.Profiles[pn]
		if !ok {
			r.fail("profile %s is not in the lock; run `supplychain inventory`", pn)
			continue
		}
		checkFingerprint(ctx, o, tc, pn, pl, r)
		for _, id := range pl.Modules {
			if seen[id] {
				continue
			}
			seen[id] = true
			a := lock.find(id)
			if a == nil {
				r.fail("%s: artifact %s listed by the profile is missing from the lock", pn, id)
				continue
			}
			checkArtifact(a, o.Now, exc, r)
		}
	}
	if o.SBOM != "" {
		checkSBOM(o.SBOM, lock, r)
	}
	sort.Strings(r.Failures)
	return r
}

func checkArtifact(a *Artifact, now time.Time, exc *Exceptions, r *Report) {
	r.Checked++
	r.Counts[a.VT.Status]++
	if !isHex64(a.SHA256) {
		r.fail("%s: missing or malformed sha256", a.ID)
		return
	}
	if a.Kind == KindGoModule && !strings.HasPrefix(a.H1, "h1:") {
		r.fail("%s: missing go h1", a.ID)
	}
	switch a.VT.Status {
	case VTClean:
	case VTMalicious, VTSuspicious:
		if x := exc.vtFor(a.SHA256, a.VT, now); x != nil {
			r.warn("%s: VirusTotal %s accepted by owner exception %s", a.ID, a.VT.Status, x.ID)
		} else {
			r.fail("%s: VirusTotal verdict %s (%s)", a.ID, a.VT.Status, a.VT.Permalink)
		}
	case VTNotSubmittedPrivate:
		if a.Kind != KindPrivate {
			r.fail("%s: %s verdict on a non-private artifact", a.ID, a.VT.Status)
		}
	default:
		r.fail("%s: VirusTotal status %q (needs a completed clean analysis)", a.ID, a.VT.Status)
	}
	if a.VT.Stats != nil && a.VT.Status == VTClean && (a.VT.Stats.Malicious > 0 || a.VT.Stats.Suspicious > 0) {
		r.fail("%s: recorded clean but stats show detections", a.ID)
	}
	if a.Kind == KindPrivate {
		return
	}
	cd := cooldownCheck(*a, now, exc)
	switch cd.Status {
	case "ok", "not-applicable":
	case "exception":
		r.warn("%s: cooldown exception %s (%.1f days old)", a.ID, cd.Exception, cd.AgeDays)
	case "violation":
		r.fail("%s: published %s, %.1f days old (< %d days) and no cooldown exception", a.ID, a.Published, cd.AgeDays, cooldownDays)
	default:
		r.fail("%s: publish time unknown; cooldown cannot be evaluated", a.ID)
	}
}

func checkFingerprint(ctx context.Context, o verifyOpts, tc Toolchain, name string, pl ProfileLock, r *Report) {
	switch name {
	case "controller":
		gm, e1 := sha256Normalized(filepath.Join(o.Repo, "go.mod"))
		gs, e2 := sha256Normalized(filepath.Join(o.Repo, "go.sum"))
		if e1 != nil || e2 != nil {
			r.fail("controller: cannot read go.mod/go.sum")
		} else if gm != pl.GoMod || gs != pl.GoSum {
			r.fail("controller: go.mod/go.sum changed since the lock was inventoried; run `supplychain inventory` and `vtscan`")
		}
	case "engine", "gost":
		script, patches, clone := "build.sh", []string{"private-stats-unix.patch", "cloudflared-udp-destination.patch", "deps-security-bump.patch"}, ".cache/engine-src/sing-box"
		if name == "gost" {
			script, patches, clone = "build-gost.sh", []string{"gost-deps-security-bump.patch"}, ".cache/engine-src/gost"
		}
		_, commit, err := pinFromScript(o.Repo, script)
		if err != nil {
			r.fail("%s: %v", name, err)
			return
		}
		if commit != pl.Commit {
			r.fail("%s: %s pins commit %s, lock has %s", name, script, commit, pl.Commit)
		}
		for _, p := range patches {
			s, err := fileSHA(filepath.Join(o.Repo, "engine-patches", p))
			if err != nil || s != pl.Patches[p] {
				r.fail("%s: patch %s differs from the lock", name, p)
			}
		}
		for p := range pl.Patches {
			found := false
			for _, q := range patches {
				found = found || p == q
			}
			if !found {
				r.fail("%s: lock lists unexpected patch %s", name, p)
			}
		}
		if o.SkipSources {
			return
		}
		cl := filepath.Join(o.Repo, filepath.FromSlash(clone))
		head, err := gitOutput(ctx, cl, "rev-parse", "HEAD")
		if err != nil || head != pl.Commit {
			r.fail("%s: upstream clone %s missing or not at %s (run `supplychain fetch`)", name, clone, shortSHA(pl.Commit))
			return
		}
		if st, err := gitOutput(ctx, cl, "status", "--porcelain"); err != nil || st != "" {
			r.fail("%s: upstream clone has local modifications", name)
			return
		}
		for _, id := range pl.Modules {
			if a := o.Lock.find(id); a != nil && a.Kind == KindSource {
				sha, _, err := gitArchiveSHA(ctx, cl, pl.Commit)
				if err != nil || sha != a.SHA256 {
					r.fail("%s: source archive of the clone (%s) differs from the scanned archive (%s)", name, shortSHA(sha), shortSHA(a.SHA256))
				}
			}
		}
	case "image-golang":
		if pl.Source != tc["GO_IMAGE"] {
			r.fail("image-golang: toolchain.env GO_IMAGE differs from the lock (%s)", pl.Source)
		}
	case "image-alpine":
		if pl.Source != tc["ALPINE_BASE"] {
			r.fail("image-alpine: toolchain.env ALPINE_BASE differs from the lock (%s)", pl.Source)
		}
	case "toolchain":
		if pl.Source != tc["GO_VERSION"] {
			r.fail("toolchain: toolchain.env GO_VERSION differs from the lock (%s)", pl.Source)
		}
		a := o.Lock.find(artifactID(KindToolchain, "go", tc["GO_VERSION"]))
		if a == nil || a.SHA256 != tc["GO_LINUX_AMD64_TARBALL_SHA256"] {
			r.fail("toolchain: Go tarball sha256 in toolchain.env differs from the lock")
		}
	case "govulncheck":
		if pl.Source != "golang.org/x/vuln@"+tc["GOVULNCHECK_VERSION"] {
			r.fail("govulncheck: toolchain.env GOVULNCHECK_VERSION differs from the lock (%s)", pl.Source)
		}
	case "esbuild":
		if pl.Source != esbuildModule+"@"+tc["ESBUILD_VERSION"] {
			r.fail("esbuild: toolchain.env ESBUILD_VERSION differs from the lock (%s)", pl.Source)
		}
	case "image-node":
		if pl.Source != tc["NODE_IMAGE"] {
			r.fail("image-node: toolchain.env NODE_IMAGE differs from the lock (%s)", pl.Source)
		}
	case webToolsProfile:
		for _, want := range []struct{ id, sha string }{
			{artifactID(KindNPMTarball, "typescript", tc["TYPESCRIPT_VERSION"]), tc["TYPESCRIPT_TGZ_SHA256"]},
			{artifactID(KindReleaseBinary, tailwindRepo+"/"+tailwindAsset, tc["TAILWIND_VERSION"]), tc["TAILWIND_LINUX_X64_MUSL_SHA256"]},
		} {
			if a := o.Lock.find(want.id); a == nil || a.SHA256 != want.sha {
				r.fail("%s: toolchain.env pin for %s differs from the lock", webToolsProfile, want.id)
			}
		}
	}
}

type sbomModule struct {
	Path    string      `json:"path"`
	Version string      `json:"version"`
	Sum     string      `json:"sum"`
	Replace *sbomModule `json:"replace"`
}

// checkSBOM requires every module linked into a built binary to be locked with
// the same zip hash.
func checkSBOM(path string, lock *Lock, r *Report) {
	b, err := os.ReadFile(path)
	if err != nil {
		r.fail("sbom: %v", err)
		return
	}
	var doc struct {
		Binaries []struct {
			Name    string       `json:"name"`
			Modules []sbomModule `json:"modules"`
		} `json:"binaries"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		r.fail("sbom: %v", err)
		return
	}
	if len(doc.Binaries) == 0 {
		r.fail("sbom: no binaries")
	}
	missing := map[string]bool{}
	for _, bin := range doc.Binaries {
		for _, m := range bin.Modules {
			eff := m
			if m.Replace != nil && m.Replace.Version != "" {
				eff = *m.Replace
			}
			if eff.Version == "" || eff.Version == "(devel)" {
				continue
			}
			if eff.Path == "std" || eff.Path == "cmd" {
				// The standard library ships inside the Go toolchain archive;
				// its VirusTotal verdict and exceptions are enforced by the
				// per-artifact gate, so coverage is all that is checked here.
				if lock.find(artifactID(KindToolchain, "go", eff.Version)) == nil {
					missing[eff.Path+"@"+eff.Version] = true
				}
				continue
			}
			a := lock.find(artifactID(KindGoModule, eff.Path, eff.Version))
			if a == nil {
				missing[eff.Path+"@"+eff.Version] = true
				continue
			}
			if eff.Sum != "" && eff.Sum != a.H1 {
				r.fail("sbom: %s@%s sum %s differs from the locked h1 %s", eff.Path, eff.Version, eff.Sum, a.H1)
			}
			if a.VT.Status != VTClean {
				r.fail("sbom: %s@%s is linked into %s but is not VirusTotal-clean (%s)", eff.Path, eff.Version, bin.Name, a.VT.Status)
			}
		}
	}
	var ms []string
	for k := range missing {
		ms = append(ms, k)
	}
	sort.Strings(ms)
	for _, k := range ms {
		r.fail("sbom: module %s is not covered by supply-chain/artifacts.lock.json", k)
	}
}
