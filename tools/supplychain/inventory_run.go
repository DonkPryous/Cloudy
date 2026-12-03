package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

var allSections = []string{"modules", "images", "toolchain", "web", "installed", "private", "apt"}

// sha256Normalized hashes a text file with CRLF folded to LF so the value is
// the same on every checkout.
func sha256Normalized(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return sha256Bytes([]byte(strings.ReplaceAll(string(b), "\r\n", "\n"))), nil
}

func runInventory(ctx context.Context, o invOpts) error {
	logf := o.Logf
	d := newDirs(o.Repo)
	lock, err := loadLock(o.LockPath)
	if err != nil {
		return err
	}
	exc, err := loadExceptions(o.ExcPath)
	if err != nil {
		return err
	}
	tc, err := parseToolchain(o.Repo)
	if err != nil {
		return err
	}
	var claims []claim
	newProfiles := map[string]ProfileLock{}
	refreshed := map[string]bool{}
	addProfile := func(name string, pl ProfileLock, cs []claim) {
		newProfiles[name] = pl
		refreshed[name] = true
		claims = append(claims, cs...)
	}

	if o.Sections["modules"] {
		profs, err := buildProfiles(o.Repo, tc)
		if err != nil {
			return err
		}
		for _, p := range profs {
			if !o.wants(p.Name) {
				continue
			}
			if !o.SkipList {
				if err := dockerGo(ctx, d, tc["GO_IMAGE"], p.Name+".sh", containerScript(p), logf); err != nil {
					return fmt.Errorf("profile %s: %w", p.Name, err)
				}
			}
			cs, pl, err := collectModules(ctx, d, p, o, lock)
			if err != nil {
				return fmt.Errorf("profile %s: %w", p.Name, err)
			}
			switch p.Kind {
			case "repo":
				pl.GoMod, _ = sha256Normalized(filepath.Join(o.Repo, "go.mod"))
				pl.GoSum, _ = sha256Normalized(filepath.Join(o.Repo, "go.sum"))
			case "git":
				src, spl, err := sourceArtifact(ctx, d, p, lock, o.Now)
				if err != nil {
					return fmt.Errorf("profile %s: %w", p.Name, err)
				}
				cs = append(cs, claim{Artifact: src, Profile: p.Name})
				pl.Source, pl.Commit, pl.Patches = spl.Source, spl.Commit, spl.Patches
				pl.Modules = append(pl.Modules, src.ID)
			case "module":
				pl.Source = p.Module + "@" + p.Version
			}
			logf("profile %s: %d modules", p.Name, len(cs))
			addProfile(p.Name, pl, cs)
		}
	}
	if o.Sections["images"] {
		for _, im := range []struct {
			profile, ref, scope, submit string
			platforms                   []string
		}{
			{"image-golang", tc["GO_IMAGE"], ScopeRelease, SubmitPublic, []string{"linux/amd64"}},
			{"image-alpine", tc["ALPINE_BASE"], ScopeRelease, SubmitPublic, []string{"linux/amd64", "linux/arm64"}},
			{"image-node", tc["NODE_IMAGE"], ScopeRelease, SubmitPublic, []string{"linux/amd64"}},
		} {
			if !o.wants(im.profile) {
				continue
			}
			cs, pl, err := imageClaims(ctx, im.ref, im.profile, im.scope, im.submit, im.platforms, lock, o.Now)
			if err != nil {
				return fmt.Errorf("%s: %w", im.profile, err)
			}
			logf("%s: %d layers", im.profile, len(cs))
			addProfile(im.profile, pl, cs)
		}
		if ref, ok := vpnlabBase(o.Repo); ok && o.wants("image-vpnlab-base") {
			cs, pl, err := imageClaims(ctx, ref, "image-vpnlab-base", ScopeTest, SubmitLookupOnly, []string{"linux/amd64"}, lock, o.Now)
			if err != nil {
				return fmt.Errorf("image-vpnlab-base: %w", err)
			}
			addProfile("image-vpnlab-base", pl, cs)
		}
	}
	if o.Sections["web"] && o.wants(webToolsProfile) {
		cs, pl, err := webToolClaims(ctx, d, tc, o.Now)
		if err != nil {
			return fmt.Errorf("%s: %w", webToolsProfile, err)
		}
		addProfile(webToolsProfile, pl, cs)
	}
	if o.Sections["toolchain"] {
		a, err := toolchainClaim(ctx, tc, lock, o.Now)
		if err != nil {
			return fmt.Errorf("toolchain: %w", err)
		}
		addProfile("toolchain", ProfileLock{Source: tc["GO_VERSION"], Modules: []string{a.ID}}, []claim{{Artifact: a, Profile: "toolchain"}})
	}
	if o.Sections["installed"] {
		cs := installedClaims(ctx, lock, o.Now)
		pl := ProfileLock{}
		for _, c := range cs {
			pl.Modules = append(pl.Modules, c.Artifact.ID)
		}
		addProfile("installed-clients", pl, cs)
	}
	if o.Sections["private"] {
		cs, err := privateClaims(d, lock, o.Now)
		if err != nil {
			return err
		}
		pl := ProfileLock{}
		for _, c := range cs {
			pl.Modules = append(pl.Modules, c.Artifact.ID)
		}
		addProfile("private-builds", pl, cs)
	}
	if o.Sections["apt"] {
		cs, err := aptClaims(ctx, lock, o.Now, logf)
		if err != nil {
			logf("apt: skipped: %v", err)
		} else {
			pl := ProfileLock{}
			for _, c := range cs {
				pl.Modules = append(pl.Modules, c.Artifact.ID)
			}
			addProfile("vpnlab-apt", pl, cs)
		}
	}

	// Majors: compare each refreshed profile against the previous lock.
	var majors []string
	for name := range refreshed {
		prevPl, ok := lock.Profiles[name]
		if !ok {
			continue
		}
		var prevArts, nextArts []Artifact
		for _, id := range prevPl.Modules {
			if a := lock.find(id); a != nil {
				prevArts = append(prevArts, *a)
			}
		}
		for _, c := range claims {
			if c.Profile == name {
				nextArts = append(nextArts, c.Artifact)
			}
		}
		for _, m := range majorChanges(familyMajors(prevArts), familyMajors(nextArts), exc, o.Now) {
			majors = append(majors, name+": "+m)
		}
	}
	if len(majors) > 0 {
		sort.Strings(majors)
		return fmt.Errorf("major version changes need an owner exception in supply-chain/exceptions.json:\n  %s", strings.Join(majors, "\n  "))
	}

	if err := mergeClaims(lock, claims, refreshed); err != nil {
		return err
	}
	for name, pl := range newProfiles {
		lock.Profiles[name] = pl
	}
	// Share verdicts between artifacts with the same bytes.
	shareVerdicts(lock)

	var ptrs []*Artifact
	for i := range lock.Artifacts {
		ptrs = append(ptrs, &lock.Artifacts[i])
	}
	if err := fillPublished(ctx, ptrs, logf); err != nil {
		return err
	}
	for i := range lock.Artifacts {
		a := &lock.Artifacts[i]
		a.Cooldown = cooldownCheck(*a, o.Now, exc)
		if a.SHA256 == "" && a.VT.Status == VTUnscanned {
			a.VT = VT{Status: VTNotSubmittedMetadata, Checked: today(o.Now)}
		}
	}
	// Prune go.mod records after a full module refresh.
	if o.Sections["modules"] && len(o.Profiles) == 0 {
		keep := map[string]bool{}
		for _, p := range []string{"controller", "engine", "gost", "govulncheck", "esbuild"} {
			gs, err := parseGoSum(filepath.Join(d.out, p+".go.sum"))
			if err != nil {
				continue
			}
			for k := range gs.Mod {
				keep[k] = true
			}
		}
		for k := range lock.GoModFile {
			if !keep[k] {
				delete(lock.GoModFile, k)
			}
		}
	}
	if err := lock.save(o.LockPath); err != nil {
		return err
	}
	logf("lock written: %d artifacts, %d go.mod records", len(lock.Artifacts), len(lock.GoModFile))
	return nil
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// shareVerdicts copies a decided verdict to every artifact with the same sha256.
func shareVerdicts(l *Lock) {
	best := map[string]VT{}
	rank := func(s string) int {
		switch s {
		case VTMalicious:
			return 5
		case VTSuspicious:
			return 4
		case VTClean:
			return 3
		case VTPending:
			return 2
		case VTNotSubmittedPrivate, VTNotSubmittedInstall, VTNotSubmittedMetadata:
			return 1
		}
		return 0
	}
	for _, a := range l.Artifacts {
		if a.SHA256 == "" {
			continue
		}
		if rank(a.VT.Status) > rank(best[a.SHA256].Status) {
			best[a.SHA256] = a.VT
		}
	}
	for i := range l.Artifacts {
		a := &l.Artifacts[i]
		if v, ok := best[a.SHA256]; ok && a.SHA256 != "" && rank(v.Status) > rank(a.VT.Status) {
			a.VT = v
		}
	}
}

func vpnlabBase(repo string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(repo, "tools", "vpnlab", "Containerfile"))
	if err != nil {
		return "", false
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "ARG BASE_IMAGE=") {
			ref := strings.TrimPrefix(l, "ARG BASE_IMAGE=")
			if _, err := parseImageRef(ref); err == nil {
				return ref, true
			}
		}
	}
	return "", false
}

func imageClaims(ctx context.Context, refStr, profile, scope, submit string, platforms []string, lock *Lock, now time.Time) ([]claim, ProfileLock, error) {
	ref, err := parseImageRef(refStr)
	if err != nil {
		return nil, ProfileLock{}, err
	}
	reg := &registry{repo: ref.Repo}
	idx, err := reg.manifest(ctx, ref.Digest)
	if err != nil {
		return nil, ProfileLock{}, err
	}
	hubDigest, hubPushed := hubTagInfo(ctx, ref.Repo, ref.Tag)
	name := ref.Repo + ":" + ref.Tag + "@" + ref.Digest
	var out []claim
	pl := ProfileLock{Source: refStr}
	manifests := map[string]*ociManifest{}
	if len(idx.Manifests) == 0 && len(idx.Layers) > 0 {
		manifests["linux/amd64"] = idx
	}
	for _, plat := range platforms {
		if len(idx.Manifests) == 0 {
			break
		}
		for _, d := range idx.Manifests {
			if d.Platform == nil || d.Platform.OS+"/"+d.Platform.Architecture != plat || d.Platform.Variant != "" && d.Platform.Variant != "v8" {
				continue
			}
			m, err := reg.manifest(ctx, d.Digest)
			if err != nil {
				return nil, pl, err
			}
			manifests[plat] = m
			break
		}
		if manifests[plat] == nil {
			return nil, pl, fmt.Errorf("platform %s not in image index %s", plat, ref.Digest)
		}
	}
	plats := make([]string, 0, len(manifests))
	for p := range manifests {
		plats = append(plats, p)
	}
	sort.Strings(plats)
	for _, plat := range plats {
		m := manifests[plat]
		published := ""
		if hubDigest == ref.Digest && hubPushed != "" {
			published = hubPushed
		}
		if published == "" {
			// The tag has moved since the digest was pinned: fall back to the build time.
			if t, err := imageCreated(ctx, reg, m.Config.Digest); err == nil {
				published = t
			}
		}
		for i, l := range m.Layers {
			sha := strings.TrimPrefix(l.Digest, "sha256:")
			ver := fmt.Sprintf("%s/layer-%02d", plat, i+1)
			a := Artifact{
				ID: artifactID(KindOCIBlob, name, ver), Kind: KindOCIBlob, Name: name, Version: ver,
				Scope: scope, Submit: submit, Source: reg.blobURL(l.Digest), SHA256: sha, Size: l.Size,
				Published: published, FirstSeen: today(now), Family: Family{Name: "image:" + ref.Repo, Major: semverMajor(ref.Tag)},
				VT: VT{Status: VTUnscanned}, Notes: "compressed registry layer " + l.Digest + " (content addressed by the image manifest)",
			}
			if old := lock.find(a.ID); old != nil && old.Published != "" && published == "" {
				a.Published = old.Published
			}
			out = append(out, claim{Artifact: a, Profile: profile})
			pl.Modules = append(pl.Modules, a.ID)
		}
	}
	return out, pl, nil
}

func imageCreated(ctx context.Context, reg *registry, digest string) (string, error) {
	if err := reg.auth(ctx); err != nil {
		return "", err
	}
	b, code, err := httpGetBytes(ctx, reg.blobURL(digest), map[string]string{"Authorization": "Bearer " + reg.token}, 1<<20)
	if err != nil || code != 200 {
		return "", fmt.Errorf("config blob: %v HTTP %d", err, code)
	}
	var c struct {
		Created time.Time `json:"created"`
	}
	if err := json.Unmarshal(b, &c); err != nil || c.Created.IsZero() {
		return "", fmt.Errorf("config blob has no created time")
	}
	return c.Created.UTC().Format(time.RFC3339), nil
}

func toolchainClaim(ctx context.Context, tc Toolchain, lock *Lock, now time.Time) (Artifact, error) {
	ver := tc["GO_VERSION"]
	size, err := goDevRelease(ctx, ver, tc["GO_LINUX_AMD64_TARBALL_SHA256"])
	if err != nil {
		return Artifact{}, err
	}
	file := ver + ".linux-amd64.tar.gz"
	a := Artifact{
		ID: artifactID(KindToolchain, "go", ver), Kind: KindToolchain, Name: "go", Version: ver, Scope: ScopeRelease, Submit: SubmitPublic,
		Source: "https://go.dev/dl/" + file, SHA256: tc["GO_LINUX_AMD64_TARBALL_SHA256"], Size: size, FirstSeen: today(now),
		Family: Family{Name: "go", Major: semverMajor(ver)}, VT: VT{Status: VTUnscanned},
		Notes: "sha256 verified against go.dev/dl; the pinned golang image's go binary was verified byte-identical to this tarball (toolchain.env)",
	}
	// Publish time of a toolchain archive: the golang.org/toolchain module version on
	// proxy.golang.org (cross-checked by the owner against dl.google.com Last-Modified and
	// the first VirusTotal submission, which agree within days).
	t, err := proxyInfoTime(ctx, "golang.org/toolchain", "v0.0.1-"+ver+".linux-amd64")
	if err != nil {
		return a, err
	}
	a.Published = t
	_ = lock
	return a, nil
}

type installedTool struct{ Path, Name string }

func installedClaims(ctx context.Context, lock *Lock, now time.Time) []claim {
	tools := []installedTool{
		{`C:\Program Files\WireGuard\wireguard.exe`, "WireGuard/wireguard.exe"},
		{`C:\Program Files\WireGuard\wg.exe`, "WireGuard/wg.exe"},
		{`C:\Program Files\OpenVPN\bin\openvpn.exe`, "OpenVPN/openvpn.exe"},
	}
	var out []claim
	for _, t := range tools {
		sha, size, err := sha256File(t.Path)
		if err != nil {
			continue
		}
		ver := "unknown"
		if runtime.GOOS == "windows" {
			if b, err := runCmd(ctx, "", "powershell", "-NoProfile", "-NonInteractive", "-Command", "(Get-Item -LiteralPath $args[0]).VersionInfo.ProductVersion", "--", t.Path); err == nil {
				if v := strings.TrimSpace(string(b)); v != "" {
					ver = v
				}
			}
		}
		a := Artifact{
			ID: artifactID(KindInstalled, t.Name, ver+"+"+shortSHA(sha)), Kind: KindInstalled, Name: t.Name, Version: ver + "+" + shortSHA(sha),
			Scope: ScopeTest, Submit: SubmitLookupOnly, SHA256: sha, Size: size, FirstSeen: today(now),
			Family: Family{Name: t.Name, Major: semverMajor(ver)}, VT: VT{Status: VTUnscanned},
			Notes: "owner-installed Windows client used only by the test lab; hash lookup only, never uploaded",
		}
		if old := lock.find(a.ID); old != nil {
			a.FirstSeen = old.FirstSeen
		}
		out = append(out, claim{Artifact: a, Profile: "installed-clients"})
	}
	return out
}

func privateClaims(d dirs, lock *Lock, now time.Time) ([]claim, error) {
	entries, err := os.ReadDir(filepath.Join(d.repo, "dist"))
	if err != nil {
		return nil, nil
	}
	var out []claim
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasPrefix(n, "cloudy-") || strings.HasSuffix(n, ".pub") || strings.HasSuffix(n, ".txt") {
			continue
		}
		sha, size, err := sha256File(filepath.Join(d.repo, "dist", n))
		if err != nil {
			return nil, err
		}
		a := Artifact{
			ID: artifactID(KindPrivate, "dist/"+n, shortSHA(sha)), Kind: KindPrivate, Name: "dist/" + n, Version: shortSHA(sha),
			Scope: ScopeRelease, Submit: SubmitLookupOnly, SHA256: sha, Size: size, FirstSeen: today(now),
			Family: Family{Name: "private:" + n}, VT: VT{Status: VTUnscanned},
			Notes: "Cloudy-built private artifact: hash lookup only, never uploaded",
		}
		out = append(out, claim{Artifact: a, Profile: "private-builds"})
	}
	return out, nil
}

// aptClaims records the vpnlab apt package versions from the image's
// /etc/vpnlab-packages.txt (test-only lab; hash lookup only).
func aptClaims(ctx context.Context, lock *Lock, now time.Time, logf func(string, ...any)) ([]claim, error) {
	b, err := runCmd(ctx, "", "docker", "run", "--rm", "--network", "none", "--entrypoint", "cat", "cloudy-vpnlab:dev", "/etc/vpnlab-packages.txt")
	if err != nil {
		return nil, err
	}
	pkgs := parseVpnlabPackages(string(b))
	// ca-certificates is installed but is not part of the image's recorded list.
	if cb, err := runCmd(ctx, "", "docker", "run", "--rm", "--network", "none", "--entrypoint", "dpkg-query", "cloudy-vpnlab:dev", "-W", "-f", "${binary:Package} ${Version}\n", "ca-certificates"); err == nil {
		pkgs = append(pkgs, parseVpnlabPackages(string(cb))...)
		sort.Slice(pkgs, func(i, j int) bool { return pkgs[i][0] < pkgs[j][0] })
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("no packages in /etc/vpnlab-packages.txt")
	}
	shas := aptSHA256(ctx, pkgs, logf)
	var out []claim
	for _, p := range pkgs {
		a := Artifact{
			ID: artifactID(KindAptPackage, p[0], p[1]), Kind: KindAptPackage, Name: p[0], Version: p[1], Scope: ScopeTest, Submit: SubmitLookupOnly,
			Source: "debian bookworm apt", SHA256: shas[p[0]], FirstSeen: today(now), Family: Family{Name: "apt:" + p[0], Major: semverMajor(p[1])},
			VT: VT{Status: VTUnscanned}, Notes: "vpnlab test image package; version recorded from /etc/vpnlab-packages.txt, pinned in tools/vpnlab/Containerfile",
		}
		if old := lock.find(a.ID); old != nil {
			a.FirstSeen = old.FirstSeen
			if a.SHA256 == "" {
				a.SHA256 = old.SHA256
			}
		}
		out = append(out, claim{Artifact: a, Profile: "vpnlab-apt"})
	}
	return out, nil
}

// parseVpnlabPackages reads "<package> <version>" lines up to the first
// non-package line (base_image= / tool versions follow).
func parseVpnlabPackages(s string) [][2]string {
	var out [][2]string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		f := strings.Fields(l)
		if len(f) != 2 || strings.Contains(f[0], "=") || strings.HasPrefix(f[0], "---") || f[0] == "go" || f[0] == "wireguard-go" || f[0] == "OpenVPN" {
			continue
		}
		if f[1] == "version" || !(f[1][0] >= '0' && f[1][0] <= '9') {
			continue
		}
		out = append(out, [2]string{f[0], f[1]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// aptSHA256 best-effort reads the .deb SHA256 of each exact version from the
// Debian index (network container; nothing is installed or executed).
func aptSHA256(ctx context.Context, pkgs [][2]string, logf func(string, ...any)) map[string]string {
	var sb strings.Builder
	sb.WriteString("apt-get update >/dev/null 2>&1 || exit 0\n")
	for _, p := range pkgs {
		fmt.Fprintf(&sb, "echo \"PKG %s\"; apt-cache show '%s=%s' 2>/dev/null | grep -m1 '^SHA256:'\n", p[0], p[0], p[1])
	}
	b, err := runCmd(ctx, "", "docker", "run", "--rm", "--network", "bridge", "--entrypoint", "sh", "cloudy-vpnlab:dev", "-c", sb.String())
	out := map[string]string{}
	if err != nil {
		logf("apt: sha256 lookup failed: %v", err)
		return out
	}
	cur := ""
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "PKG ") {
			cur = strings.TrimPrefix(l, "PKG ")
		} else if strings.HasPrefix(l, "SHA256: ") && cur != "" && isHex64(strings.TrimPrefix(l, "SHA256: ")) {
			out[cur] = strings.TrimPrefix(l, "SHA256: ")
		}
	}
	return out
}

// mergeClaims replaces the artifacts of the refreshed profiles with the new claims.
// Bytes that were already known keep their verdict, first-seen date and publish time;
// the same identity with different bytes is an error.
func mergeClaims(lock *Lock, claims []claim, refreshed map[string]bool) error {
	previous := map[string]Artifact{}
	for _, a := range lock.Artifacts {
		previous[a.ID] = a
	}
	var kept []Artifact
	for _, a := range lock.Artifacts {
		var ps []string
		for _, p := range a.Profiles {
			if !refreshed[p] {
				ps = append(ps, p)
			}
		}
		if len(ps) > 0 {
			a.Profiles = ps
			kept = append(kept, a)
		}
	}
	lock.Artifacts = kept
	for _, c := range claims {
		a := c.Artifact
		if old := lock.find(a.ID); old != nil {
			if old.SHA256 != "" && a.SHA256 != "" && old.SHA256 != a.SHA256 {
				return fmt.Errorf("%s: content changed under the same identity (locked %s, now %s)", a.ID, old.SHA256, a.SHA256)
			}
			old.Profiles = appendUnique(old.Profiles, c.Profile)
			if a.Scope == ScopeRelease {
				old.Scope = ScopeRelease
			}
			if a.Submit == SubmitPublic {
				old.Submit = SubmitPublic
			}
			if old.Published == "" {
				old.Published = a.Published
			}
			if old.SHA256 == "" {
				old.SHA256 = a.SHA256
			}
			if a.Source != "" {
				old.Source = a.Source
			}
			if a.Size != 0 {
				old.Size = a.Size
			}
			if a.Notes != "" {
				old.Notes = a.Notes
			}
			continue
		}
		if p, ok := previous[a.ID]; ok {
			// A refreshed profile keeps what was already learned about unchanged bytes.
			if p.SHA256 != "" && a.SHA256 != "" && p.SHA256 != a.SHA256 {
				return fmt.Errorf("%s: content changed under the same identity (locked %s, now %s)", a.ID, p.SHA256, a.SHA256)
			}
			a.VT, a.FirstSeen = p.VT, p.FirstSeen
			if a.Published == "" {
				a.Published = p.Published
			}
		}
		a.Profiles = []string{c.Profile}
		lock.Artifacts = append(lock.Artifacts, a)
	}
	return nil
}
