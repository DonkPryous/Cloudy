package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// workdirs under the gitignored .cache.
type dirs struct{ repo, root, out, gomod, quarantine string }

func newDirs(repo string) dirs {
	root := filepath.Join(repo, ".cache", "supplychain")
	return dirs{repo: repo, root: root, out: filepath.Join(root, "out"), gomod: filepath.Join(root, "gomod"), quarantine: filepath.Join(root, "quarantine")}
}

func (d dirs) zipPath(mod, ver string) string {
	return filepath.Join(d.gomod, "cache", "download", filepath.FromSlash(escapeModule(mod)), "@v", escapeModule(ver)+".zip")
}
func (d dirs) modPath(mod, ver string) string {
	return filepath.Join(d.gomod, "cache", "download", filepath.FromSlash(escapeModule(mod)), "@v", escapeModule(ver)+".mod")
}

type invOpts struct {
	Repo     string
	LockPath string
	ExcPath  string
	Sections map[string]bool
	Now      time.Time
	Logf     func(string, ...any)
	SkipList bool     // reuse .cache/supplychain/out from a previous container run
	Profiles []string // only refresh these profiles (default all); a partial run never prunes shared records
}

func (o invOpts) wants(profile string) bool {
	return len(o.Profiles) == 0 || contains(o.Profiles, profile)
}

type claim struct {
	Artifact Artifact
	Profile  string
}

func runCmd(ctx context.Context, dir string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args[:min(len(args), 2)], " "), err, strings.TrimSpace(tail(errb.String(), 600)))
	}
	return out.Bytes(), nil
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// dockerGo runs script in the pinned Go image with network (metadata and
// module download only; nothing is executed from downloaded modules).
func dockerGo(ctx context.Context, d dirs, image, scriptName, script string, logf func(string, ...any)) error {
	sdir := filepath.Join(d.root, "scripts")
	if err := os.MkdirAll(sdir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(d.out, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(sdir, scriptName), []byte(script), 0o644); err != nil {
		return err
	}
	args := []string{"run", "--rm", "--network=bridge", "-w", "/src"}
	// go list needs the repository module and embedded assets, not Git metadata,
	// local state, release keys, other caches or the rest of the checkout.
	for _, name := range []string{"go.mod", "go.sum", "client", "cmd", "internal", "tools", "web", "engine-patches"} {
		args = append(args, "--mount", "type=bind,source="+filepath.Join(d.repo, name)+",target=/src/"+name+",readonly")
	}
	for _, name := range []string{"engine-src", "supplychain/gomod", "supplychain/gocache", "supplychain/out", "supplychain/work"} {
		path := filepath.Join(d.repo, ".cache", filepath.FromSlash(name))
		if err := os.MkdirAll(path, 0o755); err != nil {
			return err
		}
		args = append(args, "--mount", "type=bind,source="+path+",target=/src/.cache/"+name)
	}
	args = append(args, "--mount", "type=bind,source="+filepath.Join(sdir, scriptName)+",target=/inventory.sh,readonly",
		"-e", "GOTOOLCHAIN=local", "-e", "GOFLAGS=-mod=readonly", "-e", "GOPROXY=https://proxy.golang.org", "-e", "GOSUMDB=sum.golang.org",
		"-e", "GOMODCACHE=/src/.cache/supplychain/gomod", "-e", "GOCACHE=/src/.cache/supplychain/gocache", "-e", "CGO_ENABLED=0",
		"-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*",
		image, "sh", "/inventory.sh")
	logf("container: %s", scriptName)
	out, err := runCmd(ctx, d.repo, "docker", args...)
	if err != nil {
		return fmt.Errorf("%v\n%s", err, tail(string(out), 800))
	}
	return nil
}

func readModuleList(path string) ([][2]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out [][2]string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 {
			out = append(out, [2]string{f[0], f[1]})
		}
	}
	return out, nil
}

// today returns the UTC date of now.
func today(now time.Time) string { return now.UTC().Format("2006-01-02") }

// collectModules turns a profile's module list into go-module claims after
// verifying every zip against the profile's go.sum.
func collectModules(ctx context.Context, d dirs, p profileDef, o invOpts, lock *Lock) ([]claim, ProfileLock, error) {
	mods, err := readModuleList(filepath.Join(d.out, p.Name+".modules"))
	if err != nil {
		return nil, ProfileLock{}, err
	}
	gs, err := parseGoSum(filepath.Join(d.out, p.Name+".go.sum"))
	if err != nil {
		return nil, ProfileLock{}, err
	}
	pl := ProfileLock{}
	var claims []claim
	var mu sync.Mutex
	var firstErr error
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for _, m := range mods {
		m := m
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			a, err := moduleArtifact(ctx, d, lock, gs, m[0], m[1], o.Now)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("%s@%s: %w", m[0], m[1], err)
				}
				return
			}
			claims = append(claims, claim{Artifact: a, Profile: p.Name})
			pl.Modules = append(pl.Modules, a.ID)
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, pl, firstErr
	}
	// go.mod files the module graph needs (every /go.mod line of go.sum).
	if err := collectModFiles(ctx, d, lock, gs); err != nil {
		return nil, pl, err
	}
	return claims, pl, nil
}

func moduleArtifact(ctx context.Context, d dirs, lock *Lock, gs *GoSum, mod, ver string, now time.Time) (Artifact, error) {
	want, ok := gs.Zip[mod+"@"+ver]
	if !ok {
		return Artifact{}, fmt.Errorf("no zip h1 in go.sum")
	}
	zp := d.zipPath(mod, ver)
	sha, size, err := sha256File(zp)
	if err != nil {
		return Artifact{}, fmt.Errorf("module zip not in the scan cache: %w", err)
	}
	h1, err := zipH1(zp)
	if err != nil {
		return Artifact{}, err
	}
	if h1 != want {
		return Artifact{}, fmt.Errorf("zip h1 %s differs from go.sum %s", h1, want)
	}
	a := Artifact{
		ID: artifactID(KindGoModule, mod, ver), Kind: KindGoModule, Name: mod, Version: ver,
		Scope: ScopeRelease, Submit: SubmitPublic, Source: proxyFile(mod, ver, "zip"),
		SHA256: sha, H1: h1, Size: size, FirstSeen: today(now), Family: moduleFamily(mod, ver),
		VT: VT{Status: VTUnscanned},
	}
	if old := lock.find(a.ID); old != nil && old.Published != "" {
		a.Published = old.Published
	}
	return a, nil
}

func collectModFiles(ctx context.Context, d dirs, lock *Lock, gs *GoSum) error {
	var keys []string
	for k := range gs.Mod {
		if _, ok := lock.GoModFile[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var mu sync.Mutex
	var firstErr error
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, k := range keys {
		k := k
		mod, ver, _ := strings.Cut(k, "@")
		want := gs.Mod[k]
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			b, err := os.ReadFile(d.modPath(mod, ver))
			if err != nil {
				var code int
				b, code, err = httpGetBytes(ctx, proxyFile(mod, ver, "mod"), nil, 4<<20)
				if err == nil && code != http.StatusOK {
					err = fmt.Errorf("HTTP %d", code)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if err == nil && modH1(b) != want {
				err = fmt.Errorf("go.mod h1 differs from go.sum")
			}
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("go.mod %s: %w", k, err)
				}
				return
			}
			lock.GoModFile[k] = ModFile{SHA256: sha256Bytes(b), H1: want}
		}()
	}
	wg.Wait()
	return firstErr
}

// fillPublished fetches missing publish times of go modules from the proxy.
func fillPublished(ctx context.Context, arts []*Artifact, logf func(string, ...any)) error {
	var todo []*Artifact
	for _, a := range arts {
		if a.Kind == KindGoModule && a.Published == "" {
			todo = append(todo, a)
		}
	}
	if len(todo) == 0 {
		return nil
	}
	logf("fetching publish times for %d modules", len(todo))
	var mu sync.Mutex
	var firstErr error
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, a := range todo {
		a := a
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			t, err := proxyInfoTime(ctx, a.Name, a.Version)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			a.Published = t
		}()
	}
	wg.Wait()
	return firstErr
}

func fileSHA(path string) (string, error) {
	s, _, err := sha256File(path)
	return s, err
}

// gitArchiveSHA returns the sha256 of `git archive --format=tar <commit>`
// without writing the archive.
func gitArchiveSHA(ctx context.Context, clone, commit string) (string, int64, error) {
	cmd := exec.CommandContext(ctx, "git", "-c", "core.autocrlf=false", "-C", clone, "archive", "--format=tar", commit)
	pr, err := cmd.StdoutPipe()
	if err != nil {
		return "", 0, err
	}
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Start(); err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, cerr := io.Copy(h, pr)
	if werr := cmd.Wait(); werr != nil || cerr != nil {
		return "", 0, fmt.Errorf("git archive: %v %v %s", werr, cerr, strings.TrimSpace(errb.String()))
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func gitOutput(ctx context.Context, clone string, args ...string) (string, error) {
	b, err := runCmd(ctx, clone, "git", append([]string{"-c", "core.autocrlf=false", "-c", "core.fileMode=false"}, args...)...)
	return strings.TrimSpace(string(b)), err
}

func sourceArtifact(ctx context.Context, d dirs, p profileDef, lock *Lock, now time.Time) (Artifact, ProfileLock, error) {
	clone := filepath.Join(d.repo, filepath.FromSlash(p.CloneDir))
	head, err := gitOutput(ctx, clone, "rev-parse", "HEAD")
	if err != nil || head != p.Commit {
		return Artifact{}, ProfileLock{}, fmt.Errorf("%s clone is not at the pinned commit (run the container step first): %v", p.Name, err)
	}
	if tagc, err := gitOutput(ctx, clone, "rev-parse", p.Tag+"^{commit}"); err != nil || tagc != p.Commit {
		return Artifact{}, ProfileLock{}, fmt.Errorf("%s tag %s does not resolve to the pinned commit", p.Name, p.Tag)
	}
	sha, size, err := gitArchiveSHA(ctx, clone, p.Commit)
	if err != nil {
		return Artifact{}, ProfileLock{}, err
	}
	name := p.Repo
	a := Artifact{
		ID: artifactID(KindSource, name, p.Tag), Kind: KindSource, Name: name, Version: p.Tag, Commit: p.Commit,
		Scope: ScopeRelease, Submit: SubmitPublic, Source: "https://github.com/" + p.Repo + "/archive/" + p.Commit + ".tar.gz (git archive --format=tar of the pinned commit)",
		SHA256: sha, Size: size, FirstSeen: today(now), Family: moduleFamily(p.Repo, p.Tag), VT: VT{Status: VTUnscanned},
		Notes: "deterministic `git archive --format=tar` of the pinned commit from the verified upstream clone; the gate recomputes it",
	}
	if old := lock.find(a.ID); old != nil {
		a.Published = old.Published
	}
	if a.Published == "" {
		a.Published = githubReleasePublished(ctx, p.Repo, p.Tag)
	}
	if a.Published == "" {
		if c, err := gitOutput(ctx, clone, "log", "-1", "--format=%cI", p.Commit); err == nil {
			if t, err := time.Parse(time.RFC3339, c); err == nil {
				a.Published = t.UTC().Format(time.RFC3339)
				a.Notes += "; publish time is the commit time (release API unavailable)"
			}
		}
	}
	pl := ProfileLock{Source: p.Upstream, Commit: p.Commit, Patches: map[string]string{}, Modules: []string{a.ID}}
	for _, patch := range p.Patches {
		s, err := fileSHA(filepath.Join(d.repo, "engine-patches", patch))
		if err != nil {
			return Artifact{}, ProfileLock{}, err
		}
		pl.Patches[patch] = s
	}
	return a, pl, nil
}

// goDevRelease verifies the pinned toolchain tarball against go.dev.
func goDevRelease(ctx context.Context, version, wantSHA string) (size int64, err error) {
	b, code, err := httpGetBytes(ctx, "https://go.dev/dl/?mode=json&include=all", nil, 64<<20)
	if err != nil || code != http.StatusOK {
		return 0, fmt.Errorf("go.dev release list: %v HTTP %d", err, code)
	}
	var rel []struct {
		Version string `json:"version"`
		Files   []struct {
			Filename string `json:"filename"`
			OS       string `json:"os"`
			Arch     string `json:"arch"`
			SHA256   string `json:"sha256"`
			Size     int64  `json:"size"`
			Kind     string `json:"kind"`
		} `json:"files"`
	}
	if err := json.Unmarshal(b, &rel); err != nil {
		return 0, err
	}
	for _, r := range rel {
		if r.Version != version {
			continue
		}
		for _, f := range r.Files {
			if f.OS == "linux" && f.Arch == "amd64" && f.Kind == "archive" {
				if f.SHA256 != wantSHA {
					return 0, fmt.Errorf("go.dev publishes %s for %s, toolchain.env pins %s", f.SHA256, f.Filename, wantSHA)
				}
				return f.Size, nil
			}
		}
	}
	return 0, fmt.Errorf("%s linux-amd64 archive not found on go.dev", version)
}
