package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// fetchModules materializes a module cache that contains exactly the locked
// module zips (plus the go.mod files of the module graph). Every byte is
// checked against the sha256 and go h1 in the lock before it is written, so
// the build can run with GOPROXY=off from this cache and cannot load anything
// that was not scanned.
func fetchModules(ctx context.Context, lock *Lock, profiles []string, cache string, logf func(string, ...any)) error {
	seen := map[string]bool{}
	var todo []*Artifact
	for _, pn := range profiles {
		pl, ok := lock.Profiles[pn]
		if !ok {
			return fmt.Errorf("profile %s is not in the lock", pn)
		}
		for _, id := range pl.Modules {
			a := lock.find(id)
			if a == nil || a.Kind != KindGoModule || seen[id] {
				continue
			}
			seen[id] = true
			todo = append(todo, a)
		}
	}
	sort.Slice(todo, func(i, j int) bool { return todo[i].ID < todo[j].ID })
	vdir := func(mod string) string {
		return filepath.Join(cache, "cache", "download", filepath.FromSlash(escapeModule(mod)), "@v")
	}
	var mu sync.Mutex
	var firstErr error
	setErr := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	fetched := 0
	for _, a := range todo {
		a := a
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			dir := vdir(a.Name)
			zp := filepath.Join(dir, escapeModule(a.Version)+".zip")
			if sha, _, err := sha256File(zp); err == nil && sha == a.SHA256 {
				writeInfo(dir, a)
				return
			}
			if err := downloadVerified(ctx, proxyFile(a.Name, a.Version, "zip"), a.SHA256, zp, nil); err != nil {
				setErr(fmt.Errorf("%s: %w", a.ID, err))
				return
			}
			if h1, err := zipH1(zp); err != nil || h1 != a.H1 {
				os.Remove(zp)
				setErr(fmt.Errorf("%s: zip h1 %s differs from the lock (%v)", a.ID, h1, err))
				return
			}
			writeInfo(dir, a)
			mu.Lock()
			fetched++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	writeVersionLists(todo, vdir)
	// go.mod files: from the lock, verified before they are written.
	var keys []string
	for k := range lock.GoModFile {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	modFetched := 0
	for _, k := range keys {
		k := k
		mod, ver, _ := strings.Cut(k, "@")
		rec := lock.GoModFile[k]
		dir := vdir(mod)
		mp := filepath.Join(dir, escapeModule(ver)+".mod")
		if b, err := os.ReadFile(mp); err == nil && sha256Bytes(b) == rec.SHA256 {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if err := downloadVerified(ctx, proxyFile(mod, ver, "mod"), rec.SHA256, mp, nil); err != nil {
				setErr(fmt.Errorf("go.mod %s: %w", k, err))
				return
			}
			mu.Lock()
			modFetched++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	logf("module cache %s: %d zips (%d fetched), %d go.mod files (%d fetched)", cache, len(todo), fetched, len(keys), modFetched)
	return nil
}

func writeInfo(dir string, a *Artifact) {
	// go mod verify needs the .ziphash beside each zip. Callers invoke this
	// only after the zip's sha256 (and, when fetched, its h1) matched the lock,
	// so the locked h1 is the zip's hash.
	if a.H1 != "" {
		_ = os.WriteFile(filepath.Join(dir, escapeModule(a.Version)+".ziphash"), []byte(a.H1), 0o644)
	}
	p := filepath.Join(dir, escapeModule(a.Version)+".info")
	if _, err := os.Stat(p); err == nil {
		return
	}
	b, _ := json.Marshal(map[string]string{"Version": a.Version, "Time": a.Published})
	_ = os.WriteFile(p, b, 0o644)
}

// fetchSources makes sure the pinned upstream clones exist and match the
// scanned source archive.
func fetchSources(ctx context.Context, repo string, lock *Lock, profiles []string, logf func(string, ...any)) error {
	profs, err := buildProfiles(repo, mustToolchain(repo))
	if err != nil {
		return err
	}
	for _, p := range profs {
		if p.Kind != "git" || !contains(profiles, p.Name) {
			continue
		}
		clone := filepath.Join(repo, filepath.FromSlash(p.CloneDir))
		if _, err := os.Stat(filepath.Join(clone, ".git")); err != nil {
			if err := os.MkdirAll(filepath.Dir(clone), 0o755); err != nil {
				return err
			}
			logf("cloning %s at %s", p.Upstream, p.Tag)
			if _, err := runCmd(ctx, "", "git", "clone", "--quiet", "--depth", "1", "--branch", p.Tag, p.Upstream, clone); err != nil {
				return err
			}
		}
		head, err := gitOutput(ctx, clone, "rev-parse", "HEAD")
		if err != nil || head != p.Commit {
			return fmt.Errorf("%s: clone is at %s, pinned %s", p.Name, head, p.Commit)
		}
		pl := lock.Profiles[p.Name]
		for _, id := range pl.Modules {
			if a := lock.find(id); a != nil && a.Kind == KindSource {
				sha, _, err := gitArchiveSHA(ctx, clone, p.Commit)
				if err != nil || sha != a.SHA256 {
					return fmt.Errorf("%s: clone archive %s differs from the scanned archive %s", p.Name, sha, a.SHA256)
				}
			}
		}
		logf("source %s verified at %s", p.Name, shortSHA(p.Commit))
	}
	return nil
}

func mustToolchain(repo string) Toolchain {
	tc, err := parseToolchain(repo)
	if err != nil {
		return Toolchain{}
	}
	return tc
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

var releaseVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

// writeVersionLists writes <module>/@v/list (release versions in the lock, one
// per line) so `go install pkg@version` can run against the cache through a
// file:// proxy without any network lookup.
func writeVersionLists(arts []*Artifact, vdir func(string) string) {
	byMod := map[string][]string{}
	for _, a := range arts {
		if _, ok := byMod[a.Name]; !ok {
			byMod[a.Name] = nil
		}
		if releaseVersion.MatchString(a.Version) {
			byMod[a.Name] = append(byMod[a.Name], a.Version)
		}
	}
	for mod, vs := range byMod {
		sort.Strings(vs)
		content := strings.Join(vs, "\n")
		if content != "" {
			content += "\n"
		}
		_ = os.WriteFile(filepath.Join(vdir(mod), "list"), []byte(content), 0o644)
	}
}
