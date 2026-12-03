package main

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The web build tools (tools/web/build.py) that are not Go modules or images: the
// dependency-free typescript npm package and the Tailwind CSS standalone binary. Each
// is pinned by sha256 in toolchain.env; the claim only records it once the bytes
// downloaded from the public source equal that pin and the publisher's own checksum.

const (
	webToolsProfile = "web-tools"
	tailwindRepo    = "tailwindlabs/tailwindcss"
	tailwindAsset   = "tailwindcss-linux-x64-musl"
)

// npmRegistry is overridden in tests.
var npmRegistry = "https://registry.npmjs.org/"

func webCache(d dirs) string { return filepath.Join(d.root, "web") }

// downloadPinned stores url under the cache (reusing an earlier download whose hash matches).
func downloadPinned(ctx context.Context, d dirs, url, sha string) (string, error) {
	dest := filepath.Join(webCache(d), sha)
	if got, _, err := sha256File(dest); err == nil && got == sha {
		return dest, nil
	}
	return dest, downloadVerified(ctx, url, sha, dest, nil)
}

// npmTarballClaim records npm package name@version after checking the downloaded tarball against
// the pinned sha256 and the registry's own sha512 integrity value. A package with runtime
// dependencies is refused: those would need their own entries.
func npmTarballClaim(ctx context.Context, d dirs, name, version, wantSHA string, now time.Time) (Artifact, error) {
	b, code, err := httpGetBytes(ctx, npmRegistry+name, nil, 64<<20)
	if err != nil || code != http.StatusOK {
		return Artifact{}, fmt.Errorf("npm registry %s: %v HTTP %d", name, err, code)
	}
	var doc struct {
		Time     map[string]time.Time `json:"time"`
		Versions map[string]struct {
			Dependencies map[string]string `json:"dependencies"`
			Dist         struct {
				Tarball   string `json:"tarball"`
				Integrity string `json:"integrity"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return Artifact{}, err
	}
	v, ok := doc.Versions[version]
	if !ok || doc.Time[version].IsZero() {
		return Artifact{}, fmt.Errorf("npm %s@%s not found", name, version)
	}
	if len(v.Dependencies) > 0 {
		return Artifact{}, fmt.Errorf("npm %s@%s has dependencies; each would need its own scanned entry", name, version)
	}
	file, err := downloadPinned(ctx, d, v.Dist.Tarball, wantSHA)
	if err != nil {
		return Artifact{}, err
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return Artifact{}, err
	}
	sum := sha512.Sum512(raw)
	if "sha512-"+base64.StdEncoding.EncodeToString(sum[:]) != v.Dist.Integrity {
		return Artifact{}, fmt.Errorf("npm %s@%s: tarball does not match the registry integrity value", name, version)
	}
	return Artifact{
		ID: artifactID(KindNPMTarball, name, version), Kind: KindNPMTarball, Name: name, Version: version, Scope: ScopeRelease, Submit: SubmitPublic,
		Source: v.Dist.Tarball, SHA256: wantSHA, Size: int64(len(raw)), Published: doc.Time[version].UTC().Format(time.RFC3339), FirstSeen: today(now),
		Family: Family{Name: "npm:" + name, Major: semverMajor(version)}, VT: VT{Status: VTUnscanned},
		Notes: "type checking only (tsc --noEmit); sha512 integrity of the registry verified, package has no dependencies",
	}, nil
}

// releaseAssetClaim records one GitHub release asset after checking the downloaded bytes against the
// pinned sha256 and the digest GitHub reports for the asset.
func releaseAssetClaim(ctx context.Context, d dirs, repo, tag, asset, wantSHA string, now time.Time) (Artifact, error) {
	b, code, err := httpGetBytes(ctx, "https://api.github.com/repos/"+repo+"/releases/tags/"+tag, map[string]string{"Accept": "application/vnd.github+json"}, 8<<20)
	if err != nil || code != http.StatusOK {
		return Artifact{}, fmt.Errorf("github release %s %s: %v HTTP %d", repo, tag, err, code)
	}
	var rel struct {
		PublishedAt time.Time `json:"published_at"`
		Prerelease  bool      `json:"prerelease"`
		Draft       bool      `json:"draft"`
		Assets      []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
			URL    string `json:"browser_download_url"`
			Size   int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(b, &rel); err != nil {
		return Artifact{}, err
	}
	if rel.Prerelease || rel.Draft || rel.PublishedAt.IsZero() {
		return Artifact{}, fmt.Errorf("%s %s is not a published release", repo, tag)
	}
	for _, a := range rel.Assets {
		if a.Name != asset {
			continue
		}
		if a.Digest != "sha256:"+wantSHA {
			return Artifact{}, fmt.Errorf("github reports %s for %s, toolchain.env pins sha256:%s", a.Digest, asset, wantSHA)
		}
		if _, err := downloadPinned(ctx, d, a.URL, wantSHA); err != nil {
			return Artifact{}, err
		}
		return Artifact{
			ID: artifactID(KindReleaseBinary, repo+"/"+asset, tag), Kind: KindReleaseBinary, Name: repo + "/" + asset, Version: tag, Scope: ScopeRelease, Submit: SubmitPublic,
			Source: a.URL, SHA256: wantSHA, Size: a.Size, Published: rel.PublishedAt.UTC().Format(time.RFC3339), FirstSeen: today(now),
			Family: Family{Name: "release:" + repo, Major: semverMajor(tag)}, VT: VT{Status: VTUnscanned},
			Notes: "standalone CSS compiler, run only in the node container with --network=none; sha256 equals the digest GitHub reports",
		}, nil
	}
	return Artifact{}, fmt.Errorf("%s %s has no asset %s", repo, tag, asset)
}

// webToolClaims is the "web-tools" profile: the typescript tarball and the Tailwind binary.
func webToolClaims(ctx context.Context, d dirs, tc Toolchain, now time.Time) ([]claim, ProfileLock, error) {
	ts, err := npmTarballClaim(ctx, d, "typescript", tc["TYPESCRIPT_VERSION"], tc["TYPESCRIPT_TGZ_SHA256"], now)
	if err != nil {
		return nil, ProfileLock{}, err
	}
	tw, err := releaseAssetClaim(ctx, d, tailwindRepo, tc["TAILWIND_VERSION"], tailwindAsset, tc["TAILWIND_LINUX_X64_MUSL_SHA256"], now)
	if err != nil {
		return nil, ProfileLock{}, err
	}
	pl := ProfileLock{Source: "typescript@" + ts.Version + " tailwindcss@" + tw.Version, Modules: []string{ts.ID, tw.ID}}
	return []claim{{ts, webToolsProfile}, {tw, webToolsProfile}}, pl, nil
}

// fetchWebTools materializes the locked tool files in dir and writes SHA256SUMS beside them, which
// the build container checks again before anything runs. Every file is verified against the lock
// before it is written (downloadVerified); nothing is unpacked or executed here.
func fetchWebTools(ctx context.Context, lock *Lock, profiles []string, dir string, logf func(string, ...any)) error {
	var sums []string
	for _, pn := range profiles {
		pl, ok := lock.Profiles[pn]
		if !ok {
			return fmt.Errorf("profile %s is not in the lock", pn)
		}
		for _, id := range pl.Modules {
			a := lock.find(id)
			if a == nil || (a.Kind != KindNPMTarball && a.Kind != KindReleaseBinary) {
				continue
			}
			name := path.Base(a.Source)
			dest := filepath.Join(dir, name)
			if got, _, err := sha256File(dest); err != nil || got != a.SHA256 {
				if err := downloadVerified(ctx, a.Source, a.SHA256, dest, nil); err != nil {
					return fmt.Errorf("%s: %w", a.ID, err)
				}
				logf("fetched %s", name)
			}
			sums = append(sums, a.SHA256+"  "+name)
		}
	}
	sort.Strings(sums)
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"), 0o644)
}
