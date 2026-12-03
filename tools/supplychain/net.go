package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// pubHTTP is used for public, unauthenticated endpoints only (proxy.golang.org,
// registries, GitHub, go.dev). It never carries credentials.
var pubHTTP = &http.Client{Timeout: 30 * time.Minute}

func httpGetBytes(ctx context.Context, rawURL string, hdr map[string]string, max int64) ([]byte, int, error) {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("User-Agent", "supplychain-scan/1")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := pubHTTP.Do(req)
		if err != nil {
			lastErr = err
			if serr := sleepCtx(ctx, time.Duration(attempt+1)*3*time.Second); serr != nil {
				return nil, 0, serr
			}
			continue
		}
		b, rerr := io.ReadAll(io.LimitReader(resp.Body, max))
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode >= 500 || resp.StatusCode == 429 {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			if serr := sleepCtx(ctx, time.Duration(attempt+1)*5*time.Second); serr != nil {
				return nil, 0, serr
			}
			continue
		}
		return b, resp.StatusCode, nil
	}
	return nil, 0, fmt.Errorf("GET %s: %v", hostOf(rawURL), lastErr)
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "?"
	}
	return u.Host + u.Path
}

// downloadVerified streams url into dest (atomically) and requires its sha256
// to equal want. auth, if set, is sent only to the first host (the Go client
// drops it on cross-host redirects).
func downloadVerified(ctx context.Context, rawURL, want, dest string, hdr map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp := dest + ".part"
	for attempt := 0; attempt < 3; attempt++ {
		err := func() error {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
			if err != nil {
				return err
			}
			req.Header.Set("User-Agent", "supplychain-scan/1")
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			resp, err := pubHTTP.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("HTTP %d from %s", resp.StatusCode, hostOf(rawURL))
			}
			f, err := os.Create(tmp)
			if err != nil {
				return err
			}
			h := sha256.New()
			_, cerr := io.Copy(io.MultiWriter(f, h), resp.Body)
			if e := f.Close(); cerr == nil {
				cerr = e
			}
			if cerr != nil {
				return cerr
			}
			if got := hex.EncodeToString(h.Sum(nil)); got != want {
				os.Remove(tmp)
				return fmt.Errorf("sha256 mismatch for %s: got %s want %s", hostOf(rawURL), got, want)
			}
			return os.Rename(tmp, dest)
		}()
		if err == nil {
			return nil
		}
		if strings.Contains(err.Error(), "sha256 mismatch") || ctx.Err() != nil {
			return err
		}
		if attempt == 2 {
			return err
		}
		if serr := sleepCtx(ctx, time.Duration(attempt+1)*5*time.Second); serr != nil {
			return serr
		}
	}
	return nil
}

// proxyInfoTime returns the publish time recorded by proxy.golang.org.
func proxyInfoTime(ctx context.Context, module, version string) (string, error) {
	u := proxyBase + escapeModule(module) + "/@v/" + escapeModule(version) + ".info"
	b, code, err := httpGetBytes(ctx, u, nil, 1<<20)
	if err != nil {
		return "", err
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("proxy info %s@%s: HTTP %d", module, version, code)
	}
	var i struct {
		Version string
		Time    time.Time
	}
	if err := json.Unmarshal(b, &i); err != nil {
		return "", err
	}
	if i.Time.IsZero() {
		return "", fmt.Errorf("proxy info %s@%s has no time", module, version)
	}
	return i.Time.UTC().Format(time.RFC3339), nil
}

// proxyBase is overridden in tests.
var proxyBase = "https://proxy.golang.org/"

func proxyFile(module, version, ext string) string {
	return proxyBase + escapeModule(module) + "/@v/" + escapeModule(version) + "." + ext
}

// githubReleasePublished returns published_at of a release tag, or "".
func githubReleasePublished(ctx context.Context, repo, tag string) string {
	b, code, err := httpGetBytes(ctx, "https://api.github.com/repos/"+repo+"/releases/tags/"+tag, map[string]string{"Accept": "application/vnd.github+json"}, 4<<20)
	if err != nil || code != http.StatusOK {
		return ""
	}
	var r struct {
		PublishedAt time.Time `json:"published_at"`
	}
	if json.Unmarshal(b, &r) != nil || r.PublishedAt.IsZero() {
		return ""
	}
	return r.PublishedAt.UTC().Format(time.RFC3339)
}

// ---- Docker registry (public library images)

type ociDesc struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
	} `json:"platform"`
}

type ociManifest struct {
	MediaType string    `json:"mediaType"`
	Manifests []ociDesc `json:"manifests"`
	Config    ociDesc   `json:"config"`
	Layers    []ociDesc `json:"layers"`
}

type registry struct {
	repo  string // e.g. library/golang
	token string
	exp   time.Time
}

func (r *registry) auth(ctx context.Context) error {
	if r.token != "" && time.Now().Before(r.exp) {
		return nil
	}
	u := "https://auth.docker.io/token?service=registry.docker.io&scope=" + url.QueryEscape("repository:"+r.repo+":pull")
	b, code, err := httpGetBytes(ctx, u, nil, 1<<20)
	if err != nil || code != http.StatusOK {
		return fmt.Errorf("registry token for %s: %v HTTP %d", r.repo, err, code)
	}
	var t struct {
		Token     string `json:"token"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.Unmarshal(b, &t); err != nil || t.Token == "" {
		return fmt.Errorf("registry token for %s unreadable", r.repo)
	}
	r.token = t.Token
	if t.ExpiresIn <= 0 {
		t.ExpiresIn = 60
	}
	r.exp = time.Now().Add(time.Duration(t.ExpiresIn-10) * time.Second)
	return nil
}

func (r *registry) hdr() map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + r.token,
		"Accept":        "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json",
	}
}

// manifest fetches a manifest by digest and verifies the bytes match it.
func (r *registry) manifest(ctx context.Context, digest string) (*ociManifest, error) {
	if err := r.auth(ctx); err != nil {
		return nil, err
	}
	b, code, err := httpGetBytes(ctx, "https://registry-1.docker.io/v2/"+r.repo+"/manifests/"+digest, r.hdr(), 8<<20)
	if err != nil || code != http.StatusOK {
		return nil, fmt.Errorf("manifest %s@%s: %v HTTP %d", r.repo, digest, err, code)
	}
	sum := sha256.Sum256(b)
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return nil, fmt.Errorf("manifest %s@%s content does not match its digest", r.repo, digest)
	}
	var m ociManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (r *registry) blobURL(digest string) string {
	return "https://registry-1.docker.io/v2/" + r.repo + "/blobs/" + digest
}

// downloadBlob fetches a blob (content addressed) into dest.
func (r *registry) downloadBlob(ctx context.Context, digest, dest string) error {
	if err := r.auth(ctx); err != nil {
		return err
	}
	return downloadVerified(ctx, r.blobURL(digest), strings.TrimPrefix(digest, "sha256:"), dest, map[string]string{"Authorization": "Bearer " + r.token})
}

// hubTagInfo returns the Docker Hub record of a library tag.
func hubTagInfo(ctx context.Context, repo, tag string) (digest, pushed string) {
	b, code, err := httpGetBytes(ctx, "https://hub.docker.com/v2/repositories/"+repo+"/tags/"+tag, nil, 4<<20)
	if err != nil || code != http.StatusOK {
		return "", ""
	}
	var t struct {
		Digest        string    `json:"digest"`
		TagLastPushed time.Time `json:"tag_last_pushed"`
		LastUpdated   time.Time `json:"last_updated"`
	}
	if json.Unmarshal(b, &t) != nil {
		return "", ""
	}
	ts := t.TagLastPushed
	if ts.IsZero() {
		ts = t.LastUpdated
	}
	if ts.IsZero() {
		return t.Digest, ""
	}
	return t.Digest, ts.UTC().Format(time.RFC3339)
}
