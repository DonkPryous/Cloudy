package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Artifact kinds.
const (
	KindGoModule   = "go-module"
	KindSource     = "source-archive"
	KindOCIBlob    = "oci-blob"
	KindToolchain  = "toolchain-archive"
	KindInstalled  = "installed-binary"
	KindPrivate    = "private-build"
	KindAptPackage = "apt-package"
	// KindNPMTarball and KindReleaseBinary are the web build tools: the dependency-free typescript
	// package and the Tailwind CSS standalone binary.
	KindNPMTarball    = "npm-tarball"
	KindReleaseBinary = "release-binary"
)

// Scopes. Only "release" artifacts gate a release build.
const (
	ScopeRelease = "release"
	ScopeTest    = "test"
)

// Submit policies. "public" artifacts may be uploaded to VirusTotal after the
// network-less sandbox check; "lookup-only" artifacts are never uploaded.
const (
	SubmitPublic     = "public"
	SubmitLookupOnly = "lookup-only"
)

// VirusTotal verdict statuses.
const (
	VTUnscanned            = "unscanned"
	VTClean                = "clean"
	VTMalicious            = "malicious"
	VTSuspicious           = "suspicious"
	VTPending              = "pending"
	VTNotSubmittedPrivate  = "not-submitted-private"
	VTNotSubmittedInstall  = "not-submitted-installed"
	VTNotSubmittedMetadata = "not-submitted-metadata"
)

type VTStats struct {
	Malicious  int `json:"malicious"`
	Suspicious int `json:"suspicious"`
	Undetected int `json:"undetected"`
	Harmless   int `json:"harmless"`
}

type VTFlag struct {
	Engine   string `json:"engine"`
	Category string `json:"category"`
	Result   string `json:"result,omitempty"`
}

// VT is the recorded VirusTotal verdict. It never contains credentials.
type VT struct {
	Status           string   `json:"status"`
	LastAnalysisDate string   `json:"last_analysis_date,omitempty"`
	Stats            *VTStats `json:"stats,omitempty"`
	Permalink        string   `json:"permalink,omitempty"`
	Via              string   `json:"via,omitempty"`
	Checked          string   `json:"checked,omitempty"`
	Flagged          []VTFlag `json:"flagged,omitempty"`
}

type Family struct {
	Name  string `json:"name"`
	Major int    `json:"major"`
}

type Cooldown struct {
	Status    string  `json:"status"` // ok | exception | violation | not-applicable | unknown
	AgeDays   float64 `json:"age_days,omitempty"`
	Exception string  `json:"exception,omitempty"`
}

type Artifact struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Scope     string   `json:"scope"`
	Submit    string   `json:"submit"`
	Profiles  []string `json:"profiles,omitempty"`
	Source    string   `json:"source,omitempty"`
	SHA256    string   `json:"sha256"`
	H1        string   `json:"h1,omitempty"`
	Size      int64    `json:"size,omitempty"`
	Commit    string   `json:"commit,omitempty"`
	Published string   `json:"published,omitempty"`
	FirstSeen string   `json:"first_seen"`
	Family    Family   `json:"family"`
	Cooldown  Cooldown `json:"cooldown"`
	VT        VT       `json:"virustotal"`
	Notes     string   `json:"notes,omitempty"`
}

// ModFile records one go.mod file the module graph needs (text metadata, not
// code). The go.sum h1 is the integrity anchor; the sha256 pins the bytes.
type ModFile struct {
	SHA256 string `json:"sha256"`
	H1     string `json:"h1"`
}

// ProfileLock is the fingerprint of the inputs a build profile was
// inventoried from. The gate recomputes it before building.
type ProfileLock struct {
	Source  string            `json:"source,omitempty"`
	Commit  string            `json:"commit,omitempty"`
	Patches map[string]string `json:"patches,omitempty"` // patch file -> sha256
	GoMod   string            `json:"go_mod_sha256,omitempty"`
	GoSum   string            `json:"go_sum_sha256,omitempty"`
	Modules []string          `json:"modules"` // artifact ids loaded by the profile's build/test/vet
}

type Lock struct {
	Schema    int                    `json:"schema"`
	Policy    map[string]any         `json:"policy"`
	Profiles  map[string]ProfileLock `json:"profiles"`
	GoModFile map[string]ModFile     `json:"go_mod_files"` // "path@version" -> hashes
	Artifacts []Artifact             `json:"artifacts"`
}

const lockSchema = 1

func defaultPolicy() map[string]any {
	return map[string]any{
		"cooldown_days":      7,
		"vt_block_on":        "malicious>0 or suspicious>0 or pending/unscanned",
		"upload_policy":      "public third-party artifacts only (Go module zips as served by proxy.golang.org, upstream source archives, pinned public image blobs, upstream release archives); never Cloudy-built binaries, OCI archive, bundles, configs, state or keys",
		"majors":             "stay on the locked major version unless supply-chain/exceptions.json says otherwise",
		"unknown_to_vt":      "stage in a --network none container, verify sha256, then upload from the host scanner process and wait for the analysis",
		"credential_custody": "VirusTotal API key is read in-process from Windows Credential Manager and sent only as the x-apikey header",
	}
}

func newLock() *Lock {
	return &Lock{Schema: lockSchema, Policy: defaultPolicy(), Profiles: map[string]ProfileLock{}, GoModFile: map[string]ModFile{}}
}

func loadLock(path string) (*Lock, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return newLock(), nil
	}
	if err != nil {
		return nil, err
	}
	var l Lock
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	if l.Schema != lockSchema {
		return nil, fmt.Errorf("lock %s has schema %d, want %d", path, l.Schema, lockSchema)
	}
	if l.Profiles == nil {
		l.Profiles = map[string]ProfileLock{}
	}
	if l.GoModFile == nil {
		l.GoModFile = map[string]ModFile{}
	}
	return &l, nil
}

func (l *Lock) sortArtifacts() {
	sort.SliceStable(l.Artifacts, func(i, j int) bool { return l.Artifacts[i].ID < l.Artifacts[j].ID })
	for i := range l.Artifacts {
		sort.Strings(l.Artifacts[i].Profiles)
	}
}

// save writes the lock atomically with deterministic key order (maps are
// sorted by encoding/json) and stable artifact order.
func (l *Lock) save(path string) error {
	l.sortArtifacts()
	for k, p := range l.Profiles {
		sort.Strings(p.Modules)
		l.Profiles[k] = p
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(l); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (l *Lock) find(id string) *Artifact {
	for i := range l.Artifacts {
		if l.Artifacts[i].ID == id {
			return &l.Artifacts[i]
		}
	}
	return nil
}

// artifactID returns the canonical identity of an artifact.
func artifactID(kind, name, version string) string {
	if version == "" {
		return kind + ":" + name
	}
	return kind + ":" + name + "@" + version
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func cleanStatus(s string) string { return strings.TrimSpace(strings.ToLower(s)) }
