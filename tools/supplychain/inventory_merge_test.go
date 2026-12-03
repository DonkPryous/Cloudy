package main

import (
	"strings"
	"testing"
)

func TestMergeClaimsKeepsVerdictsAndRejectsChangedBytes(t *testing.T) {
	lock := newLock()
	lock.Artifacts = []Artifact{
		{ID: "go-module:a@v1.0.0", SHA256: strings.Repeat("a", 64), FirstSeen: "2026-11-01", Profiles: []string{"controller", "engine"}, VT: VT{Status: VTClean}, Published: "2026-10-01T00:00:00Z"},
		{ID: "go-module:gone@v1.0.0", SHA256: strings.Repeat("b", 64), Profiles: []string{"controller"}, VT: VT{Status: VTClean}},
		{ID: "go-module:other@v1.0.0", SHA256: strings.Repeat("c", 64), Profiles: []string{"gost"}, VT: VT{Status: VTClean}},
	}
	claims := []claim{
		{Profile: "controller", Artifact: Artifact{ID: "go-module:a@v1.0.0", SHA256: strings.Repeat("a", 64), FirstSeen: "2026-12-01", VT: VT{Status: VTUnscanned}}},
		{Profile: "controller", Artifact: Artifact{ID: "go-module:new@v1.0.0", SHA256: strings.Repeat("d", 64), FirstSeen: "2026-12-01", VT: VT{Status: VTUnscanned}}},
	}
	if err := mergeClaims(lock, claims, map[string]bool{"controller": true}); err != nil {
		t.Fatal(err)
	}
	got := map[string]Artifact{}
	for _, a := range lock.Artifacts {
		got[a.ID] = a
	}
	if len(got) != 3 || got["go-module:gone@v1.0.0"].ID != "" {
		t.Fatalf("dropped module must disappear, others stay: %v", got)
	}
	if a := got["go-module:a@v1.0.0"]; a.VT.Status != VTClean || a.FirstSeen != "2026-11-01" || a.Published == "" || len(a.Profiles) != 2 {
		t.Fatalf("known bytes keep their verdict and dates and the other profile: %+v", a)
	}
	if got["go-module:new@v1.0.0"].VT.Status != VTUnscanned {
		t.Fatal("new artifact starts unscanned")
	}
	if got["go-module:other@v1.0.0"].VT.Status != VTClean {
		t.Fatal("untouched profile must not change")
	}

	// same identity, different bytes: refused
	bad := []claim{{Profile: "controller", Artifact: Artifact{ID: "go-module:a@v1.0.0", SHA256: strings.Repeat("e", 64)}}}
	if err := mergeClaims(lock, bad, map[string]bool{"controller": true}); err == nil || !strings.Contains(err.Error(), "content changed") {
		t.Fatalf("changed bytes under one id must fail: %v", err)
	}
}
