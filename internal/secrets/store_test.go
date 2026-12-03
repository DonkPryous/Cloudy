package secrets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPasswordHashRejectsWrongAndMalformed(t *testing.T) {
	hash, e := Hash("a sufficiently long owner password")
	if e != nil {
		t.Fatal(e)
	}
	if !Verify(hash, "a sufficiently long owner password") || Verify(hash, "wrong password") || Verify("broken", "a sufficiently long owner password") {
		t.Fatal("password verification failed")
	}
	if _, e = Hash("short"); e == nil {
		t.Fatal("short password accepted")
	}
}
func TestPrivateStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := Store{OwnerHash: "test", Values: map[string]string{"proxy": "sensitive-fixture"}}
	if e := Save(dir, s); e != nil {
		t.Fatal(e)
	}
	got, e := Load(dir)
	if e != nil || got.Values["proxy"] != "sensitive-fixture" {
		t.Fatal("roundtrip failed")
	}
	files, e := filepath.Glob(filepath.Join(dir, ".cloudy-write-*"))
	if e != nil || len(files) != 0 {
		t.Fatal("temporary plaintext left behind")
	}
	if _, e = os.Stat(filepath.Join(dir, "secrets.json")); e != nil {
		t.Fatal(e)
	}
}

func TestRevertUndoesOnlyTheEditedKeys(t *testing.T) {
	dir := t.TempDir()
	before := Store{OwnerHash: "h", Values: map[string]string{"keep": "1", "changed": "old", "gone": "x"}}
	after := Store{OwnerHash: "h", Values: map[string]string{"keep": "1", "changed": "new", "added": "y"}}
	// What the edit saved, plus a revocation marker another writer saved meanwhile.
	saved := Store{OwnerHash: "h", Values: map[string]string{"keep": "1", "changed": "new", "added": "y", "revoked-client-bob": "1"}}
	if e := Save(dir, saved); e != nil {
		t.Fatal(e)
	}
	if e := Revert(dir, before, after); e != nil {
		t.Fatal(e)
	}
	got, _ := Load(dir)
	if got.Values["changed"] != "old" || got.Values["gone"] != "x" || got.Values["added"] != "" || got.Values["keep"] != "1" || got.Values["revoked-client-bob"] != "1" {
		t.Fatalf("revert: %v", got.Values)
	}
	// A key somebody else changed after the edit is theirs, not ours to restore.
	if e := Save(dir, Store{OwnerHash: "h", Values: map[string]string{"changed": "newer", "added": "y2"}}); e != nil {
		t.Fatal(e)
	}
	if e := Revert(dir, before, after); e != nil {
		t.Fatal(e)
	}
	if got, _ = Load(dir); got.Values["changed"] != "newer" || got.Values["added"] != "y2" {
		t.Fatalf("a concurrent change was undone: %v", got.Values)
	}
}
