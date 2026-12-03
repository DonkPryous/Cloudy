package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReleaseTraversalRejected(t *testing.T) {
	d := t.TempDir()
	for _, s := range []string{"../other", `..\other`, "C:other", ".", "..", ""} {
		if err := os.WriteFile(filepath.Join(d, "CURRENT"), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveRelease(d, "CURRENT"); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}
func TestResolveRelease(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "releases", "0.1.0")
	if err := os.MkdirAll(p, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "CURRENT"), []byte("0.1.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveRelease(d, "CURRENT")
	if err != nil || got != p {
		t.Fatalf("%q %v", got, err)
	}
}
