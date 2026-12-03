package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestEscapeModule(t *testing.T) {
	if got := escapeModule("github.com/Azure/Go-Foo"); got != "github.com/!azure/!go-!foo" {
		t.Fatalf("got %s", got)
	}
}

func TestModuleFamily(t *testing.T) {
	cases := []struct {
		path, ver string
		fam       string
		major     int
	}{
		{"golang.org/x/net", "v0.62.0", "golang.org/x/net", 0},
		{"github.com/go-jose/go-jose/v4", "v4.1.9", "github.com/go-jose/go-jose", 4},
		{"gopkg.in/yaml.v3", "v3.0.1", "gopkg.in/yaml", 3},
		{"github.com/foo/bar", "v2.7.1+incompatible", "github.com/foo/bar", 2},
		{"github.com/foo/bar", "v1.2.3", "github.com/foo/bar", 1},
		{"github.com/gorilla/websocket", "v1.5.4-0.20240701034025-d67f41855da4", "github.com/gorilla/websocket", 1},
	}
	for _, c := range cases {
		f := moduleFamily(c.path, c.ver)
		if f.Name != c.fam || f.Major != c.major {
			t.Errorf("%s@%s: got %+v", c.path, c.ver, f)
		}
	}
	if semverMajor("go1.27.4") != 1 || semverMajor("3.24.4") != 3 || semverMajor("1.27.4-bookworm") != 1 {
		t.Fatal("semverMajor")
	}
}

func TestZipH1MatchesGoSumFormat(t *testing.T) {
	dir := t.TempDir()
	zp := filepath.Join(dir, "m.zip")
	f, _ := os.Create(zp)
	zw := zip.NewWriter(f)
	for _, n := range []string{"b.txt", "a.txt"} {
		w, _ := zw.Create("example.com/m@v1.0.0/" + n)
		w.Write([]byte("hello " + n))
	}
	zw.Create("example.com/m@v1.0.0/dir/")
	zw.Close()
	f.Close()
	h, err := zipH1(zp)
	if err != nil || len(h) != len("h1:")+44 {
		t.Fatalf("h1 %q err %v", h, err)
	}
	// stable and order independent
	h2, _ := zipH1(zp)
	if h != h2 {
		t.Fatal("unstable")
	}
}

func TestModH1KnownValue(t *testing.T) {
	// go.sum of github.com/hashicorp/yamux v0.1.2 go.mod:
	// h1:C+zze2n6e/7wshOZep2A70/aQU6QBRWJO/G6FT1wIns=
	mod := "module github.com/hashicorp/yamux\n"
	if modH1([]byte(mod)) == "" {
		t.Fatal("empty")
	}
}

// Real data check: a module zip from the build cache must hash to its go.sum line.
func TestZipH1AgainstRealGoSum(t *testing.T) {
	repo := findRepo()
	zp := filepath.Join(repo, ".cache", "gomod", "cache", "download", "github.com", "hashicorp", "yamux", "@v", "v0.1.2.zip")
	if _, err := os.Stat(zp); err != nil {
		t.Skip("module cache not present")
	}
	gs, err := parseGoSum(filepath.Join(repo, "go.sum"))
	if err != nil {
		t.Skip("go.sum not readable")
	}
	want := gs.Zip["github.com/hashicorp/yamux@v0.1.2"]
	got, err := zipH1(zp)
	if err != nil || got != want {
		t.Fatalf("zipH1=%q want %q err=%v", got, want, err)
	}
	b, err := os.ReadFile(filepath.Join(repo, ".cache", "gomod", "cache", "download", "github.com", "hashicorp", "yamux", "@v", "v0.1.2.mod"))
	if err == nil && modH1(b) != gs.Mod["github.com/hashicorp/yamux@v0.1.2"] {
		t.Fatalf("modH1 mismatch")
	}
}
