package engine

import (
	"github.com/DonkPryous/Cloudy/internal/config"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPinnedEngineCheck(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux engine validation")
	}
	binary, err := filepath.Abs(filepath.Join("..", "..", ".cache", "cloudy-net"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(binary); err != nil {
		t.Skip("pinned patched engine not built")
	}
	root := t.TempDir()
	os.Chmod(root, 0700)
	c := config.Defaults()
	raw, err := Render(c, nil, Options{StateDir: root, APISecret: strings.Repeat("A", 32)})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "engine.json")
	if err = os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(binary, "check", "-c", file).CombinedOutput(); err != nil {
		t.Fatalf("pinned check failed: %s", output)
	}
}
