//go:build linux || android

package supervisor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An engine stopped before its ownership journal was written can leave the
// counter socket behind (seen on Podroid UML when an owner request disconnected
// mid-start). A failed start must retire it, or every later start is refused.
func TestCancelledStartLeavesNoOrphanCounterSocket(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	engine := filepath.Join(t.TempDir(), "engine.sh")
	script := "#!/bin/sh\ntrap 'touch \"" + filepath.Join(dir, "stats.sock") + "\"; exit 0' TERM\nwhile :; do sleep 0.05; done\n"
	if e := os.WriteFile(engine, []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	p, e := ExecBackend{Executable: engine, Dir: dir, ReadyTimeout: MinReadyTimeout}.Start(ctx, filepath.Join(dir, "engine.json"))
	if e == nil {
		_ = p.Stop(context.Background())
		t.Fatal("start without a counter socket must fail")
	}
	if _, e = os.Lstat(filepath.Join(dir, "stats.sock")); !os.IsNotExist(e) {
		t.Fatalf("orphan counter socket left behind: %v", e)
	}
	if e = reconcileOwned(dir); e != nil {
		t.Fatalf("next start would be refused: %v", e)
	}
}
