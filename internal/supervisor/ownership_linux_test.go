//go:build linux || android

package supervisor

import (
	"context"
	"encoding/json"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// This fixture is an actual isolated process and Unix listener, not an engine
// integration claim. It exercises SIGKILL/Pdeathsig and filesystem ownership.
func TestOwnedSocketProcessFixture(t *testing.T) {
	if os.Getenv("CLOUDY_TEST_SOCKET_FIXTURE") != "1" {
		return
	}
	dir := os.Args[len(os.Args)-1]
	listener, e := net.Listen("unix", filepath.Join(dir, "stats.sock"))
	if e != nil {
		os.Exit(41)
	}
	defer listener.Close()
	if os.Chmod(filepath.Join(dir, "stats.sock"), 0600) != nil {
		os.Exit(42)
	}
	for {
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		_ = conn.Close()
	}
}

func realEngineConfiguration(dir string) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{"log": map[string]any{"disabled": true}, "outbounds": []any{map[string]any{"type": "direct", "tag": "egress-http"}}, "services": []any{map[string]any{"type": "api", "listen": "127.0.0.1", "listen_port": 18890, "secret": secrets.Random(), "dashboard": false}}, "experimental": map[string]any{"v2ray_api": map[string]any{"listen": "unix://" + filepath.Join(dir, "stats.sock"), "stats": map[string]any{"enabled": true, "outbounds": []string{"egress-http"}}}}})
	return raw
}

func TestRealEngineControllerFixture(t *testing.T) {
	if os.Getenv("CLOUDY_TEST_REAL_CONTROLLER_FIXTURE") != "1" {
		return
	}
	enginePath := os.Getenv("CLOUDY_TEST_REAL_ENGINE")
	if enginePath == "" {
		os.Exit(46)
	}
	dir := os.Args[len(os.Args)-1]
	controller, e := New(dir, realEngineConfiguration(dir), ExecBackend{Executable: enginePath, Dir: dir}, func(raw json.RawMessage) ([]byte, error) { return raw, nil })
	if e != nil {
		os.Exit(47)
	}
	if e = controller.Start(context.Background()); e != nil {
		os.Exit(48)
	}
	if os.WriteFile(filepath.Join(dir, "ready"), []byte("ready"), 0600) != nil {
		os.Exit(49)
	}
	select {}
}

// Optional real pinned-binary integration. Run in an isolated Linux container,
// never on the shared phone; no data listeners or provider enrollment are used.
func TestRealEngineControllerSIGKILLAndRestart(t *testing.T) {
	enginePath := os.Getenv("CLOUDY_TEST_REAL_ENGINE")
	if enginePath == "" {
		t.Skip("set CLOUDY_TEST_REAL_ENGINE to an actual patched Linux engine")
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	parent := exec.Command(os.Args[0], "-test.run=^TestRealEngineControllerFixture$", "--", dir)
	parent.Env = append(os.Environ(), "CLOUDY_TEST_REAL_CONTROLLER_FIXTURE=1")
	if e := parent.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = parent.Process.Kill(); _ = parent.Wait() }()
	waitFor(t, func() bool { _, e := os.Stat(filepath.Join(dir, "ready")); return e == nil })
	previous, e := journalRead(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = parent.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	_ = parent.Wait()
	waitFor(t, func() bool { return previousExited(previous) })
	restarted, e := New(dir, nil, ExecBackend{Executable: enginePath, Dir: dir}, func(raw json.RawMessage) ([]byte, error) { return raw, nil })
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.Shutdown(context.Background())
	if e = restarted.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	current, e := journalRead(dir)
	if e != nil {
		t.Fatal(e)
	}
	if current.RunID == previous.RunID || current.PID == previous.PID {
		t.Fatal("engine did not restart with a fresh owned identity")
	}
	conn, e := net.DialTimeout("unix", filepath.Join(dir, "stats.sock"), time.Second)
	if e != nil {
		t.Fatal("restarted engine statistics endpoint unavailable")
	}
	_ = conn.Close()
	if e = restarted.Stop(context.Background()); e != nil {
		t.Fatal(e)
	}
	if restarted.Snapshot().Desired || restarted.Snapshot().Observed != "stopped" {
		t.Fatal("recovered engine failed deliberate stop")
	}
}
func TestControllerCrashFixture(t *testing.T) {
	if os.Getenv("CLOUDY_TEST_CONTROLLER_FIXTURE") != "1" {
		return
	}
	dir := os.Args[len(os.Args)-1]
	_ = os.Setenv("CLOUDY_TEST_SOCKET_FIXTURE", "1")
	p, e := startCommand(context.Background(), os.Args[0], "-test.run=^TestOwnedSocketProcessFixture$", "--", dir)
	if e != nil {
		os.Exit(43)
	}
	if e = trackEngine(context.Background(), dir, p.(*execProcess), DefaultReadyTimeout); e != nil {
		os.Exit(44)
	}
	if os.WriteFile(filepath.Join(dir, "ready"), []byte("ready"), 0600) != nil {
		os.Exit(45)
	}
	select {}
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for time.Now().Before(until) {
		if condition() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("isolated process condition timed out")
}
func TestSIGKILLControllerReconcilesOnlyJournaledSocket(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	controller := exec.Command(os.Args[0], "-test.run=^TestControllerCrashFixture$", "--", dir)
	controller.Env = append(os.Environ(), "CLOUDY_TEST_CONTROLLER_FIXTURE=1")
	if e := controller.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = controller.Process.Kill(); _ = controller.Wait() }()
	waitFor(t, func() bool { _, e := os.Stat(filepath.Join(dir, "ready")); return e == nil })
	journal, e := journalRead(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = reconcileOwned(dir); e == nil {
		t.Fatal("live engine's socket removed")
	}
	if e = controller.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	_ = controller.Wait()
	waitFor(t, func() bool { return previousExited(journal) })
	if _, e = os.Lstat(filepath.Join(dir, "stats.sock")); e != nil {
		t.Fatal("fixture failed to leave crash socket")
	}
	if e = reconcileOwned(dir); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(filepath.Join(dir, "stats.sock")); !os.IsNotExist(e) {
		t.Fatal("owned stale socket not retired")
	}
	if _, e = os.Stat(filepath.Join(dir, ownedJournalName)); !os.IsNotExist(e) {
		t.Fatal("retired ownership journal remains")
	}
	if e = reconcileOwned(dir); e != nil {
		t.Fatal("reconciliation is not idempotent")
	}
}
func TestUnknownSocketAndChangedInodeRemainUntouched(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	listener, e := net.Listen("unix", filepath.Join(dir, "stats.sock"))
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	_ = os.Chmod(filepath.Join(dir, "stats.sock"), 0600)
	if e = reconcileOwned(dir); e == nil {
		t.Fatal("unknown socket accepted")
	}
	info, e := os.Lstat(filepath.Join(dir, "stats.sock"))
	if e != nil {
		t.Fatal("unknown socket removed")
	}
	id, _ := identity(info)
	id.Inode++
	j := ownedJournal{Version: 1, RunID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", PID: 2147483646, StartTime: "1", Socket: id}
	raw, _ := json.Marshal(j)
	if e = os.WriteFile(filepath.Join(dir, ownedJournalName), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = reconcileOwned(dir); e == nil {
		t.Fatal("changed socket inode accepted")
	}
	if _, e = os.Lstat(filepath.Join(dir, "stats.sock")); e != nil {
		t.Fatal("changed/foreign socket removed")
	}
}
