//go:build linux || android

package supervisor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type fileIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	UID    uint32 `json:"uid"`
}
type ownedJournal struct {
	Version    int          `json:"version"`
	RunID      string       `json:"run_id"`
	PID        int          `json:"pid"`
	StartTime  string       `json:"start_time"`
	Executable fileIdentity `json:"executable"`
	Socket     fileIdentity `json:"socket"`
}

const ownedJournalName = "engine-ownership.json"

var ownershipGate = errors.New("owned engine recovery requires inspection: unknown, changed, or live counter socket; no resource was removed")

func identity(info os.FileInfo) (fileIdentity, error) {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileIdentity{}, ownershipGate
	}
	return fileIdentity{uint64(s.Dev), s.Ino, s.Uid}, nil
}
func privateDir(dir string) error {
	info, e := os.Lstat(dir)
	if e != nil {
		return e
	}
	id, e := identity(info)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 || int(id.UID) != os.Getuid() {
		return ownershipGate
	}
	return nil
}
func processStart(pid int) (start, state string, err error) {
	raw, e := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if e != nil {
		return "", "", e
	}
	end := strings.LastIndexByte(string(raw), ')')
	if end < 0 {
		return "", "", ownershipGate
	}
	fields := strings.Fields(string(raw)[end+1:])
	if len(fields) < 20 {
		return "", "", ownershipGate
	}
	return fields[19], fields[0], nil
}
func journalRead(dir string) (ownedJournal, error) {
	var j ownedJournal
	path := filepath.Join(dir, ownedJournalName)
	info, e := os.Lstat(path)
	if e != nil {
		return j, e
	}
	id, e := identity(info)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || int(id.UID) != os.Getuid() || info.Size() > 4096 {
		return j, ownershipGate
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return j, e
	}
	if json.Unmarshal(raw, &j) != nil || j.Version != 1 || j.PID < 1 || len(j.RunID) != 43 || j.StartTime == "" || j.Executable.Inode == 0 || j.Socket.Inode == 0 || int(j.Socket.UID) != os.Getuid() {
		return j, ownershipGate
	}
	if runID, e := base64.RawURLEncoding.DecodeString(j.RunID); e != nil || len(runID) != 32 {
		return j, ownershipGate
	}
	if start, e := strconv.ParseUint(j.StartTime, 10, 64); e != nil || start == 0 {
		return j, ownershipGate
	}
	return j, nil
}
func previousExited(j ownedJournal) bool {
	start, state, e := processStart(j.PID)
	if os.IsNotExist(e) {
		return true
	}
	if e != nil {
		return false
	}
	if start != j.StartTime {
		return true
	}
	if state == "Z" || state == "X" {
		return true
	}
	return false
}

// Reconciliation never discovers or deletes an arbitrary socket. The private
// journal must bind its exact inode to a previously observed child identity.
func reconcileOwned(dir string) error {
	socketPath := filepath.Join(dir, "stats.sock")
	socket, e := os.Lstat(socketPath)
	socketExists := e == nil
	if e != nil && !os.IsNotExist(e) {
		return ownershipGate
	}
	_, journalErr := os.Lstat(filepath.Join(dir, ownedJournalName))
	if os.IsNotExist(journalErr) {
		if socketExists {
			return ownershipGate
		}
		return nil
	}
	if journalErr != nil {
		return ownershipGate
	}
	if privateDir(dir) != nil {
		return ownershipGate
	}
	j, e := journalRead(dir)
	if e != nil || !previousExited(j) {
		return ownershipGate
	}
	if socketExists {
		actual, e := identity(socket)
		if e != nil || socket.Mode()&os.ModeSocket == 0 || socket.Mode().Perm() != 0600 || actual != j.Socket {
			return ownershipGate
		}
		if e = os.Remove(socketPath); e != nil {
			return ownershipGate
		}
		if e = syncOwnershipDir(dir); e != nil {
			return ownershipGate
		}
	}
	if e = os.Remove(filepath.Join(dir, ownedJournalName)); e != nil {
		return ownershipGate
	}
	return syncOwnershipDir(dir)
}

// journalExists reports whether a started child's ownership was recorded.
func journalExists(dir string) bool {
	_, e := os.Lstat(filepath.Join(dir, ownedJournalName))
	return e == nil
}
func syncOwnershipDir(dir string) error {
	f, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

// Start does not report readiness until the private socket inode and the real
// process start identity have been durably recorded. A pre-readiness crash is
// deliberately quarantined if ownership cannot be established.
func trackEngine(ctx context.Context, dir string, p *execProcess, ready time.Duration) error {
	if privateDir(dir) != nil {
		return ownershipGate
	}
	start, _, e := processStart(p.cmd.Process.Pid)
	if e != nil {
		return ownershipGate
	}
	exe, e := os.Stat(filepath.Join("/proc", strconv.Itoa(p.cmd.Process.Pid), "exe"))
	if e != nil {
		return ownershipGate
	}
	exeID, e := identity(exe)
	if e != nil {
		return ownershipGate
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(ready)
	defer timeout.Stop()
	for {
		socket, e := os.Lstat(filepath.Join(dir, "stats.sock"))
		if e == nil {
			socketID, e := identity(socket)
			if e != nil || socket.Mode()&os.ModeSocket == 0 || socket.Mode().Perm() != 0600 || int(socketID.UID) != os.Getuid() {
				return ownershipGate
			}
			j := ownedJournal{1, secrets.Random(), p.cmd.Process.Pid, start, exeID, socketID}
			raw, e := json.Marshal(j)
			if e != nil {
				return e
			}
			if e = secrets.AtomicWrite(filepath.Join(dir, ownedJournalName), raw); e != nil {
				return e
			}
			return nil
		}
		if !os.IsNotExist(e) {
			return ownershipGate
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.Done():
			return fmt.Errorf("engine exited before private counter socket readiness")
		case <-timeout.C:
			return errors.New("private counter socket readiness timed out")
		case <-ticker.C:
		}
	}
}
