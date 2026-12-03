package engine

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var (
	// ErrConnectionSourceUnverifiable means the listener cannot be tied to the
	// tracked engine (unreadable kernel tables, foreign listener, other user).
	// No credential may be sent.
	ErrConnectionSourceUnverifiable = errors.New(ReasonConnectionSourceUnverifiable)
	// ErrEngineGone means the engine process of the epoch no longer exists.
	ErrEngineGone = errors.New("engine-process-gone")
	// ErrListenerMissing means nothing listens yet; the caller may retry.
	ErrListenerMissing = errors.New("engine-api-not-listening")
)

// VerifyEngineListener proves, from the kernel's tables, that the only LISTEN
// socket on the loopback address belongs to this user AND is open in the engine
// process pid. root is the proc filesystem ("/proc"; fixtures in tests). When
// /proc/net/tcp cannot be read, as on restricted Android builds, it reports
// ErrConnectionSourceUnverifiable instead of guessing.
func VerifyEngineListener(root, address string, pid, uid int) error {
	if pid <= 0 {
		return ErrConnectionSourceUnverifiable
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return ErrConnectionSourceUnverifiable
	}
	ip := net.ParseIP(host).To4()
	port, perr := strconv.ParseUint(portText, 10, 16)
	if ip == nil || !ip.IsLoopback() || perr != nil {
		return ErrConnectionSourceUnverifiable
	}
	want := fmt.Sprintf("%08X:%04X", binary.NativeEndian.Uint32(ip), port)
	f, err := os.Open(filepath.Join(root, "net", "tcp"))
	if err != nil {
		return ErrConnectionSourceUnverifiable
	}
	defer f.Close()
	type listener struct {
		uid   int
		inode string
	}
	var found []listener
	anyListen := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	header := true
	for sc.Scan() {
		if header {
			header = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 || fields[3] != "0A" {
			continue
		}
		anyListen = true
		if strings.ToUpper(fields[1]) != want {
			continue
		}
		u, e := strconv.Atoi(fields[7])
		if e != nil {
			return ErrConnectionSourceUnverifiable
		}
		found = append(found, listener{u, fields[9]})
	}
	if sc.Err() != nil {
		return ErrConnectionSourceUnverifiable
	}
	if len(found) == 0 {
		if !anyListen {
			// A readable table without a single listener is a filtered view, not proof.
			return ErrConnectionSourceUnverifiable
		}
		return ErrListenerMissing
	}
	fdDir := filepath.Join(root, strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrEngineGone
		}
		return ErrConnectionSourceUnverifiable
	}
	owned := map[string]bool{}
	for _, entry := range entries {
		link, e := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if e != nil {
			continue
		}
		if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			owned[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
		}
	}
	for _, l := range found {
		if l.uid != uid || l.inode == "0" || !owned[l.inode] {
			return ErrConnectionSourceUnverifiable
		}
	}
	return nil
}

// SystemListenerVerifier is the production Verify for EpochConnections.
func SystemListenerVerifier(address string, pid int) error {
	return VerifyEngineListener("/proc", address, pid, os.Getuid())
}
