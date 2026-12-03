package engine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func tcpRow(sl int, ip string, port int, state string, uid int, inode string) string {
	v := binary.NativeEndian.Uint32(net.ParseIP(ip).To4())
	return fmt.Sprintf("   %d: %08X:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000  %d        0 %s 1 0000000000000000 100 0 0 10 0\n", sl, v, port, state, uid, inode)
}

// procFixture builds a fake /proc with a tcp table and the fd table of pid.
func procFixture(t *testing.T, table string, pid int, sockets ...string) string {
	t.Helper()
	root := t.TempDir()
	if table != "" {
		must(t, os.MkdirAll(filepath.Join(root, "net"), 0o755))
		must(t, os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(table), 0o644))
	}
	if sockets != nil {
		fd := filepath.Join(root, strconv.Itoa(pid), "fd")
		must(t, os.MkdirAll(fd, 0o755))
		for i, inode := range sockets {
			if err := os.Symlink("socket:["+inode+"]", filepath.Join(fd, strconv.Itoa(3+i))); err != nil {
				t.Skip("symlinks unavailable: " + err.Error())
			}
		}
	}
	return root
}

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func TestVerifyEngineListener(t *testing.T) {
	uid := 10123
	api := "127.0.0.1:18890"
	good := tcpHeader + tcpRow(0, "127.0.0.1", 18888, "0A", uid, "111") + tcpRow(1, "127.0.0.1", 18890, "0A", uid, "222")
	unverifiable := func(e error) bool { return errors.Is(e, ErrConnectionSourceUnverifiable) }
	missing := func(e error) bool { return errors.Is(e, ErrListenerMissing) }
	cases := []struct {
		name  string
		root  func(t *testing.T) string
		pid   int
		uid   int
		check func(error) bool
	}{
		{"engine owns the listener", func(t *testing.T) string { return procFixture(t, good, 50, "999", "222") }, 50, uid, func(e error) bool { return e == nil }},
		{"controller owns it, not the engine", func(t *testing.T) string { return procFixture(t, good, 50, "999") }, 50, uid, unverifiable},
		{"listener of another user", func(t *testing.T) string { return procFixture(t, good, 50, "222") }, 50, uid + 1, unverifiable},
		{"a second, foreign listener on the same address", func(t *testing.T) string {
			return procFixture(t, good+tcpRow(2, "127.0.0.1", 18890, "0A", uid, "333"), 50, "222")
		}, 50, uid, unverifiable},
		{"established sockets are not listeners", func(t *testing.T) string {
			return procFixture(t, tcpHeader+tcpRow(0, "127.0.0.1", 18888, "0A", uid, "1")+tcpRow(1, "127.0.0.1", 18890, "01", uid, "222"), 50, "222")
		}, 50, uid, missing},
		{"nothing listens yet", func(t *testing.T) string {
			return procFixture(t, tcpHeader+tcpRow(0, "127.0.0.1", 18888, "0A", uid, "1"), 50, "1")
		}, 50, uid, missing},
		{"engine process vanished", func(t *testing.T) string { return procFixture(t, good, 50) }, 50, uid, func(e error) bool { return errors.Is(e, ErrEngineGone) }},
		{"table unreadable (Android restriction)", func(t *testing.T) string { return procFixture(t, "", 50, "222") }, 50, uid, unverifiable},
		{"filtered table without any listener", func(t *testing.T) string { return procFixture(t, tcpHeader, 50, "222") }, 50, uid, unverifiable},
		{"unknown pid", func(t *testing.T) string { return procFixture(t, good, 50, "222") }, 0, uid, unverifiable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if e := VerifyEngineListener(c.root(t), api, c.pid, c.uid); !c.check(e) {
				t.Fatalf("unexpected verdict: %v", e)
			}
		})
	}
	if e := VerifyEngineListener(t.TempDir(), "10.0.0.5:18890", 50, uid); !unverifiable(e) {
		t.Fatalf("non-loopback address: %v", e)
	}
}
