//go:build !windows

package main

import (
	"os"
	"syscall"
)

// ownedByCurrentUser reports whether the file belongs to the user running cloudy.
func ownedByCurrentUser(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Getuid()
}
