//go:build !linux && !android && !windows

package supervisor

import (
	"os/exec"
	"syscall"
)

func isolate(c *exec.Cmd)   { c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }
func terminate(c *exec.Cmd) { _ = syscall.Kill(-c.Process.Pid, syscall.SIGTERM) }
