package supervisor

import (
	"os/exec"
	"syscall"
)

func isolate(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}
func terminate(c *exec.Cmd) { _ = c.Process.Kill() }
