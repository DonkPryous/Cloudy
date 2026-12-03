package supervisor

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

type ExecBackend struct {
	Executable string
	Dir        string
	// ReadyTimeout bounds how long Start waits for the private counter socket.
	// Zero means DefaultReadyTimeout. Slow hosts (Podroid UML) need longer.
	ReadyTimeout time.Duration
}

const (
	DefaultReadyTimeout = 10 * time.Second
	MinReadyTimeout     = 10 * time.Second
	MaxReadyTimeout     = 300 * time.Second
)

func (b ExecBackend) readyTimeout() time.Duration {
	if b.ReadyTimeout < MinReadyTimeout || b.ReadyTimeout > MaxReadyTimeout {
		return DefaultReadyTimeout
	}
	return b.ReadyTimeout
}

func (b ExecBackend) Check(ctx context.Context, raw []byte) error {
	if !filepath.IsAbs(b.Executable) {
		return errors.New("engine path must be absolute")
	}
	f, e := os.CreateTemp(b.Dir, ".engine-check-*")
	if e != nil {
		return e
	}
	path := f.Name()
	defer os.Remove(path)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(raw)
	}
	_ = f.Close()
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, b.Executable, "check", "-c", path)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if e = cmd.Run(); e != nil {
		return errors.New("engine rejected configuration or is unavailable")
	}
	return nil
}
func (b ExecBackend) Start(ctx context.Context, path string) (Process, error) {
	if err := reconcileOwned(b.Dir); err != nil {
		return nil, err
	}
	p, err := startCommand(ctx, b.Executable, "run", "-c", path)
	if err != nil {
		return nil, err
	}
	if err = trackEngine(ctx, b.Dir, p.(*execProcess), b.readyTimeout()); err != nil {
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// A child stopped before its ownership journal was written may still have
		// created the counter socket; retire it only once the exit is confirmed, or
		// every later start is refused by the ownership gate.
		if p.Stop(stop) == nil && !journalExists(b.Dir) {
			_ = os.Remove(filepath.Join(b.Dir, "stats.sock"))
		}
		return nil, err
	}
	return p, nil
}
func startCommand(ctx context.Context, executable string, args ...string) (Process, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	cmd := exec.Command(executable, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	isolate(cmd)
	p := &execProcess{cmd: cmd, done: make(chan struct{})}
	started := make(chan error, 1)
	go func() {
		// Linux parent-death signals are tied to the creating OS thread. Keep
		// that thread alive for the entire child lifetime, not just Start.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := cmd.Start(); err != nil {
			started <- err
			close(p.done)
			return
		}
		started <- nil
		_ = cmd.Wait()
		close(p.done)
	}()
	if err := <-started; err != nil {
		return nil, err
	}
	return p, nil
}

type execProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
	once sync.Once
}

func (p *execProcess) Done() <-chan struct{} { return p.done }
func (p *execProcess) Stop(ctx context.Context) error {
	p.once.Do(func() { terminate(p.cmd) })
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-p.done:
		return nil
	case <-timer.C:
		_ = p.cmd.Process.Kill()
		select {
		case <-p.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	case <-ctx.Done():
		_ = p.cmd.Process.Kill()
		return ctx.Err()
	}
}

// PID reports the operating-system process id of the started child.
func (p *execProcess) PID() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}
