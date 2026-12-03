package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type fakeProcess struct {
	done chan struct{}
	once sync.Once
}

func (p *fakeProcess) Stop(context.Context) error { p.once.Do(func() { close(p.done) }); return nil }
func (p *fakeProcess) Done() <-chan struct{}      { return p.done }

type fakeBackend struct {
	starts  int
	fail    bool
	process *fakeProcess
}

func (b *fakeBackend) Check(context.Context, []byte) error {
	if b.fail {
		return errors.New("invalid")
	}
	return nil
}
func (b *fakeBackend) Start(context.Context, string) (Process, error) {
	b.starts++
	b.process = &fakeProcess{done: make(chan struct{})}
	return b.process, nil
}
func controller(t *testing.T, b *fakeBackend) *Controller {
	t.Helper()
	c, e := New(t.TempDir(), json.RawMessage(`{"test":true}`), b, func(raw json.RawMessage) ([]byte, error) { return raw, nil })
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func TestConcurrentStartAndPersistedStop(t *testing.T) {
	b := &fakeBackend{}
	c := controller(t, b)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e := c.Start(context.Background()); e != nil {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	if b.starts != 1 {
		t.Fatal("duplicate child processes")
	}
	if e := c.Stop(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.Stop(context.Background()); e != nil {
		t.Fatal(e)
	}
	fresh, e := New(c.dir, nil, b, c.prepare)
	if e != nil || fresh.Snapshot().Desired || fresh.Snapshot().Observed != "stopped" {
		t.Fatal("deliberate stop not durable")
	}
}
func TestStopPersistenceFailureClosesForwarding(t *testing.T) {
	b := &fakeBackend{}
	c := controller(t, b)
	if e := c.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(filepath.Join(c.dir, "state.json")); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(c.dir, "state.json"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := c.Stop(context.Background()); e == nil {
		t.Fatal("persistence failure hidden")
	}
	select {
	case <-b.process.done:
	default:
		t.Fatal("forwarding left open")
	}
	if e := c.Start(context.Background()); e == nil {
		t.Fatal("unsafe controller restarted after state persistence failed")
	}
}
func TestStopCancelsCrashBackoff(t *testing.T) {
	b := &fakeBackend{}
	c := controller(t, b)
	if e := c.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	_ = b.process.Stop(context.Background())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	time.Sleep(1100 * time.Millisecond)
	if e := c.Stop(context.Background()); e != nil {
		t.Fatal(e)
	}
	time.Sleep(1100 * time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	if b.starts != 1 || !c.retryAt.IsZero() || c.state.Desired {
		t.Fatal("stopped process resurrected")
	}
}
func TestInvalidConfigAndKnownGoodRetention(t *testing.T) {
	b := &fakeBackend{}
	c := controller(t, b)
	if e := c.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	b.fail = true
	if e := c.Update(context.Background(), json.RawMessage(`{"test":false}`), 1); e == nil {
		t.Fatal("invalid configuration applied")
	}
	if c.Snapshot().Revision != 1 {
		t.Fatal("invalid configuration persisted")
	}
	b.fail = false
	if e := c.Update(context.Background(), json.RawMessage(`{"test":false}`), 1); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(c.dir, "known-good.json")); e != nil {
		t.Fatal("known good not retained")
	}
	if e := c.Update(context.Background(), json.RawMessage(`{}`), 1); e == nil {
		t.Fatal("stale revision accepted")
	}
}

func TestRejectedSecurityUpdateDoesNotStopRunningEngine(t *testing.T) {
	b := &fakeBackend{}
	c, e := New(t.TempDir(), json.RawMessage(`{"cloudflare":{"enabled":false}}`), b, func(raw json.RawMessage) ([]byte, error) {
		if string(raw) == `{"cloudflare":{"enabled":true},"bad":true}` {
			return nil, errors.New("rejected-candidate")
		}
		return raw, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	before := c.Snapshot()
	if e = c.Update(context.Background(), json.RawMessage(`{"cloudflare":{"enabled":true},"bad":true}`), before.Revision); e == nil {
		t.Fatal("invalid candidate accepted")
	}
	select {
	case <-b.process.Done():
		t.Fatal("rejected security update stopped the running engine")
	default:
	}
	after := c.Snapshot()
	if !after.Desired || after.Generation != before.Generation || after.Revision != before.Revision || b.starts != 1 {
		t.Fatalf("state changed by rejected update: before=%+v after=%+v starts=%d", before, after, b.starts)
	}
}
