package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Bundle is private generated runtime material; it is never returned by the owner API.
type Bundle struct {
	Engine  json.RawMessage `json:"engine"`
	Carrier json.RawMessage `json:"carrier,omitempty"`
}
type BundleBackend struct {
	Engine         ExecBackend
	GOSTExecutable string
}

func (b BundleBackend) Check(ctx context.Context, raw []byte) error {
	var bundle Bundle
	if json.Unmarshal(raw, &bundle) != nil || len(bundle.Engine) == 0 {
		return errors.New("invalid private runtime bundle")
	}
	if len(bundle.Carrier) > 0 {
		if !filepath.IsAbs(b.GOSTExecutable) {
			return errors.New("GOST executable must be absolute")
		}
		info, e := os.Stat(b.GOSTExecutable)
		if e != nil || !info.Mode().IsRegular() {
			return errors.New("pinned GOST carrier unavailable")
		}
		if !json.Valid(bundle.Carrier) {
			return errors.New("invalid generated GOST carrier")
		}
	}
	return b.Engine.Check(ctx, bundle.Engine)
}
func (b BundleBackend) Start(ctx context.Context, path string) (Process, error) {
	raw, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	var bundle Bundle
	if e = json.Unmarshal(raw, &bundle); e != nil {
		return nil, e
	}
	mainPath := filepath.Join(b.Engine.Dir, "engine-main.json")
	if e = secrets.AtomicWrite(mainPath, bundle.Engine); e != nil {
		return nil, e
	}
	children := []Process{}
	cleanup := func() {
		stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, p := range children {
			_ = p.Stop(stop)
		}
	}
	if len(bundle.Carrier) > 0 {
		carrierPath := filepath.Join(b.Engine.Dir, "carrier.json")
		if e = secrets.AtomicWrite(carrierPath, bundle.Carrier); e != nil {
			return nil, e
		}
		carrier, e := startCommand(ctx, b.GOSTExecutable, "-C", carrierPath)
		if e != nil {
			return nil, e
		}
		children = append(children, carrier)
		select {
		case <-carrier.Done():
			cleanup()
			return nil, errors.New("GOST carrier exited at startup")
		case <-ctx.Done():
			cleanup()
			return nil, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	main, e := b.Engine.Start(ctx, mainPath)
	if e != nil {
		cleanup()
		return nil, e
	}
	children = append(children, main)
	select {
	case <-main.Done():
		cleanup()
		return nil, errors.New("engine exited at startup")
	case <-ctx.Done():
		cleanup()
		return nil, ctx.Err()
	case <-time.After(150 * time.Millisecond):
	}
	p := &bundleProcess{children: children, done: make(chan struct{})}
	for _, child := range children {
		go func(child Process) {
			select {
			case <-child.Done():
				stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = p.Stop(stop)
			case <-p.done:
			}
		}(child)
	}
	return p, nil
}

type bundleProcess struct {
	mu       sync.Mutex
	children []Process
	done     chan struct{}
	closed   bool
}

func (p *bundleProcess) Done() <-chan struct{} { return p.done }
func (p *bundleProcess) Stop(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	var failure error
	for _, child := range p.children {
		if e := child.Stop(ctx); e != nil {
			failure = e
		}
	}
	if failure != nil {
		return failure
	}
	p.closed = true
	close(p.done)
	return nil
}

// PID is the main engine's process id (the last child; a carrier, when present,
// is started before it).
func (p *bundleProcess) PID() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.children) == 0 {
		return 0
	}
	if m, ok := p.children[len(p.children)-1].(PIDer); ok {
		return m.PID()
	}
	return 0
}
