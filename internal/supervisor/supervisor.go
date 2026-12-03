// Package supervisor owns desired state and exactly one forwarding process.
package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"
)

const DisruptionScope = "all-managed-data-sessions"

// StoredConfigInvalidPrefix starts Snapshot.LastError while the stored
// configuration is rejected. The suffix is a stable machine code.
const StoredConfigInvalidPrefix = "stored-config-invalid:"

// ErrStoredConfigInvalid is returned by Start/Restart while the stored
// configuration is invalid. Forwarding stays stopped until the owner applies a
// valid configuration with Update.
var ErrStoredConfigInvalid = errors.New("stored-config-invalid")

// ConfigError describes why the stored configuration was refused at load time.
type ConfigError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Process interface {
	Stop(context.Context) error
	Done() <-chan struct{}
}

// PIDer is implemented by processes that can name their engine process, so the
// controller's own connection tracker can prove which process owns the engine
// API socket. It exposes nothing but the PID.
type PIDer interface{ PID() int }

type Backend interface {
	Check(context.Context, []byte) error
	Start(context.Context, string) (Process, error)
}
type Prepare func(json.RawMessage) ([]byte, error)
type State struct {
	Desired    bool            `json:"desired_running"`
	Generation uint64          `json:"generation,string"`
	Revision   uint64          `json:"revision,string"`
	Config     json.RawMessage `json:"config"`
}
type Event struct {
	At         time.Time `json:"at"`
	Code       string    `json:"code"`
	Generation uint64    `json:"generation,string"`
}
type Snapshot struct {
	Desired         bool   `json:"desired_running"`
	Observed        string `json:"observed"`
	Generation      uint64 `json:"generation,string"`
	Revision        uint64 `json:"revision,string"`
	DisruptionScope string `json:"disruption_scope"`
	LastError       string `json:"last_error,omitempty"`
	// ConfigError is set while the stored configuration is invalid: the panel
	// runs, forwarding is stopped and cannot be started until a valid
	// configuration is applied.
	ConfigError         *ConfigError `json:"config_error,omitempty"`
	Events              []Event      `json:"events"`
	EngineEpoch         string       `json:"engine_epoch"`
	EngineUptimeSeconds *int64       `json:"engine_uptime_seconds"`
}
type Controller struct {
	mu                               sync.Mutex
	dir                              string
	state                            State
	observed, lastError, engineEpoch string
	backend                          Backend
	prepare                          Prepare
	process                          Process
	events                           []Event
	failures                         []time.Time
	retryAt                          time.Time
	healthyAt                        time.Time
	closed                           bool
	configErr                        *ConfigError
	// AttemptTimeout bounds one background start attempt (check + start + readiness).
	AttemptTimeout time.Duration
}

func New(dir string, initial json.RawMessage, b Backend, p Prepare) (*Controller, error) {
	if err := reconcileOwned(dir); err != nil {
		return nil, err
	}
	c := &Controller{dir: dir, backend: b, prepare: p, observed: "stopped", state: State{Revision: 1, Config: initial}}
	raw, e := os.ReadFile(filepath.Join(dir, "state.json"))
	if e == nil {
		if e = json.Unmarshal(raw, &c.state); e != nil {
			return nil, errors.New("invalid state file")
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	if _, e = c.prepare(c.state.Config); e != nil {
		if config.Rejected(e) {
			// Fail closed but keep the owner panel reachable: forwarding is stopped in
			// memory only, the stored files are not rewritten, and the owner repairs
			// the configuration through the authenticated API.
			code := config.ErrorCode(e)
			c.configErr = &ConfigError{Code: code, Message: config.Explain(code)}
			c.state.Desired = false
			c.lastError = StoredConfigInvalidPrefix + code
			c.eventLocked("stored-config-invalid")
		} else {
			// The configuration itself was not judged: preparing it failed for a
			// reason that may pass (secret store I/O, host address lookup, ...).
			// Never label that "invalid configuration" and never drop the desired
			// state; the normal start path retries with its own backoff.
			c.eventLocked("config-prepare-unavailable")
		}
	}
	return c, nil
}
func (c *Controller) saveLocked() error {
	raw, e := json.Marshal(c.state)
	if e != nil {
		return e
	}
	return secrets.AtomicWrite(filepath.Join(c.dir, "state.json"), raw)
}
func (c *Controller) eventLocked(code string) {
	c.events = append(c.events, Event{time.Now().UTC(), code, c.state.Generation})
	if len(c.events) > 200 {
		c.events = c.events[len(c.events)-200:]
	}
}
func (c *Controller) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	var uptime *int64
	if c.observed == "running" && c.process != nil && !c.healthyAt.IsZero() {
		seconds := int64(time.Since(c.healthyAt).Seconds())
		uptime = &seconds
	}
	return Snapshot{Desired: c.state.Desired, Observed: c.observed, Generation: c.state.Generation, Revision: c.state.Revision, DisruptionScope: DisruptionScope, LastError: c.lastError, ConfigError: c.configErr, Events: append([]Event(nil), c.events...), EngineEpoch: c.engineEpoch, EngineUptimeSeconds: uptime}
}

// EnginePID returns the engine epoch and the PID of the current engine process,
// read together. pid is 0 when no engine is running or the process cannot name it.
func (c *Controller) EnginePID() (epoch string, pid int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.process == nil || c.observed != "running" {
		return "", 0
	}
	if p, ok := c.process.(PIDer); ok {
		return c.engineEpoch, p.PID()
	}
	return c.engineEpoch, 0
}
func (c *Controller) Config() (json.RawMessage, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append(json.RawMessage(nil), c.state.Config...), c.state.Revision
}
func (c *Controller) Validate(ctx context.Context, raw json.RawMessage) error {
	rendered, e := c.prepare(raw)
	if e != nil {
		return e
	}
	return c.backend.Check(ctx, rendered)
}
func (c *Controller) stopLocked(ctx context.Context) error {
	if c.process == nil {
		c.observed = "stopped"
		return nil
	}
	c.observed = "stopping"
	if e := c.process.Stop(ctx); e != nil {
		c.lastError = "process-stop-failed"
		c.observed = "failed"
		return errors.New(c.lastError)
	}
	c.process = nil
	if e := c.cleanupStatsLocked(); e != nil {
		c.lastError = "counter-socket-cleanup-failed"
		c.observed = "failed"
		return e
	}
	c.observed = "stopped"
	c.eventLocked("forwarding-stopped")
	return nil
}
func (c *Controller) startLocked(ctx context.Context) error {
	if c.closed {
		return errors.New("controller closed")
	}
	if c.configErr != nil {
		return ErrStoredConfigInvalid
	}
	if !c.state.Desired {
		return nil
	}
	if c.process != nil {
		select {
		case <-c.process.Done():
			c.process = nil
		default:
			return nil
		}
	}
	budget := c.AttemptTimeout
	if budget <= 0 {
		budget = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	c.observed = "starting"
	raw, e := c.prepare(c.state.Config)
	if e == nil {
		e = c.backend.Check(ctx, raw)
	}
	if e == nil {
		e = secrets.AtomicWrite(filepath.Join(c.dir, "engine.json"), raw)
	}
	if e == nil {
		c.process, e = c.backend.Start(ctx, filepath.Join(c.dir, "engine.json"))
	}
	if e != nil {
		c.failLocked()
		return errors.New("engine-start-failed")
	}
	c.engineEpoch = secrets.Random()
	c.observed = "running"
	c.lastError = ""
	c.healthyAt = time.Now()
	c.retryAt = time.Time{}
	c.eventLocked("forwarding-started")
	return nil
}
func (c *Controller) failLocked() {
	now := time.Now()
	recent := c.failures[:0]
	for _, t := range c.failures {
		if now.Sub(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	c.failures = append(recent, now)
	c.lastError = "engine-start-failed"
	if len(c.failures) >= 5 {
		c.observed = "failed"
		c.retryAt = time.Time{}
	} else {
		delay := time.Second * time.Duration(1<<uint(len(c.failures)-1))
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
		delay = time.Duration(float64(delay) * (0.8 + rand.Float64()*0.4))
		c.retryAt = now.Add(delay)
		c.observed = "backoff"
	}
	c.eventLocked("engine-failure")
}
func (c *Controller) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.configErr != nil {
		return ErrStoredConfigInvalid
	}
	if c.state.Desired && c.process != nil {
		return nil
	}
	old := c.state
	c.state.Desired = true
	c.state.Generation++
	if e := c.saveLocked(); e != nil {
		c.state = old
		return e
	}
	c.failures = nil
	return c.startLocked(context.WithoutCancel(ctx)) // owner requests may disconnect mid-start on slow hosts
}
func (c *Controller) Stop(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.configErr != nil {
		// Nothing can be running and the stored files stay untouched.
		return c.stopLocked(ctx)
	}
	old := c.state
	c.state.Desired = false
	c.state.Generation++
	c.retryAt = time.Time{}
	if e := c.saveLocked(); e != nil {
		c.state = old /* close forwarding even when persistence failed */
		_ = c.stopLocked(ctx)
		c.closed = true
		return e
	}
	return c.stopLocked(ctx)
}
func (c *Controller) Restart(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.configErr != nil {
		return ErrStoredConfigInvalid
	}
	if !c.state.Desired {
		return errors.New("service deliberately stopped")
	}
	c.state.Generation++
	if e := c.saveLocked(); e != nil {
		return e
	}
	if e := c.stopLocked(ctx); e != nil {
		return e
	}
	c.failures = nil
	return c.startLocked(context.WithoutCancel(ctx)) // owner requests may disconnect mid-start on slow hosts
}

// Update validates before persistence. A failed switch stays closed: it never revives revoked access.
func (c *Controller) Update(ctx context.Context, raw json.RawMessage, expected uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Revision != expected {
		return errors.New("revision-conflict")
	}
	wasDesired := c.state.Desired
	// Validate before any security-driven stop so a rejected candidate never
	// interrupts the current forwarding generation.
	rendered, e := c.prepare(raw)
	if e != nil {
		return e
	}
	// A rejected stored configuration never runs, so there is nothing to stop.
	if c.configErr == nil && securityChange(c.state.Config, raw) {
		c.state.Desired = false
		c.state.Generation++
		if e := c.saveLocked(); e != nil {
			_ = c.stopLocked(ctx)
			c.closed = true
			return e
		}
		if e := c.stopLocked(ctx); e != nil {
			return e
		}
	}
	if e = c.backend.Check(ctx, rendered); e != nil {
		return errors.New("engine-config-invalid")
	}
	previous := c.state
	if c.configErr == nil {
		// An invalid stored configuration is never recorded as known-good.
		previousRaw, _ := json.Marshal(previous)
		if e = secrets.AtomicWrite(filepath.Join(c.dir, "known-good.json"), previousRaw); e != nil {
			return e
		}
	}
	// Drop retired (disabled) Tailscale elements from what is persisted.
	c.state.Config = append(json.RawMessage(nil), config.Normalize(raw)...)
	c.state.Desired = wasDesired
	c.state.Revision++
	c.state.Generation++
	if e = c.saveLocked(); e != nil {
		c.state = previous
		return e
	}
	if c.configErr != nil {
		// The owner replaced the rejected configuration. It stays stopped until
		// the owner starts it explicitly.
		c.configErr = nil
		if strings.HasPrefix(c.lastError, StoredConfigInvalidPrefix) {
			c.lastError = ""
		}
	}
	if e = c.stopLocked(ctx); e != nil {
		return e
	}
	c.eventLocked("configuration-applied")
	return c.startLocked(context.WithoutCancel(ctx)) // owner requests may disconnect mid-start on slow hosts
}
func (c *Controller) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.mu.Lock()
			if c.process != nil {
				select {
				case <-c.process.Done():
					c.process = nil
					if e := c.cleanupStatsLocked(); e != nil {
						c.observed = "failed"
						c.lastError = "counter-socket-cleanup-failed"
						c.mu.Unlock()
						continue
					}
					c.failLocked()
				default:
					if time.Since(c.healthyAt) >= 5*time.Minute {
						c.failures = nil
					}
				}
			}
			if c.state.Desired && !c.closed && c.process == nil && c.observed != "failed" && (c.retryAt.IsZero() || !time.Now().Before(c.retryAt)) {
				_ = c.startLocked(ctx)
			}
			c.mu.Unlock()
		}
	}
}

// Only retire a socket after the tracked process group has been verified stopped.
func (c *Controller) cleanupStatsLocked() error {
	path := filepath.Join(c.dir, "stats.sock")
	info, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if info.Mode()&os.ModeSocket == 0 {
		return errors.New("refusing unknown counter socket path")
	}
	return os.Remove(path)
}

// Conservative security classification: ordinary tuning can preserve known-good runtime,
// while removals or identity/policy changes stop before validation and remain stopped on error.
func securityChange(before, after json.RawMessage) bool {
	// Compare in the current format, so a stored version 1 document is not a change by itself.
	var old, next map[string]any
	if json.Unmarshal(config.Normalize(before), &old) != nil || json.Unmarshal(config.Normalize(after), &next) != nil {
		return false
	}
	for _, key := range []string{"blocked_cidrs", "transports"} {
		if !reflect.DeepEqual(old[key], next[key]) {
			return true
		}
	}
	oldServices, _ := old["services"].([]any)
	newServices, _ := next["services"].([]any)
	for _, oldValue := range oldServices {
		service, ok := oldValue.(map[string]any)
		if !ok || service["enabled"] != true {
			continue
		}
		var replacement map[string]any
		for _, newValue := range newServices {
			n, ok := newValue.(map[string]any)
			if ok && n["id"] == service["id"] {
				replacement = n
				break
			}
		}
		if replacement == nil || replacement["enabled"] != true {
			return true
		}
		for _, key := range []string{"users", "peers", "password_ref", "private_key_ref", "certificate_ref", "client_ca_ref"} {
			if !reflect.DeepEqual(service[key], replacement[key]) {
				return true
			}
		}
	}
	return false
}

// Shutdown closes only runtime processes, preserving desired state for normal crash/reboot recovery.
func (c *Controller) Shutdown(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.stopLocked(ctx)
}
