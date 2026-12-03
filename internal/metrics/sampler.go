package metrics

import (
	"context"
	"sync"
	"time"
)

// Runtime is the controller state the sampler needs; it is deliberately small so
// this package does not depend on the supervisor or the engine.
type Runtime struct {
	Running bool
	// Epoch identifies one engine process; counters restart at zero with a new epoch.
	Epoch string
	// ConfigErrorCode is non-empty while the stored configuration is rejected.
	ConfigErrorCode string
}

// Source supplies observations. Traffic returns cumulative counters, never resets them.
type Source struct {
	Runtime func() Runtime
	// EnabledServices lists enabled service ids, or an error when the configuration cannot be read.
	EnabledServices func() ([]string, error)
	Traffic         func(ctx context.Context, ids []string) (map[string]Counter, error)
	// Connections is optional. ok=false means the engine API is not connected: the
	// value stays null rather than zero.
	Connections func(epoch string, ids []string) (counts map[string]int, ok bool)
	// ConnectionsReason is optional: why Connections last reported ok=false (a stable
	// code such as "connection-source-unverifiable"), published next to the null count.
	ConnectionsReason func() string
	// Record is optional: it receives the state of every enabled service at each
	// observation (see Archive.Record). Disabled services are not observed.
	Record func(at time.Time, observations []Observation)
	// Idle is optional and called when no engine is running, so epoch-bound resources can be released.
	Idle func()
	// Now is optional (tests).
	Now func() time.Time
}

// Sampler turns engine observations into samples. Samples are taken by a periodic
// tick and, on demand, by Fresh, so a reader never sees a counter older than
// its freshness bound. Every unavailable state carries a stable reason code.
type Sampler struct {
	src         Source
	history     *History
	ReadTimeout time.Duration

	// MinRefresh floors the age bound of Fresh, so reads cannot force engine
	// observations more often than this. Zero means 500 ms.
	MinRefresh time.Duration

	mu       sync.Mutex
	latest   []Sample
	latestAt time.Time
	// flight (capacity 1) serialises observations: one slow read at a time, and
	// concurrent readers reuse its result instead of starting their own.
	flight chan struct{}
}

func NewSampler(src Source, history *History) *Sampler {
	if history == nil {
		history = New()
	}
	return &Sampler{src: src, history: history, ReadTimeout: 1500 * time.Millisecond, MinRefresh: 500 * time.Millisecond, flight: make(chan struct{}, 1), latest: []Sample{Unavailable("engine-not-running")}}
}

func (s *Sampler) now() time.Time {
	if s.src.Now != nil {
		return s.src.Now()
	}
	return time.Now()
}

// Reason codes published when no measurement exists.
const (
	ReasonEngineNotRunning  = "engine-not-running"
	ReasonConfigInvalid     = "stored-config-invalid"
	ReasonConfigUnavailable = "configuration-unavailable"
	ReasonNoServices        = "no-enabled-services"
	ReasonCounterQuery      = "private-counter-query-failed"
)

// Sample takes one observation now and stores it as the latest.
func (s *Sampler) Sample(ctx context.Context) []Sample {
	if !s.acquire(ctx) {
		return s.Latest()
	}
	defer s.release()
	return s.observe(ctx)
}

// Fresh returns the latest samples, observing again first when they are older than
// maxAge (never below MinRefresh). The request context bounds both the wait for an
// observation already in flight and the observation itself; the mutex that guards
// the cache is never held across the slow engine read.
func (s *Sampler) Fresh(ctx context.Context, maxAge time.Duration) []Sample {
	floor := s.MinRefresh
	if floor <= 0 {
		floor = 500 * time.Millisecond
	}
	if maxAge < floor {
		maxAge = floor
	}
	if cached, ok := s.young(maxAge); ok {
		return cached
	}
	if !s.acquire(ctx) {
		return s.Latest()
	}
	defer s.release()
	// A concurrent reader may have refreshed while this one waited.
	if cached, ok := s.young(maxAge); ok {
		return cached
	}
	return s.observe(ctx)
}

func (s *Sampler) young(maxAge time.Duration) ([]Sample, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.latestAt.IsZero() && s.now().Sub(s.latestAt) < maxAge {
		return append([]Sample(nil), s.latest...), true
	}
	return nil, false
}

func (s *Sampler) acquire(ctx context.Context) bool {
	select {
	case s.flight <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *Sampler) release() { <-s.flight }

// Latest returns the most recent samples without observing.
func (s *Sampler) Latest() []Sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Sample(nil), s.latest...)
}

func (s *Sampler) store(samples []Sample, at time.Time) []Sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.latest, s.latestAt = samples, at
	return append([]Sample(nil), samples...)
}

// observe runs with the flight slot held, not s.mu.
func (s *Sampler) observe(ctx context.Context) []Sample {
	rt := s.src.Runtime()
	at := s.now()
	if rt.ConfigErrorCode != "" {
		if s.src.Idle != nil {
			s.src.Idle()
		}
		return s.store([]Sample{UnavailableAt(ReasonConfigInvalid, at)}, at)
	}
	if !rt.Running {
		if s.src.Idle != nil {
			s.src.Idle()
		}
		if s.src.Record != nil {
			if ids, err := s.src.EnabledServices(); err == nil {
				s.record(at, rt, ids, nil)
			}
		}
		return s.store([]Sample{UnavailableAt(ReasonEngineNotRunning, at)}, at)
	}
	ids, err := s.src.EnabledServices()
	if err != nil {
		return s.store([]Sample{UnavailableAt(ReasonConfigUnavailable, at)}, at)
	}
	if len(ids) == 0 {
		return s.store([]Sample{UnavailableAt(ReasonNoServices, at)}, at)
	}
	timeout := s.ReadTimeout
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	readCtx, stop := context.WithTimeout(ctx, timeout)
	counters, err := s.src.Traffic(readCtx, ids)
	stop()
	if ctx.Err() != nil {
		// The caller went away mid-read: do not publish that as a counter failure.
		return s.Latest()
	}
	// The counters were read just now; that is the observation time.
	at = s.now()
	if err != nil {
		counters = nil // whatever came with an error is not a reading
	}
	s.record(at, rt, ids, counters)
	if err != nil {
		return s.store([]Sample{UnavailableAt(ReasonCounterQuery, at)}, at)
	}
	var connections map[string]int
	connectionsReason := ""
	if s.src.Connections != nil {
		if counts, ok := s.src.Connections(rt.Epoch, ids); ok {
			connections = counts
		} else if s.src.ConnectionsReason != nil {
			connectionsReason = s.src.ConnectionsReason()
		}
	}
	var next []Sample
	for _, id := range ids {
		counter, ok := counters[id]
		if !ok {
			continue // a service the engine did not report is not invented
		}
		sample, err := s.history.Add(id, rt.Epoch, counter, at)
		if err != nil {
			// Non-monotonic clock: keep the previous observation rather than invent one.
			if prev := s.Latest(); len(prev) > 0 && prev[0].ServiceID != "" {
				return prev
			}
			continue
		}
		if n, ok := connections[id]; ok {
			value := n
			sample.ActiveConnections = &value
		} else {
			sample.ConnectionsUnavailableReason = connectionsReason
		}
		next = append(next, sample)
	}
	if len(next) == 0 {
		return s.store([]Sample{UnavailableAt(ReasonCounterQuery, at)}, at)
	}
	return s.store(next, at)
}

// record hands every enabled service's state to the archive: running when the
// engine is, with the counters just read (none when the read failed).
func (s *Sampler) record(at time.Time, rt Runtime, ids []string, counters map[string]Counter) {
	if s.src.Record == nil {
		return
	}
	batch := make([]Observation, len(ids))
	for i, id := range ids {
		batch[i] = Observation{ID: id, Up: rt.Running, Epoch: rt.Epoch}
		if c, ok := counters[id]; ok {
			batch[i].Counter = &c
		}
	}
	s.src.Record(at, batch)
}
