package engine

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protowire"
)

// ConnectionQualifiedServices lists the services whose active-connection count
// is qualified against the real pinned engine. VPN endpoints report flows through
// the same tracker, but their count semantics are not qualified yet.
var ConnectionQualifiedServices = []string{"http", "https", "socks"}

const connectionsMethod = "/daemon.StartedService/SubscribeConnections"

// rawCodec passes already-encoded protobuf bytes through gRPC. Cloudy does not
// vendor the engine's large daemon protocol; it encodes the one request and
// decodes the few fields it needs with protowire (see decodeConnectionEvents).
type rawCodec struct{}

func (rawCodec) Marshal(v any) (mem.BufferSlice, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, errors.New("raw codec: bytes expected")
	}
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}
func (rawCodec) Unmarshal(data mem.BufferSlice, v any) error {
	p, ok := v.(*[]byte)
	if !ok {
		return errors.New("raw codec: bytes pointer expected")
	}
	*p = data.Materialize()
	return nil
}
func (rawCodec) Name() string { return "proto" }

type trackedConnection struct{ inbound, outbound string }

type connectionEvent struct {
	kind     uint64 // 0 new, 1 update, 2 closed
	id       string
	conn     *trackedConnection
	closedAt int64
}

func decodeConnection(b []byte) (trackedConnection, string, int64, error) {
	var c trackedConnection
	var id string
	var closedAt int64
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return c, "", 0, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case typ == protowire.BytesType && (num == 1 || num == 2 || num == 19):
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return c, "", 0, protowire.ParseError(n)
			}
			b = b[n:]
			switch num {
			case 1:
				id = string(v)
			case 2:
				c.inbound = string(v)
			case 19:
				c.outbound = string(v)
			}
		case typ == protowire.VarintType && num == 13:
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return c, "", 0, protowire.ParseError(n)
			}
			b = b[n:]
			closedAt = int64(v)
		default:
			n := protowire.ConsumeFieldValue(num, typ, b)
			if n < 0 {
				return c, "", 0, protowire.ParseError(n)
			}
			b = b[n:]
		}
	}
	return c, id, closedAt, nil
}

func decodeConnectionEvent(b []byte) (connectionEvent, error) {
	var e connectionEvent
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return e, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case typ == protowire.VarintType && (num == 1 || num == 6):
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return e, protowire.ParseError(n)
			}
			b = b[n:]
			if num == 1 {
				e.kind = v
			} else {
				e.closedAt = int64(v)
			}
		case typ == protowire.BytesType && (num == 2 || num == 3):
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return e, protowire.ParseError(n)
			}
			b = b[n:]
			if num == 2 {
				e.id = string(v)
			} else {
				c, id, closedAt, err := decodeConnection(v)
				if err != nil {
					return e, err
				}
				e.conn = &c
				if e.id == "" {
					e.id = id
				}
				if closedAt != 0 {
					e.closedAt = closedAt
				}
			}
		default:
			n := protowire.ConsumeFieldValue(num, typ, b)
			if n < 0 {
				return e, protowire.ParseError(n)
			}
			b = b[n:]
		}
	}
	return e, nil
}

// decodeConnectionEvents decodes daemon.ConnectionEvents: repeated events = 1, bool reset = 2.
func decodeConnectionEvents(b []byte) ([]connectionEvent, bool, error) {
	var events []connectionEvent
	reset := false
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, false, protowire.ParseError(n)
		}
		b = b[n:]
		switch {
		case typ == protowire.BytesType && num == 1:
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return nil, false, protowire.ParseError(n)
			}
			b = b[n:]
			e, err := decodeConnectionEvent(v)
			if err != nil {
				return nil, false, err
			}
			events = append(events, e)
		case typ == protowire.VarintType && num == 2:
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return nil, false, protowire.ParseError(n)
			}
			b = b[n:]
			reset = v != 0
		default:
			n := protowire.ConsumeFieldValue(num, typ, b)
			if n < 0 {
				return nil, false, protowire.ParseError(n)
			}
			b = b[n:]
		}
	}
	return events, reset, nil
}

// ConnectionTracker follows the engine's own connection table through the
// authenticated management API (daemon SubscribeConnections). It keeps only the
// inbound and outbound tag of each open connection, never addresses, users or
// payload. Counts are valid only after the engine's initial full snapshot and
// only while the stream is alive; a broken stream reports "unavailable", never zero.
type ConnectionTracker struct {
	address, secret string
	// verify, when set, must succeed on the established connection before any
	// credential is sent. A fatal verdict (unverifiable source, engine gone) ends
	// the tracker: it never retries against a dead or unprovable engine.
	verify func(address string) error
	fatal  error
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	ready  bool
	active map[string]trackedConnection
}

// StartConnectionTracker connects to the engine API at address (loopback) with the
// API secret WITHOUT proving who listens there. It exists for fixtures and lab
// harnesses; the controller uses StartVerifiedConnectionTracker.
func StartConnectionTracker(ctx context.Context, address, secret string) *ConnectionTracker {
	return StartVerifiedConnectionTracker(ctx, address, secret, nil)
}

// StartVerifiedConnectionTracker is StartConnectionTracker with a listener check
// that runs on the dialed connection before the API secret leaves the process.
// It retries with a backoff until Close, ctx ends, or verify returns a fatal error
// (ErrConnectionSourceUnverifiable, ErrEngineGone).
func StartVerifiedConnectionTracker(ctx context.Context, address, secret string, verify func(address string) error) *ConnectionTracker {
	ctx, cancel := context.WithCancel(ctx)
	t := &ConnectionTracker{address: address, secret: secret, verify: verify, cancel: cancel, done: make(chan struct{}), active: map[string]trackedConnection{}}
	go t.run(ctx)
	return t
}

func (t *ConnectionTracker) Close() {
	t.cancel()
	<-t.done
}

func (t *ConnectionTracker) setReady(ready bool) {
	t.mu.Lock()
	t.ready = ready
	if !ready {
		t.active = map[string]trackedConnection{}
	}
	t.mu.Unlock()
}

func (t *ConnectionTracker) run(ctx context.Context) {
	defer close(t.done)
	backoff := 200 * time.Millisecond
	for ctx.Err() == nil {
		started := time.Now()
		t.stream(ctx)
		t.setReady(false)
		if t.Fatal() != nil {
			return
		}
		if time.Since(started) > 5*time.Second {
			backoff = 200 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}

func (t *ConnectionTracker) stream(ctx context.Context) {
	conn, err := grpc.NewClient("passthrough:///cloudy-engine-api", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(t.dial), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16<<20)))
	if err != nil {
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+t.secret))
	defer cancel()
	stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, connectionsMethod, grpc.ForceCodecV2(rawCodec{}))
	if err != nil {
		return
	}
	// interval is nanoseconds; the engine also reconciles missed open/close events on this tick.
	request := protowire.AppendTag(nil, 1, protowire.VarintType)
	request = protowire.AppendVarint(request, uint64(2*time.Second))
	if stream.SendMsg(request) != nil || stream.CloseSend() != nil {
		return
	}
	first := true
	for {
		var message []byte
		if stream.RecvMsg(&message) != nil {
			return
		}
		events, reset, err := decodeConnectionEvents(message)
		if err != nil {
			return
		}
		if first && !reset {
			return // the contract is a full snapshot first; anything else cannot be trusted
		}
		t.mu.Lock()
		if reset {
			t.active = map[string]trackedConnection{}
		}
		for _, e := range events {
			switch {
			case e.id == "":
			case e.kind == 2 || e.closedAt != 0:
				delete(t.active, e.id)
			case e.kind == 0 && e.conn != nil:
				t.active[e.id] = *e.conn
			}
		}
		t.ready = true
		t.mu.Unlock()
		first = false
	}
}

// Fatal reports why the tracker stopped for good, or nil while it may still retry.
func (t *ConnectionTracker) Fatal() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.fatal
}

// dial connects to the loopback API and, before gRPC sends any metadata, proves
// that the listener is the tracked engine.
func (t *ConnectionTracker) dial(ctx context.Context, _ string) (net.Conn, error) {
	conn, err := dialLoopback(t.address)(ctx, "")
	if err != nil {
		return nil, err
	}
	if t.verify != nil {
		if err = t.verify(t.address); err != nil {
			_ = conn.Close()
			if errors.Is(err, ErrConnectionSourceUnverifiable) || errors.Is(err, ErrEngineGone) {
				t.mu.Lock()
				t.fatal = err
				t.mu.Unlock()
			}
			return nil, err
		}
	}
	return conn, nil
}

// Counts returns open routed connections per service id. Connections on the
// uncounted egress-check outbound (owner checks) are excluded, as is every
// connection whose inbound is not a service inbound (for example the tunnel
// transport). ok is false until the first full snapshot and whenever the
// stream is down.
func (t *ConnectionTracker) Counts(serviceIDs []string) (map[string]int, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.ready {
		return nil, false
	}
	out := make(map[string]int, len(serviceIDs))
	for _, id := range serviceIDs {
		out[id] = 0
	}
	for _, c := range t.active {
		if c.outbound == EgressCheckOutbound {
			continue
		}
		if len(c.inbound) > 4 && c.inbound[:4] == "svc-" {
			if _, wanted := out[c.inbound[4:]]; wanted {
				out[c.inbound[4:]]++
			}
		}
	}
	return out, true
}

// dialLoopback refuses any non-loopback target: the API secret must never leave the host.
func dialLoopback(address string) func(context.Context, string) (net.Conn, error) {
	return func(ctx context.Context, _ string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return nil, errors.New("engine API must be loopback")
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", address)
	}
}

// EpochConnections owns one ConnectionTracker per engine epoch and reports counts
// only for qualified services. Secret is called once per epoch, in the protected
// controller process, and its value is never logged or returned.
//
// The API secret is sent only after the listener on Address has been proved to
// belong to the engine process of the epoch (EnginePID and Verify). Without both
// the source is unverifiable and no credential is ever sent.
type EpochConnections struct {
	Address string
	Secret  func() (string, error)
	Context context.Context
	// EnginePID reports the current engine epoch and process id (0 when unknown).
	EnginePID func() (epoch string, pid int)
	// Verify proves that the listener at address belongs to pid. Production wiring
	// uses VerifyEngineListener; tests may substitute fixtures.
	Verify func(address string, pid int) error

	mu      sync.Mutex
	epoch   string
	tracker *ConnectionTracker
	reason  string
}

// ReasonConnectionSourceUnverifiable is published, instead of a count, whenever the
// engine API listener cannot be proved to be the tracked engine.
const ReasonConnectionSourceUnverifiable = "connection-source-unverifiable"

// Reason explains why the last Counts call reported no counts ("" when unknown or fine).
func (e *EpochConnections) Reason() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reason
}

func (e *EpochConnections) Counts(epoch string, serviceIDs []string) (map[string]int, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reason = ""
	if epoch == "" {
		return nil, false
	}
	if e.tracker == nil || e.epoch != epoch {
		if e.tracker != nil {
			e.tracker.Close()
			e.tracker = nil
		}
		if e.EnginePID == nil || e.Verify == nil {
			e.reason = ReasonConnectionSourceUnverifiable
			return nil, false
		}
		pidEpoch, pid := e.EnginePID()
		if pidEpoch != epoch || pid <= 0 {
			// The engine of this epoch is gone or not nameable yet; try again next tick.
			return nil, false
		}
		secret, err := e.Secret()
		if err != nil || secret == "" {
			return nil, false
		}
		verify := e.Verify
		e.tracker = StartVerifiedConnectionTracker(e.Context, e.Address, secret, func(address string) error { return verify(address, pid) })
		e.epoch = epoch
	}
	if err := e.tracker.Fatal(); err != nil {
		if errors.Is(err, ErrConnectionSourceUnverifiable) {
			e.reason = ReasonConnectionSourceUnverifiable
		}
		return nil, false
	}
	var qualified []string
	for _, id := range serviceIDs {
		for _, q := range ConnectionQualifiedServices {
			if id == q {
				qualified = append(qualified, id)
			}
		}
	}
	return e.tracker.Counts(qualified)
}

// Release stops the tracker, for example when the engine is not running.
func (e *EpochConnections) Release() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tracker != nil {
		e.tracker.Close()
		e.tracker, e.epoch = nil, ""
	}
}
