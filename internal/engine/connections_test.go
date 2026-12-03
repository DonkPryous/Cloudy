package engine

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
)

func pbConnection(id, inbound, outbound string, closedAt int64) []byte {
	var b []byte
	b = protowire.AppendTag(b, 1, protowire.BytesType)
	b = protowire.AppendString(b, id)
	b = protowire.AppendTag(b, 2, protowire.BytesType)
	b = protowire.AppendString(b, inbound)
	b = protowire.AppendTag(b, 7, protowire.BytesType) // destination: ignored field
	b = protowire.AppendString(b, "203.0.113.5:443")
	if closedAt != 0 {
		b = protowire.AppendTag(b, 13, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(closedAt))
	}
	b = protowire.AppendTag(b, 19, protowire.BytesType)
	b = protowire.AppendString(b, outbound)
	return b
}

func pbEvent(kind uint64, id string, conn []byte, closedAt int64) []byte {
	var b []byte
	b = protowire.AppendTag(b, 1, protowire.VarintType)
	b = protowire.AppendVarint(b, kind)
	b = protowire.AppendTag(b, 2, protowire.BytesType)
	b = protowire.AppendString(b, id)
	if conn != nil {
		b = protowire.AppendTag(b, 3, protowire.BytesType)
		b = protowire.AppendBytes(b, conn)
	}
	if closedAt != 0 {
		b = protowire.AppendTag(b, 6, protowire.VarintType)
		b = protowire.AppendVarint(b, uint64(closedAt))
	}
	return b
}

func pbEvents(reset bool, events ...[]byte) []byte {
	var b []byte
	for _, e := range events {
		b = protowire.AppendTag(b, 1, protowire.BytesType)
		b = protowire.AppendBytes(b, e)
	}
	if reset {
		b = protowire.AppendTag(b, 2, protowire.VarintType)
		b = protowire.AppendVarint(b, 1)
	}
	return b
}

func TestDecodeConnectionEvents(t *testing.T) {
	msg := pbEvents(true,
		pbEvent(0, "a", pbConnection("a", "svc-http", "egress-http", 0), 0),
		pbEvent(2, "b", nil, 1234),
	)
	events, reset, err := decodeConnectionEvents(msg)
	if err != nil || !reset || len(events) != 2 {
		t.Fatalf("%v %v %v", events, reset, err)
	}
	if events[0].id != "a" || events[0].conn == nil || events[0].conn.inbound != "svc-http" || events[0].conn.outbound != "egress-http" || events[0].kind != 0 {
		t.Fatalf("event 0: %+v", events[0])
	}
	if events[1].kind != 2 || events[1].closedAt != 1234 {
		t.Fatalf("event 1: %+v", events[1])
	}
	for _, bad := range [][]byte{{0x0a, 0x05, 'x'}, {0x0a}, {0xff, 0xff}} {
		if _, _, err := decodeConnectionEvents(bad); err == nil {
			t.Fatalf("truncated input %x accepted", bad)
		}
	}
}

type fakeAPI struct {
	secret   string
	mu       sync.Mutex
	messages chan []byte
	requests atomic.Int64
}

func (f *fakeAPI) serve(t *testing.T) string {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	srv := grpc.NewServer(grpc.ForceServerCodecV2(rawCodec{}), grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		md, _ := metadata.FromIncomingContext(stream.Context())
		if v := md.Get("authorization"); len(v) != 1 || v[0] != "Bearer "+f.secret {
			return status.Error(codes.Unauthenticated, "invalid authorization")
		}
		method, _ := grpc.MethodFromServerStream(stream)
		if method != "/daemon.StartedService/SubscribeConnections" {
			return status.Error(codes.Unimplemented, method)
		}
		var request []byte
		if e := stream.RecvMsg(&request); e != nil {
			return e
		}
		f.requests.Add(1)
		for {
			select {
			case m := <-f.messages:
				if e := stream.SendMsg(m); e != nil {
					return e
				}
			case <-stream.Context().Done():
				return nil
			}
		}
	}))
	go srv.Serve(l)
	t.Cleanup(srv.Stop)
	return l.Addr().String()
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatal("timed out: " + what)
}

func TestConnectionTrackerFollowsSnapshotAndEvents(t *testing.T) {
	api := &fakeAPI{secret: "api-secret-for-test", messages: make(chan []byte, 8)}
	addr := api.serve(t)
	tracker := StartConnectionTracker(context.Background(), addr, api.secret)
	defer tracker.Close()
	if _, ok := tracker.Counts([]string{"http"}); ok {
		t.Fatal("counts claimed before the engine's first snapshot")
	}
	api.messages <- pbEvents(true,
		pbEvent(0, "h1", pbConnection("h1", "svc-http", "egress-http", 0), 0),
		pbEvent(0, "h2", pbConnection("h2", "svc-http", "egress-http", 0), 0),
		pbEvent(0, "s1", pbConnection("s1", "svc-socks", "egress-socks", 0), 0),
		pbEvent(0, "c1", pbConnection("c1", "svc-http", EgressCheckOutbound, 0), 0),     // owner check: excluded
		pbEvent(0, "t1", pbConnection("t1", "cf-private", "carrier", 0), 0),             // tunnel transport: not a service
		pbEvent(0, "d1", pbConnection("d1", "svc-http", "egress-http", 99), 0),          // already closed in history
		pbEvent(0, "w1", pbConnection("w1", "svc-wireguard", "egress-wireguard", 0), 0), // id not requested
	)
	waitFor(t, "initial snapshot", func() bool { _, ok := tracker.Counts([]string{"http"}); return ok })
	got, _ := tracker.Counts([]string{"http", "socks", "https"})
	if got["http"] != 2 || got["socks"] != 1 || got["https"] != 0 || len(got) != 3 {
		t.Fatalf("snapshot counts %v", got)
	}
	api.messages <- pbEvents(false,
		pbEvent(0, "h3", pbConnection("h3", "svc-http", "egress-http", 0), 0),
		pbEvent(2, "h1", nil, 5),
		pbEvent(1, "s1", nil, 0), // traffic update: neither opens nor closes
	)
	waitFor(t, "event batch", func() bool { c, _ := tracker.Counts([]string{"http"}); return c["http"] == 2 })
	got, _ = tracker.Counts([]string{"http", "socks"})
	if got["http"] != 2 || got["socks"] != 1 {
		t.Fatalf("after events %v", got)
	}
	// A new full snapshot replaces everything, it does not merge.
	api.messages <- pbEvents(true, pbEvent(0, "x", pbConnection("x", "svc-socks", "egress-socks", 0), 0))
	waitFor(t, "reset", func() bool {
		c, _ := tracker.Counts([]string{"http", "socks"})
		return c["http"] == 0 && c["socks"] == 1
	})
}

func TestConnectionTrackerRejectsWrongSecretAndNonSnapshotFirst(t *testing.T) {
	api := &fakeAPI{secret: "right-secret", messages: make(chan []byte, 2)}
	addr := api.serve(t)
	wrong := StartConnectionTracker(context.Background(), addr, "wrong-secret")
	api.messages <- pbEvents(true, pbEvent(0, "h1", pbConnection("h1", "svc-http", "egress-http", 0), 0))
	time.Sleep(400 * time.Millisecond)
	if _, ok := wrong.Counts([]string{"http"}); ok {
		t.Fatal("wrong secret produced counts")
	}
	if api.requests.Load() != 0 {
		t.Fatal("unauthenticated stream reached the handler")
	}
	wrong.Close()
	// An engine that does not begin with a full snapshot cannot be trusted.
	api2 := &fakeAPI{secret: "s", messages: make(chan []byte, 2)}
	addr2 := api2.serve(t)
	api2.messages <- pbEvents(false, pbEvent(0, "h1", pbConnection("h1", "svc-http", "egress-http", 0), 0))
	partial := StartConnectionTracker(context.Background(), addr2, "s")
	time.Sleep(400 * time.Millisecond)
	if _, ok := partial.Counts([]string{"http"}); ok {
		t.Fatal("counts claimed without a snapshot")
	}
	partial.Close()
}

func TestConnectionTrackerUnavailableWithoutAPI(t *testing.T) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	l.Close()
	tracker := StartConnectionTracker(context.Background(), addr, "s")
	defer tracker.Close()
	time.Sleep(300 * time.Millisecond)
	if _, ok := tracker.Counts([]string{"http"}); ok {
		t.Fatal("counts without an API")
	}
}

func TestEpochConnectionsRestrictsToQualifiedServicesAndRestartsPerEpoch(t *testing.T) {
	api := &fakeAPI{secret: "epoch-secret", messages: make(chan []byte, 4)}
	addr := api.serve(t)
	var loads atomic.Int64
	current := "epoch-1"
	e := &EpochConnections{Address: addr, Context: context.Background(), Secret: func() (string, error) { loads.Add(1); return api.secret, nil },
		EnginePID: func() (string, int) { return current, 4242 }, Verify: func(string, int) error { return nil }}
	defer e.Release()
	api.messages <- pbEvents(true,
		pbEvent(0, "h1", pbConnection("h1", "svc-http", "egress-http", 0), 0),
		pbEvent(0, "w1", pbConnection("w1", "svc-wireguard", "egress-wireguard", 0), 0),
	)
	var counts map[string]int
	waitFor(t, "epoch tracker", func() bool {
		var ok bool
		counts, ok = e.Counts("epoch-1", []string{"http", "wireguard"})
		return ok
	})
	if counts["http"] != 1 {
		t.Fatalf("%v", counts)
	}
	if _, present := counts["wireguard"]; present {
		t.Fatal("an unqualified service must stay null, not zero or a guess")
	}
	if loads.Load() != 1 {
		t.Fatalf("secret loaded %d times in one epoch", loads.Load())
	}
	// New epoch: a new tracker, a new secret read, and nothing reported until its own snapshot.
	current = "epoch-2"
	if _, ok := e.Counts("epoch-2", []string{"http"}); ok {
		t.Fatal("old-epoch counts survived an epoch change")
	}
	if loads.Load() != 2 {
		t.Fatalf("secret not reloaded for the new epoch: %d", loads.Load())
	}
	if _, ok := e.Counts("", []string{"http"}); ok {
		t.Fatal("counts without an epoch")
	}
}
