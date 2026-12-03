package engine

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// A listener that cannot be proved to be the engine never receives the API secret,
// and an unverifiable or dead engine ends the retry loop for the epoch.
func TestTrackerNeverSendsCredentialsToUnverifiedListener(t *testing.T) {
	api := &fakeAPI{secret: "must-not-leak", messages: make(chan []byte, 1)}
	addr := api.serve(t)
	var checks atomic.Int64
	tracker := StartVerifiedConnectionTracker(context.Background(), addr, api.secret, func(string) error {
		checks.Add(1)
		return ErrConnectionSourceUnverifiable
	})
	defer tracker.Close()
	waitFor(t, "fatal verdict", func() bool { return tracker.Fatal() != nil })
	time.Sleep(700 * time.Millisecond)
	if api.requests.Load() != 0 {
		t.Fatal("the API secret reached an unverified listener")
	}
	if checks.Load() != 1 {
		t.Fatalf("tracker kept retrying after a fatal verdict: %d checks", checks.Load())
	}
	if _, ok := tracker.Counts([]string{"http"}); ok {
		t.Fatal("counts from an unverified source")
	}
}

func TestTrackerStopsRetryingOnceEngineIsGone(t *testing.T) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			c.Close()
		}
	}()
	var checks atomic.Int64
	tracker := StartVerifiedConnectionTracker(context.Background(), l.Addr().String(), "s", func(string) error { checks.Add(1); return ErrEngineGone })
	defer tracker.Close()
	waitFor(t, "engine gone", func() bool { return errors.Is(tracker.Fatal(), ErrEngineGone) })
	time.Sleep(600 * time.Millisecond)
	if checks.Load() != 1 {
		t.Fatalf("retry loop against a dead engine: %d", checks.Load())
	}
}

func TestEpochConnectionsReportsUnverifiableSourceWithReason(t *testing.T) {
	api := &fakeAPI{secret: "epoch-secret", messages: make(chan []byte, 1)}
	addr := api.serve(t)
	var loads atomic.Int64
	secret := func() (string, error) { loads.Add(1); return api.secret, nil }
	// No verification wiring at all: fail closed, no secret read, no connection.
	e := &EpochConnections{Address: addr, Context: context.Background(), Secret: secret}
	if _, ok := e.Counts("epoch-1", []string{"http"}); ok || e.Reason() != ReasonConnectionSourceUnverifiable || loads.Load() != 0 {
		t.Fatalf("unwired verifier: reason %q loads %d", e.Reason(), loads.Load())
	}
	// The verifier says unverifiable (for example /proc/net/tcp unreadable).
	e = &EpochConnections{Address: addr, Context: context.Background(), Secret: secret,
		EnginePID: func() (string, int) { return "epoch-1", 7 },
		Verify:    func(string, int) error { return ErrConnectionSourceUnverifiable }}
	defer e.Release()
	waitFor(t, "unverifiable reason", func() bool {
		_, ok := e.Counts("epoch-1", []string{"http"})
		return !ok && e.Reason() == ReasonConnectionSourceUnverifiable
	})
	if api.requests.Load() != 0 {
		t.Fatal("credentials sent although the source was unverifiable")
	}
	// A stale epoch (engine restarted since the sampler looked) starts nothing.
	e2 := &EpochConnections{Address: addr, Context: context.Background(), Secret: secret,
		EnginePID: func() (string, int) { return "other", 7 }, Verify: func(string, int) error { return nil }}
	if _, ok := e2.Counts("epoch-1", []string{"http"}); ok || e2.tracker != nil {
		t.Fatal("tracker started for a mismatching epoch")
	}
}
