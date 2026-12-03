package metrics

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFreshRateLimitsForcedRefresh(t *testing.T) {
	f := &fakeSource{now: time.Unix(1000, 0), rt: Runtime{Running: true, Epoch: "e1"}, ids: []string{"http"}, counters: map[string]Counter{"http": {1, 1}}}
	sampler := NewSampler(f.source(), nil)
	ctx := context.Background()
	sampler.Fresh(ctx, 0)
	f.now = f.now.Add(100 * time.Millisecond)
	sampler.Fresh(ctx, 0) // a forced refresh inside the floor is served from the cache
	if f.reads != 1 {
		t.Fatalf("forced refresh not rate limited: %d reads", f.reads)
	}
	f.now = f.now.Add(450 * time.Millisecond)
	sampler.Fresh(ctx, 0)
	if f.reads != 2 {
		t.Fatalf("refresh after the floor expected: %d reads", f.reads)
	}
}

// Slow engine reads must not hold the cache mutex, concurrent readers share one
// read, and a reader that gives up (request context) neither blocks nor poisons the cache.
func TestFreshIsSingleFlightAndHonoursRequestContext(t *testing.T) {
	release := make(chan struct{})
	var reads atomic.Int32
	started := make(chan struct{}, 8)
	src := Source{
		Runtime:         func() Runtime { return Runtime{Running: true, Epoch: "e1"} },
		EnabledServices: func() ([]string, error) { return []string{"http"}, nil },
		Traffic: func(ctx context.Context, _ []string) (map[string]Counter, error) {
			reads.Add(1)
			started <- struct{}{}
			select {
			case <-release:
				return map[string]Counter{"http": {5, 6}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	sampler := NewSampler(src, nil)
	sampler.ReadTimeout = 10 * time.Second
	var wg sync.WaitGroup
	results := make([][]Sample, 4)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = sampler.Fresh(context.Background(), time.Hour)
		}()
	}
	<-started
	// While the read is in flight, cheap readers are not blocked by the mutex.
	done := make(chan struct{})
	go func() { sampler.Latest(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Latest blocked behind a slow engine read")
	}
	// A reader whose request context ends gives up without waiting for the engine.
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if got := sampler.Fresh(gone, time.Hour); len(got) == 0 {
		t.Fatal("no samples returned to a cancelled reader")
	}
	close(release)
	wg.Wait()
	if reads.Load() != 1 {
		t.Fatalf("concurrent readers started %d engine reads", reads.Load())
	}
	for _, r := range results {
		if len(r) != 1 || r[0].UploadBytes == nil || *r[0].UploadBytes != "5" {
			t.Fatalf("shared result %+v", r)
		}
	}
}

func TestCancelledReadDoesNotPublishAFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	src := Source{
		Runtime:         func() Runtime { return Runtime{Running: true, Epoch: "e1"} },
		EnabledServices: func() ([]string, error) { return []string{"http"}, nil },
		Traffic: func(c context.Context, _ []string) (map[string]Counter, error) {
			cancel()
			return nil, c.Err()
		},
	}
	sampler := NewSampler(src, nil)
	sampler.Fresh(ctx, 0)
	for _, s := range sampler.Latest() {
		if s.UnavailableReason == ReasonCounterQuery {
			t.Fatal("a departed client turned into a counter-query failure")
		}
	}
}

func TestConnectionsReasonIsPublishedNextToTheNullCount(t *testing.T) {
	f := &fakeSource{now: time.Unix(1000, 0), rt: Runtime{Running: true, Epoch: "e1"}, ids: []string{"http"}, counters: map[string]Counter{"http": {1, 1}}}
	src := f.source()
	src.Connections = func(string, []string) (map[string]int, bool) { return nil, false }
	src.ConnectionsReason = func() string { return "connection-source-unverifiable" }
	got := NewSampler(src, nil).Sample(context.Background())
	if len(got) != 1 || got[0].ActiveConnections != nil || got[0].ConnectionsUnavailableReason != "connection-source-unverifiable" || got[0].UploadBytes == nil {
		t.Fatalf("%+v", got)
	}
}
