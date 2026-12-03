package metrics

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeSource struct {
	now      time.Time
	rt       Runtime
	ids      []string
	idsErr   error
	counters map[string]Counter
	trafErr  error
	conns    map[string]int
	connsOK  bool
	reads    int
	idle     int
}

func (f *fakeSource) source() Source {
	return Source{
		Now:             func() time.Time { return f.now },
		Runtime:         func() Runtime { return f.rt },
		EnabledServices: func() ([]string, error) { return f.ids, f.idsErr },
		Traffic: func(context.Context, []string) (map[string]Counter, error) {
			f.reads++
			return f.counters, f.trafErr
		},
		Connections: func(string, []string) (map[string]int, bool) { return f.conns, f.connsOK },
		Idle:        func() { f.idle++ },
	}
}

func only(t *testing.T, s []Sample) Sample {
	t.Helper()
	if len(s) != 1 {
		t.Fatalf("want one sample, got %+v", s)
	}
	return s[0]
}

func TestSamplerPublishesAReasonForEveryUnavailableState(t *testing.T) {
	f := &fakeSource{now: time.Unix(1000, 0), rt: Runtime{Running: true, Epoch: "e1"}, ids: []string{"http"}, counters: map[string]Counter{"http": {1, 2}}}
	sampler := NewSampler(f.source(), nil)
	ctx := context.Background()
	cases := []struct {
		name   string
		mutate func()
		reason string
	}{
		{"invalid stored configuration", func() { f.rt = Runtime{Running: false, ConfigErrorCode: "invalid-config"} }, ReasonConfigInvalid},
		{"configuration error beats a running engine", func() { f.rt = Runtime{Running: true, Epoch: "e1", ConfigErrorCode: "x"} }, ReasonConfigInvalid},
		{"engine stopped", func() { f.rt = Runtime{} }, ReasonEngineNotRunning},
		{"configuration cannot be decoded", func() { f.rt = Runtime{Running: true, Epoch: "e1"}; f.idsErr = errors.New("decode") }, ReasonConfigUnavailable},
		{"no enabled services", func() { f.idsErr = nil; f.ids = nil }, ReasonNoServices},
		{"counter transport down", func() { f.ids = []string{"http"}; f.trafErr = errors.New("socket") }, ReasonCounterQuery},
		{"engine reported none of the services", func() { f.trafErr = nil; f.counters = map[string]Counter{} }, ReasonCounterQuery},
	}
	for _, c := range cases {
		c.mutate()
		f.now = f.now.Add(time.Second)
		x := only(t, sampler.Sample(ctx))
		if x.UnavailableReason != c.reason || !x.Stale || x.UploadBytes != nil || x.UploadRate != nil || x.ActiveConnections != nil || !x.SampledAt.Equal(f.now) {
			t.Errorf("%s: %+v", c.name, x)
		}
	}
	if f.idle < 3 {
		t.Fatalf("epoch-bound resources not released while the engine was not running: %d", f.idle)
	}
}

func TestSamplerCounterEpochRateAndConnections(t *testing.T) {
	f := &fakeSource{now: time.Unix(1000, 0), rt: Runtime{Running: true, Epoch: "e1"}, ids: []string{"http", "socks"}, counters: map[string]Counter{"http": {100, 200}, "socks": {0, 0}}, conns: map[string]int{"http": 3, "socks": 0}, connsOK: true}
	sampler := NewSampler(f.source(), nil)
	ctx := context.Background()
	first := sampler.Sample(ctx)
	if len(first) != 2 || first[0].Complete || first[0].UploadRate != nil || *first[0].ActiveConnections != 3 || *first[1].ActiveConnections != 0 {
		t.Fatalf("first: %+v", first)
	}
	f.now = f.now.Add(2 * time.Second)
	f.counters = map[string]Counter{"http": {300, 800}, "socks": {0, 0}}
	second := sampler.Sample(ctx)
	if !second[0].Complete || *second[0].UploadRate != 100 || *second[0].DownloadRate != 300 || *second[1].DownloadRate != 0 {
		t.Fatalf("second: %+v", second)
	}
	// Connection API down: the count is null, the byte counters are still real.
	f.connsOK = false
	f.now = f.now.Add(time.Second)
	f.counters = map[string]Counter{"http": {400, 900}, "socks": {0, 0}}
	third := sampler.Sample(ctx)
	if third[0].ActiveConnections != nil || third[0].UploadBytes == nil || *third[0].UploadBytes != "400" {
		t.Fatalf("third: %+v", third[0])
	}
	// Restart: new engine epoch, counters restart, no rate and a new telemetry epoch.
	f.rt.Epoch = "e2"
	f.now = f.now.Add(time.Second)
	f.counters = map[string]Counter{"http": {5, 6}, "socks": {0, 0}}
	after := sampler.Sample(ctx)
	if after[0].Complete || after[0].UploadRate != nil || after[0].EngineEpoch != "e2" || after[0].TelemetryEpoch == third[0].TelemetryEpoch {
		t.Fatalf("after restart: %+v", after[0])
	}
}

func TestSamplerFreshObservesOnlyWhenOlderThanBound(t *testing.T) {
	f := &fakeSource{now: time.Unix(1000, 0), rt: Runtime{Running: true, Epoch: "e1"}, ids: []string{"socks"}, counters: map[string]Counter{"socks": {1, 4737246}}}
	sampler := NewSampler(f.source(), nil)
	ctx := context.Background()
	sampler.Sample(ctx)
	// Transfer completes after the last tick.
	f.counters = map[string]Counter{"socks": {1181, 5000000 + 300}}
	f.now = f.now.Add(300 * time.Millisecond)
	cached := only(t, sampler.Fresh(ctx, 500*time.Millisecond))
	if *cached.DownloadBytes != "4737246" || f.reads != 1 {
		t.Fatalf("young cache must be served as is: %+v reads=%d", cached, f.reads)
	}
	f.now = f.now.Add(300 * time.Millisecond)
	fresh := only(t, sampler.Fresh(ctx, 500*time.Millisecond))
	if *fresh.DownloadBytes != "5000300" || f.reads != 2 {
		t.Fatalf("an old cache must be refreshed: %+v reads=%d", fresh, f.reads)
	}
	if !fresh.Complete || *fresh.DownloadRate <= 0 {
		t.Fatalf("rate missing on a refreshed sample: %+v", fresh)
	}
}

func TestSamplerKeepsPreviousObservationOnClockRegression(t *testing.T) {
	f := &fakeSource{now: time.Unix(1000, 0), rt: Runtime{Running: true, Epoch: "e1"}, ids: []string{"http"}, counters: map[string]Counter{"http": {10, 10}}}
	sampler := NewSampler(f.source(), nil)
	first := only(t, sampler.Sample(context.Background()))
	f.now = f.now.Add(-time.Second)
	f.counters = map[string]Counter{"http": {20, 20}}
	again := only(t, sampler.Sample(context.Background()))
	if again.UploadBytes == nil || *again.UploadBytes != *first.UploadBytes {
		t.Fatalf("a regressing clock must not invent a sample: %+v", again)
	}
}

func TestSamplerFeedsTheArchiveEveryEnabledService(t *testing.T) {
	f := &fakeSource{now: time.Unix(1000, 0), rt: Runtime{Running: true, Epoch: "e1"}, ids: []string{"http", "https"}, counters: map[string]Counter{"http": {10, 20}}}
	var batches [][]Observation
	src := f.source()
	src.Record = func(_ time.Time, o []Observation) { batches = append(batches, o) }
	sampler := NewSampler(src, nil)
	ctx := context.Background()
	sampler.Sample(ctx)
	// The engine reported only http: https is running without a counter, never a zero.
	if len(batches) != 1 || len(batches[0]) != 2 || batches[0][0].Counter == nil || batches[0][1].Counter != nil || !batches[0][1].Up || batches[0][0].Epoch != "e1" {
		t.Fatalf("running batch %+v", batches)
	}
	f.now = f.now.Add(time.Second)
	f.trafErr = errors.New("socket")
	sampler.Sample(ctx)
	if len(batches) != 2 || !batches[1][0].Up || batches[1][0].Counter != nil {
		t.Fatalf("counter failure while running: %+v", batches[1])
	}
	f.now = f.now.Add(time.Second)
	f.rt = Runtime{}
	sampler.Sample(ctx)
	if len(batches) != 3 || batches[2][0].Up || batches[2][1].Up {
		t.Fatalf("stopped engine: %+v", batches[2])
	}
	// A rejected configuration is not sampled at all: nothing is known about the services.
	f.now = f.now.Add(time.Second)
	f.rt = Runtime{ConfigErrorCode: "bad"}
	sampler.Sample(ctx)
	if len(batches) != 3 {
		t.Fatal("an invalid configuration was recorded as observed services")
	}
}
