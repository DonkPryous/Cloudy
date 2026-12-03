package metrics

import (
	"testing"
	"time"
)

func TestEpochRateAndMissingMeasurements(t *testing.T) {
	h := New()
	now := time.Now()
	a, e := h.Add("http", "first", Counter{100, 200}, now)
	if e != nil || a.UploadRate != nil || a.Complete {
		t.Fatal("first sample invented rate")
	}
	b, e := h.Add("http", "first", Counter{300, 800}, now.Add(2*time.Second))
	if e != nil || *b.UploadRate != 100 || *b.DownloadRate != 300 {
		t.Fatal("incorrect measured rate")
	}
	reset, e := h.Add("http", "second", Counter{10, 20}, now.Add(3*time.Second))
	if e != nil || reset.Complete || reset.UploadRate != nil || reset.TelemetryEpoch == a.TelemetryEpoch {
		t.Fatal("restart continuity fabricated")
	}
	stale := h.Read(now.Add(20 * time.Second))
	if stale[0].UploadRate != nil || !stale[0].Stale || stale[0].UnavailableReason == "" {
		t.Fatal("stale value presented as live")
	}
}
func TestHistoryBounded(t *testing.T) {
	h := New()
	now := time.Now()
	for i := 0; i < 1001; i++ {
		_, e := h.Add("socks", "epoch", Counter{uint64(i), uint64(i)}, now.Add(time.Duration(i)*time.Second))
		if e != nil {
			t.Fatal(e)
		}
	}
	if len(h.Read(now)) != 900 {
		t.Fatal("unbounded history")
	}
}
