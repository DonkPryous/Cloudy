package metrics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func obs(up bool, epoch string, c *Counter) []Observation {
	return []Observation{{ID: "https", Up: up, Epoch: epoch, Counter: c}}
}

// feed records one observation per second for n seconds from start: the counters grow
// by perSecond bytes up and twice that down. It returns the time after the last one.
func feed(a *Archive, start time.Time, n int, up bool, epoch string, base Counter, perSecond uint64) time.Time {
	at := start
	for i := 1; i <= n; i++ {
		at = start.Add(time.Duration(i) * time.Second)
		c := Counter{base.Upload + uint64(i)*perSecond, base.Download + uint64(i)*2*perSecond}
		if up {
			a.Record(at, obs(true, epoch, &c))
		} else {
			a.Record(at, obs(false, "", nil)) // a stopped engine has no counters
		}
	}
	return at
}

func u64(p *uint64) uint64 {
	if p == nil {
		return 1<<64 - 1
	}
	return *p
}

func TestArchiveTrafficAndUptimeMath(t *testing.T) {
	a := NewArchive()
	a.Record(t0, obs(true, "e1", &Counter{}))
	end := feed(a, t0, 60, true, "e1", Counter{}, 100) // running for 60 s: 6000 up, 12000 down
	end = feed(a, end, 20, false, "", Counter{}, 0)    // forwarding stopped for 20 s
	s := a.Summary("https", end)
	if s.Uptime == nil || *s.Uptime < 0.749 || *s.Uptime > 0.751 {
		t.Fatalf("uptime %v, want 60 of 80 s", s.Uptime)
	}
	if u64(s.Traffic30dUp) != 6000 || u64(s.Traffic30dDn) != 12000 || u64(s.TotalUp) != 6000 || u64(s.TotalDown) != 12000 {
		t.Fatalf("traffic %d/%d total %d/%d", u64(s.Traffic30dUp), u64(s.Traffic30dDn), u64(s.TotalUp), u64(s.TotalDown))
	}
	if s.AvgUp == nil || *s.AvgUp < 99 || *s.AvgUp > 101 || *s.AvgDown < 199 || *s.AvgDown > 201 {
		t.Fatalf("average over running time: %v %v", s.AvgUp, s.AvgDown)
	}
	if s.Since == nil || *s.Since != t0.Unix() {
		t.Fatalf("since %v", s.Since)
	}
	if s.CurrentUp != nil || s.Unavailable["current_bps_up"] != ReasonNotRunningNow {
		t.Fatalf("a stopped instance reported a current rate: %+v", s)
	}
}

func TestArchiveCurrentRateWhileRunning(t *testing.T) {
	a := NewArchive()
	a.Record(t0, obs(true, "e1", &Counter{}))
	end := feed(a, t0, 5, true, "e1", Counter{}, 1000)
	s := a.Summary("https", end)
	if s.CurrentUp == nil || *s.CurrentUp != 1000 || *s.CurrentDown != 2000 {
		t.Fatalf("current rate %v %v", s.CurrentUp, s.CurrentDown)
	}
	if later := a.Summary("https", end.Add(rateAge+time.Second)); later.CurrentUp != nil {
		t.Fatal("a stale observation was shown as the current rate")
	}
}

func TestArchiveEpochResetNeverNegativeNorDoubled(t *testing.T) {
	a := NewArchive()
	a.Record(t0, obs(true, "e1", &Counter{}))
	end := feed(a, t0, 10, true, "e1", Counter{}, 100) // 1000 up in epoch e1
	// The engine restarts: counters start again from zero in epoch e2.
	end = feed(a, end, 10, true, "e2", Counter{}, 100) // 1000 more, counted once
	// Same epoch but a counter that went backwards is a reset too, never a negative delta.
	a.Record(end.Add(time.Second), obs(true, "e2", &Counter{Upload: 50, Download: 60}))
	s := a.Summary("https", end.Add(time.Second))
	if u64(s.TotalUp) != 1000+1000+50 || u64(s.TotalDown) != 2000+2000+60 {
		t.Fatalf("totals %d/%d", u64(s.TotalUp), u64(s.TotalDown))
	}
	if s.CurrentUp != nil {
		t.Fatal("a reset produced a rate")
	}
}

func TestArchiveGapCreditsNoTime(t *testing.T) {
	a := NewArchive()
	a.Record(t0, obs(true, "e1", &Counter{}))
	a.Record(t0.Add(time.Second), obs(true, "e1", &Counter{}))
	// The controller was not running for an hour: nothing is credited for it.
	a.Record(t0.Add(time.Hour), obs(true, "e1", &Counter{Upload: 10}))
	s := a.Summary("https", t0.Add(time.Hour))
	if s.Uptime == nil || *s.Uptime != 1 || u64(s.TotalUp) != 10 {
		t.Fatalf("uptime %v total %d", s.Uptime, u64(s.TotalUp))
	}
	_, points := a.History("https", 24*time.Hour, t0.Add(time.Hour))
	var seen int
	for _, p := range points {
		if p.UpFrac != nil {
			seen++
		}
	}
	if len(points) != 2 || seen != 1 {
		t.Fatalf("points %+v", points)
	}
}

func TestArchiveClockGoingBackwardsIsIgnored(t *testing.T) {
	a := NewArchive()
	a.Record(t0, obs(true, "e1", &Counter{}))
	a.Record(t0.Add(2*time.Second), obs(true, "e1", &Counter{Upload: 100}))
	a.Record(t0.Add(time.Second), obs(true, "e1", &Counter{Upload: 500}))
	if s := a.Summary("https", t0.Add(3*time.Second)); u64(s.TotalUp) != 100 {
		t.Fatalf("total %d after an out-of-order sample", u64(s.TotalUp))
	}
}

func TestArchiveRollUpAndResolutions(t *testing.T) {
	a := NewArchive()
	a.Record(t0, obs(true, "e1", &Counter{}))
	end := t0
	var up uint64
	for minute := 0; minute < 150; minute++ { // 2.5 hours, 10 bytes up per second
		end = feed(a, end, 60, true, "e1", Counter{Upload: up, Download: 2 * up}, 10)
		up += 600
	}
	minutes, mp := a.History("https", 24*time.Hour, end)
	hours, hp := a.History("https", 7*24*time.Hour, end)
	if minutes != MinuteResolution || hours != HourResolution {
		t.Fatalf("resolutions %d %d", minutes, hours)
	}
	var minuteSum, hourSum uint64
	for _, p := range mp {
		minuteSum += p.UpBytes
	}
	for _, p := range hp {
		hourSum += p.UpBytes
	}
	if minuteSum != up || hourSum != up || len(hp) < 3 || len(hp) > 4 || len(mp) < 149 {
		t.Fatalf("roll-up: minutes %d hours %d total %d (%d/%d points)", minuteSum, hourSum, up, len(mp), len(hp))
	}
	for _, p := range hp {
		if p.UpFrac == nil || *p.UpFrac != 1 {
			t.Fatalf("up fraction %v", p.UpFrac)
		}
	}
}

func TestArchiveBounds(t *testing.T) {
	a := NewArchive()
	// 40 days of one observation pair per hour: the stores keep 24 h of minutes and 30 days of hours.
	at := t0
	a.Record(at, obs(true, "e1", &Counter{}))
	for i := 1; i <= 40*24; i++ {
		at = t0.Add(time.Duration(i) * time.Hour)
		a.Record(at.Add(-time.Second), obs(true, "e1", &Counter{Upload: uint64(i)}))
		a.Record(at, obs(true, "e1", &Counter{Upload: uint64(i)}))
	}
	s := a.series["https"]
	if len(s.Minutes) > 1441 || len(s.Hours) > 721 || len(s.Hours) < 700 {
		t.Fatalf("%d minute and %d hour buckets", len(s.Minutes), len(s.Hours))
	}
	if sum := a.Summary("https", at); u64(sum.TotalUp) != 40*24 || u64(sum.Traffic30dUp) >= 40*24 {
		t.Fatalf("lifetime total %d must exceed the 30 day window %d", u64(sum.TotalUp), u64(sum.Traffic30dUp))
	}
	// Only ids that look like service ids are accepted, and only a few.
	a.Record(at.Add(time.Second), []Observation{{ID: "../../etc", Up: true}})
	for i := 0; i < 40; i++ {
		a.Record(at.Add(time.Second), []Observation{{ID: "svc-" + strings.Repeat("a", i%20) + string(rune('a'+i%26)), Up: true}})
	}
	if len(a.series) > maxInstances {
		t.Fatalf("%d instances", len(a.series))
	}
}

func TestArchiveSurvivesRestartAndHoldsNoSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics-history.json")
	a, e := OpenArchive(path)
	if e != nil {
		t.Fatal(e)
	}
	a.Record(t0, obs(true, "e1", &Counter{}))
	end := feed(a, t0, 30, true, "e1", Counter{}, 100)
	if e = a.Flush(end); e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "e1") || strings.Contains(string(raw), "epoch") || strings.Contains(string(raw), "127.0.0.1") {
		t.Fatalf("history file carries more than numbers: %s", raw)
	}
	if st, _ := os.Stat(path); os.PathSeparator == '/' && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	b, e := OpenArchive(path)
	if e != nil {
		t.Fatal(e)
	}
	// A new controller run has a new engine epoch: the first counters are new traffic, once.
	b.Record(end.Add(time.Minute), obs(true, "e2", &Counter{Upload: 40, Download: 80}))
	s := b.Summary("https", end.Add(time.Minute))
	if u64(s.TotalUp) != 3000+40 || u64(s.TotalDown) != 6000+80 || s.Since == nil || *s.Since != t0.Unix() {
		t.Fatalf("after restart: %d/%d since %v", u64(s.TotalUp), u64(s.TotalDown), s.Since)
	}
}

func TestArchiveWritesEveryFewMinutes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h.json")
	a, _ := OpenArchive(path)
	a.Record(t0, obs(true, "e1", &Counter{}))
	a.Record(t0.Add(time.Second), obs(true, "e1", &Counter{Upload: 1}))
	if _, e := os.Stat(path); e == nil {
		t.Fatal("written on every sample")
	}
	a.Record(t0.Add(flushEvery), obs(true, "e1", &Counter{Upload: 2}))
	if _, e := os.Stat(path); e != nil {
		t.Fatal("not written after the interval")
	}
}

func TestArchiveRejectsDamagedFiles(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"garbage":    "not json",
		"unknown":    `{"version":1,"instances":{},"extra":1}`,
		"version":    `{"version":9,"instances":{}}`,
		"bad-bucket": `{"version":1,"instances":{"https":{"since":1,"minutes":[[1,2,3]],"hours":[]}}}`,
		"ran>seen":   `{"version":1,"instances":{"https":{"since":1,"minutes":[[1,2,3,4,5]],"hours":[]}}}`,
		"bad-id":     `{"version":1,"instances":{"../x":{"since":1}}}`,
		"too-big":    `{"version":1,"instances":{},"pad":"` + strings.Repeat("a", maxArchiveFile) + `"}`,
	} {
		path := filepath.Join(dir, name)
		if e := os.WriteFile(path, []byte(content), 0o600); e != nil {
			t.Fatal(e)
		}
		a, e := OpenArchive(path)
		if e == nil || a == nil || len(a.series) != 0 {
			t.Fatalf("%s: error %v, %d instances", name, e, len(a.series))
		}
		a.Record(t0, obs(true, "e1", &Counter{})) // an unreadable history never blocks recording
	}
	if a, e := OpenArchive(filepath.Join(dir, "missing")); e != nil || len(a.series) != 0 {
		t.Fatalf("missing file: %v", e)
	}
}

func TestSummaryNullsCarryReasons(t *testing.T) {
	a := NewArchive()
	s := a.Summary("https", t0)
	if s.Since != nil || s.Uptime != nil || s.AvgUp != nil || s.TotalUp != nil || s.Traffic30dUp != nil {
		t.Fatalf("figures invented without samples: %+v", s)
	}
	for _, k := range []string{"uptime_30d", "avg_bps_up_30d", "current_bps_up", "traffic_30d_up", "traffic_total_down"} {
		if s.Unavailable[k] != ReasonNoSamples {
			t.Fatalf("%s: %q", k, s.Unavailable[k])
		}
	}
	// Observed but never running: uptime is a real zero, the average bandwidth has no basis.
	a.Record(t0, obs(false, "", nil))
	a.Record(t0.Add(time.Second), obs(false, "", nil))
	s = a.Summary("https", t0.Add(time.Second))
	if s.Uptime == nil || *s.Uptime != 0 || s.AvgUp != nil || s.Unavailable["avg_bps_up_30d"] != ReasonNeverRunning {
		t.Fatalf("never running: %+v", s)
	}
	tr := TransportSummary()
	if tr.Uptime != nil || tr.AvgUp != nil || tr.TotalUp != nil || tr.Unavailable["uptime_30d"] != ReasonNoTransportProbe || tr.Unavailable["traffic_30d_down"] != ReasonNoTransportBytes {
		t.Fatalf("transport summary: %+v", tr)
	}
}
