package metrics

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// Archive keeps bounded, secret-free history per instance (a service id) on the
// device: minute buckets for the last 24 hours, hour buckets for the last 30 days,
// the lifetime totals and when sampling began. A bucket holds traffic bytes and the
// time the instance was observed and observed running. Nothing else is stored: no
// client addresses, destinations or credentials.
type Archive struct {
	mu      sync.Mutex
	path    string
	series  map[string]*series
	dirty   bool
	flushed time.Time
}

const (
	archiveVersion = 1
	// MinuteResolution and HourResolution are the bucket widths in seconds.
	MinuteResolution = 60
	HourResolution   = 3600
	minuteRetention  = 24 * time.Hour
	hourRetention    = 30 * 24 * time.Hour
	// maxGap is the longest silence that still counts as continuous observation; a
	// longer one (the controller was not running, the clock jumped) credits no time.
	maxGap = 5 * time.Second
	// rateAge is how old the newest observation may be for a "current" bandwidth.
	rateAge        = 10 * time.Second
	flushEvery     = 10 * time.Minute
	maxArchiveFile = 4 << 20
	maxInstances   = 16
)

// Reasons published instead of a number when none exists.
const (
	ReasonNoSamples        = "no-samples"
	ReasonNeverRunning     = "never-running-in-window"
	ReasonNotRunningNow    = "not-running-now"
	ReasonNoTransportProbe = "transport-state-not-observed"
	ReasonNoTransportBytes = "transport-counters-unavailable"
)

// bucket is one time slice. Seen and Ran are milliseconds: observed, and observed
// running. It is stored as the array [t, up, down, seen, ran].
type bucket struct {
	T         int64
	Up, Down  uint64
	Seen, Ran uint32
}

func (b bucket) MarshalJSON() ([]byte, error) {
	return json.Marshal([]uint64{uint64(b.T), b.Up, b.Down, uint64(b.Seen), uint64(b.Ran)})
}

func (b *bucket) UnmarshalJSON(raw []byte) error {
	var a []uint64
	if e := json.Unmarshal(raw, &a); e != nil || len(a) != 5 || a[0] > 1<<40 || a[3] > 1<<32-1 || a[4] > a[3] {
		return errors.New("invalid history bucket")
	}
	*b = bucket{int64(a[0]), a[1], a[2], uint32(a[3]), uint32(a[4])}
	return nil
}

// series is one instance. The unexported fields are the last observation, kept in
// memory only: counters restart with every engine epoch, so no baseline outlives
// the process that read it.
type series struct {
	Since     int64    `json:"since"`
	TotalUp   uint64   `json:"total_up"`
	TotalDown uint64   `json:"total_down"`
	Minutes   []bucket `json:"minutes"`
	Hours     []bucket `json:"hours"`

	at      time.Time
	epoch   string
	counter *Counter
	rateUp  float64
	rateDn  float64
	rateOK  bool
}

type archiveFile struct {
	Version   int                `json:"version"`
	Instances map[string]*series `json:"instances"`
}

// Observation is one instance's state at one instant: Up when its forwarding was
// observed running, Counter the cumulative traffic since Epoch (nil when not read).
type Observation struct {
	ID      string
	Up      bool
	Epoch   string
	Counter *Counter
}

// NewArchive is an empty history that is never written to disk.
func NewArchive() *Archive { return &Archive{series: map[string]*series{}} }

// OpenArchive loads the history at path. A missing file is an empty history; an
// unreadable or oversized one yields an empty archive and an error, which the
// first write replaces.
func OpenArchive(path string) (*Archive, error) {
	a := NewArchive()
	a.path = path
	f, e := os.Open(path)
	if os.IsNotExist(e) {
		return a, nil
	}
	if e != nil {
		return a, errors.New("history file unreadable")
	}
	defer f.Close()
	var doc archiveFile
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if st, e := f.Stat(); e != nil || st.Size() > maxArchiveFile || d.Decode(&doc) != nil || doc.Version != archiveVersion || len(doc.Instances) > maxInstances {
		return a, errors.New("history file invalid; starting empty")
	}
	loaded := make(map[string]*series, len(doc.Instances))
	for id, s := range doc.Instances {
		if s == nil || !config.IDPattern.MatchString(id) || len(s.Minutes) > int(minuteRetention/(MinuteResolution*time.Second))+1 || len(s.Hours) > int(hourRetention/(HourResolution*time.Second))+1 {
			return a, errors.New("history file invalid; starting empty")
		}
		loaded[id] = s
	}
	a.series = loaded
	return a, nil
}

// Record adds one batch of observations taken at at. Traffic is the counter growth
// since the previous observation of the same engine epoch; a new epoch (an engine
// restart) or a counter that went backwards counts everything it now reads, once, so
// a reset never makes a negative or doubled delta. The interval since the previous
// observation is credited as observed time (and as running time when Up) only when
// it is short. The archive writes itself to disk every few minutes.
func (a *Archive) Record(at time.Time, observations []Observation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, o := range observations {
		s := a.series[o.ID]
		if s == nil {
			if len(a.series) >= maxInstances || !config.IDPattern.MatchString(o.ID) {
				continue
			}
			s = &series{}
			a.series[o.ID] = s
		}
		if !s.at.IsZero() && !at.After(s.at) {
			continue // the clock went back: keep what exists
		}
		s.observe(at, o)
	}
	a.dirty = true
	if a.flushed.IsZero() {
		a.flushed = at
	}
	if at.Sub(a.flushed) >= flushEvery {
		_ = a.flushLocked(at)
	}
}

func (s *series) observe(at time.Time, o Observation) {
	var up, down uint64
	var credit time.Duration
	continuous := !s.at.IsZero() && at.Sub(s.at) <= maxGap
	if continuous {
		credit = at.Sub(s.at)
	}
	s.rateOK = false
	if c := o.Counter; c != nil {
		if s.counter != nil && s.epoch == o.Epoch && c.Upload >= s.counter.Upload && c.Download >= s.counter.Download {
			up, down = c.Upload-s.counter.Upload, c.Download-s.counter.Download
			if continuous {
				secs := credit.Seconds()
				s.rateUp, s.rateDn, s.rateOK = float64(up)/secs, float64(down)/secs, true
			}
		} else {
			up, down = c.Upload, c.Download
		}
		s.epoch, s.counter = o.Epoch, c
	}
	s.at = at
	if s.Since == 0 {
		s.Since = at.Unix()
	}
	if credit == 0 && up == 0 && down == 0 {
		return
	}
	seen := uint32(credit.Milliseconds())
	ran := uint32(0)
	if o.Up {
		ran = seen
	}
	s.TotalUp += up
	s.TotalDown += down
	s.Minutes = addTo(s.Minutes, at, MinuteResolution, minuteRetention, up, down, seen, ran)
	s.Hours = addTo(s.Hours, at, HourResolution, hourRetention, up, down, seen, ran)
}

// addTo adds to the bucket containing at (appending it when new) and drops the
// buckets older than the retention.
func addTo(list []bucket, at time.Time, resolution int64, keep time.Duration, up, down uint64, seen, ran uint32) []bucket {
	start := at.Unix() / resolution * resolution
	if n := len(list); n > 0 && list[n-1].T == start {
		b := &list[n-1]
		b.Up, b.Down, b.Seen, b.Ran = b.Up+up, b.Down+down, b.Seen+seen, b.Ran+ran
	} else {
		list = append(list, bucket{start, up, down, seen, ran})
	}
	cutoff := at.Add(-keep).Unix()
	drop := 0
	for drop < len(list) && list[drop].T < cutoff {
		drop++
	}
	return list[drop:]
}

// Flush writes the history now (the controller calls it on shutdown).
func (a *Archive) Flush(now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.flushLocked(now)
}

func (a *Archive) flushLocked(now time.Time) error {
	if !a.dirty || a.path == "" {
		return nil
	}
	raw, e := json.Marshal(archiveFile{Version: archiveVersion, Instances: a.series})
	if e == nil && len(raw) > maxArchiveFile {
		e = errors.New("history exceeds its size bound")
	}
	if e == nil {
		e = secrets.AtomicWrite(a.path, raw)
	}
	if e != nil {
		return e
	}
	a.dirty, a.flushed = false, now
	return nil
}

// Summary is the figures of one instance over the last 30 days. A figure with no
// real source is nil and Unavailable names the reason, keyed by its JSON field name.
type Summary struct {
	Since        *int64            `json:"since"`
	Uptime       *float64          `json:"uptime_30d"`
	AvgUp        *float64          `json:"avg_bps_up_30d"`
	AvgDown      *float64          `json:"avg_bps_down_30d"`
	CurrentUp    *float64          `json:"current_bps_up"`
	CurrentDown  *float64          `json:"current_bps_down"`
	Traffic30dUp *uint64           `json:"traffic_30d_up"`
	Traffic30dDn *uint64           `json:"traffic_30d_down"`
	TotalUp      *uint64           `json:"traffic_total_up"`
	TotalDown    *uint64           `json:"traffic_total_down"`
	Unavailable  map[string]string `json:"unavailable"`
}

var (
	uptimeKeys  = []string{"uptime_30d"}
	rateKeys    = []string{"avg_bps_up_30d", "avg_bps_down_30d", "current_bps_up", "current_bps_down"}
	trafficKeys = []string{"traffic_30d_up", "traffic_30d_down", "traffic_total_up", "traffic_total_down"}
)

// none gives every key the same reason.
func (s *Summary) none(reason string, keys ...string) {
	for _, k := range keys {
		s.Unavailable[k] = reason
	}
}

// TransportSummary is the summary of a transport: its path carries no byte counters
// of its own and its connectivity is not observed, so every figure is null.
func TransportSummary() Summary {
	s := Summary{Unavailable: map[string]string{}}
	s.none(ReasonNoTransportProbe, uptimeKeys...)
	s.none(ReasonNoTransportBytes, append(rateKeys, trafficKeys...)...)
	return s
}

// Summary computes the figures of an instance at now. Uptime is the observed
// running time over the observed time; the average bandwidth is the traffic over
// the observed running time.
func (a *Archive) Summary(id string, now time.Time) Summary {
	a.mu.Lock()
	defer a.mu.Unlock()
	sum := Summary{Unavailable: map[string]string{}}
	s := a.series[id]
	if s == nil || s.Since == 0 {
		sum.none(ReasonNoSamples, append(append(uptimeKeys, rateKeys...), trafficKeys...)...)
		return sum
	}
	since, totalUp, totalDown := s.Since, s.TotalUp, s.TotalDown
	var up30, down30 uint64
	var seen, ran uint64
	cutoff := now.Add(-hourRetention).Unix()
	for _, b := range s.Hours {
		if b.T >= cutoff {
			up30, down30 = up30+b.Up, down30+b.Down
			seen, ran = seen+uint64(b.Seen), ran+uint64(b.Ran)
		}
	}
	sum.Since, sum.TotalUp, sum.TotalDown, sum.Traffic30dUp, sum.Traffic30dDn = &since, &totalUp, &totalDown, &up30, &down30
	if seen > 0 {
		u := float64(ran) / float64(seen)
		sum.Uptime = &u
	} else {
		sum.none(ReasonNoSamples, uptimeKeys...)
	}
	if ran > 0 {
		up, down := float64(up30)*1000/float64(ran), float64(down30)*1000/float64(ran)
		sum.AvgUp, sum.AvgDown = &up, &down
	} else {
		sum.none(ReasonNeverRunning, rateKeys[:2]...)
	}
	if s.rateOK && now.Sub(s.at) <= rateAge {
		up, down := s.rateUp, s.rateDn
		sum.CurrentUp, sum.CurrentDown = &up, &down
	} else {
		sum.none(ReasonNotRunningNow, rateKeys[2:]...)
	}
	return sum
}

// Point is one history bucket. UpFraction is the share of the bucket's observed
// time the instance was running.
type Point struct {
	T       int64    `json:"t"`
	UpBytes uint64   `json:"up_bytes"`
	DnBytes uint64   `json:"down_bytes"`
	UpFrac  *float64 `json:"up_fraction"`
}

// History returns the buckets of an instance that end within window (24h reads the
// minute buckets, longer windows the hour buckets) and their width in seconds.
func (a *Archive) History(id string, window time.Duration, now time.Time) (resolution int, points []Point) {
	a.mu.Lock()
	defer a.mu.Unlock()
	resolution = HourResolution
	var list []bucket
	if s := a.series[id]; s != nil {
		list = s.Hours
		if window <= minuteRetention {
			resolution, list = MinuteResolution, s.Minutes
		}
	} else if window <= minuteRetention {
		resolution = MinuteResolution
	}
	cutoff := now.Add(-window).Unix()
	points = []Point{}
	for _, b := range list {
		if b.T >= cutoff {
			points = append(points, Point{T: b.T, UpBytes: b.Up, DnBytes: b.Down, UpFrac: upFraction(b)})
		}
	}
	return resolution, points
}

// upFraction is the share of a bucket's observed time the instance ran; nil when
// the bucket holds traffic but no observed time.
func upFraction(b bucket) *float64 {
	if b.Seen == 0 {
		return nil
	}
	v := float64(b.Ran) / float64(b.Seen)
	return &v
}
