// Package metrics normalizes cumulative engine measurements without inventing missing observations.
package metrics

import (
	"errors"
	"strconv"
	"sync"
	"time"
)

type Counter struct {
	Upload   uint64
	Download uint64
}
type Sample struct {
	SampledAt        time.Time `json:"sampled_at"`
	ServiceID        string    `json:"service_id"`
	EngineEpoch      string    `json:"engine_epoch"`
	TelemetryEpoch   string    `json:"telemetry_epoch"`
	MeasurementScope string    `json:"measurement_scope"`
	UploadBytes      *string   `json:"upload_bytes"`
	DownloadBytes    *string   `json:"download_bytes"`
	UploadRate       *float64  `json:"upload_bytes_per_second"`
	DownloadRate     *float64  `json:"download_bytes_per_second"`
	// ActiveConnections is the engine-reported count of open routed connections on this
	// service inbound, excluding owner egress checks. Null when the engine API is not
	// connected or the service is not qualified; never inferred.
	ActiveConnections *int `json:"active_connections"`
	// ConnectionsUnavailableReason says why ActiveConnections is null when the
	// connection source is known to be unusable (for example "connection-source-unverifiable").
	ConnectionsUnavailableReason string `json:"connections_unavailable_reason,omitempty"`
	Complete                     bool   `json:"complete"`
	Stale                        bool   `json:"stale"`
	UnavailableReason            string `json:"unavailable_reason,omitempty"`
}
type previous struct {
	counter Counter
	time    time.Time
	epoch   string
}
type History struct {
	mu       sync.Mutex
	samples  []Sample
	previous map[string]previous
	epoch    uint64
}

func New() *History { return &History{previous: make(map[string]previous)} }
func (h *History) Add(service, engine string, c Counter, at time.Time) (Sample, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.previous[service]
	s := Sample{SampledAt: at, ServiceID: service, EngineEpoch: engine, MeasurementScope: "routed-application-bytes; excludes carrier/VM; not SIM billing", Complete: false}
	if ok && !at.After(p.time) {
		return s, errors.New("non-monotonic sample")
	}
	if !ok || p.epoch != engine || c.Upload < p.counter.Upload || c.Download < p.counter.Download {
		h.epoch++
	} else {
		elapsed := at.Sub(p.time).Seconds()
		up := float64(c.Upload-p.counter.Upload) / elapsed
		down := float64(c.Download-p.counter.Download) / elapsed
		s.UploadRate = &up
		s.DownloadRate = &down
		s.Complete = true
	}
	s.TelemetryEpoch = strconv.FormatUint(h.epoch, 10)
	u := strconv.FormatUint(c.Upload, 10)
	d := strconv.FormatUint(c.Download, 10)
	s.UploadBytes = &u
	s.DownloadBytes = &d
	h.previous[service] = previous{c, at, engine}
	h.samples = append(h.samples, s)
	if len(h.samples) > 900 {
		h.samples = h.samples[len(h.samples)-900:]
	}
	return s, nil
}
func (h *History) Read(now time.Time) []Sample {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := append([]Sample(nil), h.samples...)
	for i := range out {
		age := now.Sub(out[i].SampledAt)
		out[i].Stale = age > 3*time.Second
		if age > 10*time.Second {
			out[i].UploadRate = nil
			out[i].DownloadRate = nil
			out[i].UnavailableReason = "sample-expired"
		}
	}
	return out
}
func Unavailable(reason string) Sample {
	return Sample{SampledAt: time.Now().UTC(), MeasurementScope: "routed-application-bytes", UnavailableReason: reason, Stale: true}
}

// UnavailableAt is Unavailable with an explicit observation time.
func UnavailableAt(reason string, at time.Time) Sample {
	s := Unavailable(reason)
	s.SampledAt = at.UTC()
	return s
}
