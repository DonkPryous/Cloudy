package localapi

import (
	"net/http"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/metrics"
)

// An instance is what statistics are kept and shown for: each service, and each
// transport (an entry path into the same services).
const (
	kindService   = "service"
	kindTransport = "transport"
)

var historyRanges = map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

// instanceKind classifies an instance id; ok is false for an id that is neither.
func instanceKind(id string) (kind string, ok bool) {
	if _, known := config.ServiceLabels[id]; known {
		return kindService, true
	}
	for _, name := range transportNames {
		if id == name {
			return kindTransport, true
		}
	}
	return "", false
}

// instances lists every service and transport with its switch and state.
func (s *Server) instances(w http.ResponseWriter) {
	raw, _ := s.Controller.Config()
	cfg, _ := config.Parse(raw) // structure only: a rejected configuration is still listed
	snapshot := s.Controller.Snapshot()
	state := func(enabled bool, running string) string {
		switch {
		case snapshot.ConfigError != nil:
			return "invalid"
		case !enabled:
			return "disabled"
		}
		return running
	}
	list := []map[string]any{}
	for _, id := range config.ServiceOrder {
		enabled := false
		if i := cfg.ServiceIndex(id); i >= 0 {
			enabled = cfg.Services[i].Enabled
		}
		list = append(list, map[string]any{"id": id, "kind": kindService, "label": config.ServiceLabels[id], "enabled": enabled, "state": state(enabled, snapshot.Observed)})
	}
	for _, name := range transportNames {
		enabled := transportEnabled(cfg, name)
		forwarding, _ := forwardState(snapshot)
		if name == config.TransportDirect && directAbsent(cfg) {
			forwarding = stateDirectAbsent
		}
		list = append(list, map[string]any{"id": name, "kind": kindTransport, "label": transportLabel(cfg, name), "enabled": enabled, "state": state(enabled, forwarding)})
	}
	s.json(w, 200, map[string]any{"instances": list})
}

// instanceParam reads ?instance=ID, answering the request itself when it is missing or unknown.
func (s *Server) instanceParam(w http.ResponseWriter, r *http.Request) (id, kind string, ok bool) {
	if id = r.URL.Query().Get("instance"); id == "" {
		s.fail(w, 400, "instance-required")
		return "", "", false
	}
	if kind, ok = instanceKind(id); !ok {
		s.fail(w, 404, "instance-not-found")
	}
	return id, kind, ok
}

// metricsSummary answers the 30-day figures of one instance. A transport has no byte
// counters and no observed connectivity yet, so its figures are null with a reason.
func (s *Server) metricsSummary(w http.ResponseWriter, r *http.Request) {
	id, kind, ok := s.instanceParam(w, r)
	if !ok {
		return
	}
	summary := metrics.TransportSummary()
	if kind == kindService {
		summary = s.Archive.Summary(id, s.now())
	}
	s.json(w, 200, struct {
		Instance string `json:"instance"`
		metrics.Summary
	}{id, summary})
}

// metricsHistory answers the buckets of one instance: minutes for 24h, hours for 7d and 30d.
func (s *Server) metricsHistory(w http.ResponseWriter, r *http.Request) {
	id, kind, ok := s.instanceParam(w, r)
	if !ok {
		return
	}
	window, known := historyRanges[r.URL.Query().Get("range")]
	if !known {
		s.fail(w, 400, "range-invalid")
		return
	}
	body := map[string]any{"instance": id}
	resolution, points := metrics.HourResolution, []metrics.Point{}
	switch {
	case kind == kindTransport:
		body["unavailable_reason"] = metrics.ReasonNoTransportBytes
	default:
		if resolution, points = s.Archive.History(id, window, s.now()); len(points) == 0 {
			body["unavailable_reason"] = metrics.ReasonNoSamples
		}
	}
	body["resolution_seconds"], body["points"] = resolution, points
	s.json(w, 200, body)
}

// panel describes this panel: whether it is served over TLS and, then, the
// fingerprints a browser shows (server certificate) and of the CA to install.
func (s *Server) panel() map[string]any {
	out := map[string]any{"tls": s.remote(), "debug": s.Info.Debug, "version": s.Info.Version}
	if s.remote() {
		out["server_cert_sha256"], out["ca_sha256"] = s.Info.ServerCertSHA256, s.Info.CASHA256
	}
	return out
}
