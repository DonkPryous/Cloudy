package localapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/metrics"
)

// The measurement contract the panel relies on: engine_errors is gone (no reliable engine source
// exists), active_connections is an integer only when the engine reported it and null otherwise,
// and every unavailable state carries a reason.
func TestMetricsContractHasNoInventedFields(t *testing.T) {
	s := testServer(t)
	cookie, csrf := login(t, s)
	connections := 4
	rate := 10.0
	up, down := "7", "9"
	s.Measurements = func() any {
		return map[string]any{"samples": []metrics.Sample{
			{SampledAt: time.Now(), ServiceID: "http", UploadBytes: &up, DownloadBytes: &down, UploadRate: &rate, DownloadRate: &rate, ActiveConnections: &connections, Complete: true},
			{SampledAt: time.Now(), ServiceID: "socks", UploadBytes: &up, DownloadBytes: &down},
		}}
	}
	body := request(s, "GET", "/api/v1/metrics", "", readHeaders(cookie, csrf)).Body.String()
	if strings.Contains(body, "engine_errors") {
		t.Fatalf("engine_errors has no engine source and must not be published: %s", body)
	}
	var got struct {
		Samples []map[string]any `json:"samples"`
	}
	if e := json.Unmarshal([]byte(body), &got); e != nil || len(got.Samples) != 2 {
		t.Fatalf("%v %s", e, body)
	}
	if got.Samples[0]["active_connections"] != float64(4) {
		t.Fatalf("reported count lost: %v", got.Samples[0])
	}
	if v, present := got.Samples[1]["active_connections"]; !present || v != nil {
		t.Fatalf("an unreported count must be an explicit null: %v", got.Samples[1])
	}
	caps := request(s, "GET", "/api/v1/capabilities", "", readHeaders(cookie, csrf)).Body.String()
	if !strings.Contains(caps, `"engine_error_counters_available":false`) || !strings.Contains(caps, `"connection_counts_qualified_services":["http","https","socks"]`) || !strings.Contains(caps, `"connection_counts_qualified":false`) {
		t.Fatalf("capabilities overclaim: %s", caps)
	}
}

// A rejected stored configuration (Phase B C5) or an undecodable one yields an explicit reason
// instead of an empty list.
func TestInvalidStoredConfigurationPublishesAReasonThroughMetrics(t *testing.T) {
	s := testServer(t)
	cookie, csrf := login(t, s)
	sampler := metrics.NewSampler(metrics.Source{
		Runtime: func() metrics.Runtime {
			return metrics.Runtime{Running: false, ConfigErrorCode: "stored-config-invalid"}
		},
	}, nil)
	s.Measurements = func() any {
		return map[string]any{"samples": sampler.Fresh(context.Background(), 500*time.Millisecond)}
	}
	body := request(s, "GET", "/api/v1/metrics", "", readHeaders(cookie, csrf)).Body.String()
	if !strings.Contains(body, `"unavailable_reason":"stored-config-invalid"`) || strings.Contains(body, `"samples":[]`) {
		t.Fatalf("no explicit reason: %s", body)
	}
}

// Mirrors the controller wiring in cmd/cloudy: a stored configuration the controller rejected at load
// (Phase B) must read as "stored-config-invalid" on the metrics endpoint, not as an empty list.
func TestRejectedStoredConfigurationReadsAsStoredConfigInvalidInMetrics(t *testing.T) {
	s, _ := serverWithInvalidStoredConfig(t, invalidWireGuard)
	cookie, csrf := login(t, s)
	sampler := metrics.NewSampler(metrics.Source{
		Runtime: func() metrics.Runtime {
			snapshot := s.Controller.Snapshot()
			rt := metrics.Runtime{Running: snapshot.Observed == "running", Epoch: snapshot.EngineEpoch}
			if snapshot.ConfigError != nil {
				rt.ConfigErrorCode = snapshot.ConfigError.Code
			}
			return rt
		},
	}, nil)
	s.Measurements = func() any { return map[string]any{"samples": sampler.Fresh(context.Background(), 0)} }
	body := request(s, "GET", "/api/v1/metrics", "", readHeaders(cookie, csrf)).Body.String()
	if !strings.Contains(body, `"unavailable_reason":"stored-config-invalid"`) {
		t.Fatalf("rejected stored configuration not explained: %s", body)
	}
}
