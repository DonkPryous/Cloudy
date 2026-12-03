package localapi

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/metrics"
)

func TestInstancesMetricsAndPanelInfo(t *testing.T) {
	s := managedServer(t)
	clock := newClock()
	s.clock = clock.Now
	s.Info = PanelInfo{Version: "v-test", Debug: true}
	// One service has 90 observed seconds: 60 running with traffic, 30 stopped.
	start := clock.Now().Add(-2 * time.Minute)
	s.Archive.Record(start, []metrics.Observation{{ID: "https", Up: true, Epoch: "engine-epoch-sentinel", Counter: &metrics.Counter{}}})
	for i := 1; i <= 60; i++ {
		s.Archive.Record(start.Add(time.Duration(i)*time.Second), []metrics.Observation{{ID: "https", Up: true, Epoch: "engine-epoch-sentinel", Counter: &metrics.Counter{Upload: uint64(i) * 50, Download: uint64(i) * 100}}})
	}
	for i := 61; i <= 90; i++ {
		s.Archive.Record(start.Add(time.Duration(i)*time.Second), []metrics.Observation{{ID: "https"}})
	}
	o := newOwner(t, s)

	code, list := o.get("/api/v1/instances")
	items := list["instances"].([]any)
	if code != 200 || len(items) != 9 {
		t.Fatalf("instances %d %v", code, list)
	}
	var kinds []string
	for _, it := range items {
		m := it.(map[string]any)
		kinds = append(kinds, fmt.Sprint(m["id"], ":", m["kind"], ":", m["enabled"], ":", m["state"]))
	}
	if got := strings.Join(kinds, " "); got != "http:service:false:disabled https:service:false:disabled socks:service:false:disabled wireguard:service:false:disabled openvpn-udp:service:false:disabled openvpn-tcp:service:false:disabled private:transport:false:disabled public-wss:transport:false:disabled direct:transport:false:disabled" {
		t.Fatalf("instances %s", got)
	}

	code, sum := o.get("/api/v1/metrics/summary?instance=https")
	if code != 200 || sum["instance"] != "https" || sum["traffic_30d_up"] != float64(3000) || sum["traffic_total_down"] != float64(6000) || sum["since"] != float64(start.Unix()) {
		t.Fatalf("summary %d %v", code, sum)
	}
	if u := sum["uptime_30d"].(float64); u < 0.66 || u > 0.67 {
		t.Fatalf("uptime %v, want 60 of 90 s", u)
	}
	if sum["current_bps_up"] != nil || sum["unavailable"].(map[string]any)["current_bps_up"] != "not-running-now" {
		t.Fatalf("current rate of a stopped service: %v", sum)
	}

	// A service nobody sampled and a transport (no counters, no observed connectivity) answer null with reasons.
	_, none := o.get("/api/v1/metrics/summary?instance=socks")
	if none["uptime_30d"] != nil || none["traffic_total_up"] != nil || none["since"] != nil || none["unavailable"].(map[string]any)["uptime_30d"] != "no-samples" {
		t.Fatalf("invented figures: %v", none)
	}
	for _, id := range []string{"private", "public-wss", "direct"} {
		_, tr := o.get("/api/v1/metrics/summary?instance=" + id)
		u := tr["unavailable"].(map[string]any)
		if tr["uptime_30d"] != nil || tr["avg_bps_up_30d"] != nil || tr["traffic_30d_up"] != nil || u["uptime_30d"] != "transport-state-not-observed" || u["traffic_30d_up"] != "transport-counters-unavailable" || u["current_bps_down"] != "transport-counters-unavailable" {
			t.Fatalf("%s: %v", id, tr)
		}
	}

	code, h := o.get("/api/v1/metrics/history?instance=https&range=24h")
	points := h["points"].([]any)
	if code != 200 || h["resolution_seconds"] != float64(60) || len(points) < 2 || h["unavailable_reason"] != nil {
		t.Fatalf("24h history %d %v", code, h)
	}
	var up float64
	for _, p := range points {
		up += p.(map[string]any)["up_bytes"].(float64)
	}
	if up != 3000 {
		t.Fatalf("history bytes %v", up)
	}
	_, week := o.get("/api/v1/metrics/history?instance=https&range=7d")
	_, month := o.get("/api/v1/metrics/history?instance=https&range=30d")
	if week["resolution_seconds"] != float64(3600) || month["resolution_seconds"] != float64(3600) || len(month["points"].([]any)) == 0 {
		t.Fatalf("hour history %v %v", week, month)
	}
	_, empty := o.get("/api/v1/metrics/history?instance=socks&range=24h")
	_, tr := o.get("/api/v1/metrics/history?instance=direct&range=30d")
	if len(empty["points"].([]any)) != 0 || empty["unavailable_reason"] != "no-samples" || len(tr["points"].([]any)) != 0 || tr["unavailable_reason"] != "transport-counters-unavailable" {
		t.Fatalf("empty histories %v %v", empty, tr)
	}

	for path, want := range map[string]int{
		"/api/v1/metrics/summary":                         400,
		"/api/v1/metrics/summary?instance=nope":           404,
		"/api/v1/metrics/summary?instance=../../secrets":  404,
		"/api/v1/metrics/history?instance=https":          400,
		"/api/v1/metrics/history?instance=https&range=9d": 400,
		"/api/v1/metrics/history?range=24h":               400,
		"/api/v1/metrics/history?instance=nope&range=24h": 404,
	} {
		if code, _ := o.get(path); code != want {
			t.Fatalf("%s: %d, want %d", path, code, want)
		}
	}
	for _, body := range o.bodies {
		for _, leak := range []string{"engine-epoch-sentinel", "127.0.0.1", "engine-sentinel"} {
			if strings.Contains(body, leak) {
				t.Fatalf("a metrics response carries %q: %.200s", leak, body)
			}
		}
	}

	code, info := o.get("/api/v1/panel")
	if code != 200 || info["tls"] != false || info["debug"] != true || info["version"] != "v-test" || info["server_cert_sha256"] != nil || info["ca_sha256"] != nil {
		t.Fatalf("panel info %d %v", code, info)
	}
}

func TestPanelInfoOverTLSAndDebugDefault(t *testing.T) {
	plain := managedServer(t)
	if info := plain.panel(); info["debug"] != false || info["tls"] != false || info["version"] != "" {
		t.Fatalf("defaults %v", info)
	}
	s, _ := remoteServer(t)
	s.Info = PanelInfo{Version: "v1", ServerCertSHA256: "AA:BB", CASHA256: "CC:DD"}
	w := remoteLogin(s, goodPassword, lanHost, "192.168.1.9:1")
	cookie, csrf := w.Result().Cookies()[0].String(), jsonBody(t, w)["csrf_token"].(string)
	got := remoteRequest(s, "GET", "/api/v1/panel", "", lanHost, "192.168.1.9:1", readHeaders(cookie, csrf))
	var v map[string]any
	_ = json.Unmarshal(got.Body.Bytes(), &v)
	if got.Code != 200 || v["tls"] != true || v["debug"] != false || v["server_cert_sha256"] != "AA:BB" || v["ca_sha256"] != "CC:DD" {
		t.Fatalf("TLS panel info %d %v", got.Code, v)
	}
}

func TestNoQualificationStateIsReported(t *testing.T) {
	s := managedServer(t)
	o := newOwner(t, s)
	for _, path := range []string{"/api/v1/status", "/api/v1/capabilities", "/api/v1/diagnostics"} {
		if code, _ := o.get(path); code != 200 {
			t.Fatalf("%s: %d", path, code)
		}
	}
	for _, body := range o.bodies {
		if strings.Contains(body, "NOT_STARTED") || strings.Contains(body, "qualification\"") {
			t.Fatalf("a qualification state is still reported: %.200s", body)
		}
	}
}
