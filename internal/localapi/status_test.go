package localapi

import (
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/metrics"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"testing"
	"time"
)

func TestTransportProfilesNeverClaimUnmeasuredConnectivity(t *testing.T) {
	c := config.Defaults()
	s := supervisor.Snapshot{Observed: "running"}
	cases := []struct {
		cfg     config.Config
		profile string
	}{{c, "none"}}
	private := c
	private.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true}, VirtualIP: "172.30.255.254"}
	cases = append(cases, struct {
		cfg     config.Config
		profile string
	}{private, "cloudflare-private"})
	public := c
	public.Transports.PublicWSS = config.PublicWSS{Tunnel: config.Tunnel{Enabled: true}, Hostname: "proxy.example.com"}
	cases = append(cases, struct {
		cfg     config.Config
		profile string
	}{public, "cloudflare-public-wss"})

	for _, tc := range cases {
		got := transportStatus(tc.cfg, s)
		if got["profile"] != tc.profile || got["remote_probe_verified"] != false || got["state"] == "connected" {
			t.Fatal("profile or unverified state incorrect")
		}
		if got["reason"] == "" {
			t.Fatal("missing reachability reason")
		}
	}
}
func TestReadMetricsExpiresRatesWithoutMutatingSampler(t *testing.T) {
	rate := 123.0
	original := []metrics.Sample{{SampledAt: time.Now().Add(-20 * time.Second), UploadRate: &rate, DownloadRate: &rate}}
	value := freshMeasurements(map[string]any{"samples": original}, time.Now()).(map[string]any)
	got := value["samples"].([]metrics.Sample)[0]
	if !got.Stale || got.UploadRate != nil || got.DownloadRate != nil || got.UnavailableReason != "sample-expired" {
		t.Fatal("expired rates displayed live")
	}
	if original[0].UploadRate == nil {
		t.Fatal("sampler source mutated")
	}
}
