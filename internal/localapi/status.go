package localapi

import (
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/engine"
	"github.com/DonkPryous/Cloudy/internal/hostaddr"
	"github.com/DonkPryous/Cloudy/internal/metrics"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"net/http"
	"strings"
	"time"
)

var transportNames = []string{config.TransportPrivate, config.TransportPublicWSS, config.TransportDirect}

func transportEnabled(c config.Config, name string) bool {
	t := c.Transports
	return name == config.TransportPrivate && t.Private.Enabled || name == config.TransportPublicWSS && t.PublicWSS.Enabled || name == config.TransportDirect && t.Direct.Enabled
}

func transportLabel(c config.Config, name string) string {
	switch {
	case name == config.TransportPrivate:
		return "Cloudflare private routing"
	case name == config.TransportPublicWSS:
		return "Cloudflare public WSS"
	case c.Transports.Direct.Variant == config.DirectVPSRelay:
		return "Direct (own VPS relay)"
	}
	return "Direct (router/LAN)"
}

// transportProfile and transportEndpoint name an enabled transport for the egress
// check and for clients.
func transportProfile(c config.Config, name string) string {
	if name == config.TransportDirect {
		return "direct-" + c.Transports.Direct.Variant
	}
	return "cloudflare-" + name
}

func transportEndpoint(c config.Config, name string) string {
	t := c.Transports
	switch name {
	case config.TransportPrivate:
		return t.Private.VirtualIP
	case config.TransportPublicWSS:
		return t.PublicWSS.Hostname
	}
	return t.Direct.Advertise
}

// forwardState is the state of an enabled transport: stopped, or unverified (the
// engine runs or is coming up; the controller does not verify remote reachability).
func forwardState(runtime supervisor.Snapshot) (state, reason string) {
	switch runtime.Observed {
	case "running":
		return "unverified", "Engine is running. Connector connectivity and destination-observed phone egress have not been verified by this controller."
	case "stopped":
		return "stopped", "Forwarding is not running."
	}
	return "unverified", "Forwarding is starting, recovering or degraded; remote reachability is not verified."
}

// stateDirectAbsent: direct/lan is enabled but the phone no longer owns its listen address.
// The engine runs without those inbounds (the other transports are unaffected) and the host-address
// guard re-renders when the address returns.
const stateDirectAbsent = "direct-lan-address-absent"

// hostAddresses is the phone's current address list (replaced in tests).
var hostAddresses = hostaddr.Addresses

func directAbsent(c config.Config) bool {
	addresses, e := hostAddresses()
	return e == nil && engine.DirectLANAbsent(c.Transports.Direct, addresses)
}

// transportStatus describes every enabled transport; with several the profile,
// label and endpoint join them (a different set is a different profile for the
// egress check).
func transportStatus(c config.Config, runtime supervisor.Snapshot) map[string]any {
	var profiles, labels, endpoints []string
	for _, name := range transportNames {
		if transportEnabled(c, name) {
			profiles, labels, endpoints = append(profiles, transportProfile(c, name)), append(labels, transportLabel(c, name)), append(endpoints, transportEndpoint(c, name))
		}
	}
	profile, label, endpoint := "none", "No remote transport selected", ""
	state, reason := "unconfigured", "Enable a private, public WSS or direct transport in configuration."
	if len(profiles) > 0 {
		profile, label, endpoint = strings.Join(profiles, "+"), strings.Join(labels, " + "), strings.Join(endpoints, ", ")
		state, reason = forwardState(runtime)
		if directAbsent(c) {
			state, reason = stateDirectAbsent, "The phone does not currently have the direct listen address; direct is not listening, the other transports are unaffected, and it resumes when the address returns."
		}
	}
	if runtime.ConfigError != nil {
		// The stored configuration was rejected at load: nothing is forwarded.
		state, reason = "invalid", runtime.ConfigError.Message
	}
	return map[string]any{"profile": profile, "profiles": profiles, "label": label, "endpoint": endpoint, "state": state, "reason": reason, "remote_probe_verified": false}
}
func (s *Server) status(w http.ResponseWriter) {
	raw, _ := s.Controller.Config()
	// Status must stay available when the stored configuration is rejected, even
	// when it cannot be parsed at all: the owner needs this view to repair it. The
	// reason is reported in controller.config_error and the top-level config_error.
	cfg, parseErr := config.Parse(raw)
	snapshot := s.Controller.Snapshot()
	var configIssue *supervisor.ConfigError
	if parseErr != nil {
		cfg = config.Config{}
		configIssue = structuralIssue(snapshot)
	}
	failures := 0
	for _, event := range snapshot.Events {
		if event.Code == "engine-failure" || event.Code == "host-address-guard-stop-failed" || event.Code == "host-address-policy-refresh-failed" {
			failures++
		}
	}
	transport := transportStatus(cfg, snapshot)
	profile, _ := transport["profile"].(string)
	egressView, egressCheck := s.egressView(profile, snapshot)
	// remote_probe_verified stays false: a local probe is not a Cloudflare-side verification.
	// local_egress_probe_verified is true only for fresh evidence observed through the engine's own inbound.
	transport["local_egress_probe_verified"] = false
	transport["verified_source"] = ""
	egressReason := "No owner-triggered egress check has succeeded since the controller started."
	if view, ok := egressView.(map[string]any); ok {
		source, _ := view["source"].(string)
		fresh := view["stale"] == false
		if fresh {
			transport["verified_source"] = source
			transport["local_egress_probe_verified"] = strings.HasPrefix(source, "engine-")
		}
		egressReason = "Local evidence from an owner-triggered check through " + source + ". It does not verify the remote Cloudflare path."
		if source == "controller-direct" {
			egressReason = "Local evidence from an owner-triggered check made directly by the controller. It shows phone-direct egress only, not the engine data path or the remote path."
		}
		if !fresh {
			egressReason = "The last owner-triggered egress check is stale; run it again."
		}
	} else if egressCheck["state"] == "failed" {
		egressReason = "The last owner-triggered egress check failed; no egress is verified."
	}
	s.json(w, 200, map[string]any{"controller": snapshot, "controller_uptime_seconds": int(time.Since(s.started).Seconds()), "controller_failures_recent": failures, "transport": transport, "last_verified_egress": egressView, "egress_check": egressCheck, "egress_reason": egressReason, "config_error": configIssue})
}

// structuralIssue is the config_error for a stored configuration that does not
// even parse. The supervisor normally recorded it already; the fallback covers a
// controller whose snapshot predates the damage.
func structuralIssue(snapshot supervisor.Snapshot) *supervisor.ConfigError {
	if snapshot.ConfigError != nil {
		return snapshot.ConfigError
	}
	code := "invalid-configuration-json"
	return &supervisor.ConfigError{Code: code, Message: config.Explain(code)}
}
func freshMeasurements(value any, now time.Time) any {
	source, ok := value.(map[string]any)
	if !ok {
		return value
	}
	samples, ok := source["samples"].([]metrics.Sample)
	if !ok {
		return value
	}
	fresh := append([]metrics.Sample(nil), samples...)
	for i := range fresh {
		age := now.Sub(fresh[i].SampledAt)
		if age > 3*time.Second {
			fresh[i].Stale = true
		}
		if age > 10*time.Second {
			fresh[i].UploadRate = nil
			fresh[i].DownloadRate = nil
			fresh[i].UnavailableReason = "sample-expired"
		}
	}
	result := map[string]any{}
	for key, v := range source {
		result[key] = v
	}
	result["samples"] = fresh
	return result
}
