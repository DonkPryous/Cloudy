package config

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func privateTransport() Private {
	return Private{Tunnel: Tunnel{Enabled: true, TokenRef: "cf-token", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
}

func TestConfigRejectsUnsafeInput(t *testing.T) {
	c := Defaults()
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	c.Services[0].Enabled = true
	if Validate(c) == nil {
		t.Fatal("unconfigured proxy enabled")
	}
	c.Transports.Private = privateTransport()
	c.Services[0].Users = []User{{ID: "owner", Username: "owner", PasswordRef: "owner-key"}}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	c.Services[0].Port = 18888
	if Validate(c) == nil {
		t.Fatal("management port accepted")
	}
	if _, err := Decode([]byte(`{"version":2,"shell":"id"}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := Decode([]byte(`{"version":2} {"version":2}`)); err == nil {
		t.Fatal("multiple documents accepted")
	}
}

func wireGuardConfig() Config {
	c := Defaults()
	c.Transports.Private = privateTransport()
	for i := range c.Services {
		if c.Services[i].ID == "wireguard" {
			c.Services[i].Enabled = true
			c.Services[i].PrivateKeyRef = "wg-key"
			c.Services[i].Peers = []Peer{{ID: "p", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", AllowedIPs: []string{"10.73.0.2/32"}}}
		}
	}
	return c
}

func TestWireGuardRequiresWildcardUDPBindAcknowledgement(t *testing.T) {
	c := wireGuardConfig()
	if err := Validate(c); !errors.Is(err, ErrWildcardUDPBind) {
		t.Fatalf("unacknowledged WireGuard accepted: %v", err)
	}
	if ErrWildcardUDPBind.Error() != "wireguard-wildcard-udp-bind-unacknowledged" {
		t.Fatal("error code must remain stable")
	}
	for i := range c.Services {
		if c.Services[i].ID == "wireguard" {
			c.Services[i].WildcardUDPBindAccepted = true
		}
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	// Defaults and a disabled WireGuard service never need the acknowledgement.
	if err := Validate(Defaults()); err != nil {
		t.Fatal(err)
	}
	for _, s := range Defaults().Services {
		if s.WildcardUDPBindAccepted {
			t.Fatal("acknowledgement must default to false")
		}
	}
}

func TestWildcardUDPBindAcknowledgementIsWireGuardOnlyAndDecoded(t *testing.T) {
	c := Defaults()
	c.Services[0].WildcardUDPBindAccepted = true // http
	if Validate(c) == nil {
		t.Fatal("acknowledgement accepted on a non-WireGuard service")
	}
	raw := `{"version":2,"services":[{"id":"wireguard","enabled":true,"port":51821,"private_key_ref":"wg-key","wildcard_udp_bind_accepted":false,"peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.73.0.2/32"]}]}],"transports":{"private":{"enabled":true,"token_ref":"cf-token","account_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tunnel_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","virtual_ip":"172.30.255.254","policy_verified":true}}}`
	if _, err := Decode([]byte(raw)); !errors.Is(err, ErrWildcardUDPBind) {
		t.Fatalf("decode must surface the stable error, got %v", err)
	}
}

func TestOnlyCloudflareIsATransport(t *testing.T) {
	c := Defaults()
	c.Services[0].Enabled = true
	c.Services[0].Users = []User{{ID: "owner", Username: "owner", PasswordRef: "owner-key"}}
	if err := Validate(c); !errors.Is(err, ErrTransportRequired) || ErrorCode(err) != "transport-missing" {
		t.Fatalf("enabled service without a transport accepted: %v", err)
	}
	c.Transports.Private = privateTransport()
	c.Transports.Private.PolicyVerified = false
	if err := Validate(c); !errors.Is(err, ErrPolicyUnverified) || ErrorCode(err) != "cloudflare-policy-unverified" {
		t.Fatalf("unverified policy accepted: %v", err)
	}
	c.Transports.Private = privateTransport()
	c.Transports.Private.TunnelID = ""
	if err := Validate(c); !errors.Is(err, ErrCloudflareTargetPins) || ErrorCode(err) != "cloudflare-target-incomplete" {
		t.Fatalf("missing target pins accepted: %v", err)
	}
	c.Transports.Private = privateTransport()
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	for _, s := range Defaults().Services {
		if s.ID == "tailscale-exit" {
			t.Fatal("tailscale-exit must not be a default service")
		}
	}
	c.Services = append(c.Services, Service{ID: "tailscale-exit", Enabled: false})
	if Validate(c) == nil {
		t.Fatal("tailscale-exit is an unknown service now")
	}
}

func TestErrorCodesAreStableAndExplained(t *testing.T) {
	for err, code := range map[error]string{
		ErrWildcardUDPBind:      "wireguard-wildcard-udp-bind-unacknowledged",
		ErrTransportRequired:    "transport-missing",
		ErrServiceUnreachable:   "service-unreachable",
		ErrTunnelShared:         "cloudflare-tunnel-shared",
		ErrPublicWSSInsecure:    "public-wss-insecure-unacknowledged",
		ErrDirectExposure:       "direct-exposure-unacknowledged",
		ErrDirectCleartext:      "direct-cleartext-unacknowledged",
		ErrDirectTarget:         "direct-target-incomplete",
		ErrPolicyUnverified:     "cloudflare-policy-unverified",
		ErrCloudflareTargetPins: "cloudflare-target-incomplete",
		ErrTailscaleRemoved:     "tailscale-removed",
		ErrSecretUnavailable:    "required-secret-unavailable",
		errors.New("anything"):  "configuration-invalid",
	} {
		if got := ErrorCode(err); got != code {
			t.Fatalf("%v -> %q, want %q", err, got, code)
		}
		if Explain(code) == "" {
			t.Fatalf("no explanation for %s", code)
		}
	}
	if ErrorCode(nil) != "" || SpecificCode(errors.New("anything")) != "" || SpecificCode(ErrWildcardUDPBind) == "" {
		t.Fatal("specific code mapping wrong")
	}
	if !strings.Contains(Explain(ErrWildcardUDPBind.Error()), "wildcard_udp_bind_accepted") || !strings.Contains(Explain(ErrWildcardUDPBind.Error()), "51821") {
		t.Fatal("wildcard explanation must name the port and the acknowledgement field")
	}
}

const legacyDisabled = `{"version":1,"services":[{"id":"http","enabled":false,"port":18080},{"id":"tailscale-exit","enabled":false,"port":0}],"tailscale":{"enabled":false,"hostname":"cloudy","tag":"tag:cloudy","policy_verified":false},"cloudflare":{"enabled":false,"policy_verified":false}}`

func TestStoredTailscaleRemnantsAreCompatible(t *testing.T) {
	c, err := Decode([]byte(legacyDisabled))
	if err != nil {
		t.Fatalf("disabled legacy block must load: %v", err)
	}
	if len(c.Services) != 1 || c.Services[0].ID != "http" {
		t.Fatalf("tailscale-exit must be dropped: %+v", c.Services)
	}
	normalized := Normalize([]byte(legacyDisabled))
	if strings.Contains(string(normalized), "tailscale") {
		t.Fatalf("normalized config still mentions tailscale: %s", normalized)
	}
	if _, err = Decode(normalized); err != nil {
		t.Fatal(err)
	}
	clean := []byte(`{"version":2,"services":[],"transports":{}}`)
	if string(Normalize(clean)) != string(clean) {
		t.Fatal("configuration without legacy elements must be returned byte-for-byte")
	}
	for name, raw := range map[string]string{
		"enabled transport": strings.Replace(legacyDisabled, `"tailscale":{"enabled":false`, `"tailscale":{"enabled":true`, 1),
		"enabled exit":      strings.Replace(legacyDisabled, `"id":"tailscale-exit","enabled":false`, `"id":"tailscale-exit","enabled":true`, 1),
		"unreadable block":  strings.Replace(legacyDisabled, `"tailscale":{"enabled":false,"hostname":"cloudy","tag":"tag:cloudy","policy_verified":false}`, `"tailscale":"yes"`, 1),
	} {
		if _, err = Decode([]byte(raw)); !errors.Is(err, ErrTailscaleRemoved) {
			t.Fatalf("%s must be an invalid stored config, got %v", name, err)
		}
		if parsed, perr := Parse([]byte(raw)); perr != nil || len(parsed.Services) != 1 {
			t.Fatalf("%s must still be displayable: %v", name, perr)
		}
	}
	// Anything else unknown stays refused.
	if _, err = Decode([]byte(`{"version":2,"tailscaled":{}}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	var out map[string]any
	if json.Unmarshal(Normalize([]byte(legacyDisabled)), &out) != nil {
		t.Fatal("normalized output must stay valid JSON")
	}
}
