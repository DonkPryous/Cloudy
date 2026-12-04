package engine

import (
	"encoding/json"
	"errors"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/hostaddr"
	"strings"
	"testing"
)

func TestRenderSecureDefaultsAndAccounting(t *testing.T) {
	c := config.Defaults()
	c.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-token", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
	c.Services[0].Enabled = true
	c.Services[0].Users = []config.User{{ID: "owner", Username: "owner", PasswordRef: "owner-key"}}
	opts := Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)}
	if _, err := Render(c, nil, opts); err == nil {
		t.Fatal("missing secrets accepted")
	}
	raw, err := Render(c, map[string]string{"cf-token": fixtureTunnelToken(c.Transports.Private.Tunnel), "owner-key": "test-only-proxy-password"}, opts)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["log"].(map[string]any)["disabled"] != true {
		t.Fatal("logs enabled")
	}
	services := doc["services"].([]any)
	api := services[0].(map[string]any)
	if api["listen"] != "127.0.0.1" || api["dashboard"] != false {
		t.Fatal("unsafe API")
	}
	stats := doc["experimental"].(map[string]any)["v2ray_api"].(map[string]any)
	if !strings.HasPrefix(stats["listen"].(string), "unix://") {
		t.Fatal("TCP stats")
	}
	tags := stats["stats"].(map[string]any)["outbounds"].([]any)
	if len(tags) != 1 || tags[0] != "egress-http" {
		t.Fatal("carrier counted")
	}
	rules := doc["route"].(map[string]any)["rules"].([]any)
	if rules[0].(map[string]any)["outbound"] != "carrier" {
		t.Fatal("missing narrow transport rule")
	}
	if rules[1].(map[string]any)["action"] != "reject" || rules[1].(map[string]any)["inbound"].([]any)[0] != "cf-private" {
		t.Fatal("transport inbound must be denied everything not explicitly routed")
	}
	if rules[2].(map[string]any)["action"] != "resolve" {
		t.Fatal("resolution must precede filtering")
	}
	if rules[len(rules)-1].(map[string]any)["action"] != "reject" {
		t.Fatal("default not denied")
	}
	if strings.Contains(string(raw), "insecure\": true") {
		t.Fatal("TLS verification disabled")
	}
}

func TestRenderDeniesEveryCurrentHostAddress(t *testing.T) {
	c := config.Defaults()
	c.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-token", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
	c.Services[0].Enabled = true
	c.Services[0].Users = []config.User{{ID: "owner", Username: "owner", PasswordRef: "owner-key"}}
	raw, e := Render(c, map[string]string{"cf-token": fixtureTunnelToken(c.Transports.Private.Tunnel), "owner-key": "test-only"}, Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)})
	if e != nil {
		t.Fatal(e)
	}
	addresses, e := hostaddr.Addresses()
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	if e = json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	blocked := map[string]bool{}
	for _, r := range doc["route"].(map[string]any)["rules"].([]any) {
		rule := r.(map[string]any)
		if rule["action"] != "reject" {
			continue
		}
		if prefixes, ok := rule["ip_cidr"].([]any); ok {
			for _, prefix := range prefixes {
				blocked[prefix.(string)] = true
			}
		}
	}
	for _, address := range addresses {
		suffix := "/128"
		if address.Is4() {
			suffix = "/32"
		}
		if !blocked[address.String()+suffix] {
			t.Fatal("a current host address is absent from the rejection policy")
		}
	}
}
func TestCloudflareModesAreNarrow(t *testing.T) {
	c := config.Defaults()
	c.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-token", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
	c.Services[0].Enabled = true
	c.Services[0].Users = []config.User{{ID: "owner", Username: "owner", PasswordRef: "owner-key"}}
	opts := Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)}
	secrets := map[string]string{"cf-token": fixtureTunnelToken(c.Transports.Private.Tunnel), "owner-key": "test-only-password"}
	raw, e := Render(c, secrets, opts)
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	json.Unmarshal(raw, &doc)
	rules := doc["route"].(map[string]any)["rules"].([]any)
	first := rules[0].(map[string]any)
	if first["override_address"] != "127.0.0.1" || first["ip_cidr"].([]any)[0] != "172.30.255.254/32" {
		t.Fatal("broad private route")
	}
	tunnel := c.Transports.Private.Tunnel
	c.Transports.Private = config.Private{}
	c.Transports.PublicWSS = config.PublicWSS{Tunnel: tunnel, Hostname: "proxy.example.com"}
	if _, e = Render(c, secrets, opts); e == nil {
		t.Fatal("public plaintext proxy permitted")
	}
	c.Services[0].Enabled = false
	c.Services[1].Enabled = true
	c.Services[1].Users = c.Services[0].Users
	c.Services[1].CertificateRef = "tls-cert"
	c.Services[1].PrivateKeyRef = "tls-key"
	secrets["tls-cert"] = "test-only-certificate"
	secrets["tls-key"] = "test-only-key"
	if _, e = Render(c, secrets, opts); e != nil {
		t.Fatal(e)
	}
	carrier, e := RenderCarrier(c)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(carrier), "127.0.0.1:18081") || !strings.Contains(string(carrier), "127.0.0.1:18443") {
		t.Fatal("carrier target must be fixed private TLS listener")
	}
}
func TestConfigurableCarrierPort(t *testing.T) {
	c := config.Defaults()
	c.Transports.PublicWSS = config.PublicWSS{Tunnel: config.Tunnel{Enabled: true, TokenRef: "test-token", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, Hostname: "cloudy.example.com", CarrierPort: 48081}
	c.Services[1].Enabled = true
	c.Services[1].Port = 48443
	c.Services[1].Users = []config.User{{ID: "test-owner", Username: "test-owner", PasswordRef: "test-password"}}
	c.Services[1].CertificateRef = "test-cert"
	c.Services[1].PrivateKeyRef = "test-key"
	raw, e := RenderCarrier(c)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(raw), "127.0.0.1:48081") || !strings.Contains(string(raw), "127.0.0.1:48443") {
		t.Fatal("custom ports not rendered")
	}
	c.Services[1].Port = 48081
	if config.Validate(c) == nil {
		t.Fatal("service may collide with carrier")
	}
}

// TestCarrierTargetFollowsInner: the same carrier forwards to the TLS proxy by
// default and to the plain HTTP proxy only in the acknowledged inner http mode;
// the panel and engine API ports are never a target.
func TestCarrierTargetFollowsInner(t *testing.T) {
	c := config.Defaults()
	c.Transports.PublicWSS = config.PublicWSS{Tunnel: config.Tunnel{Enabled: true, TokenRef: "test-token", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, Hostname: "cloudy.example.com"}
	users := []config.User{{ID: "test-owner", Username: "test-owner", PasswordRef: "test-password"}}
	c.Services[0].Enabled, c.Services[0].Users = true, users
	c.Services[1].Enabled, c.Services[1].Users, c.Services[1].CertificateRef, c.Services[1].PrivateKeyRef = true, users, "test-cert", "test-key"
	target := func() string {
		t.Helper()
		raw, e := RenderCarrier(c)
		if e != nil {
			t.Fatal(e)
		}
		for _, port := range []string{"18888", "18889", "18890"} {
			if strings.Contains(string(raw), "127.0.0.1:"+port) {
				t.Fatalf("carrier reaches management port %s", port)
			}
		}
		return string(raw)
	}
	c.Services[0].Enabled = false
	if got := target(); !strings.Contains(got, "127.0.0.1:18443") || !strings.Contains(got, `"path": "/ws"`) || strings.Contains(got, "127.0.0.1:18080") {
		t.Fatalf("tls mode: %s", got)
	}
	c.Services[0].Enabled, c.Services[1].Enabled = true, false
	c.Transports.PublicWSS.Inner = config.PublicWSSInnerHTTP
	if _, e := RenderCarrier(c); !errors.Is(e, config.ErrPublicWSSInsecure) {
		t.Fatalf("plain mode without the acknowledgement: %v", e)
	}
	c.Transports.PublicWSS.InsecureAccepted = true
	if got := target(); !strings.Contains(got, "127.0.0.1:18080") || strings.Contains(got, "127.0.0.1:18443") || !strings.Contains(got, "inner-http-proxy") {
		t.Fatalf("plain mode: %s", got)
	}
	secrets := map[string]string{"test-token": fixtureTunnelToken(c.Transports.PublicWSS.Tunnel), "test-password": "test-only-password"}
	if _, e := Render(c, secrets, Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)}); e != nil {
		t.Fatalf("plain mode engine: %v", e)
	}
}

// vpnFixture enables http plus the requested VPN services over the Cloudflare private transport.
func vpnFixture(wg, ovpnUDP, ovpnTCP bool) (config.Config, map[string]string) {
	c := config.Defaults()
	secrets := map[string]string{"owner-key": "test-only", "wg-key": "test-only", "tls-cert": "test-only", "tls-key": "test-only", "ca": "test-only"}
	c.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-token", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
	secrets["cf-token"] = fixtureTunnelToken(c.Transports.Private.Tunnel)
	for i := range c.Services {
		s := &c.Services[i]
		users := []config.User{{ID: "owner", Username: "owner", PasswordRef: "owner-key"}}
		switch s.ID {
		case "http":
			s.Enabled, s.Users = true, users
		case "wireguard":
			if wg {
				s.Enabled, s.PrivateKeyRef, s.WildcardUDPBindAccepted = true, "wg-key", true
				s.Peers = []config.Peer{{ID: "p", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", AllowedIPs: []string{"10.73.0.2/32"}}}
			}
		case "openvpn-udp", "openvpn-tcp":
			if (s.ID == "openvpn-udp" && ovpnUDP) || (s.ID == "openvpn-tcp" && ovpnTCP) {
				s.Enabled, s.Users = true, users
				s.CertificateRef, s.PrivateKeyRef, s.ClientCARef = "tls-cert", "tls-key", "ca"
			}
		}
	}
	return c, secrets
}

func renderRules(t *testing.T, c config.Config, secrets map[string]string) []map[string]any {
	t.Helper()
	raw, e := Render(c, secrets, Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)})
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	if e = json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	dns := doc["dns"].(map[string]any)
	if dns["disable_cache"] != true {
		t.Fatal("top-level DNS cache must be disabled so hijacked answers are never shared across clients")
	}
	out := []map[string]any{}
	for _, r := range doc["route"].(map[string]any)["rules"].([]any) {
		out = append(out, r.(map[string]any))
	}
	return out
}

func ruleInbounds(rule map[string]any) []string {
	out := []string{}
	list, _ := rule["inbound"].([]any)
	for _, v := range list {
		out = append(out, v.(string))
	}
	return out
}

func TestNoHijackDNSWithoutVPNService(t *testing.T) {
	c, secrets := vpnFixture(false, false, false)
	for _, r := range renderRules(t, c, secrets) {
		if r["action"] == "hijack-dns" {
			t.Fatal("hijack-dns rendered without an enabled VPN service")
		}
	}
}

func TestHijackDNSOnlyEnabledVPNInboundsAndOrdering(t *testing.T) {
	cases := []struct {
		name         string
		wg, udp, tcp bool
		want         []string
	}{
		{"wg-only", true, false, false, []string{"svc-wireguard"}},
		{"openvpn-udp-only", false, true, false, []string{"svc-openvpn-udp"}},
		{"openvpn-tcp-only", false, false, true, []string{"svc-openvpn-tcp"}},
		{"all-vpn", true, true, true, []string{"svc-wireguard", "svc-openvpn-udp", "svc-openvpn-tcp"}},
		{"wg-and-openvpn-udp", true, true, false, []string{"svc-wireguard", "svc-openvpn-udp"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, secrets := vpnFixture(tc.wg, tc.udp, tc.tcp)
			rules := renderRules(t, c, secrets)
			hijack, resolve, lastTransport := -1, -1, -1
			count := 0
			for i, r := range rules {
				for _, in := range ruleInbounds(r) {
					if in == "cf-private" {
						lastTransport = i
					}
				}
				switch r["action"] {
				case "hijack-dns":
					hijack = i
					count++
				case "resolve":
					resolve = i
				}
			}
			if count != 1 {
				t.Fatalf("expected exactly one hijack-dns rule, got %d", count)
			}
			if lastTransport < 0 || resolve < 0 {
				t.Fatal("fixture lacks transport or resolve rules")
			}
			if !(lastTransport < hijack && hijack < resolve) {
				t.Fatalf("order wrong: last transport %d, hijack %d, resolve %d", lastTransport, hijack, resolve)
			}
			rule := rules[hijack]
			got := ruleInbounds(rule)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("hijack inbounds %v, want only enabled VPN inbounds %v", got, tc.want)
			}
			ports, _ := rule["port"].([]any)
			if len(ports) != 1 || ports[0] != float64(53) {
				t.Fatalf("hijack-dns must match exactly port 53, got %v", rule["port"])
			}
			for _, in := range got {
				if in == "svc-http" || in == "cf-private" {
					t.Fatalf("hijack-dns must not match %s", in)
				}
			}
		})
	}
}
