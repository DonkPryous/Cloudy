package engine

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/DonkPryous/Cloudy/internal/config"
)

const relayKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// multiTransportFixture enables private, public-wss and direct (variant lan or
// vps-relay) over http, https, wireguard and both OpenVPN services.
func multiTransportFixture(variant string) (config.Config, map[string]string) {
	c, secrets := vpnFixture(true, true, true)
	for i := range c.Services {
		if s := &c.Services[i]; s.ID == "https" {
			s.Enabled, s.CertificateRef, s.PrivateKeyRef = true, "tls-cert", "tls-key"
			s.Users = []config.User{{ID: "owner", Username: "owner", PasswordRef: "owner-key"}}
		}
	}
	t := &c.Transports
	t.PublicWSS = config.PublicWSS{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-public", AccountID: strings.Repeat("b", 32), TunnelID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", PolicyVerified: true}, Hostname: "cloudy.example.org", CarrierPort: 48081}
	secrets["cf-public"] = fixtureTunnelToken(t.PublicWSS.Tunnel)
	t.Direct = config.Direct{Enabled: true, Variant: variant, Advertise: "home.example.org", ExposureAccepted: true, CleartextAccepted: true, Services: []string{"http", "https", "wireguard", "openvpn-udp", "openvpn-tcp"}}
	if variant == config.DirectLAN {
		t.Direct.Listen = "192.168.1.20"
	} else {
		t.Direct.Relay = config.Relay{Endpoint: "203.0.113.9:51820", ServerPublicKey: relayKey, Address: "10.99.0.2/24", PrivateKeyRef: "relay-key"}
		secrets["relay-key"] = relayKey
	}
	return c, secrets
}

// lanHost is a phone that owns the fixtures' direct/lan listen address.
func lanHost() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.168.1.20")}, nil }

func renderDocument(t *testing.T, c config.Config, secrets map[string]string) map[string]any {
	t.Helper()
	raw, e := Render(c, secrets, Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32), Addresses: lanHost})
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	if e = json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	return doc
}

// entries returns the inbounds or endpoints of a rendered document by tag.
func entries(doc map[string]any, kind string) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, v := range doc[kind].([]any) {
		m := v.(map[string]any)
		out[m["tag"].(string)] = m
	}
	return out
}

// routesFor lists the rules that route (not reject) traffic of one inbound.
func routesFor(doc map[string]any, tag string) []map[string]any {
	var out []map[string]any
	for _, r := range doc["route"].(map[string]any)["rules"].([]any) {
		rule := r.(map[string]any)
		for _, in := range ruleInbounds(rule) {
			if in == tag && rule["action"] == "route" {
				out = append(out, rule)
			}
		}
	}
	return out
}

func destination(rule map[string]any) (ip string, port float64, network string) {
	return rule["ip_cidr"].([]any)[0].(string), rule["port"].([]any)[0].(float64), rule["network"].([]any)[0].(string)
}

func TestTwoCloudflaredInboundsAreIndependent(t *testing.T) {
	c, secrets := multiTransportFixture(config.DirectLAN)
	c.Transports.Direct.Enabled = false
	doc := renderDocument(t, c, secrets)
	inbounds := entries(doc, "inbounds")
	priv, pub := inbounds["cf-private"], inbounds["cf-public"]
	if priv == nil || pub == nil || priv["type"] != "cloudflared" || pub["type"] != "cloudflared" || priv["token"] == pub["token"] {
		t.Fatalf("two distinct cloudflared inbounds expected: %v", inbounds)
	}
	// Private: one narrow rule per enabled service to its virtual IP:port, never the carrier.
	privateRoutes := routesFor(doc, "cf-private")
	if len(privateRoutes) != 5 {
		t.Fatalf("private routes: %v", privateRoutes)
	}
	for _, r := range privateRoutes {
		ip, port, _ := destination(r)
		if ip != "172.30.255.254/32" || r["override_address"] != "127.0.0.1" || port == 48081 {
			t.Fatalf("private route %v", r)
		}
	}
	// Public: only the carrier port on loopback, no override.
	publicRoutes := routesFor(doc, "cf-public")
	if len(publicRoutes) != 1 {
		t.Fatalf("public routes: %v", publicRoutes)
	}
	if ip, port, network := destination(publicRoutes[0]); ip != "127.0.0.1/32" || port != 48081 || network != "tcp" || publicRoutes[0]["override_address"] != nil {
		t.Fatalf("public route %v", publicRoutes[0])
	}
	// One reject covers both; no route for either inbound follows it.
	rules := doc["route"].(map[string]any)["rules"].([]any)
	reject := -1
	for i, r := range rules {
		rule := r.(map[string]any)
		if rule["action"] == "reject" && strings.Join(ruleInbounds(rule), ",") == "cf-private,cf-public" {
			reject = i
		}
	}
	if reject < 0 {
		t.Fatal("transport inbounds are not rejected by default")
	}
	for i := reject + 1; i < len(rules); i++ {
		for _, in := range ruleInbounds(rules[i].(map[string]any)) {
			if in == "cf-private" || in == "cf-public" {
				t.Fatalf("rule %d after the reject still matches %s", i, in)
			}
		}
	}
	// Carrier rendering follows the public transport alone.
	if carrier, e := RenderCarrier(c); e != nil || !strings.Contains(string(carrier), "127.0.0.1:48081") {
		t.Fatalf("carrier %s %v", carrier, e)
	}
	c.Transports.PublicWSS.Enabled = false
	if _, e := RenderCarrier(c); e == nil {
		t.Fatal("carrier rendered without the public transport")
	}
	// Only one enabled: the other tag does not exist.
	if inbounds = entries(renderDocument(t, c, secrets), "inbounds"); inbounds["cf-public"] != nil || inbounds["cf-private"] == nil {
		t.Fatal("a disabled Cloudflare transport must not get an inbound")
	}
}

func TestDirectLANListenersOverrideToLoopback(t *testing.T) {
	c, secrets := multiTransportFixture(config.DirectLAN)
	c.Transports.Private.Enabled, c.Transports.PublicWSS.Enabled = false, false
	doc := renderDocument(t, c, secrets)
	inbounds := entries(doc, "inbounds")
	want := map[string]string{"http": "tcp", "https": "tcp", "openvpn-udp": "udp", "openvpn-tcp": "tcp"}
	for id, network := range want {
		var port uint16
		for _, s := range c.Services {
			if s.ID == id {
				port = s.Port
			}
		}
		in := inbounds["direct-"+id]
		if in == nil || in["type"] != "direct" || in["listen"] != "192.168.1.20" || in["listen_port"] != float64(port) || in["network"] != network || in["override_address"] != "127.0.0.1" || in["override_port"] != float64(port) {
			t.Fatalf("direct inbound for %s: %v", id, in)
		}
		routes := routesFor(doc, "direct-"+id)
		if len(routes) != 1 {
			t.Fatalf("%s routes: %v", id, routes)
		}
		if ip, p, n := destination(routes[0]); ip != "127.0.0.1/32" || p != float64(port) || n != network || routes[0]["outbound"] != "carrier" {
			t.Fatalf("%s route %v", id, routes[0])
		}
	}
	// The WireGuard endpoint already binds every interface: no second listener, no route.
	if inbounds["direct-wireguard"] != nil || len(routesFor(doc, "direct-wireguard")) != 0 {
		t.Fatal("wireguard must not get a second listener")
	}
	// The only wildcard-capable UDP socket stays the wireguard endpoint itself; no service inbound listens on all interfaces.
	for tag, in := range inbounds {
		if strings.HasPrefix(tag, "direct-") && (in["listen"] == "0.0.0.0" || in["listen"] == "::") {
			t.Fatalf("%s listens on a wildcard", tag)
		}
	}
	// A service that is not in the direct subset, or not enabled, is not exposed (private still offers every service).
	c.Transports.Private.Enabled = true
	c.Transports.Direct.Services = []string{"https"}
	inbounds = entries(renderDocument(t, c, secrets), "inbounds")
	if inbounds["direct-http"] != nil || inbounds["direct-openvpn-udp"] != nil || inbounds["direct-https"] == nil {
		t.Fatal("direct.services is not honoured")
	}
	for i := range c.Services {
		if c.Services[i].ID == "https" {
			c.Services[i].Enabled = false
		}
	}
	if inbounds = entries(renderDocument(t, c, secrets), "inbounds"); inbounds["direct-https"] != nil {
		t.Fatal("a disabled service was exposed")
	}
}

// A direct/lan address the phone no longer owns would make sing-box fail the whole start (the bind
// error aborts it) and take private and public-wss down with it, so the inbound is left out instead.
func TestDirectLANInboundsOnlyWhenThePhoneOwnsTheAddress(t *testing.T) {
	c, secrets := multiTransportFixture(config.DirectLAN)
	other := func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil }
	raw, e := Render(c, secrets, Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32), Addresses: other})
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	if e = json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	inbounds := entries(doc, "inbounds")
	for tag := range inbounds {
		if strings.HasPrefix(tag, "direct-") {
			t.Fatalf("direct inbound %s rendered for an absent address", tag)
		}
	}
	if inbounds["cf-private"] == nil || inbounds["cf-public"] == nil || inbounds["svc-http"] == nil {
		t.Fatalf("the other transports must keep running: %v", inbounds)
	}
	if strings.Contains(string(raw), "direct-http") || strings.Contains(string(raw), "direct-openvpn") {
		t.Fatal("rules still name the absent direct inbounds")
	}
	// The address returns (the host guard re-renders): the inbounds are back, on the canonical address.
	if inbounds = entries(renderDocument(t, c, secrets), "inbounds"); inbounds["direct-http"] == nil || inbounds["direct-http"]["listen"] != "192.168.1.20" {
		t.Fatalf("direct inbound missing with the address present: %v", inbounds)
	}
	c.Transports.Direct.Listen = "::ffff:192.168.1.20" // a mapped spelling binds the same IPv4 address
	if inbounds = entries(renderDocument(t, c, secrets), "inbounds"); inbounds["direct-http"] == nil || inbounds["direct-http"]["listen"] != "192.168.1.20" {
		t.Fatalf("mapped listen address: %v", inbounds["direct-http"])
	}
	d := c.Transports.Direct
	if !DirectLANAbsent(d, nil) || DirectLANAbsent(d, []netip.Addr{netip.MustParseAddr("192.168.1.20")}) {
		t.Fatal("DirectLANAbsent")
	}
	d.Variant = config.DirectVPSRelay
	if DirectLANAbsent(d, nil) {
		t.Fatal("vps-relay has no listen address")
	}
}

func TestDirectRelayEndpointAndRoutes(t *testing.T) {
	c, secrets := multiTransportFixture(config.DirectVPSRelay)
	c.Transports.Private.Enabled, c.Transports.PublicWSS.Enabled = false, false
	doc := renderDocument(t, c, secrets)
	endpoints := entries(doc, "endpoints")
	relay := endpoints["direct-relay"]
	if relay == nil || relay["type"] != "wireguard" || relay["system"] != false || relay["private_key"] != relayKey || relay["listen_port"] != nil || relay["address"].([]any)[0] != "10.99.0.2/24" || relay["mtu"] != float64(1280) {
		t.Fatalf("relay endpoint: %v", relay)
	}
	peer := relay["peers"].([]any)[0].(map[string]any)
	if peer["address"] != "203.0.113.9" || peer["port"] != float64(51820) || peer["public_key"] != relayKey || peer["persistent_keepalive_interval"] != float64(25) {
		t.Fatalf("relay peer: %v", peer)
	}
	if allowed := peer["allowed_ips"].([]any); len(allowed) != 1 || allowed[0] != "10.99.0.0/24" {
		t.Fatalf("the relay peer may only carry the relay subnet: %v", peer["allowed_ips"])
	}
	// The service WireGuard endpoint is untouched next to it.
	if endpoints["svc-wireguard"] == nil || endpoints["svc-wireguard"]["listen_port"] == nil {
		t.Fatal("service wireguard endpoint missing")
	}
	// Traffic from the relay endpoint reaches exactly relay-address:service-port, rewritten to loopback; nothing else.
	routes := routesFor(doc, "direct-relay")
	if len(routes) != 5 {
		t.Fatalf("relay routes: %v", routes)
	}
	seen := map[float64]bool{}
	for _, r := range routes {
		ip, port, _ := destination(r)
		if ip != "10.99.0.2/32" || r["override_address"] != "127.0.0.1" || r["outbound"] != "carrier" || seen[port] {
			t.Fatalf("relay route %v", r)
		}
		seen[port] = true
	}
	for _, in := range doc["inbounds"].([]any) {
		if strings.HasPrefix(in.(map[string]any)["tag"].(string), "direct-") {
			t.Fatalf("relay variant must not open listeners: %v", in)
		}
	}
	rules := doc["route"].(map[string]any)["rules"].([]any)
	rejected := false
	for _, r := range rules {
		if rule := r.(map[string]any); rule["action"] == "reject" && strings.Contains(strings.Join(ruleInbounds(rule), ","), "direct-relay") {
			rejected = true
		}
	}
	if !rejected {
		t.Fatal("the relay endpoint must be denied everything not explicitly routed")
	}
	// The relay key is a secret of the transport; without it nothing renders.
	if e := func() error {
		delete(secrets, "relay-key")
		_, e := Render(c, secrets, Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)})
		return e
	}(); !errors.Is(e, config.ErrSecretUnavailable) {
		t.Fatalf("missing relay key: %v", e)
	}
	// No enabled service offered: no tunnel is opened.
	for i := range c.Services {
		c.Services[i].Enabled = false
	}
	if entries(renderDocument(t, c, secrets), "endpoints")["direct-relay"] != nil {
		t.Fatal("an idle relay must not dial the VPS")
	}
}

// Whatever the transports, no inbound that carries transport traffic can reach a management or engine
// API port, and each of them ends in a reject.
func TestManagementPortsUnreachableFromEveryTransportInbound(t *testing.T) {
	for _, variant := range []string{config.DirectLAN, config.DirectVPSRelay} {
		t.Run(variant, func(t *testing.T) {
			c, secrets := multiTransportFixture(variant)
			doc := renderDocument(t, c, secrets)
			tags := []string{"cf-private", "cf-public"}
			if variant == config.DirectLAN {
				tags = append(tags, "direct-http", "direct-https", "direct-openvpn-udp", "direct-openvpn-tcp")
			} else {
				tags = append(tags, "direct-relay")
			}
			allowed := map[float64]bool{48081: true}
			for _, s := range c.Services {
				allowed[float64(s.Port)] = true
			}
			rules := doc["route"].(map[string]any)["rules"].([]any)
			for _, tag := range tags {
				routed := routesFor(doc, tag)
				if len(routed) == 0 {
					t.Fatalf("%s has no routes", tag)
				}
				for _, r := range routed {
					ip, port, _ := destination(r)
					if port >= 18888 && port <= 18899 || !allowed[port] || (ip != "127.0.0.1/32" && r["override_address"] != "127.0.0.1") {
						t.Fatalf("%s route reaches %s:%v: %v", tag, ip, port, r)
					}
				}
				// All routes of the inbound come first, then its reject: nothing else gets through.
				lastRoute, reject := -1, -1
				for i, r := range rules {
					rule := r.(map[string]any)
					for _, in := range ruleInbounds(rule) {
						switch {
						case in == tag && rule["action"] == "route":
							lastRoute = i
						case in == tag && rule["action"] == "reject":
							reject = i
						}
					}
				}
				if reject < 0 || reject < lastRoute {
					t.Fatalf("%s: reject at %d, last route at %d", tag, reject, lastRoute)
				}
			}
			// The final rule still rejects everything, and the management ports are rejected for every other inbound.
			last := rules[len(rules)-1].(map[string]any)
			if last["action"] != "reject" || last["inbound"] != nil {
				t.Fatalf("default rule: %v", last)
			}
			hasManagement := false
			for _, r := range rules {
				rule := r.(map[string]any)
				if ports, ok := rule["port"].([]any); ok && rule["action"] == "reject" && len(ports) == 4 {
					hasManagement = ports[0] == float64(18888) && ports[1] == float64(18889) && ports[2] == float64(18890) && ports[3] == float64(18893)
				}
			}
			if !hasManagement {
				t.Fatal("management and engine API ports must stay rejected")
			}
		})
	}
}

func TestDirectIsValidatedBeforeRender(t *testing.T) {
	c, secrets := multiTransportFixture(config.DirectLAN)
	c.Transports.Direct.ExposureAccepted = false
	if _, e := Render(c, secrets, Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)}); !errors.Is(e, config.ErrDirectExposure) || !config.Rejected(e) {
		t.Fatalf("unacknowledged exposure rendered: %v", e)
	}
	c, _ = multiTransportFixture(config.DirectLAN)
	c.Transports.Direct.Listen = "0.0.0.0"
	if _, e := Render(c, secrets, Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)}); !errors.Is(e, config.ErrDirectTarget) {
		t.Fatalf("wildcard listener rendered: %v", e)
	}
	if refs := SecretReferences(func() config.Config { c, _ := multiTransportFixture(config.DirectVPSRelay); return c }()); !contains(refs, "relay-key") || !contains(refs, "cf-public") || !contains(refs, "cf-token") {
		t.Fatalf("secret references %v", refs)
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
