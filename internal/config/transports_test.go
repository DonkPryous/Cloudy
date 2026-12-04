package config

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const testKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func publicTransport() PublicWSS {
	return PublicWSS{Tunnel: Tunnel{Enabled: true, TokenRef: "cf-public-token", AccountID: strings.Repeat("b", 32), TunnelID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", PolicyVerified: true}, Hostname: "cloudy.example.org", CarrierPort: 48081}
}

func lanDirect() Direct {
	return Direct{Enabled: true, Variant: DirectLAN, Listen: "192.168.1.20", Advertise: "home.example.org", ExposureAccepted: true}
}

func relayDirect() Direct {
	return Direct{Enabled: true, Variant: DirectVPSRelay, Advertise: "vps.example.org", ExposureAccepted: true,
		Relay: Relay{Endpoint: "203.0.113.9:51820", ServerPublicKey: testKey, Address: "10.99.0.2/24", PrivateKeyRef: "relay-key"}}
}

// serviceConfig enables the https service (and optionally others by id).
func serviceConfig(ids ...string) Config {
	c := Defaults()
	for i := range c.Services {
		s := &c.Services[i]
		for _, id := range ids {
			if s.ID != id {
				continue
			}
			s.Enabled = true
			switch id {
			case "http", "socks":
				s.Users = []User{{ID: "me", Username: "me", PasswordRef: "client-me-password"}}
			case "https":
				s.Users = []User{{ID: "me", Username: "me", PasswordRef: "client-me-password"}}
				s.CertificateRef, s.PrivateKeyRef = "https-cert", "https-key"
			case "wireguard":
				s.PrivateKeyRef, s.WildcardUDPBindAccepted = "wg-key", true
				s.Peers = []Peer{{ID: "p", PublicKey: testKey, AllowedIPs: []string{"10.73.0.2/32"}}}
			}
		}
	}
	return c
}

func TestLegacyCloudflareBlockMigratesToItsTransport(t *testing.T) {
	private := `{"version":1,"services":[],"cloudflare":{"enabled":true,"mode":"private","token_ref":"cf-token","account_id":"` + strings.Repeat("a", 32) + `","tunnel_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","virtual_ip":"172.30.255.254","policy_verified":true}}`
	c, err := Decode([]byte(private))
	if err != nil || c.Version != Version || c.Transports.Private != privateTransport() || c.Transports.PublicWSS.Enabled || c.Transports.Direct.Enabled {
		t.Fatalf("private migration: %+v %v", c.Transports, err)
	}
	public := `{"version":1,"services":[],"cloudflare":{"enabled":true,"mode":"public-wss","hostname":"cloudy.example.org","carrier_port":48081,"token_ref":"cf-public-token","account_id":"` + strings.Repeat("b", 32) + `","tunnel_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","policy_verified":true}}`
	if c, err = Decode([]byte(public)); err != nil || c.Transports.PublicWSS != publicTransport() || c.Transports.Private.Enabled {
		t.Fatalf("public migration: %+v %v", c.Transports, err)
	}
	// A disabled block keeps its values under the transport its mode names.
	disabled := `{"version":1,"services":[],"cloudflare":{"enabled":false,"mode":"public-wss","hostname":"cloudy.example.org"}}`
	if c, err = Decode([]byte(disabled)); err != nil || c.Transports.PublicWSS.Enabled || c.Transports.PublicWSS.Hostname != "cloudy.example.org" {
		t.Fatalf("disabled migration: %+v %v", c.Transports, err)
	}
	// An enabled block with an unknown or missing mode stays invalid.
	for _, mode := range []string{`"mode":"vpn",`, ``} {
		raw := `{"version":1,"services":[],"cloudflare":{"enabled":true,` + mode + `"token_ref":"cf-token"}}`
		if _, err = Decode([]byte(raw)); !errors.Is(err, ErrInvalidJSON) {
			t.Fatalf("mode %q accepted: %v", mode, err)
		}
	}
	// Version 1 without any block and a version 1 document that already has transports.
	if c, err = Decode([]byte(`{"version":1,"services":[]}`)); err != nil || c.Version != Version {
		t.Fatalf("bare v1: %v", err)
	}
	// The block belongs to version 1 only, and never next to transports.
	for name, raw := range map[string]string{
		"v2 with cloudflare":        `{"version":2,"services":[],"cloudflare":{"enabled":false}}`,
		"v1 with both":              `{"version":1,"services":[],"cloudflare":{"enabled":false},"transports":{"direct":{"enabled":true}}}`,
		"unknown transport field":   `{"version":2,"services":[],"transports":{"vpn":{}}}`,
		"unknown direct field":      `{"version":2,"services":[],"transports":{"direct":{"shell":"id"}}}`,
		"unsupported future format": `{"version":3,"services":[],"transports":{}}`,
	} {
		if _, err = Decode([]byte(raw)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestNormalizeUpgradesVersionOneAndKeepsCurrentBytes(t *testing.T) {
	legacy := `{"version":1,"services":[],"cloudflare":{"enabled":true,"mode":"private","token_ref":"cf-token","account_id":"` + strings.Repeat("a", 32) + `","tunnel_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","virtual_ip":"172.30.255.254","policy_verified":true}}`
	upgraded := Normalize([]byte(legacy))
	if strings.Contains(string(upgraded), "cloudflare") || !strings.Contains(string(upgraded), `"version": 2`) {
		t.Fatalf("not upgraded: %s", upgraded)
	}
	c, err := Decode(upgraded)
	if err != nil || c.Transports.Private != privateTransport() {
		t.Fatalf("upgraded form does not decode to the same transport: %v", err)
	}
	if again := Normalize(upgraded); string(again) != string(upgraded) {
		t.Fatal("a current document must be returned byte-for-byte")
	}
	// Unreadable input is left alone for the owner to repair.
	if got := Normalize([]byte(`{"version":1,"surprise":`)); string(got) != `{"version":1,"surprise":` {
		t.Fatalf("broken input changed: %s", got)
	}
}

func TestMultiTransportRoundTrip(t *testing.T) {
	c := serviceConfig("https", "wireguard")
	c.Transports = Transports{Private: privateTransport(), PublicWSS: publicTransport(), Direct: relayDirect()}
	c.Transports.Direct.PublicPorts = map[string]uint16{"https": 443}
	c.Transports.Direct.Services = []string{"https", "wireguard"}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Decode(raw)
	if err != nil || !reflect.DeepEqual(back, c) {
		t.Fatalf("round trip differs: %v\n%s", err, raw)
	}
	// Disabled transports serialize compactly.
	empty, _ := json.Marshal(Defaults())
	if !strings.Contains(string(empty), `"transports":{}`) {
		t.Fatalf("defaults: %s", empty)
	}
}

func TestAtLeastOneTransportAndEveryEnabledServiceReachable(t *testing.T) {
	c := serviceConfig("https")
	if err := Validate(c); !errors.Is(err, ErrTransportRequired) {
		t.Fatalf("no transport: %v", err)
	}
	// public-wss carries https only; direct carries its subset; private carries everything.
	c = serviceConfig("https", "http")
	c.Transports.PublicWSS = publicTransport()
	if err := Validate(c); !errors.Is(err, ErrServiceUnreachable) || ErrorCode(err) != "service-unreachable" {
		t.Fatalf("http over public-wss only: %v", err)
	}
	c.Transports.Direct = lanDirect()
	c.Transports.Direct.CleartextAccepted = true
	c.Transports.Direct.Services = []string{"http", "https"}
	if err := Validate(c); err != nil {
		t.Fatalf("http offered by direct: %v", err)
	}
	c.Transports.Direct.Services = []string{"https"}
	if err := Validate(c); !errors.Is(err, ErrServiceUnreachable) {
		t.Fatalf("http no longer offered: %v", err)
	}
	c.Transports.Private = privateTransport()
	if err := Validate(c); err != nil {
		t.Fatalf("private offers everything: %v", err)
	}
}

// TestPublicWSSInnerMode: inner http switches the carried service from https to
// http and needs the typed acknowledgement; an unknown inner is refused.
func TestPublicWSSInnerMode(t *testing.T) {
	c := serviceConfig("http")
	c.Transports.PublicWSS = publicTransport()
	if err := Validate(c); !errors.Is(err, ErrServiceUnreachable) {
		t.Fatalf("tls mode carries https only: %v", err)
	}
	c.Transports.PublicWSS.Inner = PublicWSSInnerHTTP
	if err := Validate(c); !errors.Is(err, ErrPublicWSSInsecure) || ErrorCode(err) != "public-wss-insecure-unacknowledged" {
		t.Fatalf("plain mode without the acknowledgement: %v", err)
	}
	c.Transports.PublicWSS.InsecureAccepted = true
	if err := Validate(c); err != nil {
		t.Fatalf("acknowledged plain mode: %v", err)
	}
	if got := c.Offering("http"); !reflect.DeepEqual(got, []string{TransportPublicWSS}) || len(c.Offering("https")) != 0 {
		t.Fatalf("plain mode offers http only: %v %v", got, c.Offering("https"))
	}
	if ep, err := c.Endpoint("", "http"); err != nil || ep != (Endpoint{TransportPublicWSS, "cloudy.example.org", PublicWSSPort}) {
		t.Fatalf("plain endpoint: %+v %v", ep, err)
	}
	https := serviceConfig("https")
	https.Transports.PublicWSS = c.Transports.PublicWSS
	if err := Validate(https); !errors.Is(err, ErrServiceUnreachable) {
		t.Fatalf("plain mode does not carry https: %v", err)
	}
	https.Transports.PublicWSS.Inner = "socks"
	if err := Validate(https); err == nil || ErrorCode(err) != "configuration-invalid" {
		t.Fatalf("unknown inner: %v", err)
	}
	raw, _ := json.Marshal(publicTransport())
	if strings.Contains(string(raw), "inner") || strings.Contains(string(raw), "insecure") {
		t.Fatalf("the default mode adds no fields: %s", raw)
	}
}

func TestPrivateAndPublicNeedDifferentTunnels(t *testing.T) {
	c := serviceConfig("https")
	c.Transports.Private, c.Transports.PublicWSS = privateTransport(), publicTransport()
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	c.Transports.PublicWSS.TunnelID = c.Transports.Private.TunnelID
	if err := Validate(c); !errors.Is(err, ErrTunnelShared) || ErrorCode(err) != "cloudflare-tunnel-shared" {
		t.Fatalf("shared tunnel: %v", err)
	}
	// Each Cloudflare transport keeps its own policy and pin checks.
	c.Transports.PublicWSS = publicTransport()
	c.Transports.PublicWSS.PolicyVerified = false
	if err := Validate(c); !errors.Is(err, ErrPolicyUnverified) {
		t.Fatalf("public policy: %v", err)
	}
	c.Transports.PublicWSS = publicTransport()
	c.Transports.PublicWSS.Hostname = "not a host"
	if Validate(c) == nil {
		t.Fatal("bad public hostname accepted")
	}
	c.Transports.PublicWSS = publicTransport()
	c.Transports.PublicWSS.CarrierPort = 18889
	if Validate(c) == nil {
		t.Fatal("management port as carrier accepted")
	}
	c.Transports.PublicWSS = publicTransport()
	c.Transports.Private.VirtualIP = "8.8.8.8"
	if Validate(c) == nil {
		t.Fatal("public virtual IP accepted")
	}
}

func TestDirectAcknowledgementsAndTarget(t *testing.T) {
	withDirect := func(d Direct, services ...string) Config {
		c := serviceConfig(services...)
		c.Transports.Direct = d
		return c
	}
	if err := Validate(withDirect(lanDirect(), "https")); err != nil {
		t.Fatalf("lan: %v", err)
	}
	if err := Validate(withDirect(relayDirect(), "https", "wireguard")); err != nil {
		t.Fatalf("relay: %v", err)
	}
	// Typed exposure acknowledgement is required when enabled; a disabled block is not validated.
	d := lanDirect()
	d.ExposureAccepted = false
	if err := Validate(withDirect(d, "https")); !errors.Is(err, ErrDirectExposure) || ErrorCode(err) != "direct-exposure-unacknowledged" {
		t.Fatalf("exposure: %v", err)
	}
	d.Enabled = false
	if err := Validate(withDirect(d)); err != nil {
		t.Fatalf("disabled direct must not be validated: %v", err)
	}
	// http and socks need their own acknowledgement, only when they are in the subset.
	d = lanDirect()
	d.Services = []string{"https", "http"}
	if err := Validate(withDirect(d, "https")); !errors.Is(err, ErrDirectCleartext) || ErrorCode(err) != "direct-cleartext-unacknowledged" {
		t.Fatalf("cleartext: %v", err)
	}
	d.CleartextAccepted = true
	if err := Validate(withDirect(d, "https", "http")); err != nil {
		t.Fatalf("cleartext acknowledged: %v", err)
	}
	d.Services = []string{"socks"}
	d.CleartextAccepted = false
	if err := Validate(withDirect(d, "socks")); !errors.Is(err, ErrDirectCleartext) {
		t.Fatalf("socks: %v", err)
	}
	// Everything else that makes the target unusable is direct-target-incomplete.
	for name, mutate := range map[string]func(*Direct){
		"no variant":          func(d *Direct) { d.Variant = "" },
		"unknown variant":     func(d *Direct) { d.Variant = "mesh" },
		"no advertise":        func(d *Direct) { d.Advertise = "" },
		"loopback advertise":  func(d *Direct) { d.Advertise = "127.0.0.1" },
		"url advertise":       func(d *Direct) { d.Advertise = "https://home.example.org" },
		"no listen":           func(d *Direct) { d.Listen = "" },
		"loopback listen":     func(d *Direct) { d.Listen = "127.0.0.1" },
		"wildcard listen":     func(d *Direct) { d.Listen = "0.0.0.0" },
		"v6 wildcard listen":  func(d *Direct) { d.Listen = "::" },
		"name as listen":      func(d *Direct) { d.Listen = "phone.lan" },
		"v6 listen":           func(d *Direct) { d.Listen = "fd00::20" },
		"mapped wildcard":     func(d *Direct) { d.Listen = "::ffff:0.0.0.0" },
		"mapped loopback":     func(d *Direct) { d.Listen = "::ffff:127.0.0.1" },
		"multicast listen":    func(d *Direct) { d.Listen = "224.0.0.251" },
		"broadcast listen":    func(d *Direct) { d.Listen = "255.255.255.255" },
		"relay on lan":        func(d *Direct) { d.Relay = relayDirect().Relay },
		"unknown service":     func(d *Direct) { d.Services = []string{"https", "ssh"} },
		"duplicate service":   func(d *Direct) { d.Services = []string{"https", "https"} },
		"port of other":       func(d *Direct) { d.PublicPorts = map[string]uint16{"socks": 1080} },
		"zero public port":    func(d *Direct) { d.PublicPorts = map[string]uint16{"https": 0} },
		"public port clash":   func(d *Direct) { d.PublicPorts = map[string]uint16{"https": 443, "openvpn-tcp": 443} },
		"public port clash 2": func(d *Direct) { d.PublicPorts = map[string]uint16{"openvpn-tcp": 18443} },
		"clash with default": func(d *Direct) {
			d.Services = []string{"https", "openvpn-tcp"}
			d.PublicPorts = map[string]uint16{"https": 11195}
		},
		"empty-name advertise": func(d *Direct) { d.Advertise = " " },
	} {
		d := lanDirect()
		mutate(&d)
		if err := Validate(withDirect(d, "https")); !errors.Is(err, ErrDirectTarget) || ErrorCode(err) != "direct-target-incomplete" {
			t.Errorf("lan %s: %v", name, err)
		}
	}
	for name, mutate := range map[string]func(*Direct){
		"listen on relay":     func(d *Direct) { d.Listen = "192.168.1.20" },
		"no endpoint":         func(d *Direct) { d.Relay.Endpoint = "" },
		"endpoint no port":    func(d *Direct) { d.Relay.Endpoint = "203.0.113.9" },
		"endpoint port zero":  func(d *Direct) { d.Relay.Endpoint = "203.0.113.9:0" },
		"bad server key":      func(d *Direct) { d.Relay.ServerPublicKey = "short" },
		"no server key":       func(d *Direct) { d.Relay.ServerPublicKey = "" },
		"address no prefix":   func(d *Direct) { d.Relay.Address = "10.99.0.2" },
		"address host prefix": func(d *Direct) { d.Relay.Address = "10.99.0.2/32" },
		"network address":     func(d *Direct) { d.Relay.Address = "10.99.0.0/24" },
		"address v6":          func(d *Direct) { d.Relay.Address = "fd00::2/64" },
		"huge subnet":         func(d *Direct) { d.Relay.Address = "10.99.0.2/4" },
		"no key ref":          func(d *Direct) { d.Relay.PrivateKeyRef = "" },
		"bad mtu":             func(d *Direct) { d.Relay.MTU = 100 },
	} {
		d := relayDirect()
		mutate(&d)
		if err := Validate(withDirect(d, "https")); !errors.Is(err, ErrDirectTarget) {
			t.Errorf("relay %s: %v", name, err)
		}
	}
	// A DNS endpoint and an IPv6 VPS are fine.
	d = relayDirect()
	d.Relay.Endpoint = "vps.example.org:51820"
	d.Relay.MTU, d.Relay.PersistentKeepalive = 1380, 15
	if err := Validate(withDirect(d, "https")); err != nil {
		t.Fatal(err)
	}
	d.Relay.Endpoint = "[2001:db8::9]:51820"
	if err := Validate(withDirect(d, "https")); err != nil {
		t.Fatal(err)
	}
}

func TestDirectDefaultsAndRelayDerivations(t *testing.T) {
	d := lanDirect()
	if !reflect.DeepEqual(d.Exposed(), []string{"https", "openvpn-udp", "openvpn-tcp", "wireguard"}) || d.Offers("http") || d.Offers("socks") {
		t.Fatalf("default subset %v", d.Exposed())
	}
	if d.PublicPort("https", 18443) != 18443 {
		t.Fatal("public port defaults to the service port")
	}
	d.PublicPorts = map[string]uint16{"https": 443}
	if d.PublicPort("https", 18443) != 443 {
		t.Fatal("public port override ignored")
	}
	r := relayDirect().Relay
	if r.PeerNetwork().String() != "10.99.0.0/24" || r.ServerAddress().String() != "10.99.0.1" || r.Keepalive() != 25 || r.TunnelMTU() != 1280 {
		t.Fatalf("relay defaults %v %v %d %d", r.PeerNetwork(), r.ServerAddress(), r.Keepalive(), r.TunnelMTU())
	}
	r.Address = "10.99.0.1/24" // the phone took the first host: the VPS gets the next one
	if r.ServerAddress().String() != "10.99.0.2" {
		t.Fatalf("server address %v", r.ServerAddress())
	}
	if host, port := (Relay{Endpoint: "[2001:db8::9]:51820"}).HostPort(); host != "2001:db8::9" || port != 51820 {
		t.Fatalf("host port %q %d", host, port)
	}
	if Network("wireguard") != "udp" || Network("openvpn-udp") != "udp" || Network("openvpn-tcp") != "tcp" || Network("https") != "tcp" {
		t.Fatal("service networks")
	}
}

func TestEndpointPerTransport(t *testing.T) {
	c := serviceConfig("https", "wireguard", "openvpn-udp")
	c.Transports = Transports{Private: privateTransport(), PublicWSS: publicTransport(), Direct: lanDirect()}
	c.Transports.Direct.PublicPorts = map[string]uint16{"https": 443}
	for service, want := range map[string]map[string]Endpoint{
		"https": {
			TransportPrivate:   {TransportPrivate, "172.30.255.254", 18443},
			TransportPublicWSS: {TransportPublicWSS, "cloudy.example.org", 443},
			TransportDirect:    {TransportDirect, "home.example.org", 443},
		},
		"wireguard":   {TransportPrivate: {TransportPrivate, "172.30.255.254", 51821}, TransportDirect: {TransportDirect, "home.example.org", 51821}},
		"openvpn-udp": {TransportPrivate: {TransportPrivate, "172.30.255.254", 11194}, TransportDirect: {TransportDirect, "home.example.org", 11194}},
	} {
		if got := c.Offering(service); len(got) != len(want) {
			t.Fatalf("%s offered by %v", service, got)
		}
		for transport, ep := range want {
			if got, err := c.Endpoint(transport, service); err != nil || got != ep {
				t.Fatalf("%s via %s: %+v %v", service, transport, got, err)
			}
		}
		if _, err := c.Endpoint("", service); !errors.Is(err, ErrTransportChoice) {
			t.Fatalf("%s: several transports need a choice: %v", service, err)
		}
	}
	// public-wss offers https only; a disabled or absent transport is unavailable.
	if _, err := c.Endpoint(TransportPublicWSS, "wireguard"); !errors.Is(err, ErrTransportUnavailable) {
		t.Fatalf("wireguard over public-wss: %v", err)
	}
	if _, err := c.Endpoint(TransportDirect, "http"); !errors.Is(err, ErrTransportUnavailable) {
		t.Fatalf("http is not in the direct subset: %v", err)
	}
	c.Transports.PublicWSS.Enabled, c.Transports.Direct.Enabled = false, false
	if ep, err := c.Endpoint("", "https"); err != nil || ep.Transport != TransportPrivate {
		t.Fatalf("the only enabled transport is the default: %+v %v", ep, err)
	}
	c.Transports.Private.Enabled = false
	if _, err := c.Endpoint("", "https"); !errors.Is(err, ErrTransportUnavailable) {
		t.Fatalf("no transport: %v", err)
	}
	if got := (Config{Transports: Transports{Private: privateTransport(), PublicWSS: publicTransport(), Direct: lanDirect()}}).Hosts(); !reflect.DeepEqual(got, []string{"172.30.255.254", "cloudy.example.org", "home.example.org"}) {
		t.Fatalf("hosts %v", got)
	}
}

func TestValidHost(t *testing.T) {
	for _, ok := range []string{"192.168.1.20", "phone", "home.example.org", "2001:db8::1", "a-b.example.org"} {
		if !ValidHost(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", " ", "a b", "https://x.org", "x.org:443", "-a.org", "a..org", "a/b", strings.Repeat("a", 64) + ".org"} {
		if ValidHost(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if !ValidPublicHost("cloudy.example.org") || ValidPublicHost("cloudy") || ValidPublicHost("192.168.1.1") {
		t.Fatal("public host names need a top-level domain")
	}
}
