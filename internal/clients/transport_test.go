package clients

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

const wgServerKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// transportFixture offers https, wireguard and socks over private, public-wss and direct (lan, https on router port 443).
func transportFixture() (config.Config, secrets.Store) {
	c := config.Defaults()
	for i := range c.Services {
		s := &c.Services[i]
		switch s.ID {
		case "https":
			s.Enabled, s.CertificateRef, s.PrivateKeyRef = true, "https-cert", "https-key"
			s.Users = []config.User{{ID: "alice", Username: "alice", PasswordRef: "client-alice-password"}}
		case "socks":
			s.Enabled = true
			s.Users = []config.User{{ID: "sam", Username: "sam", PasswordRef: "client-sam-password"}}
		case "wireguard":
			s.Enabled, s.WildcardUDPBindAccepted, s.PrivateKeyRef = true, true, "wg-key"
			s.Peers = []config.Peer{{ID: "wg1", PublicKey: wgServerKey, AllowedIPs: []string{"10.73.0.2/32"}}}
		}
	}
	tunnel := func(ref, id string) config.Tunnel {
		return config.Tunnel{Enabled: true, TokenRef: ref, AccountID: strings.Repeat("a", 32), TunnelID: id, PolicyVerified: true}
	}
	c.Transports = config.Transports{
		Private:   config.Private{Tunnel: tunnel("cf-private", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), VirtualIP: "172.30.255.254"},
		PublicWSS: config.PublicWSS{Tunnel: tunnel("cf-public", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"), Hostname: "cloudy.example.org"},
		Direct: config.Direct{Enabled: true, Variant: config.DirectLAN, Listen: "192.168.1.20", Advertise: "home.example.org", ExposureAccepted: true, CleartextAccepted: true,
			Services: []string{"https", "socks", "wireguard"}, PublicPorts: map[string]uint16{"https": 443, "wireguard": 51000}},
	}
	store := secrets.Store{Values: map[string]string{
		"client-alice-password":       "alice-secret",
		"client-alice-public-profile": `{"service":"https","endpoint":"172.30.255.254","port":18443,"server_name":"172.30.255.254","transport":"stale"}`,
		"client-sam-password":         "sam-secret",
		"client-sam-public-profile":   `{"service":"socks","endpoint":"172.30.255.254","port":11080}`,
		"client-wg1-private-key":      wgServerKey,
		"client-wg1-public-profile":   `{"address":"10.73.0.2/32","server_public_key":"` + wgServerKey + `","endpoint":"172.30.255.254:51821","dns":"10.73.0.1"}`,
	}}
	return c, store
}

func publicProfile(t *testing.T, p Profile) map[string]any {
	t.Helper()
	var m map[string]any
	if e := json.Unmarshal([]byte(p.Material["public-profile"]), &m); e != nil {
		t.Fatalf("profile %q: %v", p.Material["public-profile"], e)
	}
	return m
}

func TestExportViaTargetsTheChosenTransport(t *testing.T) {
	c, store := transportFixture()
	type want struct {
		endpoint string
		port     float64
		wsTunnel bool
	}
	for _, tc := range []struct {
		client, transport string
		want              want
	}{
		{"alice", "private", want{"172.30.255.254", 18443, false}},
		{"alice", "public-wss", want{"cloudy.example.org", 443, true}},
		{"alice", "direct", want{"home.example.org", 443, false}},
		{"sam", "private", want{"172.30.255.254", 11080, false}},
		{"sam", "direct", want{"home.example.org", 11080, false}},
	} {
		p, e := ExportVia(c, store, tc.client, tc.transport)
		if e != nil {
			t.Fatalf("%s via %s: %v", tc.client, tc.transport, e)
		}
		m := publicProfile(t, p)
		if m["endpoint"] != tc.want.endpoint || m["port"] != tc.want.port || (m["transport"] == "gost-wss-mandatory-inner-https") != tc.want.wsTunnel || (m["transport"] != nil) != tc.want.wsTunnel {
			t.Fatalf("%s via %s: %v", tc.client, tc.transport, m)
		}
		if tc.client == "alice" && m["server_name"] != tc.want.endpoint {
			t.Fatalf("%s via %s: TLS name %v", tc.client, tc.transport, m["server_name"])
		}
	}
	// WireGuard keeps host:port form; direct uses the advertised host and the public port.
	for transport, endpoint := range map[string]string{"private": "172.30.255.254:51821", "direct": "home.example.org:51000"} {
		p, e := ExportVia(c, store, "wg1", transport)
		if e != nil {
			t.Fatal(e)
		}
		m := publicProfile(t, p)
		if m["endpoint"] != endpoint || m["server_public_key"] != wgServerKey || m["dns"] != "10.73.0.1" {
			t.Fatalf("wireguard via %s: %v", transport, m)
		}
	}
	// The stored profile is never modified by an export.
	if !strings.Contains(store.Values["client-alice-public-profile"], `"stale"`) {
		t.Fatal("export changed the stored profile")
	}
}

func TestExportDefaultsAndRefusals(t *testing.T) {
	c, store := transportFixture()
	// Several transports offer https, socks and wireguard: the caller must choose.
	for _, id := range []string{"alice", "sam", "wg1"} {
		if _, e := Export(c, store, id); !errors.Is(e, config.ErrTransportChoice) {
			t.Fatalf("%s: %v", id, e)
		}
	}
	if _, e := ExportVia(c, store, "wg1", "public-wss"); !errors.Is(e, config.ErrTransportUnavailable) {
		t.Fatalf("public-wss carries https only: %v", e)
	}
	// Only one transport offers the client's service: it is the default.
	c.Transports.Direct.Services = []string{"https"}
	p, e := Export(c, store, "wg1")
	if e != nil || publicProfile(t, p)["endpoint"] != "172.30.255.254:51821" {
		t.Fatalf("default for wireguard: %v", e)
	}
	c.Transports.Private.Enabled, c.Transports.Direct.Enabled = false, false
	if p, e = Export(c, store, "alice"); e != nil || publicProfile(t, p)["endpoint"] != "cloudy.example.org" {
		t.Fatalf("the only enabled transport: %v", e)
	}
	// An unknown transport name, or one that is not enabled, is unavailable.
	for _, name := range []string{"private", "direct", "tailscale"} {
		if _, e = ExportVia(c, store, "alice", name); !errors.Is(e, config.ErrTransportUnavailable) {
			t.Fatalf("%s: %v", name, e)
		}
	}
	// No transport enabled at all: the profile is exported as stored.
	c.Transports.PublicWSS.Enabled = false
	if p, e = Export(c, store, "alice"); e != nil || publicProfile(t, p)["endpoint"] != "172.30.255.254" {
		t.Fatalf("stored profile: %v", e)
	}
	if _, e = ExportVia(c, store, "alice", "private"); !errors.Is(e, config.ErrTransportUnavailable) {
		t.Fatalf("explicit transport that is off: %v", e)
	}
	// A saved profile that is not JSON is an error, not a silent pass-through.
	c.Transports.Private.Enabled = true
	store.Values["client-alice-public-profile"] = "not json"
	if _, e = Export(c, store, "alice"); e == nil || e.Error() != "client-profile-invalid" {
		t.Fatalf("broken profile: %v", e)
	}
}

func TestPlainPublicWSSExportCarriesTheGOSTCommand(t *testing.T) {
	c, store := transportFixture()
	c.Services[c.ServiceIndex("http")].Users = []config.User{{ID: "hal", Username: "hal", PasswordRef: "client-hal-password"}}
	store.Values["client-hal-password"] = "hal/secret"
	store.Values["client-hal-public-profile"] = `{"service":"http","endpoint":"172.30.255.254","port":18080}`
	if _, e := ExportVia(c, store, "hal", "public-wss"); !errors.Is(e, config.ErrTransportUnavailable) {
		t.Fatalf("tls mode does not carry http: %v", e)
	}
	c.Transports.PublicWSS.Inner, c.Transports.PublicWSS.InsecureAccepted = config.PublicWSSInnerHTTP, true
	p, e := ExportVia(c, store, "hal", "public-wss")
	if e != nil {
		t.Fatal(e)
	}
	m := publicProfile(t, p)
	if m["endpoint"] != "cloudy.example.org" || m["port"] != float64(443) || m["path"] != "/ws" || m["transport"] != "gost-ws-plain-http-INSECURE" || m["warning"] != PlainWSSWarning {
		t.Fatalf("plain profile: %v", m)
	}
	if want := `gost -L http://127.0.0.1:1083 -F "wss://hal:hal%2Fsecret@cloudy.example.org:443?path=/ws"`; p.Material["gost-command"] != want {
		t.Fatalf("command %q", p.Material["gost-command"])
	}
	if strings.Contains(p.Material["public-profile"], "secret") {
		t.Fatal("the public profile carries the password")
	}
	// Other transports get neither the command nor the warning.
	if p, e = ExportVia(c, store, "hal", "private"); e != nil || p.Material["gost-command"] != "" || publicProfile(t, p)["warning"] != nil || publicProfile(t, p)["transport"] != nil {
		t.Fatalf("private: %v %v", p.Material, e)
	}
}

func TestOpenVPNExportUsesTheTransportEndpoint(t *testing.T) {
	cfg, store := ovpnFixture(t)
	i := indexOfService(cfg, "openvpn-udp")
	if e := IssueOVPNClient(store, &cfg.Services[i], "alice", "172.30.255.254", ovpnNow, secrets.Random); e != nil {
		t.Fatal(e)
	}
	cfg.Services[i].Enabled = true
	cfg.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true}, VirtualIP: "172.30.255.254"}
	cfg.Transports.Direct = config.Direct{Enabled: true, Variant: config.DirectVPSRelay, Advertise: "vps.example.org", ExposureAccepted: true, PublicPorts: map[string]uint16{"openvpn-udp": 1194},
		Relay: config.Relay{Endpoint: "203.0.113.9:51820", ServerPublicKey: wgServerKey, Address: "10.99.0.2/24", PrivateKeyRef: "relay-key"}}
	for transport, remote := range map[string]string{"direct": "remote vps.example.org 1194\n", "private": "remote 172.30.255.254 11194\n"} {
		p, e := ExportVia(cfg, *store, "alice", transport)
		if e != nil || !strings.Contains(p.Material["ovpn"], remote) {
			t.Fatalf("%s: %v\n%s", transport, e, p.Material["ovpn"])
		}
	}
}

func TestWireGuardKeys(t *testing.T) {
	// RFC 7748 section 6.1: Alice's private and public key.
	private, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	public, _ := hex.DecodeString("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	got, e := WireGuardPublicKey(base64.StdEncoding.EncodeToString(private))
	if e != nil || got != base64.StdEncoding.EncodeToString(public) {
		t.Fatalf("derived key %q %v", got, e)
	}
	a, e1 := NewWireGuardKey()
	b, e2 := NewWireGuardKey()
	if e1 != nil || e2 != nil || a == b {
		t.Fatal("keys must be fresh")
	}
	if raw, _ := base64.StdEncoding.DecodeString(a); len(raw) != 32 {
		t.Fatalf("key length %d", len(raw))
	}
	if _, e := WireGuardPublicKey(a); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"", "not base64!", "AAAA"} {
		if _, e := WireGuardPublicKey(bad); e == nil || (bad != "" && strings.Contains(e.Error(), bad)) {
			t.Fatalf("%q: %v", bad, e)
		}
	}
}
