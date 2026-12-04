package main

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DonkPryous/Cloudy/internal/admin"
	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
)

const serverKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" // any valid WireGuard public key

// publicTestToken is a second connector token, for a different tunnel.
func publicTestToken(t *testing.T) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"a": testAccount, "t": "76543210-89ab-cdef-0123-456789abcdef", "s": bytes.Repeat([]byte{9}, 32)})
	return base64.StdEncoding.EncodeToString(raw)
}

// tokens makes the hidden token prompt answer with one token after the other.
func tokens(c *cli, list ...string) {
	n := 0
	c.secret = func(string) (string, error) { n++; return list[n-1], nil }
}

// Answers after the transport choice: https enabled with its first client, everything else off.
const httpsOnly = "y\n\n\nn\nn\nn\n"

func TestConfigureSeveralCloudflareTransports(t *testing.T) {
	dir := setupDir(t)
	c, out := newTestCLI(t, "1,2\n\nyes\ncloudy.example.org\n48081\n\nyes\nn\ny\n\n\nn\nn\nn\nn\n", "")
	tokens(c, testToken(t), publicTestToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, store := loadAll(t, dir)
	tr := cfg.Transports
	if !tr.Private.Enabled || !tr.PublicWSS.Enabled || tr.Direct.Enabled || tr.PublicWSS.Hostname != "cloudy.example.org" || tr.PublicWSS.CarrierPort != 48081 || tr.Private.TunnelID == tr.PublicWSS.TunnelID {
		t.Fatalf("transports %+v", tr)
	}
	if store.Values["cf-private-token"] == "" || store.Values["cf-public-token"] == "" || store.Values["cf-private-token"] == store.Values["cf-public-token"] {
		t.Fatal("each Cloudflare transport keeps its own connector token")
	}
	// One certificate serves every name a client may use.
	if !admin.CertMatches(store.Values["https-cert"], c.now(), admin.DefaultVirtualIP, "cloudy.example.org") {
		t.Fatal("the HTTPS certificate must cover the virtual IP and the public hostname")
	}
	if !strings.Contains(out.String(), "just the HTTPS proxy") || !strings.Contains(out.String(), "--transport") {
		t.Fatalf("missing explanations:\n%s", out)
	}
	// The same token for both transports is two connectors on one tunnel: refused, nothing changes.
	dir2 := setupDir(t)
	c2, _ := newTestCLI(t, "1,2\n\nyes\ncloudy.example.org\n48081\n\nyes\nn\ny\n\n\nn\nn\nn\nn\n", testToken(t))
	if e := c2.configure(dir2, ""); e == nil || !strings.Contains(e.Error(), "same tunnel") || !strings.Contains(e.Error(), "nothing was changed") {
		t.Fatalf("shared tunnel accepted: %v", e)
	}
	// One --token-file cannot serve two transports.
	c3, _ := newTestCLI(t, "1,2\n", "")
	if e := c3.configure(dir2, "token-file"); e == nil || !strings.Contains(e.Error(), "one connector token") {
		t.Fatalf("token file with two transports: %v", e)
	}
}

func TestTransportQuestionRepromptsOnBadNumbers(t *testing.T) {
	dir := setupDir(t)
	c, out := newTestCLI(t, "x\n0\n4\n1,1\n\nyes\nn\nn\nn\nn\nn\nn\n", testToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	if strings.Count(out.String(), "Please answer with numbers") != 3 {
		t.Fatalf("bad answers were not re-asked:\n%s", out)
	}
	cfg, _ := loadAll(t, dir)
	if !cfg.Transports.Private.Enabled || cfg.Transports.PublicWSS.Enabled {
		t.Fatalf("%+v", cfg.Transports)
	}
}

func TestConfigureDirectLAN(t *testing.T) {
	dir := setupDir(t)
	// variant 1, suggested listen address, advertise, default services, same ports, exposure | https y
	c, out := newTestCLI(t, "3\n1\n\nhome.example.org\n\ny\nyes\n"+httpsOnly+"n\nn\n", "")
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, store := loadAll(t, dir)
	d := cfg.Transports.Direct
	if !d.Enabled || d.Variant != config.DirectLAN || d.Listen != "192.168.1.20" || d.Advertise != "home.example.org" || !d.ExposureAccepted || d.CleartextAccepted || len(d.PublicPorts) != 0 || cfg.Transports.Private.Enabled {
		t.Fatalf("direct %+v", d)
	}
	if strings.Join(d.Services, ",") != "https,wireguard,openvpn-udp,openvpn-tcp" {
		t.Fatalf("default subset %v", d.Services)
	}
	if !admin.CertMatches(store.Values["https-cert"], c.now(), "home.example.org") {
		t.Fatal("the certificate must name the advertised host")
	}
	text := out.String()
	for _, want := range []string{"Router port forwards", "TCP  18443 -> 192.168.1.20:18443", "Clients connect to home.example.org"} {
		if !strings.Contains(text, want) {
			t.Fatalf("guide lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "wildcard") && strings.Contains(text, "0.0.0.0 listens") {
		t.Fatal("wrong guide")
	}
	// The same guide later.
	again, again2 := newTestCLI(t, "", "")
	if e := again.directSnippet(dir); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(again2.String(), "TCP  18443 -> 192.168.1.20:18443") {
		t.Fatalf("snippet:\n%s", again2)
	}
}

func TestConfigureDirectLANPublicPortsAndServices(t *testing.T) {
	dir := setupDir(t)
	// different router ports: https 443, wireguard default, openvpn-udp 1194, openvpn-tcp 443 would clash with https
	c, out := newTestCLI(t, "3\n1\n192.168.1.20\nhome.example.org\n2,5\nn\n443\n1194\nyes\ny\n\n\nn\nn\n", "")
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, _ := loadAll(t, dir)
	d := cfg.Transports.Direct
	if strings.Join(d.Services, ",") != "https,openvpn-udp" || d.PublicPorts["https"] != 443 || d.PublicPorts["openvpn-udp"] != 1194 {
		t.Fatalf("direct %+v", d)
	}
	// An ordinary service-port clash on the router side is refused at the end, nothing saved.
	dir2 := setupDir(t)
	before, _ := os.ReadFile(filepath.Join(dir2, "config.json"))
	c2, _ := newTestCLI(t, "3\n1\n192.168.1.20\nhome.example.org\n2,6\nn\n443\n443\nyes\ny\n\n\nn\nn\n", "")
	if e := c2.configure(dir2, ""); e == nil || !strings.Contains(e.Error(), "nothing was changed") {
		t.Fatalf("clashing public ports accepted: %v", e)
	}
	if after, _ := os.ReadFile(filepath.Join(dir2, "config.json")); !bytes.Equal(before, after) {
		t.Fatal("a refused configuration was written")
	}
	// A wildcard listener cannot work next to the loopback services.
	c3, _ := newTestCLI(t, "3\n1\n0.0.0.0\nhome.example.org\n\ny\nyes\ny\n\n\nn\nn\nn\n", "")
	if e := c3.configure(setupDir(t), ""); e == nil || !strings.Contains(e.Error(), "listen address") {
		t.Fatalf("0.0.0.0 accepted: %v", e)
	}
}

func TestDirectCleartextAcknowledgement(t *testing.T) {
	// http and https offered; the cleartext question is asked and acknowledged.
	dir := setupDir(t)
	c, out := newTestCLI(t, "3\n1\n\nhome.example.org\n1,2\ny\nyes\nyes\ny\n\n\ny\n\n\n", "")
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, _ := loadAll(t, dir)
	if d := cfg.Transports.Direct; !d.CleartextAccepted || !d.Offers("http") || !cfg.Services[cfg.ServiceIndex("http")].Enabled {
		t.Fatalf("direct %+v", d)
	}
	if !strings.Contains(out.String(), "unencrypted") {
		t.Fatal("the cleartext risk was not explained")
	}
	// Declined: http and socks are dropped from the subset and never offered.
	dir = setupDir(t)
	c, out = newTestCLI(t, "3\n1\n\nhome.example.org\n1,2,3\ny\nyes\nno\ny\n\n\n", "")
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, _ = loadAll(t, dir)
	if d := cfg.Transports.Direct; d.CleartextAccepted || d.Offers("http") || d.Offers("socks") || !d.Offers("https") || cfg.Services[cfg.ServiceIndex("http")].Enabled {
		t.Fatalf("direct %+v", d)
	}
	// Declined with nothing else chosen: nothing is saved.
	dir = setupDir(t)
	c, _ = newTestCLI(t, "3\n1\n\nhome.example.org\n1,3\ny\nyes\nno\n", "")
	if e := c.configure(dir, ""); e == nil || !strings.Contains(e.Error(), "no service is left") {
		t.Fatalf("%v", e)
	}
}

func TestDirectExposureNeedsTheFullWordYes(t *testing.T) {
	dir := setupDir(t)
	before, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	c, out := newTestCLI(t, "3\n1\n\nhome.example.org\n\ny\nno\n", "")
	if e := c.configure(dir, ""); e == nil || !strings.Contains(e.Error(), "exposure not confirmed") {
		t.Fatalf("exposure refused: %v", e)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "config.json")); !bytes.Equal(before, after) {
		t.Fatal("state changed after a refused exposure")
	}
	// A short y is answered with a re-prompt, then the typed yes counts.
	dir = setupDir(t)
	c, out = newTestCLI(t, "3\n1\n\nhome.example.org\n\ny\ny\nyes\n"+httpsOnly+"n\nn\n", "")
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	if !strings.Contains(out.String(), "full word yes") {
		t.Fatal("a short y was not answered with a re-prompt")
	}
	if cfg, _ := loadAll(t, dir); !cfg.Transports.Direct.ExposureAccepted {
		t.Fatal("exposure not recorded")
	}
}

func TestConfigureDirectVPSRelay(t *testing.T) {
	dir := setupDir(t)
	// variant 2, endpoint, server key, default tunnel address, advertise, default services, same ports, exposure | https
	c, out := newTestCLI(t, "3\n2\n203.0.113.9:51820\n"+serverKey+"\n\nvps.example.org\n\ny\nyes\n"+httpsOnly+"n\nn\n", "")
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, store := loadAll(t, dir)
	d := cfg.Transports.Direct
	if d.Variant != config.DirectVPSRelay || d.Listen != "" || d.Relay.Endpoint != "203.0.113.9:51820" || d.Relay.ServerPublicKey != serverKey || d.Relay.Address != "10.99.0.2/24" || d.Relay.PrivateKeyRef != "direct-relay-key" {
		t.Fatalf("direct %+v", d)
	}
	private := store.Values["direct-relay-key"]
	public, e := clients.WireGuardPublicKey(private)
	if e != nil || private == "" {
		t.Fatalf("the phone's key pair was not generated: %v", e)
	}
	text := out.String()
	for _, want := range []string{
		"[Peer]", "PublicKey = " + public, "AllowedIPs = 10.99.0.2/32",
		"Address = 10.99.0.1/24", "ListenPort = 51820",
		"tcp dport 18443 dnat to 10.99.0.2:18443", `oifname "wg0" masquerade`,
		"Clients connect to vps.example.org",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("VPS snippet lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, private) || strings.Contains(text, store.Values["client-me-https-password"]) {
		t.Fatal("the snippet leaked a secret")
	}
	// A rerun keeps the key (the VPS peer stays valid).
	c2, _ := newTestCLI(t, "3\n2\n\n\n\n\n\ny\nyes\n"+httpsOnly+"n\nn\n", "")
	if e = c2.configure(dir, ""); e != nil {
		t.Fatal(e)
	}
	if _, again := loadAll(t, dir); again.Values["direct-relay-key"] != private {
		t.Fatal("the relay key was replaced")
	}
	// A bad VPS description is refused as a whole.
	dir2 := setupDir(t)
	c3, _ := newTestCLI(t, "3\n2\nnot-an-endpoint\n"+serverKey+"\n\nvps.example.org\n\ny\nyes\n"+httpsOnly+"n\nn\n", "")
	if e = c3.configure(dir2, ""); e == nil || !strings.Contains(e.Error(), "nothing was changed") {
		t.Fatalf("bad endpoint accepted: %v", e)
	}
}

func TestDirectSnippetCommand(t *testing.T) {
	dir := setupDir(t)
	c, _ := newTestCLI(t, "", "")
	if e := c.directSnippet(dir); e == nil || !strings.Contains(e.Error(), "not enabled") {
		t.Fatalf("snippet without direct: %v", e)
	}
	// Relay with WireGuard and OpenVPN: UDP and TCP DNAT per service and public port.
	cfg, store := loadAll(t, dir)
	cfg.Transports.Direct = config.Direct{Enabled: true, Variant: config.DirectVPSRelay, Advertise: "vps.example.org", ExposureAccepted: true,
		PublicPorts: map[string]uint16{"https": 443, "wireguard": 51000},
		Relay:       config.Relay{Endpoint: "vps.example.org:51820", ServerPublicKey: serverKey, Address: "10.99.0.5/24", PrivateKeyRef: "direct-relay-key"}}
	store.Values["direct-relay-key"], _ = clients.NewWireGuardKey()
	for i := range cfg.Services {
		switch cfg.Services[i].ID {
		case "https":
			cfg.Services[i].Enabled, cfg.Services[i].CertificateRef, cfg.Services[i].PrivateKeyRef = true, "https-cert", "https-key"
			cfg.Services[i].Users = []config.User{{ID: "me", Username: "me", PasswordRef: "client-me-password"}}
		case "wireguard":
			cfg.Services[i].Enabled, cfg.Services[i].WildcardUDPBindAccepted, cfg.Services[i].PrivateKeyRef = true, true, "wg-key"
			cfg.Services[i].Peers = []config.Peer{{ID: "p", PublicKey: serverKey, AllowedIPs: []string{"10.73.0.2/32"}}}
		}
	}
	guide, e := directGuide(cfg, store)
	if e != nil {
		t.Fatal(e)
	}
	for _, want := range []string{"tcp dport 443 dnat to 10.99.0.5:18443", "udp dport 51000 dnat to 10.99.0.5:51821", "AllowedIPs = 10.99.0.5/32", "Address = 10.99.0.1/24"} {
		if !strings.Contains(guide, want) {
			t.Fatalf("guide lacks %q:\n%s", want, guide)
		}
	}
	if strings.Contains(guide, "openvpn") || strings.Contains(guide, "OpenVPN") {
		t.Fatalf("a disabled service was published:\n%s", guide)
	}
	delete(store.Values, "direct-relay-key")
	if _, e = directGuide(cfg, store); e == nil {
		t.Fatal("snippet without the phone key")
	}
	// Nothing enabled: say so instead of printing empty rules.
	for i := range cfg.Services {
		cfg.Services[i].Enabled = false
	}
	if guide, _ = directGuide(cfg, store); !strings.Contains(guide, "No service is enabled") {
		t.Fatalf("idle guide: %s", guide)
	}
}

func exportJSON(t *testing.T, c *cli, dir, id, transport string) (map[string]any, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), id+".json")
	if e := c.clientExport(dir, id, file, transport); e != nil {
		return nil, e
	}
	raw, _ := os.ReadFile(file)
	var profile struct {
		Material map[string]string `json:"material"`
	}
	var public map[string]any
	if json.Unmarshal(raw, &profile) != nil || json.Unmarshal([]byte(profile.Material["public-profile"]), &public) != nil {
		t.Fatalf("export %s", raw)
	}
	return public, nil
}

func TestClientExportPerTransport(t *testing.T) {
	dir := setupDir(t)
	// private + direct(lan): https router port 443 instead of 18443; OpenVPN UDP with its first client
	c, out := newTestCLI(t, "1,3\n\nyes\n1\n\nhome.example.org\n\nn\n443\n\n\n\nyes\nn\ny\n\n\nn\nn\ny\n\n\nn\n", testToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	if _, e := exportJSON(t, c, dir, "me-https", ""); e == nil || !strings.Contains(e.Error(), "private, direct") || !strings.Contains(e.Error(), "--transport") {
		t.Fatalf("an ambiguous export must name the choices: %v", e)
	}
	p, e := exportJSON(t, c, dir, "me-https", "private")
	if e != nil || p["endpoint"] != admin.DefaultVirtualIP || p["server_name"] != admin.DefaultVirtualIP || p["port"] != float64(18443) || p["transport"] != nil {
		t.Fatalf("private profile %v %v", p, e)
	}
	if p, e = exportJSON(t, c, dir, "me-https", "direct"); e != nil || p["endpoint"] != "home.example.org" || p["server_name"] != "home.example.org" || p["port"] != float64(443) {
		t.Fatalf("direct profile %v %v", p, e)
	}
	if _, e = exportJSON(t, c, dir, "me-https", "public-wss"); e == nil || !strings.Contains(e.Error(), "transport-unavailable") {
		t.Fatalf("a transport that is not enabled: %v", e)
	}
	// OpenVPN: the .ovpn names the chosen endpoint.
	for transport, host := range map[string]string{"private": admin.DefaultVirtualIP, "direct": "home.example.org"} {
		file := filepath.Join(t.TempDir(), "x.ovpn")
		if e = c.clientExport(dir, "me-ovpn-udp", file, transport); e != nil {
			t.Fatal(e)
		}
		raw, _ := os.ReadFile(file)
		if !strings.Contains(string(raw), "remote "+host+" 11194\n") {
			t.Fatalf("%s: %s", transport, raw)
		}
	}
	native := filepath.Join(t.TempDir(), "warp.ovpn")
	if err := c.clientExportFormat(dir, "me-ovpn-udp", native, "direct", "warp-native"); err == nil {
		t.Fatal("native WARP format accepted a direct profile")
	}
	if err := c.clientExportFormat(dir, "me-ovpn-udp", native, "private", "warp-native"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(native)
	if err != nil || !strings.Contains(string(raw), "redirect-gateway def1 local ipv6\n") ||
		!strings.Contains(string(raw), "remote "+admin.DefaultVirtualIP+" 11194\n") {
		t.Fatal("native OpenVPN profile does not preserve the private endpoint or routing flags")
	}
	// With the CLI default also in effect after dropping one transport.
	cfg, _ := loadAll(t, dir)
	cfg.Transports.Direct.Enabled = false
	if e = writeStored(dir, cfg, nil); e != nil {
		t.Fatal(e)
	}
	if p, e = exportJSON(t, c, dir, "me-https", ""); e != nil || p["endpoint"] != admin.DefaultVirtualIP {
		t.Fatalf("the only enabled transport is the default: %v %v", p, e)
	}
}

// A certificate made for one transport name is replaced when another is added.
func TestAddingATransportRenewsTheServerCertificateOnlyWhenItsNameIsMissing(t *testing.T) {
	dir := setupDir(t)
	c, out := newTestCLI(t, "1\n\nyes\nn\n"+httpsOnly+"n\n", testToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	_, store := loadAll(t, dir)
	first := store.Values["https-cert"]
	block, _ := pem.Decode([]byte(first))
	if cert, e := x509.ParseCertificate(block.Bytes); e != nil || len(cert.IPAddresses) != 1 {
		t.Fatalf("certificate names: %v", e)
	}
	// Keep private, add direct(lan): the certificate now needs home.example.org too.
	c2, out2 := newTestCLI(t, "1,3\ny\n\nyes\n1\n\nhome.example.org\n\ny\nyes\nn\ny\n\nn\nn\nn\nn\n", testToken(t))
	if e := c2.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out2)
	}
	_, store = loadAll(t, dir)
	if store.Values["https-cert"] == first || !admin.CertMatches(store.Values["https-cert"], c2.now(), admin.DefaultVirtualIP, "home.example.org") {
		t.Fatal("the certificate must cover both transport names")
	}
	if !strings.Contains(out2.String(), "export their profile again") {
		t.Fatal("clients were not told to export again")
	}
}
