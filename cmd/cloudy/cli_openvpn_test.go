package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/engine"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// Wizard answers after "transport, VIP, policy": http, https, socks, wireguard,
// openvpn-udp, openvpn-tcp.
const (
	wizardPrivateHead = "1\n\nyes\n"
	proxiesOff        = "n\nn\nn\nn\n"
)

// ovpnOnly runs the wizard with every service off except the OpenVPN ones.
func ovpnOnly(t *testing.T, dir, udp, tcp string) (*cli, string) {
	t.Helper()
	c, out := newTestCLI(t, wizardPrivateHead+proxiesOff+udp+tcp, testToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("configure: %v\n%s", e, out)
	}
	return c, out.String()
}

func mustPEM(t *testing.T, s, typ string) *pem.Block {
	t.Helper()
	b, rest := pem.Decode([]byte(s))
	if b == nil || b.Type != typ || strings.TrimSpace(string(rest)) != "" {
		t.Fatalf("not a single %s PEM block", typ)
	}
	return b
}

// pemBody is one long base64 line of a PEM, enough to detect a leak.
func pemBody(s string) string {
	best := ""
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(l, "-----") && len(l) > len(best) {
			best = l
		}
	}
	return best
}

func inlineBlock(t *testing.T, profile, tag string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<` + tag + `>\n(.*?)\n</` + tag + `>`).FindStringSubmatch(profile)
	if m == nil {
		t.Fatalf("profile has no <%s> block", tag)
	}
	return m[1]
}

func TestConfigureOpenVPNGeneratesPKIOnceAndFirstClients(t *testing.T) {
	dir := setupDir(t)
	_, shown := ovpnOnly(t, dir, "y\n\n\n", "y\n\n\n")
	cfg, store := loadAll(t, dir)
	if e := config.Validate(cfg); e != nil {
		t.Fatal(e)
	}
	udp, tcp := cfg.Services[cfg.ServiceIndex("openvpn-udp")], cfg.Services[cfg.ServiceIndex("openvpn-tcp")]
	if !udp.Enabled || !tcp.Enabled || udp.Port != 11194 || tcp.Port != 11195 {
		t.Fatalf("services %+v %+v", udp, tcp)
	}
	for _, s := range []config.Service{udp, tcp} {
		if s.ClientCARef != "ovpn-client-ca" || s.CertificateRef != "ovpn-server-cert" || s.PrivateKeyRef != "ovpn-server-key" {
			t.Fatalf("refs %+v", s)
		}
	}
	if len(udp.Users) != 1 || udp.Users[0].ID != "me-ovpn-udp" || len(tcp.Users) != 1 || tcp.Users[0].ID != "me-ovpn-tcp" {
		t.Fatalf("first clients %+v %+v", udp.Users, tcp.Users)
	}
	for _, k := range []string{"ovpn-client-ca", "ovpn-client-ca-key", "ovpn-server-cert", "ovpn-server-key", "client-me-ovpn-udp-private-key", "client-me-ovpn-udp-certificate", "client-me-ovpn-udp-ca", "client-me-ovpn-udp-password", "client-me-ovpn-udp-public-profile", "client-me-ovpn-tcp-certificate"} {
		if store.Values[k] == "" {
			t.Fatalf("secret %s missing", k)
		}
	}
	// One shared CA: both services' clients chain to it; the CA key never reaches an engine reference.
	for _, ref := range engine.SecretReferences(cfg) {
		if ref == "ovpn-client-ca-key" {
			t.Fatal("engine would read the CA private key")
		}
	}
	raw, e := engine.Render(cfg, store.Values, engine.Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)})
	if e != nil {
		t.Fatalf("engine render: %v", e)
	}
	if strings.Contains(string(raw), pemBody(store.Values["ovpn-client-ca-key"])) {
		t.Fatal("CA private key reached the engine configuration")
	}
	cfgJSON, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	for _, s := range []string{store.Values["ovpn-client-ca-key"], store.Values["ovpn-server-key"], store.Values["client-me-ovpn-udp-private-key"]} {
		if strings.Contains(shown, pemBody(s)) || strings.Contains(string(cfgJSON), pemBody(s)) {
			t.Fatal("secret material in output or config.json")
		}
	}
	for _, s := range []string{store.Values["client-me-ovpn-udp-password"], store.Values["client-me-ovpn-tcp-password"]} {
		if strings.Contains(shown, s) || strings.Contains(string(cfgJSON), s) {
			t.Fatal("password in output or config.json")
		}
	}
	if !strings.Contains(shown, "cloudy client export me-ovpn-udp --out me-ovpn-udp.ovpn") || !strings.Contains(shown, "me-ovpn-tcp.ovpn") {
		t.Fatalf("no .ovpn export hint:\n%s", shown)
	}
	// A second run keeps the answers: nothing is generated again, no extra client.
	ca, srv, key := store.Values["ovpn-client-ca"], store.Values["ovpn-server-cert"], store.Values["ovpn-client-ca-key"]
	c2, out2 := newTestCLI(t, "1\ny\n\nyes\n"+proxiesOff+"\n\n\n\n", testToken(t))
	if e := c2.configure(dir, ""); e != nil {
		t.Fatalf("rerun: %v\n%s", e, out2)
	}
	cfg, store = loadAll(t, dir)
	if store.Values["ovpn-client-ca"] != ca || store.Values["ovpn-server-cert"] != srv || store.Values["ovpn-client-ca-key"] != key {
		t.Fatal("rerun regenerated the OpenVPN PKI")
	}
	if len(cfg.Services[cfg.ServiceIndex("openvpn-udp")].Users) != 1 || strings.Contains(out2.String(), "were generated") {
		t.Fatalf("rerun not idempotent:\n%s", out2)
	}
}

func TestConfigureOpenVPNDeclinedGeneratesNothing(t *testing.T) {
	dir := setupDir(t)
	ovpnOnly(t, dir, "n\n", "n\n")
	cfg, store := loadAll(t, dir)
	for _, k := range []string{"ovpn-client-ca", "ovpn-client-ca-key", "ovpn-server-cert", "ovpn-server-key"} {
		if store.Values[k] != "" {
			t.Fatalf("%s generated although OpenVPN was declined", k)
		}
	}
	if cfg.Services[cfg.ServiceIndex("openvpn-udp")].Enabled || cfg.Services[cfg.ServiceIndex("openvpn-udp")].ClientCARef != "" {
		t.Fatal("declined service touched")
	}
}

func TestConfigurePublicWSSNeverOffersOpenVPN(t *testing.T) {
	dir := setupDir(t)
	c, out := newTestCLI(t, "2\ncloudy.example.org\n\n\nyes\nn\n", testToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	if strings.Contains(out.String(), "OpenVPN") {
		t.Fatal("public WSS offered OpenVPN")
	}
	if e := c.clientAdd(dir, "w", "openvpn-udp", ""); e == nil || !strings.Contains(e.Error(), "no enabled transport offers openvpn-udp") {
		t.Fatalf("client add over public WSS: %v", e)
	}
	_, store := loadAll(t, dir)
	if store.Values["ovpn-client-ca"] != "" {
		t.Fatal("PKI generated although the service cannot be enabled")
	}
}

func TestClientAddOpenVPNThenExport(t *testing.T) {
	dir := setupDir(t)
	c, _ := ovpnOnly(t, dir, "n\n", "n\n")
	if e := c.clientAdd(dir, "winudp", "openvpn-udp", ""); e != nil {
		t.Fatal(e)
	}
	cfg, store := loadAll(t, dir)
	if e := config.Validate(cfg); e != nil {
		t.Fatal(e)
	}
	ca, srv, caKey := store.Values["ovpn-client-ca"], store.Values["ovpn-server-cert"], store.Values["ovpn-client-ca-key"]
	if ca == "" || srv == "" || caKey == "" || store.Values["ovpn-server-key"] == "" {
		t.Fatal("client add did not create the PKI")
	}
	if cfg.Services[cfg.ServiceIndex("openvpn-udp")].Enabled {
		t.Fatal("client add must not enable the service")
	}
	// The TCP service shares the CA and the server certificate.
	if e := c.clientAdd(dir, "wintcp", "openvpn-tcp", ""); e != nil {
		t.Fatal(e)
	}
	if e := c.clientAdd(dir, "wintcp", "openvpn-tcp", ""); e == nil {
		t.Fatal("duplicate client accepted")
	}
	cfg, store = loadAll(t, dir)
	if store.Values["ovpn-client-ca"] != ca || store.Values["ovpn-server-cert"] != srv || store.Values["ovpn-client-ca-key"] != caKey {
		t.Fatal("second client regenerated the PKI")
	}
	// serviceToggle accepts the OpenVPN services now that they have clients and secrets.
	for _, id := range []string{"openvpn-udp", "openvpn-tcp"} {
		if e := c.serviceToggle(dir, id, true); e != nil {
			t.Fatalf("enable %s: %v", id, e)
		}
	}
	cfg, store = loadAll(t, dir)
	if _, e := engine.Render(cfg, store.Values, engine.Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)}); e != nil {
		t.Fatalf("engine render: %v", e)
	}

	fingerprint := sha256.Sum256(mustPEM(t, srv, "CERTIFICATE").Bytes)
	wantFP := strings.ToUpper(hex.EncodeToString(fingerprint[:]))
	wantFP = regexp.MustCompile(`(..)`).ReplaceAllString(wantFP, "$1:")
	wantFP = strings.TrimSuffix(wantFP, ":")
	roots := x509.NewCertPool()
	caCert, _ := x509.ParseCertificate(mustPEM(t, ca, "CERTIFICATE").Bytes)
	roots.AddCert(caCert)

	for _, tc := range []struct{ id, proto, port, extra string }{{"winudp", "udp", "11194", "explicit-exit-notify 1"}, {"wintcp", "tcp-client", "11195", ""}} {
		out := filepath.Join(t.TempDir(), tc.id+".ovpn")
		if e := c.clientExport(dir, tc.id, out, ""); e != nil {
			t.Fatal(e)
		}
		if st, _ := os.Stat(out); os.PathSeparator == '/' && st.Mode().Perm() != 0o600 {
			t.Fatalf("export mode %v", st.Mode())
		}
		raw, _ := os.ReadFile(out)
		text := string(raw)
		for _, want := range []string{"client\n", "dev tun\n", "proto " + tc.proto + "\n", "remote 172.30.255.254 " + tc.port + "\n", "remote-cert-tls server\n", "peer-fingerprint " + wantFP + "\n", "tls-version-min 1.2\n", "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n", "tun-mtu 1200\n", "<auth-user-pass>\n" + tc.id + "\n" + store.Values["client-"+tc.id+"-password"] + "\n</auth-user-pass>\n"} {
			if !strings.Contains(text, want) {
				t.Fatalf("%s profile lacks %q:\n%s", tc.id, want, regexp.MustCompile(`(?s)<key>.*?</key>`).ReplaceAllString(text, "<key>...</key>"))
			}
		}
		if tc.extra != "" && !strings.Contains(text, tc.extra) || tc.extra == "" && strings.Contains(text, "explicit-exit-notify") {
			t.Fatalf("%s: transport specific line wrong", tc.id)
		}
		// The inline identity is a working one: the key belongs to the certificate, the
		// certificate chains to the CA for client authentication and names the client.
		clientCert := inlineBlock(t, text, "cert")
		clientKey := inlineBlock(t, text, "key")
		if _, e := tls.X509KeyPair([]byte(clientCert), []byte(clientKey)); e != nil {
			t.Fatalf("inline key does not match inline certificate: %v", e)
		}
		leaf, _ := x509.ParseCertificate(mustPEM(t, clientCert, "CERTIFICATE").Bytes)
		if _, e := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: c.now()}); e != nil || leaf.Subject.CommonName != tc.id {
			t.Fatalf("client certificate: %v (%s)", e, leaf.Subject.CommonName)
		}
		if leaf.NotAfter.After(c.now().Add(91 * 24 * time.Hour)) {
			t.Fatal("client certificate lives longer than 90 days")
		}
		if inlineBlock(t, text, "ca") != strings.TrimSpace(ca) {
			t.Fatal("inline CA differs from the shared CA")
		}
		// Never a CA key or the server key.
		for _, forbidden := range []string{caKey, store.Values["ovpn-server-key"]} {
			if strings.Contains(text, strings.TrimSpace(strings.Split(forbidden, "\n")[1])) {
				t.Fatal("server or CA key leaked into the client profile")
			}
		}
		// The JSON export carries the same text in material.ovpn and the pieces the Windows qualification reads.
		jsonOut := filepath.Join(t.TempDir(), tc.id+".json")
		if e := c.clientExport(dir, tc.id, jsonOut, ""); e != nil {
			t.Fatal(e)
		}
		var env struct {
			Service  string            `json:"service"`
			Material map[string]string `json:"material"`
		}
		rawJSON, _ := os.ReadFile(jsonOut)
		if e := json.Unmarshal(rawJSON, &env); e != nil || env.Material["ovpn"] != text || env.Material["username"] != tc.id || env.Material["ca"] == "" || env.Material["certificate"] == "" || env.Material["private-key"] == "" {
			t.Fatalf("json export: %v %v", e, keys(env.Material))
		}
		var pub map[string]any
		if e := json.Unmarshal([]byte(env.Material["public-profile"]), &pub); e != nil || pub["server_fingerprint_sha256"] != strings.ToLower(strings.ReplaceAll(wantFP, ":", "")) || pub["endpoint"] != "172.30.255.254" {
			t.Fatalf("public-profile %v", pub)
		}
	}
	// Only OpenVPN clients have an .ovpn form.
	if e := c.clientExport(dir, "nobody", filepath.Join(t.TempDir(), "x.ovpn"), ""); e == nil {
		t.Fatal("unknown client exported")
	}
}

func TestClientAddOpenVPNOutputAndSecrets(t *testing.T) {
	dir := setupDir(t)
	c, _ := ovpnOnly(t, dir, "n\n", "n\n")
	c.out.(interface{ Reset() }).Reset()
	if e := c.clientAdd(dir, "winudp", "openvpn-udp", ""); e != nil {
		t.Fatal(e)
	}
	_, store := loadAll(t, dir)
	shown := c.out.(interface{ String() string }).String()
	for _, k := range []string{"ovpn-client-ca-key", "ovpn-server-key", "client-winudp-private-key", "client-winudp-password"} {
		body := store.Values[k]
		for _, line := range strings.Split(body, "\n") {
			if len(line) > 12 && !strings.HasPrefix(line, "-----") && strings.Contains(shown, line) {
				t.Fatalf("secret %s printed", k)
			}
		}
		if len(body) > 0 && len(body) < 80 && strings.Contains(shown, body) {
			t.Fatalf("secret %s printed", k)
		}
	}
	for _, want := range []string{"generated on this phone", "cloudy service enable openvpn-udp", "cloudy client export winudp --out winudp.ovpn"} {
		if !strings.Contains(shown, want) {
			t.Fatalf("output lacks %q:\n%s", want, shown)
		}
	}
	// The service still has to be enabled by the owner; the CA key is not part of any engine reference.
	cfg, _ := loadAll(t, dir)
	if cfg.Services[cfg.ServiceIndex("openvpn-udp")].Enabled {
		t.Fatal("client add enabled the service")
	}
}

func TestClientAddOpenVPNHonoursStopLockAndCleansUpOnFailure(t *testing.T) {
	dir := setupDir(t)
	c, _ := ovpnOnly(t, dir, "n\n", "n\n")
	c.lock = func(string) (func(), error) { return nil, os.ErrExist }
	if e := c.clientAdd(dir, "winudp", "openvpn-udp", ""); e == nil || !strings.Contains(e.Error(), "cloudy stop") {
		t.Fatalf("lock not honoured: %v", e)
	}
	c.lock = func(string) (func(), error) { return func() {}, nil }
	before, _ := secrets.Load(dir)
	if e := c.clientAdd(dir, "bad name", "openvpn-udp", ""); e == nil {
		t.Fatal("bad name accepted")
	}
	if e := c.clientAdd(dir, "winudp", "openvpn-udp", "https://x"); e == nil {
		t.Fatal("endpoint with scheme accepted")
	}
	after, _ := secrets.Load(dir)
	if len(before.Values) != len(after.Values) {
		t.Fatal("a failed client add left material behind")
	}
	if after.Values["ovpn-client-ca"] != "" {
		t.Fatal("a failed client add generated a CA")
	}
}

func TestClientAddOpenVPNNeverReplacesAnOffPhoneCA(t *testing.T) {
	dir := setupDir(t)
	c, _ := ovpnOnly(t, dir, "n\n", "n\n")
	// Provision the way tools/release/privatesetup does: CA certificate and server material on the phone, CA key not.
	cfg, store := loadAll(t, dir)
	if _, e := clients.EnsureOVPNPKI(&cfg, &store, "172.30.255.254", c.now()); e != nil {
		t.Fatal(e)
	}
	delete(store.Values, "ovpn-client-ca-key")
	if e := secrets.Save(dir, store); e != nil {
		t.Fatal(e)
	}
	if e := writeStored(dir, cfg, nil); e != nil {
		t.Fatal(e)
	}
	ca, srv := store.Values["ovpn-client-ca"], store.Values["ovpn-server-cert"]
	if e := c.clientAdd(dir, "winudp", "openvpn-udp", ""); e == nil || !strings.Contains(e.Error(), "BLOCKED") {
		t.Fatalf("want BLOCKED, got %v", e)
	}
	_, store = loadAll(t, dir)
	if store.Values["ovpn-client-ca"] != ca || store.Values["ovpn-server-cert"] != srv || store.Values["ovpn-client-ca-key"] != "" {
		t.Fatal("an off-phone CA was replaced or completed")
	}
	// The wizard keeps such a service disabled instead of inventing a client.
	c3, buf := newTestCLI(t, "1\ny\n\nyes\n"+proxiesOff+"y\n\nn\n", testToken(t))
	if e := c3.configure(dir, ""); e != nil {
		t.Fatalf("configure: %v\n%s", e, buf)
	}
	out := buf.String()
	cfg, _ = loadAll(t, dir)
	if cfg.Services[cfg.ServiceIndex("openvpn-udp")].Enabled || !strings.Contains(out, "stays disabled") {
		t.Fatalf("wizard enabled OpenVPN without a client:\n%s", out)
	}
}

func TestOpenVPNServerCertificateRenewalRefreshesSavedFingerprints(t *testing.T) {
	dir := setupDir(t)
	c, _ := ovpnOnly(t, dir, "n\n", "n\n")
	if e := c.clientAdd(dir, "winudp", "openvpn-udp", ""); e != nil {
		t.Fatal(e)
	}
	_, store := loadAll(t, dir)
	oldCert := store.Values["ovpn-server-cert"]
	c.now = func() time.Time { return time.Date(2027, 11, 5, 12, 0, 0, 0, time.UTC) } // inside the 30 day renewal window
	c.out.(interface{ Reset() }).Reset()
	if e := c.clientAdd(dir, "second", "openvpn-udp", ""); e != nil {
		t.Fatal(e)
	}
	_, store = loadAll(t, dir)
	if store.Values["ovpn-server-cert"] == oldCert {
		t.Fatal("expiring server certificate was kept")
	}
	fp, _ := clients.ServerFingerprint(store.Values["ovpn-server-cert"])
	for _, id := range []string{"winudp", "second"} {
		var pub map[string]any
		if e := json.Unmarshal([]byte(store.Values["client-"+id+"-public-profile"]), &pub); e != nil || pub["server_fingerprint_sha256"] != fp {
			t.Fatalf("%s keeps a stale fingerprint: %v", id, pub)
		}
	}
	if shown := c.out.(interface{ String() string }).String(); !strings.Contains(shown, "must export their profile again") || !strings.Contains(shown, "winudp") {
		t.Fatalf("no re-export notice:\n%s", shown)
	}
}

func TestExportOVPNRefusedForOtherServices(t *testing.T) {
	dir := setupDir(t)
	c := enabledHTTPS(t, dir)
	if e := c.clientAdd(dir, "laptop", "https", ""); e != nil {
		t.Fatal(e)
	}
	if e := c.clientExport(dir, "laptop", filepath.Join(t.TempDir(), "laptop.ovpn"), ""); e == nil || !strings.Contains(e.Error(), "only openvpn") {
		t.Fatalf("got %v", e)
	}
}
