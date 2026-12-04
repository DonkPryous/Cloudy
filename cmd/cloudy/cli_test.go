package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/admin"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

const (
	testAccount = "0123456789abcdef0123456789abcdef"
	testTunnel  = "01234567-89ab-cdef-0123-456789abcdef"
)

func testToken(t *testing.T) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"a": testAccount, "t": testTunnel, "s": bytes.Repeat([]byte{7}, 32)})
	return base64.StdEncoding.EncodeToString(raw)
}

func newTestCLI(t *testing.T, input, token string) (*cli, *bytes.Buffer) {
	t.Helper()
	var out bytes.Buffer
	n := 0
	return &cli{
		in:     bufio.NewReader(strings.NewReader(input)),
		out:    &out,
		secret: func(string) (string, error) { return token, nil },
		random: func() string { n++; return fmt.Sprintf("generated-password-%d", n) },
		now:    func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) },
		lock:   func(string) (func(), error) { return func() {}, nil },
		// the phone has a loopback and one LAN address
		addresses: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.168.1.20")}, nil
		},
	}, &out
}

func setupDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if e := secrets.Save(dir, secrets.Store{OwnerHash: "hash", Values: map[string]string{"engine-api": "engine-secret"}}); e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(config.Defaults())
	if e := secrets.AtomicWrite(filepath.Join(dir, "config.json"), raw); e != nil {
		t.Fatal(e)
	}
	return dir
}

func loadAll(t *testing.T, dir string) (config.Config, secrets.Store) {
	t.Helper()
	cfg, _, e := readStored(dir)
	if e != nil {
		t.Fatal(e)
	}
	store, e := secrets.Load(dir)
	if e != nil {
		t.Fatal(e)
	}
	return cfg, store
}

func TestParseConnectorToken(t *testing.T) {
	a, tu, e := admin.ParseConnectorToken("  " + testToken(t) + "\n")
	if e != nil || a != testAccount || tu != testTunnel {
		t.Fatalf("valid token rejected: %v", e)
	}
	short, _ := json.Marshal(map[string]any{"a": testAccount, "t": testTunnel, "s": []byte("short")})
	badAcct, _ := json.Marshal(map[string]any{"a": "nothex", "t": testTunnel, "s": bytes.Repeat([]byte{1}, 32)})
	for _, bad := range []string{"", "not base64!", base64.StdEncoding.EncodeToString([]byte("{}")), base64.StdEncoding.EncodeToString(short), base64.StdEncoding.EncodeToString(badAcct), strings.Repeat("A", 9000)} {
		_, _, e := admin.ParseConnectorToken(bad)
		if e == nil {
			t.Fatalf("accepted bad token %.10q", bad)
		}
		if bad != "" && strings.Contains(e.Error(), bad) {
			t.Fatal("error echoes the token")
		}
	}
}

func TestConfigurePrivateHTTPS(t *testing.T) {
	dir := setupDir(t)
	token := testToken(t)
	// transport, VIP, policy | http n | https y, port, client | socks n | wireguard n
	c, out := newTestCLI(t, "1\n\nyes\nn\ny\n\n\nn\nn\nn\nn\n", token)
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("configure: %v\n%s", e, out)
	}
	cfg, store := loadAll(t, dir)
	if e := config.Validate(cfg); e != nil {
		t.Fatal(e)
	}
	cf := cfg.Transports.Private
	if !cf.Enabled || cf.VirtualIP != admin.DefaultVirtualIP || !cf.PolicyVerified || cf.AccountID != testAccount || cf.TunnelID != testTunnel || cf.TokenRef != "cf-private-token" || cfg.Transports.PublicWSS.Enabled || cfg.Transports.Direct.Enabled {
		t.Fatalf("unexpected transport %+v", cfg.Transports)
	}
	https := cfg.Services[cfg.ServiceIndex("https")]
	if !https.Enabled || len(https.Users) != 1 || https.Users[0].ID != "me-https" || https.CertificateRef != "https-cert" {
		t.Fatalf("unexpected https %+v", https)
	}
	for _, k := range []string{"cf-private-token", "https-cert", "https-key", "https-ca", "client-me-https-password", "client-me-https-ca", "client-me-https-public-profile", "engine-api"} {
		if store.Values[k] == "" {
			t.Fatalf("secret %s missing", k)
		}
	}
	if !admin.CertMatches(store.Values["https-cert"], c.now(), admin.DefaultVirtualIP) {
		t.Fatal("certificate does not cover the virtual IP")
	}
	shown := out.String()
	for _, secret := range []string{token, "generated-password-1", store.Values["https-key"]} {
		if strings.Contains(shown, secret) {
			t.Fatal("secret value printed")
		}
	}
	if !strings.Contains(shown, "cloudy client export me-https") {
		t.Fatalf("no export hint:\n%s", shown)
	}
	// Rerun keeping everything: certificate reused, no second client.
	c2, _ := newTestCLI(t, "1\ny\n\nyes\nn\ny\n\nn\nn\nn\nn\n", token)
	before := store.Values["https-cert"]
	if e := c2.configure(dir, ""); e != nil {
		t.Fatal(e)
	}
	cfg, store = loadAll(t, dir)
	if store.Values["https-cert"] != before || len(cfg.Services[cfg.ServiceIndex("https")].Users) != 1 {
		t.Fatal("rerun was not idempotent")
	}
}

func TestConfigurePolicyRefusedChangesNothing(t *testing.T) {
	dir := setupDir(t)
	before, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	c, _ := newTestCLI(t, "1\n\nno\n", testToken(t))
	e := c.configure(dir, "")
	if e == nil || !strings.Contains(e.Error(), "policy not confirmed") {
		t.Fatalf("want policy refusal, got %v", e)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	_, store := loadAll(t, dir)
	if !bytes.Equal(before, after) || store.Values["cf-private-token"] != "" {
		t.Fatal("state changed after refusal")
	}
}

func TestConfigurePublicWSSOnlyHTTPS(t *testing.T) {
	dir := setupDir(t)
	// pre-enable nothing; public wss asks hostname, policy, then https only
	c, out := newTestCLI(t, "2\nCloudy.Example.Org\n48081\n\nyes\ny\n\n\n", testToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, store := loadAll(t, dir)
	if p := cfg.Transports.PublicWSS; !p.Enabled || p.Hostname != "cloudy.example.org" || p.CarrierPort != 48081 || cfg.Transports.Private.Enabled || cfg.Transports.Private.VirtualIP != "" {
		t.Fatalf("%+v", cfg.Transports)
	}
	if store.Values["cf-public-token"] == "" || !admin.CertMatches(store.Values["https-cert"], c.now(), "cloudy.example.org") {
		t.Fatal("public material missing")
	}
	// The saved profile starts at the transport's name; export applies the public hostname's port and carrier.
	var profile map[string]any
	if e := json.Unmarshal([]byte(store.Values["client-me-https-public-profile"]), &profile); e != nil || profile["endpoint"] != "cloudy.example.org" {
		t.Fatalf("profile %v", profile)
	}
	if exported, e := exportJSON(t, c, dir, "me-https", ""); e != nil || exported["endpoint"] != "cloudy.example.org" || exported["port"] != float64(443) || exported["transport"] != "gost-wss-mandatory-inner-https" {
		t.Fatalf("exported public profile %v %v", exported, e)
	}
	if strings.Contains(out.String(), "Enable HTTP proxy") {
		t.Fatal("public mode offered non-https services")
	}
}

func TestConfigurePublicWSSPlainHTTPNeedsTypedYes(t *testing.T) {
	dir := setupDir(t)
	before, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	// inner 2 without the typed yes: refused, nothing changes
	c, out := newTestCLI(t, "2\ncloudy.example.org\n48081\n2\ny\ny\nno\n", testToken(t))
	if e := c.configure(dir, ""); e == nil || !strings.Contains(e.Error(), "not confirmed") {
		t.Fatalf("want refusal, got %v\n%s", e, out)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "config.json")); !bytes.Equal(before, after) || !strings.Contains(out.String(), "NOT secure") || !strings.Contains(out.String(), "can see\nthe proxy username and password") {
		t.Fatalf("state changed or warning missing:\n%s", out)
	}
	// inner 2, typed yes, policy yes; then the HTTP proxy is offered: enable, default port and client name
	c, out = newTestCLI(t, "2\ncloudy.example.org\n48081\n2\nyes\nyes\ny\n\n\n", testToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, _ := loadAll(t, dir)
	if p := cfg.Transports.PublicWSS; p.Inner != config.PublicWSSInnerHTTP || !p.InsecureAccepted || !cfg.Services[cfg.ServiceIndex("http")].Enabled || cfg.Services[cfg.ServiceIndex("https")].Enabled {
		t.Fatalf("%+v", cfg.Transports.PublicWSS)
	}
	if !strings.Contains(out.String(), "just the HTTP proxy") {
		t.Fatalf("carried service not named:\n%s", out)
	}
	file := filepath.Join(t.TempDir(), "me.json")
	if e := c.clientExport(dir, "me-http", file, "public-wss"); e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(file)
	var exported struct {
		Material map[string]string `json:"material"`
	}
	if json.Unmarshal(raw, &exported) != nil || !strings.HasPrefix(exported.Material["gost-command"], `gost -L http://127.0.0.1:1083 -F "wss://me-http:`) || !strings.HasSuffix(exported.Material["gost-command"], `@cloudy.example.org:443?path=/ws"`) || !strings.Contains(exported.Material["public-profile"], "gost-ws-plain-http-INSECURE") {
		t.Fatalf("export %s", raw)
	}
	if strings.Contains(out.String(), exported.Material["password"]) {
		t.Fatal("the password was printed")
	}
}

func TestConfigureWireGuardAcknowledgementNeedsExplicitYes(t *testing.T) {
	dir := setupDir(t)
	token := testToken(t)
	// everything off but wireguard: answer "y" (not "yes") three times to the exposure question
	c, out := newTestCLI(t, "1\n\nyes\nn\nn\nn\ny\n\ny\ny\ny\nn\nn\n", token)
	if e := c.configure(dir, ""); e != nil {
		t.Fatal(e)
	}
	cfg, _ := loadAll(t, dir)
	wg := cfg.Services[cfg.ServiceIndex("wireguard")]
	if wg.WildcardUDPBindAccepted || wg.Enabled {
		t.Fatalf("accepted without typing yes: %+v", wg)
	}
	if !strings.Contains(out.String(), "EVERY network interface") {
		t.Fatal("exposure not explained")
	}
	if !strings.Contains(out.String(), "full word yes") {
		t.Fatal("a short y was not answered with a re-prompt")
	}
	c, _ = newTestCLI(t, "1\ny\n\nyes\nn\nn\nn\ny\n\nyes\nn\nn\n", token)
	if e := c.configure(dir, ""); e != nil {
		t.Fatal(e)
	}
	cfg, _ = loadAll(t, dir)
	wg = cfg.Services[cfg.ServiceIndex("wireguard")]
	if !wg.WildcardUDPBindAccepted || wg.Enabled {
		t.Fatalf("ack should be recorded while staying disabled without peers: %+v", wg)
	}
}

func TestConfigureTokenFileAndBadToken(t *testing.T) {
	dir := setupDir(t)
	file := filepath.Join(t.TempDir(), "token")
	if e := os.WriteFile(file, []byte(testToken(t)+"\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	c, _ := newTestCLI(t, "1\n\nyes\nn\nn\nn\nn\nn\nn\n", "")
	if e := c.configure(dir, file); e != nil {
		t.Fatal(e)
	}
	c, _ = newTestCLI(t, "1\n", "garbage-token")
	dir2 := setupDir(t)
	if e := c.configure(dir2, ""); e == nil || strings.Contains(e.Error(), "garbage-token") {
		t.Fatalf("bad token handling: %v", e)
	}
}

func TestConfigureRequiresStoppedController(t *testing.T) {
	dir := setupDir(t)
	c, _ := newTestCLI(t, "", "")
	c.lock = func(string) (func(), error) { return nil, os.ErrExist }
	if e := c.configure(dir, ""); e == nil || !strings.Contains(e.Error(), "cloudy stop") {
		t.Fatalf("got %v", e)
	}
}

func enabledHTTPS(t *testing.T, dir string) *cli {
	t.Helper()
	c, _ := newTestCLI(t, "1\n\nyes\nn\ny\n\n\nn\nn\nn\nn\n", testToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatal(e)
	}
	return c
}

func TestServiceToggleErrors(t *testing.T) {
	dir := setupDir(t)
	c, _ := newTestCLI(t, "", "")
	if e := c.serviceToggle(dir, "http", true); e == nil || !strings.Contains(e.Error(), "no transport is enabled") {
		t.Fatalf("enable without transport: %v", e)
	}
	enabledHTTPS(t, dir)
	if e := c.serviceToggle(dir, "wireguard", true); e == nil || !strings.Contains(e.Error(), "wildcard_udp_bind_accepted") {
		t.Fatalf("wireguard must explain the acknowledgement: %v", e)
	}
	if e := c.serviceToggle(dir, "http", true); e == nil || !strings.Contains(e.Error(), "cloudy client add") {
		t.Fatalf("http without client: %v", e)
	}
	if e := c.serviceToggle(dir, "https", false); e != nil {
		t.Fatal(e)
	}
	cfg, _ := loadAll(t, dir)
	if cfg.Services[cfg.ServiceIndex("https")].Enabled {
		t.Fatal("not disabled")
	}
	if e := c.serviceToggle(dir, "nonsense", true); e == nil {
		t.Fatal("unknown service accepted")
	}
}

func TestClientAddExportRevoke(t *testing.T) {
	dir := setupDir(t)
	c := enabledHTTPS(t, dir)
	if e := c.clientAdd(dir, "laptop", "https", ""); e != nil {
		t.Fatal(e)
	}
	if e := c.clientAdd(dir, "laptop", "https", ""); e == nil {
		t.Fatal("duplicate client accepted")
	}
	if e := c.clientAdd(dir, "this-name-is-far-too-long", "https", ""); e == nil {
		t.Fatal("long name accepted")
	}
	out := filepath.Join(t.TempDir(), "laptop.json")
	if e := c.clientExport(dir, "laptop", out, ""); e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(out)
	var profile struct {
		Service  string            `json:"service"`
		Material map[string]string `json:"material"`
	}
	if json.Unmarshal(raw, &profile) != nil || profile.Service != "https" || profile.Material["password"] == "" || profile.Material["ca"] == "" || profile.Material["username"] != "laptop" {
		t.Fatalf("export content %s", raw)
	}
	if st, _ := os.Stat(out); os.PathSeparator == '/' && st.Mode().Perm() != 0o600 {
		t.Fatalf("export mode %v", st.Mode())
	}
	if e := c.clientExport(dir, "laptop", out, ""); e == nil {
		t.Fatal("overwrote existing export")
	}
	if e := c.clientExport(dir, "laptop", "", ""); e == nil {
		t.Fatal("printing to stdout must not be possible")
	}
	if e := c.clientRevoke(dir, "laptop"); e != nil {
		t.Fatal(e)
	}
	cfg, store := loadAll(t, dir)
	if store.Values["revoked-client-laptop"] != "1" || store.Values["client-laptop-password"] != "" {
		t.Fatal("revocation incomplete")
	}
	for _, u := range cfg.Services[cfg.ServiceIndex("https")].Users {
		if u.ID == "laptop" {
			t.Fatal("client still configured")
		}
	}
	if e := c.clientAdd(dir, "laptop", "https", ""); e == nil {
		t.Fatal("revoked name reused")
	}
	// WireGuard peers are created in process like every other client (no helper binary).
	if e := c.clientAdd(dir, "w", "wireguard", ""); e != nil {
		t.Fatal(e)
	}
	cfg, store = loadAll(t, dir)
	if peers := cfg.Services[cfg.ServiceIndex("wireguard")].Peers; len(peers) != 1 || peers[0].ID != "w" || store.Values["client-w-private-key"] == "" || store.Values["wireguard-server-key"] == "" {
		t.Fatalf("wireguard peer: %+v", peers)
	}
}

func TestStateJSONIsUpdatedWithConfig(t *testing.T) {
	dir := setupDir(t)
	cfg, _, _ := readStored(dir)
	raw, _ := json.Marshal(cfg)
	state, _ := json.Marshal(map[string]any{"desired_running": false, "generation": "3", "revision": "4", "config": json.RawMessage(raw)})
	if e := secrets.AtomicWrite(filepath.Join(dir, "state.json"), state); e != nil {
		t.Fatal(e)
	}
	c, _ := newTestCLI(t, "1\n\nyes\nn\ny\n\n\nn\nn\nn\nn\n", testToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	var s struct {
		Generation string          `json:"generation"`
		Revision   string          `json:"revision"`
		Config     json.RawMessage `json:"config"`
	}
	if json.Unmarshal(b, &s) != nil || s.Generation != "4" || s.Revision != "5" {
		t.Fatalf("state counters %s", b)
	}
	if _, e := config.Decode(s.Config); e != nil {
		t.Fatalf("state config invalid: %v", e)
	}
}

// ---- Podroid pairing ----

func fakeOCIArchive(t *testing.T, path string) (configDigest string) {
	t.Helper()
	configDigest = "sha256:" + strings.Repeat("ab", 32)
	manifest, _ := json.Marshal(map[string]any{"config": map[string]any{"digest": configDigest}})
	sum := sha256.Sum256(manifest)
	manifestDigest := hex.EncodeToString(sum[:])
	index, _ := json.Marshal(map[string]any{"manifests": []map[string]any{{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + manifestDigest}}})
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range map[string][]byte{"index.json": index, "blobs/sha256/" + manifestDigest: manifest} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(body)
	}
	_ = tw.Close()
	if e := os.WriteFile(path, buf.Bytes(), 0o600); e != nil {
		t.Fatal(e)
	}
	return configDigest
}

func TestOCIConfigDigest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.oci.tar")
	want := fakeOCIArchive(t, p)
	got, e := ociConfigDigest(p)
	if e != nil || got != want {
		t.Fatalf("%q %v", got, e)
	}
	if e := os.WriteFile(p, []byte("not a tar"), 0o600); e != nil {
		t.Fatal(e)
	}
	if _, e := ociConfigDigest(p); e == nil {
		t.Fatal("garbage accepted")
	}
}

func keys(m map[string]string) []string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	return k
}

// --debug-panel is only a presentation switch of the panel: serve accepts it like any
// other flag and still insists on a private setup.
func TestServeAcceptsTheDebugPanelFlag(t *testing.T) {
	e := run([]string{"serve", "--debug-panel", "--data-dir", t.TempDir()})
	if e == nil || !strings.Contains(e.Error(), "private setup required") {
		t.Fatalf("debug flag: %v", e)
	}
	if e = run([]string{"serve", "--debug-pannel", "--data-dir", t.TempDir()}); e == nil || !strings.Contains(e.Error(), "not defined") {
		t.Fatalf("a misspelled flag must be refused: %v", e)
	}
	if v := releaseVersion(); v != "unversioned" {
		t.Fatalf("a test binary is not an installed release: %q", v)
	}
}
