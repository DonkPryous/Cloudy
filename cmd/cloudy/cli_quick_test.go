package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DonkPryous/Cloudy/internal/admin"
)

func TestAskQuick(t *testing.T) {
	for input, want := range map[string]bool{"\n": true, "1\n": true, "2\n": false, "9\nx\n2\n": false} {
		c, out := newTestCLI(t, input, "")
		got, e := c.askQuick()
		if e != nil || got != want {
			t.Fatalf("input %q: got %v, %v\n%s", input, got, e, out)
		}
	}
	c, _ := newTestCLI(t, "9\n9\n9\n9\n9\n", "")
	if _, e := c.askQuick(); e == nil {
		t.Fatal("an endless wrong answer must fail")
	}
}

// Quick setup on the private transport asks only for the token, the policy and
// nothing else: HTTPS and SOCKS5 are enabled with default ports and client names.
func TestConfigureQuickPrivate(t *testing.T) {
	dir := setupDir(t)
	c, out := newTestCLI(t, "1\nyes\n", testToken(t))
	if e := c.configureWith(dir, "", false, true); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, store := loadAll(t, dir)
	if p := cfg.Transports.Private; !p.Enabled || p.VirtualIP != admin.DefaultVirtualIP || !p.PolicyVerified {
		t.Fatalf("private %+v", p)
	}
	for id, port := range map[string]uint16{"https": 18443, "socks": 11080} {
		s := cfg.Services[cfg.ServiceIndex(id)]
		if !s.Enabled || s.Port != port || len(s.Users) != 1 || s.Users[0].ID != "me-"+id {
			t.Fatalf("%s: %+v", id, s)
		}
	}
	for _, id := range []string{"http", "wireguard", "openvpn-udp", "openvpn-tcp"} {
		if cfg.Services[cfg.ServiceIndex(id)].Enabled {
			t.Fatalf("quick setup must leave %s alone", id)
		}
	}
	if store.Values["https-cert"] == "" || strings.Contains(out.String(), "Enable ") {
		t.Fatalf("https material missing or a service question was asked:\n%s", out)
	}
}

func TestConfigureQuickPublicWSSAndDirect(t *testing.T) {
	dir := setupDir(t)
	// Public WSS must use the configured Cloudflare origin port in quick setup too.
	c, out := newTestCLI(t, "2\ncloudy.example.org\n48081\nyes\n", testToken(t))
	if e := c.configureWith(dir, "", false, true); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, _ := loadAll(t, dir)
	w := cfg.Transports.PublicWSS
	if !w.Enabled || w.Hostname != "cloudy.example.org" || w.CarrierPort != 48081 {
		t.Fatalf("public-wss %+v", w)
	}
	if cfg.Services[cfg.ServiceIndex("socks")].Enabled || !cfg.Services[cfg.ServiceIndex("https")].Enabled {
		t.Fatal("public-wss offers only the HTTPS proxy")
	}
	// direct/lan: variant, listen, advertise, exposure; services keep their defaults.
	dir2 := setupDir(t)
	c2, out2 := newTestCLI(t, "3\n1\n\nrouter.example.org\nyes\n", "")
	if e := c2.configureWith(dir2, "", false, true); e != nil {
		t.Fatalf("%v\n%s", e, out2)
	}
	cfg2, _ := loadAll(t, dir2)
	d := cfg2.Transports.Direct
	if !d.Enabled || d.Listen != "192.168.1.20" || d.Advertise != "router.example.org" || !d.ExposureAccepted || len(d.Services) != 0 || len(d.PublicPorts) != 0 {
		t.Fatalf("direct %+v", d)
	}
	if !cfg2.Services[cfg2.ServiceIndex("https")].Enabled || cfg2.Services[cfg2.ServiceIndex("socks")].Enabled {
		t.Fatal("direct offers only the encrypted services by default")
	}
	if strings.Contains(out2.String(), "Public port") || strings.Contains(out2.String(), "Services (numbers") {
		t.Fatalf("quick setup asked an optional direct question:\n%s", out2)
	}
}

// The token prompt: choice 3 explains where to get a token, choice 2 reads a
// private file, anything else is the token (hidden prompt).
func TestTokenSourceMenu(t *testing.T) {
	dir := setupDir(t)
	file := filepath.Join(t.TempDir(), "token")
	if e := os.WriteFile(file, []byte(testToken(t)+"\n"), 0o600); e != nil {
		t.Fatal(e)
	}
	c, out := newTestCLI(t, "1\n"+file+"\n\nyes\nn\nn\nn\nn\nn\nn\n", "")
	tokens(c, "3", "2")
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, store := loadAll(t, dir)
	if cfg.Transports.Private.TunnelID != testTunnel || store.Values["cf-private-token"] != testToken(t) {
		t.Fatal("token from the file was not stored")
	}
	shown := out.String()
	for _, want := range []string{"dash.cloudflare.com", "Networks > Tunnels", "never changes your tunnels or DNS", "direct transport needs none"} {
		if !strings.Contains(shown, want) {
			t.Fatalf("help text lacks %q:\n%s", want, shown)
		}
	}
	if strings.Contains(shown, testToken(t)) {
		t.Fatal("token printed")
	}

	// A file that is not private (or missing) is refused without echoing anything.
	loose := filepath.Join(t.TempDir(), "loose")
	if e := os.WriteFile(loose, []byte(testToken(t)), 0o644); e != nil {
		t.Fatal(e)
	}
	c2, _ := newTestCLI(t, "1\n"+loose+"\n", "")
	tokens(c2, "2")
	e := c2.configure(setupDir(t), "")
	if os.PathSeparator == '/' && (e == nil || !strings.Contains(e.Error(), "0600")) {
		t.Fatalf("a world-readable token file must be refused: %v", e)
	}
	// Asking for help forever does not loop forever.
	c3, _ := newTestCLI(t, "1\n", "3")
	if e := c3.configure(setupDir(t), ""); e == nil || !strings.Contains(e.Error(), "no connector token") {
		t.Fatalf("help loop: %v", e)
	}
}
