package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, dir, text string) {
	t.Helper()
	must(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(text), 0o600))
}

// A stored configuration that does not parse: every CLI command explains it, and
// `configure --reset` starts from the defaults while keeping the secrets.
func TestUnparseableStoredConfigurationIsReportedWithGuidanceAndResettable(t *testing.T) {
	dir := setupDir(t)
	broken := `{"version":1,"services":[],"cloudflare":{"enabled":false},"surprise":1}`
	writeConfig(t, dir, broken)
	c, _ := newTestCLI(t, "", "")
	for name, run := range map[string]func() error{
		"service":   func() error { return c.serviceToggle(dir, "https", true) },
		"client":    func() error { return c.clientAdd(dir, "me", "https", "") },
		"configure": func() error { return c.configure(dir, "") },
		"list":      func() error { return c.clientList(dir) },
		"revoke":    func() error { return c.clientRevoke(dir, "me") },
	} {
		e := run()
		if e == nil || !strings.Contains(e.Error(), "invalid-configuration-json") || !strings.Contains(e.Error(), "configure --reset") {
			t.Fatalf("%s: want parse error with guidance, got %v", name, e)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "config.json")); string(got) != broken {
		t.Fatal("a failing command rewrote the stored configuration")
	}
	// Reset needs an explicit "yes".
	declined, _ := newTestCLI(t, "no\n", testToken(t))
	if e := declined.configureWith(dir, "", true, false); e == nil || !strings.Contains(e.Error(), "not confirmed") {
		t.Fatalf("reset without confirmation: %v", e)
	}
	// private mode, then keep nothing else: transport, token (prompted), vip, policy, http/https/socks/wireguard off.
	reset, out := newTestCLI(t, "yes\n1\n\nyes\nn\ny\n\n\nn\nn\nn\nn\n", testToken(t))
	if e := reset.configureWith(dir, "", true, false); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	cfg, store := loadAll(t, dir)
	if !cfg.Transports.Private.Enabled || !cfg.Services[cfg.ServiceIndex("https")].Enabled {
		t.Fatalf("reset configuration %+v", cfg)
	}
	if store.Values["engine-api"] != "engine-secret" || store.OwnerHash != "hash" {
		t.Fatal("reset must keep the stored secrets")
	}
}

func TestEnabledLegacyTailscaleIsNeverDroppedSilently(t *testing.T) {
	dir := setupDir(t)
	legacy := `{"version":1,"services":[{"id":"http","enabled":false,"port":18080},{"id":"tailscale-exit","enabled":true}],"tailscale":{"enabled":true},"cloudflare":{"enabled":false}}`
	writeConfig(t, dir, legacy)
	c, _ := newTestCLI(t, "", "")
	for name, run := range map[string]func() error{
		"service":   func() error { return c.serviceToggle(dir, "http", false) },
		"client":    func() error { return c.clientAdd(dir, "me", "http", "10.0.0.1") },
		"configure": func() error { return c.configure(dir, "") },
	} {
		e := run()
		if e == nil || !strings.Contains(e.Error(), "Tailscale") || !strings.Contains(e.Error(), "silently drop") {
			t.Fatalf("%s: %v", name, e)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "config.json")); string(got) != legacy {
		t.Fatal("the enabled legacy element was removed")
	}
	// Read-only commands still work.
	if e := c.clientList(dir); e != nil {
		t.Fatal(e)
	}
	// A disabled legacy block is harmless and may be dropped.
	disabled := strings.ReplaceAll(strings.ReplaceAll(legacy, `"enabled":true}`, `"enabled":false}`), `"tailscale":{"enabled":true}`, `"tailscale":{"enabled":false}`)
	writeConfig(t, dir, disabled)
	if e := c.serviceToggle(dir, "http", false); e != nil {
		t.Fatalf("disabled legacy entries must not block: %v", e)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "config.json")); strings.Contains(string(got), "tailscale") {
		t.Fatalf("disabled legacy entries should be dropped: %s", got)
	}
}

// Changing the HTTPS name needs a new certificate (clients receive its CA); exported profiles follow
// the configuration, so no saved profile can keep pointing at the old name.
func TestConfigureHostnameChangeRegeneratesCertificateAndExportFollows(t *testing.T) {
	dir := setupDir(t)
	c, out := newTestCLI(t, "2\nold.example.org\n\n\nyes\ny\n\n\n", testToken(t))
	if e := c.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out)
	}
	_, store := loadAll(t, dir)
	oldCA := store.Values["https-ca"]
	c2, out2 := newTestCLI(t, "2\ny\nnew.example.org\n\n\nyes\ny\n\n", testToken(t))
	if e := c2.configure(dir, ""); e != nil {
		t.Fatalf("%v\n%s", e, out2)
	}
	_, store = loadAll(t, dir)
	if store.Values["https-ca"] == oldCA || store.Values["client-me-https-ca"] != store.Values["https-ca"] {
		t.Fatal("a new name needs a new certificate, and clients receive its CA")
	}
	if !strings.Contains(out2.String(), "export their profile again") {
		t.Fatalf("owner not told to export again:\n%s", out2.String())
	}
	file := filepath.Join(t.TempDir(), "me.json")
	if e := c2.clientExport(dir, "me-https", file, ""); e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(file)
	var exported struct {
		Material map[string]string `json:"material"`
	}
	var p map[string]any
	if json.Unmarshal(raw, &exported) != nil || json.Unmarshal([]byte(exported.Material["public-profile"]), &p) != nil {
		t.Fatalf("export %s", raw)
	}
	if p["endpoint"] != "new.example.org" || p["server_name"] != "new.example.org" || p["port"] != float64(443) || p["transport"] != "gost-wss-mandatory-inner-https" {
		t.Fatalf("profile not following the configuration: %v", p)
	}
}

func TestSecretFileMustBePrivateOwnedRegularFile(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("mode bits are not meaningful here")
	}
	d := t.TempDir()
	ok := filepath.Join(d, "ok")
	must(t, os.WriteFile(ok, []byte("v"), 0o600))
	if e := checkSecretFile(ok); e != nil {
		t.Fatal(e)
	}
	open := filepath.Join(d, "open")
	must(t, os.WriteFile(open, []byte("v"), 0o644))
	must(t, os.Chmod(open, 0o644))
	if e := checkSecretFile(open); e == nil || !strings.Contains(e.Error(), "private") {
		t.Fatalf("group/world readable accepted: %v", e)
	}
	link := filepath.Join(d, "link")
	if os.Symlink(ok, link) == nil {
		if e := checkSecretFile(link); e == nil {
			t.Fatal("symlink accepted")
		}
	}
	if e := checkSecretFile(d); e == nil {
		t.Fatal("directory accepted")
	}
	if e := checkSecretFile(filepath.Join(d, "missing")); e == nil {
		t.Fatal("missing accepted")
	}
}
