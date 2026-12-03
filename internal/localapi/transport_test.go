package localapi

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"github.com/DonkPryous/Cloudy/web"
)

func multiTransportConfig() config.Config {
	cfg := config.Defaults()
	tunnel := func(ref, id string) config.Tunnel {
		return config.Tunnel{Enabled: true, TokenRef: ref, AccountID: strings.Repeat("a", 32), TunnelID: id, PolicyVerified: true}
	}
	cfg.Transports = config.Transports{
		Private: config.Private{Tunnel: tunnel("cf-private", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), VirtualIP: "172.30.255.254"},
		Direct:  config.Direct{Enabled: true, Variant: config.DirectLAN, Listen: "192.168.1.20", Advertise: "home.example.org", ExposureAccepted: true, PublicPorts: map[string]uint16{"https": 443}},
	}
	cfg.Services[1].Enabled = true
	cfg.Services[1].CertificateRef, cfg.Services[1].PrivateKeyRef = "tls-cert", "tls-key"
	cfg.Services[1].Users = []config.User{{ID: "alice", Username: "alice", PasswordRef: "client-alice-password"}}
	return cfg
}

func TestStatusNamesEveryEnabledTransport(t *testing.T) {
	cfg := multiTransportConfig()
	cfg.Transports.PublicWSS = config.PublicWSS{Tunnel: config.Tunnel{Enabled: true}, Hostname: "proxy.example.com"}
	got := transportStatus(cfg, supervisor.Snapshot{Observed: "running"})
	profiles, _ := got["profiles"].([]string)
	if got["profile"] != "cloudflare-private+cloudflare-public-wss+direct-lan" || len(profiles) != 3 || got["endpoint"] != "172.30.255.254, proxy.example.com, home.example.org" {
		t.Fatalf("%v", got)
	}
	if label, _ := got["label"].(string); !strings.Contains(label, "Direct (router/LAN)") || !strings.Contains(label, "Cloudflare public WSS") {
		t.Fatalf("label %q", label)
	}
	cfg.Transports.Private.Enabled, cfg.Transports.PublicWSS.Enabled = false, false
	cfg.Transports.Direct.Variant = config.DirectVPSRelay
	if got = transportStatus(cfg, supervisor.Snapshot{Observed: "stopped"}); got["profile"] != "direct-vps-relay" || got["state"] != "stopped" {
		t.Fatalf("%v", got)
	}
}

func TestExportAndConfigFollowTheTransports(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"version":1,"services":[{"id":"https","enabled":true,"port":18443,"certificate_ref":"tls-cert","private_key_ref":"tls-key","users":[{"id":"alice","username":"alice","password_ref":"client-alice-password"}]}],"cloudflare":{"enabled":true,"mode":"private","token_ref":"cf-private","account_id":"` + strings.Repeat("a", 32) + `","tunnel_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","virtual_ip":"172.30.255.254","policy_verified":true}}`
	prepare := func(r json.RawMessage) ([]byte, error) { _, e := config.Decode(r); return r, e }
	c, e := supervisor.New(dir, []byte(legacy), backend{}, prepare)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := secrets.Hash("a sufficiently long owner password")
	if e = secrets.Save(dir, secrets.Store{OwnerHash: hash, Values: map[string]string{"client-alice-password": "client-only-fixture", "engine-api": "admin-sentinel",
		"client-alice-public-profile": `{"service":"https","endpoint":"172.30.255.254","port":18443,"server_name":"172.30.255.254"}`}}); e != nil {
		t.Fatal(e)
	}
	s := New(c, hash, "127.0.0.1:18888", web.Handler())
	s.PrivateDir = dir
	cookie, csrf := login(t, s)
	headers := readHeaders(cookie, csrf)
	// A stored version 1 document reaches the panel in the current format.
	if w := request(s, "GET", "/api/v1/config", "", headers); w.Code != 200 || strings.Contains(w.Body.String(), "cloudflare") || !strings.Contains(w.Body.String(), `"transports"`) {
		t.Fatalf("config: %d %s", w.Code, w.Body.String())
	}
	// Enable direct next to private, then export per transport.
	encoded, _ := json.Marshal(multiTransportConfig())
	_, rev := c.Config()
	if e = c.Update(t.Context(), encoded, rev); e != nil {
		t.Fatal(e)
	}
	export := func(key, query string) (int, string) {
		w := request(s, "POST", "/api/v1/clients/alice/export"+query, `{"password":"a sufficiently long owner password"}`, mutationHeaders(cookie, csrf, key))
		return w.Code, w.Body.String()
	}
	if code, body := export("client-export-fixture-01", ""); code != 409 || !strings.Contains(body, "transport-required") {
		t.Fatalf("several transports need a choice: %d %s", code, body)
	}
	if code, body := export("client-export-fixture-02", "?transport=direct"); code != 200 || !strings.Contains(body, "home.example.org") || !strings.Contains(body, `\"port\":443`) || strings.Contains(body, "sentinel") {
		t.Fatalf("direct export: %d %s", code, body)
	}
	if code, body := export("client-export-fixture-03", "?transport=public-wss"); code != 422 || !strings.Contains(body, "transport-unavailable") {
		t.Fatalf("a transport that is off: %d %s", code, body)
	}
	if code, body := export("client-export-fixture-04", "?transport=private"); code != 200 || !strings.Contains(body, "172.30.255.254") {
		t.Fatalf("private export: %d %s", code, body)
	}
}

// A direct/lan address the phone no longer owns is reported instead of being listened on; the other
// transports are unaffected and it resumes by itself when the address returns.
func TestAbsentDirectLANAddressIsReported(t *testing.T) {
	defer func(f func() ([]netip.Addr, error)) { hostAddresses = f }(hostAddresses)
	owns := func(ip string) func() ([]netip.Addr, error) {
		return func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr(ip)}, nil }
	}
	s := managedServer(t)
	o := newOwner(t, s)
	hostAddresses = owns("192.168.1.20")
	o.applied("PUT", "/api/v1/transports/direct", `{"variant":"lan","listen":"192.168.1.20","advertise":"home.example.org","exposure_accepted":true}`)
	directState := func() (instance, status any) {
		_, list := o.get("/api/v1/instances")
		for _, it := range list["instances"].([]any) {
			if m := it.(map[string]any); m["id"] == "direct" {
				instance = m["state"]
			}
		}
		_, st := o.get("/api/v1/status")
		return instance, st["transport"].(map[string]any)["state"]
	}
	if instance, status := directState(); instance != "stopped" || status != "stopped" {
		t.Fatalf("address present: instance %v, status %v", instance, status)
	}
	hostAddresses = owns("10.20.30.40")
	if instance, status := directState(); instance != "direct-lan-address-absent" || status != "direct-lan-address-absent" {
		t.Fatalf("address absent: instance %v, status %v", instance, status)
	}
	hostAddresses = owns("192.168.1.20")
	if instance, _ := directState(); instance != "stopped" {
		t.Fatalf("address back: instance %v", instance)
	}
}
