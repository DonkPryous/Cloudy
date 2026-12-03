package main

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProvisionUsesCanonicalStateAfterControllerStop(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	stale := config.Defaults()
	raw, _ := json.Marshal(stale)
	if e := secrets.AtomicWrite(filepath.Join(d, "config.json"), raw); e != nil {
		t.Fatal(e)
	}
	current := config.Defaults()
	current.Services[2].Port = 12080
	canonical, _ := json.Marshal(current)
	prepare := func(r json.RawMessage) ([]byte, error) { return r, nil }
	controller, e := supervisor.New(d, canonical, nil, prepare)
	if e != nil {
		t.Fatal(e)
	}
	if e = controller.Stop(context.Background()); e != nil {
		t.Fatal(e)
	}
	before := controller.Snapshot()
	if e = secrets.Save(d, secrets.Store{OwnerHash: "fixture-only", Values: map[string]string{}}); e != nil {
		t.Fatal(e)
	}
	if e = run([]string{"--dir", d, "--id", "laptop", "--service", "socks", "--endpoint", "100.70.0.1"}); e != nil {
		t.Fatal(e)
	}
	next, e := supervisor.New(d, raw, nil, prepare)
	if e != nil {
		t.Fatal(e)
	}
	got, _ := next.Config()
	decoded, e := config.Decode(got)
	if e != nil {
		t.Fatal(e)
	}
	if decoded.Services[2].Port != 12080 || len(decoded.Services[2].Users) != 1 || decoded.Services[2].Users[0].ID != "laptop" {
		t.Fatal("canonical configuration ignored")
	}
	after := next.Snapshot()
	if after.Desired != before.Desired || after.Revision <= before.Revision || after.Generation <= before.Generation {
		t.Fatal("state semantics not preserved")
	}
}

func TestProxyProvisionAndDuplicate(t *testing.T) {
	c := config.Defaults()
	s := secrets.Store{Values: map[string]string{}}
	if e := provision(&c, &s, "laptop", "socks", "100.70.0.1"); e != nil {
		t.Fatal(e)
	}
	if s.Values["client-laptop-password"] == "" {
		t.Fatal("missing secret")
	}
	if c.Services[2].Enabled {
		t.Fatal("provision enabled service")
	}
	if e := provision(&c, &s, "laptop", "https", "100.70.0.1"); e == nil {
		t.Fatal("duplicate identity accepted")
	}
}
func TestWGUniqueAddressAndPublicKeyMatch(t *testing.T) {
	c := config.Defaults()
	s := secrets.Store{Values: map[string]string{}}
	for _, id := range []string{"laptop", "tablet"} {
		if e := provision(&c, &s, id, "wireguard", "100.70.0.1"); e != nil {
			t.Fatal(e)
		}
	}
	a, b := c.Services[3].Peers[0], c.Services[3].Peers[1]
	if a.AllowedIPs[0] == b.AllowedIPs[0] {
		t.Fatal("address reused")
	}
	raw, e := base64.StdEncoding.DecodeString(s.Values["client-laptop-private-key"])
	if e != nil {
		t.Fatal(e)
	}
	key, e := ecdh.X25519().NewPrivateKey(raw)
	if e != nil {
		t.Fatal(e)
	}
	if a.PublicKey != base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()) {
		t.Fatal("key mismatch")
	}
	var profile map[string]any
	if e = json.Unmarshal([]byte(s.Values["client-laptop-public-profile"]), &profile); e != nil {
		t.Fatal(e)
	}
	if _, ok := profile["private_key"]; ok {
		t.Fatal("private key in public profile")
	}
}
func TestOVPNMissingCAFails(t *testing.T) {
	c := config.Defaults()
	s := secrets.Store{Values: map[string]string{}}
	if e := provision(&c, &s, "laptop", "openvpn-udp", "100.70.0.1"); e == nil {
		t.Fatal("fake certificate generated")
	}
	if len(s.Values) != 0 {
		t.Fatal("partial credentials saved")
	}
}
func TestEndpointInjectionRejected(t *testing.T) {
	for _, s := range []string{"https://example.com", "host:443", "host\ncommand", "../secret", ""} {
		if validEndpoint(s) {
			t.Fatalf("accepted %q", s)
		}
	}
}

// The phone-only flow creates the CA (cloudy client add / cloudy configure);
// cloudy-provision then issues from it exactly as it does for a Windows-made CA,
// and still never invents a CA or completes an off-phone one.
func TestOVPNIssuesFromPhoneGeneratedCAButNeverInventsOne(t *testing.T) {
	c := config.Defaults()
	s := secrets.Store{Values: map[string]string{}}
	if _, e := clients.EnsureOVPNPKI(&c, &s, "172.30.255.254", time.Now()); e != nil {
		t.Fatal(e)
	}
	if e := provision(&c, &s, "laptop", "openvpn-tcp", "172.30.255.254"); e != nil {
		t.Fatal(e)
	}
	p, e := clients.Export(c, s, "laptop")
	if e != nil || p.Service != "openvpn-tcp" || !strings.Contains(p.Material["ovpn"], "remote 172.30.255.254 11195") {
		t.Fatalf("export %v %v", e, p.Service)
	}
	offPhone := secrets.Store{Values: map[string]string{}}
	for k, v := range s.Values {
		if !strings.HasPrefix(k, "client-") && k != "ovpn-client-ca-key" {
			offPhone.Values[k] = v
		}
	}
	before := len(offPhone.Values)
	if e := provision(&c, &offPhone, "other", "openvpn-udp", "172.30.255.254"); e == nil || !strings.HasPrefix(e.Error(), "BLOCKED") {
		t.Fatalf("off-phone CA completed: %v", e)
	}
	if len(offPhone.Values) != before {
		t.Fatal("partial credentials saved")
	}
}
