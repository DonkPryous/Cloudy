package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/egress"
)

func renderCheckFixture(t *testing.T, users []config.User) (config.Config, map[string]string) {
	t.Helper()
	c := config.Defaults()
	c.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-token", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
	secrets := map[string]string{"cf-token": fixtureTunnelToken(c.Transports.Private.Tunnel), "owner-key": "test-only-proxy-password", "cert": "cert", "key": "key"}
	for i := range c.Services {
		switch c.Services[i].ID {
		case "http", "socks":
			c.Services[i].Enabled = true
			c.Services[i].Users = users
		case "https":
			c.Services[i].Enabled = true
			c.Services[i].Users = users
			c.Services[i].CertificateRef, c.Services[i].PrivateKeyRef = "cert", "key"
		}
	}
	return c, secrets
}

func TestRenderEgressCheckCredentialIsUncountedAndPolicyBound(t *testing.T) {
	c, secrets := renderCheckFixture(t, []config.User{{ID: "owner", Username: "owner", PasswordRef: "owner-key"}})
	opts := Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)}
	raw, err := Render(c, secrets, opts)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	want := egress.CheckPassword(opts.APISecret)
	checkUsers := map[string]bool{}
	for _, in := range doc["inbounds"].([]any) {
		m := in.(map[string]any)
		users, _ := m["users"].([]any)
		has := false
		for _, u := range users {
			if u.(map[string]any)["username"] == egress.CheckUser {
				has = true
				if u.(map[string]any)["password"] != want {
					t.Fatal("check password is not the derived credential")
				}
			}
		}
		checkUsers[m["tag"].(string)] = has
	}
	if !checkUsers["svc-http"] || !checkUsers["svc-socks"] || checkUsers["svc-https"] {
		t.Fatalf("check credential must exist on plain HTTP and SOCKS only: %v", checkUsers)
	}
	// The check outbound exists but is never a statistics counter.
	hasOutbound := false
	for _, o := range doc["outbounds"].([]any) {
		if o.(map[string]any)["tag"] == EgressCheckOutbound {
			hasOutbound = true
		}
	}
	for _, tag := range doc["experimental"].(map[string]any)["v2ray_api"].(map[string]any)["stats"].(map[string]any)["outbounds"].([]any) {
		if tag == EgressCheckOutbound || !strings.HasPrefix(tag.(string), "egress-") {
			t.Fatalf("check or carrier outbound counted: %v", tag)
		}
	}
	if !hasOutbound {
		t.Fatal("check outbound missing")
	}
	// Ordering: after every destination reject rule, before service routing.
	rules := doc["route"].(map[string]any)["rules"].([]any)
	lastReject, check, firstService := -1, -1, -1
	for i, r := range rules {
		m := r.(map[string]any)
		if m["action"] == "reject" && (m["ip_cidr"] != nil || m["ip_is_private"] != nil || m["ip_version"] != nil || m["port"] != nil) && m["inbound"] == nil {
			lastReject = i
		}
		if m["auth_user"] != nil {
			check = i
			if m["outbound"] != EgressCheckOutbound || m["auth_user"].([]any)[0] != egress.CheckUser {
				t.Fatalf("check rule routes elsewhere: %v", m)
			}
		}
		if out, _ := m["outbound"].(string); out == "egress-http" && firstService < 0 {
			firstService = i
		}
	}
	if lastReject < 0 || check < lastReject || check > firstService || firstService < 0 {
		t.Fatalf("check route at %d must follow policy rejects (%d) and precede service routes (%d)", check, lastReject, firstService)
	}
}

func TestRenderRejectsReservedCheckUsername(t *testing.T) {
	c, secrets := renderCheckFixture(t, []config.User{{ID: "owner", Username: egress.CheckUser, PasswordRef: "owner-key"}})
	if _, err := Render(c, secrets, Options{StateDir: t.TempDir(), APISecret: strings.Repeat("A", 32)}); err == nil {
		t.Fatal("a client could take the controller check username")
	}
}
