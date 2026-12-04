package localapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/admin"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"github.com/DonkPryous/Cloudy/web"
	"net/http/httptest"
)

// managedServer is a server over a real state directory with the default configuration,
// like `cloudy serve` after `cloudy setup`.
func managedServer(t *testing.T) *Server { return managedServerWith(t, backend{}) }

func managedServerWith(t *testing.T, b supervisor.Backend) *Server {
	t.Helper()
	dir := t.TempDir()
	raw, _ := json.Marshal(config.Defaults())
	c, e := supervisor.New(dir, raw, b, func(r json.RawMessage) ([]byte, error) { _, e := config.Decode(r); return r, e })
	if e != nil {
		t.Fatal(e)
	}
	hash, e := secrets.Hash(goodPassword)
	if e != nil {
		t.Fatal(e)
	}
	if e = secrets.Save(dir, secrets.Store{OwnerHash: hash, Values: map[string]string{"engine-api": "engine-sentinel"}}); e != nil {
		t.Fatal(e)
	}
	s := New(c, hash, "127.0.0.1:18888", web.Handler())
	s.PrivateDir = dir
	return s
}

func jsonBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var v map[string]any
	if e := json.Unmarshal(w.Body.Bytes(), &v); e != nil {
		t.Fatalf("not a JSON object: %s", w.Body.String())
	}
	return v
}

// connectorToken is a well-formed Cloudflare connector token (base64 JSON {a, t, s}).
func connectorToken(t *testing.T, account, tunnel string) string {
	t.Helper()
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	raw, _ := json.Marshal(map[string]any{"a": account, "t": tunnel, "s": secret})
	return base64.StdEncoding.EncodeToString(raw)
}

const (
	testAccount = "0123456789abcdef0123456789abcdef"
	testTunnel1 = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
)

// owner drives the authenticated API of one server and remembers every response body,
// so a test can prove that no secret ever appears in one.
type owner struct {
	t            *testing.T
	s            *Server
	cookie, csrf string
	n            int
	bodies       []string
}

func newOwner(t *testing.T, s *Server) *owner {
	cookie, csrf := login(t, s)
	return &owner{t: t, s: s, cookie: cookie, csrf: csrf}
}

func (o *owner) do(method, path, body string) (int, map[string]any) {
	o.t.Helper()
	o.n++
	w := request(o.s, method, path, body, mutationHeaders(o.cookie, o.csrf, fmt.Sprintf("manage-test-op-%05d", o.n)))
	o.bodies = append(o.bodies, w.Body.String())
	var v map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	return w.Code, v
}

func (o *owner) get(path string) (int, map[string]any) {
	o.t.Helper()
	w := request(o.s, "GET", path, "", readHeaders(o.cookie, o.csrf))
	o.bodies = append(o.bodies, w.Body.String())
	var v map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	return w.Code, v
}

// refused asserts a refusal with the machine code.
func (o *owner) refused(method, path, body string, status int, code string) {
	o.t.Helper()
	if got, v := o.do(method, path, body); got != status || v["code"] != code {
		o.t.Fatalf("%s %s: %d %v, want %d %s", method, path, got, v, status, code)
	}
}

func (o *owner) applied(method, path, body string) map[string]any {
	o.t.Helper()
	got, v := o.do(method, path, body)
	if got != 200 || v["completed"] != true || v["disruption_scope"] != supervisor.DisruptionScope || v["state"] == nil || v["operation_id"] == nil {
		o.t.Fatalf("%s %s: %d %v", method, path, got, v)
	}
	return v
}

func (o *owner) stored() (config.Config, secrets.Store) {
	o.t.Helper()
	raw, _ := o.s.Controller.Config()
	cfg, e := config.Decode(raw)
	if e != nil {
		o.t.Fatal(e)
	}
	store, e := secrets.Load(o.s.PrivateDir)
	if e != nil {
		o.t.Fatal(e)
	}
	return cfg, store
}

func TestConfigurationEndpointsNeedAuthenticationAndCSRF(t *testing.T) {
	s := managedServer(t)
	for _, path := range []string{"/api/v1/instances", "/api/v1/clients", "/api/v1/cloudflare", "/api/v1/panel", "/api/v1/metrics/summary?instance=https", "/api/v1/metrics/history?instance=https&range=24h"} {
		if w := request(s, "GET", path, "", nil); w.Code != 401 {
			t.Fatalf("GET %s without a session: %d", path, w.Code)
		}
	}
	cookie, csrf := login(t, s)
	mutations := []struct{ method, path string }{{"PUT", "/api/v1/transports/private"}, {"DELETE", "/api/v1/transports/private"}, {"PUT", "/api/v1/services/https"}, {"POST", "/api/v1/clients"}, {"POST", "/api/v1/clients/me/revoke"}}
	for _, m := range mutations {
		anon := map[string]string{"Origin": "http://127.0.0.1:18888", "Content-Type": "application/json", "Idempotency-Key": "anonymous-key-000001"}
		if w := request(s, m.method, m.path, `{}`, anon); w.Code != 401 {
			t.Fatalf("%s %s without a session: %d", m.method, m.path, w.Code)
		}
		noCSRF := map[string]string{"Cookie": cookie, "Origin": "http://127.0.0.1:18888", "Content-Type": "application/json", "Idempotency-Key": "no-csrf-key-0000001"}
		if w := request(s, m.method, m.path, `{}`, noCSRF); w.Code != 403 || !strings.Contains(w.Body.String(), "csrf-denied") {
			t.Fatalf("%s %s without the CSRF token: %d", m.method, m.path, w.Code)
		}
		foreign := mutationHeaders(cookie, csrf, "foreign-origin-key-001")
		foreign["Origin"] = "https://evil.invalid"
		if w := request(s, m.method, m.path, `{}`, foreign); w.Code != 403 {
			t.Fatalf("%s %s from a foreign origin: %d", m.method, m.path, w.Code)
		}
		notJSON := mutationHeaders(cookie, csrf, "not-json-type-key-001")
		notJSON["Content-Type"] = "text/plain"
		if w := request(s, m.method, m.path, `{}`, notJSON); w.Code != 403 {
			t.Fatalf("%s %s without a JSON content type: %d", m.method, m.path, w.Code)
		}
		noKey := mutationHeaders(cookie, csrf, "")
		if w := request(s, m.method, m.path, `{}`, noKey); w.Code != 400 {
			t.Fatalf("%s %s without an idempotency key: %d", m.method, m.path, w.Code)
		}
	}
}

func TestTransportsServicesAndClientsFromThePanel(t *testing.T) {
	s := managedServer(t)
	o := newOwner(t, s)
	token := connectorToken(t, testAccount, testTunnel1)

	// Cloudflare is off until a token is set up; the answer needs no provider call.
	if code, v := o.get("/api/v1/cloudflare"); code != 200 || fmt.Sprint(v["configured"]) != "[]" || fmt.Sprint(v["off"]) != "[private public-wss]" {
		t.Fatalf("cloudflare before setup: %d %v", code, v)
	}

	// Refusals use the validation codes and change nothing.
	_, rev := s.Controller.Config()
	o.refused("PUT", "/api/v1/transports/private", `{"token":"garbage","policy_verified":true}`, 422, "connector-token-invalid")
	o.refused("PUT", "/api/v1/transports/private", `{"policy_verified":true}`, 422, "connector-token-required")
	o.refused("PUT", "/api/v1/transports/private", `{"token":"`+token+`","virtual_ip":"8.8.8.8","policy_verified":true}`, 422, "virtual-ip-invalid")
	o.refused("PUT", "/api/v1/transports/private", `{"token":"`+token+`"}`, 422, "cloudflare-policy-unverified")
	o.refused("PUT", "/api/v1/transports/private", `{"token":"`+token+`","surprise":1}`, 400, "invalid-request")
	o.refused("PUT", "/api/v1/transports/private", ``, 400, "invalid-request")
	o.refused("PUT", "/api/v1/transports/nonsense", `{}`, 404, "transport-not-found")
	o.refused("PUT", "/api/v1/transports/public-wss", `{"token":"`+token+`","hostname":"not a host","policy_verified":true}`, 422, "public-hostname-invalid")
	o.refused("PUT", "/api/v1/transports/public-wss", `{"token":"`+token+`","hostname":"proxy.example.com","carrier_port":80,"policy_verified":true}`, 422, "carrier-port-invalid")
	if _, now := s.Controller.Config(); now != rev {
		t.Fatal("a refused request changed the configuration")
	}
	if _, store := o.stored(); store.Values["cf-private-token"] != "" {
		t.Fatal("a refused request stored the token")
	}

	// Enable the private transport: the token is stored, never echoed.
	v := o.applied("PUT", "/api/v1/transports/private", `{"token":"`+token+`","policy_verified":true}`)
	cfg, store := o.stored()
	if p := cfg.Transports.Private; !p.Enabled || p.VirtualIP != "172.30.255.254" || p.TokenRef != "cf-private-token" || p.AccountID != testAccount || !p.PolicyVerified {
		t.Fatalf("private transport %+v", p)
	}
	if store.Values["cf-private-token"] != token || store.Values["engine-api"] != "engine-sentinel" {
		t.Fatal("token not stored, or other secrets disturbed")
	}
	if rev2 := v["state"].(map[string]any)["revision"]; rev2 == fmt.Sprint(rev) {
		t.Fatal("revision did not advance")
	}
	code, cf := o.get("/api/v1/cloudflare")
	private := cf["transports"].([]any)[0].(map[string]any)
	if code != 200 || fmt.Sprint(cf["configured"]) != "[private]" || fmt.Sprint(cf["off"]) != "[public-wss]" || private["token_stored"] != true || private["account_hint"] != testAccount[:6] || private["needs_cloudflare"] != true || cf["transports"].([]any)[2].(map[string]any)["needs_cloudflare"] != false {
		t.Fatalf("cloudflare after setup: %v", cf)
	}

	// Services: enabling one needs a client; a client needs a name and a service.
	o.refused("PUT", "/api/v1/services/https", `{"enabled":true}`, 422, "client-required")
	o.refused("PUT", "/api/v1/services/https", `{"enabled":true,"port":80}`, 422, "port-invalid")
	o.refused("PUT", "/api/v1/services/https", `{}`, 422, "enabled-required")
	o.refused("PUT", "/api/v1/services/nonsense", `{"enabled":true}`, 404, "service-not-found")
	o.refused("PUT", "/api/v1/services/wireguard", `{"enabled":true}`, 422, "wireguard-wildcard-udp-bind-unacknowledged")
	o.refused("PUT", "/api/v1/services/https", `{"enabled":true,"x":1}`, 400, "invalid-request")
	o.refused("POST", "/api/v1/clients", `{"name":"Bad Name","service":"https"}`, 422, "client-name-invalid")
	o.refused("POST", "/api/v1/clients", `{"name":"me","service":"nonsense"}`, 404, "service-not-found")
	o.refused("POST", "/api/v1/clients", `{"name":"me","service":"https","endpoint":"https://evil.example"}`, 422, "endpoint-invalid")
	o.refused("POST", "/api/v1/clients", `{"name":"me"}`, 404, "service-not-found")
	o.refused("POST", "/api/v1/clients", `{"name":"me","service":"https","password":"x"}`, 400, "invalid-request")

	created := o.applied("POST", "/api/v1/clients", `{"name":"me","service":"https"}`)
	if c := created["client"].(map[string]any); c["id"] != "me" || c["service"] != "https" || created["reissue_required"] == nil {
		t.Fatalf("client answer %v", created)
	}
	_, store = o.stored()
	password := store.Values["client-me-password"]
	if password == "" || store.Values["client-me-public-profile"] == "" {
		t.Fatal("client material not stored")
	}
	o.refused("POST", "/api/v1/clients", `{"name":"me","service":"https"}`, 422, "client-name-in-use")

	enabled := o.applied("PUT", "/api/v1/services/https", `{"enabled":true,"port":18444}`)
	if enabled["https_certificate_generated"] != true {
		t.Fatalf("certificate not reported: %v", enabled)
	}
	cfg, store = o.stored()
	if h := cfg.Services[cfg.ServiceIndex("https")]; !h.Enabled || h.Port != 18444 || store.Values["https-cert"] == "" || store.Values["https-key"] == "" || h.CertificateRef != "https-cert" {
		t.Fatalf("https service %+v", h)
	}
	if v := o.applied("PUT", "/api/v1/services/https", `{"enabled":true}`); v["https_certificate_generated"] != false {
		t.Fatal("an unchanged certificate was regenerated")
	}

	// The lists show clients and instances without any credential.
	_, list := o.get("/api/v1/clients")
	if fmt.Sprint(list["clients"]) != "[map[id:me service:https transports:[private]]]" {
		t.Fatalf("clients %v", list)
	}
	_, inst := o.get("/api/v1/instances")
	https := inst["instances"].([]any)[1].(map[string]any)
	if https["id"] != "https" || https["kind"] != "service" || https["enabled"] != true || https["state"] != "stopped" || https["label"] == "" {
		t.Fatalf("instances %v", https)
	}

	// Disabling the last transport while a service is enabled is refused; stopping the service first works.
	o.refused("DELETE", "/api/v1/transports/private", ``, 422, "transport-missing")
	o.applied("PUT", "/api/v1/services/https", `{"enabled":false}`)
	o.applied("DELETE", "/api/v1/transports/private", ``)
	if cfg, store = o.stored(); cfg.Transports.Private.Enabled || store.Values["cf-private-token"] != token {
		t.Fatal("disable must keep the stored token and settings for a later re-enable")
	}

	// Revocation always asks for the owner password again: the session alone, with a DELETE, revokes nothing.
	o.refused("DELETE", "/api/v1/clients/me", ``, 404, "not-found")
	if cfg, _ = o.stored(); len(cfg.Services[cfg.ServiceIndex("https")].Users) != 1 {
		t.Fatal("DELETE revoked a client without the owner password")
	}
	o.refused("POST", "/api/v1/clients/me/revoke", `{"password":"wrong password, long enough"}`, 401, "fresh-owner-authentication-required")
	o.refused("POST", "/api/v1/clients/nobody/revoke", `{"password":"`+goodPassword+`"}`, 404, "client-not-found")
	if code, v := o.do("POST", "/api/v1/clients/me/revoke", `{"password":"`+goodPassword+`"}`); code != 200 || v["completed"] != true {
		t.Fatalf("revoke: %d %v", code, v)
	}
	cfg, store = o.stored()
	if len(cfg.Services[cfg.ServiceIndex("https")].Users) != 0 || store.Values["client-me-password"] != "" || store.Values["revoked-client-me"] != "1" {
		t.Fatal("revocation incomplete")
	}
	o.refused("POST", "/api/v1/clients", `{"name":"me","service":"https"}`, 422, "client-name-revoked")

	for _, body := range o.bodies {
		for _, secret := range []string{token, password, "engine-sentinel", store.Values["https-key"], s.OwnerHash} {
			if secret != "" && strings.Contains(body, secret) {
				t.Fatalf("a response carries a secret: %.200s", body)
			}
		}
	}
}

func TestDirectTransportFromThePanel(t *testing.T) {
	s := managedServer(t)
	o := newOwner(t, s)
	serverKey := make([]byte, 32)
	_, _ = rand.Read(serverKey)
	relay := fmt.Sprintf(`{"variant":"vps-relay","advertise":"vps.example.com","exposure_accepted":true,"relay":{"endpoint":"vps.example.com:51820","server_public_key":"%s","address":"10.99.0.2/24","private_key_ref":"engine-api"}}`, base64.StdEncoding.EncodeToString(serverKey))

	o.refused("PUT", "/api/v1/transports/direct", `{"variant":"lan","advertise":"home.example.org","exposure_accepted":true}`, 422, "direct-target-incomplete")
	o.refused("PUT", "/api/v1/transports/direct", strings.Replace(relay, `"exposure_accepted":true,`, "", 1), 422, "direct-exposure-unacknowledged")
	o.refused("PUT", "/api/v1/transports/direct", strings.Replace(relay, `"vps-relay"`, `"vps-relay","services":["http"]`, 1), 422, "direct-cleartext-unacknowledged")

	v := o.applied("PUT", "/api/v1/transports/direct", relay)
	if v["relay_key_created"] != true {
		t.Fatalf("relay key not reported: %v", v)
	}
	cfg, store := o.stored()
	d := cfg.Transports.Direct
	if !d.Enabled || d.Variant != config.DirectVPSRelay || d.Relay.PrivateKeyRef != "direct-relay-key" || store.Values["direct-relay-key"] == "" {
		t.Fatalf("direct transport %+v (a request must not choose the relay key reference)", d)
	}
	key := store.Values["direct-relay-key"]
	if v = o.applied("PUT", "/api/v1/transports/direct", relay); v["relay_key_created"] != false {
		t.Fatal("the relay key was regenerated")
	}
	if _, store = o.stored(); store.Values["direct-relay-key"] != key {
		t.Fatal("the relay key changed")
	}
	o.applied("DELETE", "/api/v1/transports/direct", ``)
	if cfg, _ = o.stored(); cfg.Transports.Direct.Enabled {
		t.Fatal("direct still enabled")
	}
	for _, body := range o.bodies {
		if strings.Contains(body, key) || strings.Contains(body, "engine-sentinel") {
			t.Fatalf("a response carries a secret: %.200s", body)
		}
	}
}

func TestClientsOfEveryServiceKind(t *testing.T) {
	s := managedServer(t)
	o := newOwner(t, s)
	// A transport must offer the service (or an endpoint be given) before a client exists.
	o.refused("POST", "/api/v1/clients", `{"name":"w1","service":"wireguard"}`, 422, "no-transport-offers-service")
	token := connectorToken(t, testAccount, testTunnel1)
	o.applied("PUT", "/api/v1/transports/private", `{"token":"`+token+`","policy_verified":true}`)

	o.applied("POST", "/api/v1/clients", `{"name":"w1","service":"wireguard"}`)
	o.refused("PUT", "/api/v1/services/wireguard", `{"enabled":true}`, 422, "wireguard-wildcard-udp-bind-unacknowledged")
	o.applied("PUT", "/api/v1/services/wireguard", `{"enabled":true,"wildcard_udp_bind_accepted":true}`)
	cfg, store := o.stored()
	wg := cfg.Services[cfg.ServiceIndex("wireguard")]
	if !wg.Enabled || !wg.WildcardUDPBindAccepted || len(wg.Peers) != 1 || store.Values["client-w1-private-key"] == "" || store.Values["wireguard-server-key"] == "" {
		t.Fatalf("wireguard %+v", wg)
	}

	v := o.applied("POST", "/api/v1/clients", `{"name":"v1","service":"openvpn-udp"}`)
	if v["openvpn_pki_generated"] != true {
		t.Fatalf("OpenVPN PKI not reported: %v", v)
	}
	cfg, store = o.stored()
	if len(cfg.Services[cfg.ServiceIndex("openvpn-udp")].Users) != 1 || store.Values["client-v1-private-key"] == "" || store.Values["ovpn-client-ca-key"] == "" {
		t.Fatal("OpenVPN client not issued")
	}
	if v = o.applied("POST", "/api/v1/clients", `{"name":"v2","service":"openvpn-udp"}`); v["openvpn_pki_generated"] != false {
		t.Fatal("PKI regenerated for a second client")
	}
	o.applied("PUT", "/api/v1/services/openvpn-udp", `{"enabled":true}`)
	o.applied("POST", "/api/v1/clients", `{"name":"v3","service":"openvpn-tcp"}`)
	o.applied("PUT", "/api/v1/services/openvpn-tcp", `{"enabled":true}`)
	_, store = o.stored()
	for _, body := range o.bodies {
		for _, secret := range []string{store.Values["client-w1-private-key"], store.Values["client-v1-private-key"], store.Values["ovpn-client-ca-key"], store.Values["wireguard-server-key"]} {
			if strings.Contains(body, secret) {
				t.Fatalf("a response carries key material: %.200s", body)
			}
		}
	}
	// Existing export still works with fresh authentication and is the only way out.
	headers := mutationHeaders(o.cookie, o.csrf, "client-export-key-00001")
	w := request(s, "POST", "/api/v1/clients/w1/export", `{"password":"`+goodPassword+`"}`, headers)
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte(`"service":"wireguard"`)) {
		t.Fatalf("export %d %s", w.Code, w.Body.String())
	}
	for _, tt := range []struct{ id, ext, directive string }{
		{"w1", ".conf", "AllowedIPs = 0.0.0.0/1, 192.0.0.0/2"},
		{"v1", ".ovpn", "redirect-gateway def1 local ipv6"},
		{"v3", ".ovpn", "proto tcp-client"},
	} {
		url := "/api/v1/clients/" + tt.id + "/export?transport=private&format=warp-native"
		o.refused("POST", url, `{"password":"incorrect"}`, 401, "fresh-owner-authentication-required")
		h := mutationHeaders(o.cookie, o.csrf, "warp-native-export-"+tt.id)
		response := request(s, "POST", url, `{"password":"`+goodPassword+`"}`, h)
		var exported map[string]string
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &exported) != nil ||
			exported["extension"] != tt.ext || !strings.Contains(exported["profile"], tt.directive) ||
			!strings.Contains(exported["profile"], store.Values["client-"+tt.id+"-private-key"]) {
			t.Fatalf("native export for %s failed: HTTP %d", tt.id, response.Code)
		}
		if tt.ext == ".ovpn" && (!strings.Contains(exported["profile"], "\nscript-security 1\n") || strings.Contains(exported["profile"], "\nscript-security 0\n")) {
			t.Fatalf("native OpenVPN export for %s must permit built-in network tools", tt.id)
		}
		if tt.ext == ".ovpn" && (!strings.Contains(exported["profile"], "\npull-filter ignore \"tun-mtu\"\n") || !strings.Contains(exported["profile"], "\ntun-mtu 1280\n")) {
			t.Fatalf("native OpenVPN export for %s must preserve the minimum IPv6 interface MTU", tt.id)
		}
		if tt.ext == ".conf" {
			if !strings.Contains(exported["profile"], "\nMTU = 1280\n") {
				t.Fatal("native WireGuard export must meet the minimum IPv6 interface MTU")
			}
			_, rest, _ := strings.Cut(exported["profile"], "\nAllowedIPs = ")
			line, _, _ := strings.Cut(rest, "\n")
			allowed := strings.Split(line, ", ")
			if len(allowed) != 34 || allowed[32] != "::/1" || allowed[33] != "8000::/1" {
				t.Fatal("native WireGuard export must preserve exactly one IPv4 exception and both IPv6 routes")
			}
			endpoint := netip.MustParseAddr("172.30.255.254")
			for i, value := range allowed[:32] {
				prefix, err := netip.ParsePrefix(value)
				if err != nil || !prefix.Addr().Is4() || prefix.Bits() != i+1 || prefix.Contains(endpoint) ||
					!netip.PrefixFrom(prefix.Addr(), i).Masked().Contains(endpoint) {
					t.Fatal("native WireGuard profile does not exclude only the endpoint")
				}
			}
		}
		for _, ref := range []string{"cf-private-token", "wireguard-server-key", "ovpn-client-ca-key", "client-v2-private-key"} {
			if secret := store.Values[ref]; secret != "" && strings.Contains(exported["profile"], secret) {
				t.Fatalf("native export for %s included unrelated material", tt.id)
			}
		}
	}
}

// switchableBackend refuses every configuration while *refuse is set, like an engine
// check that fails after the secrets were already written.
type switchableBackend struct {
	backend
	refuse *bool
}

func (b switchableBackend) Check(context.Context, []byte) error {
	if *b.refuse {
		return errors.New("engine says no")
	}
	return nil
}

func TestRefusedApplyRestoresSecrets(t *testing.T) {
	refuse := false
	s := managedServerWith(t, switchableBackend{refuse: &refuse})
	o := newOwner(t, s)
	token := connectorToken(t, testAccount, testTunnel1)
	o.applied("PUT", "/api/v1/transports/private", `{"token":"`+token+`","policy_verified":true}`)
	refuse = true
	other := connectorToken(t, testAccount, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
	o.refused("PUT", "/api/v1/transports/private", `{"token":"`+other+`","policy_verified":true}`, 422, "configuration-apply-failed")
	if cfg, store := o.stored(); store.Values["cf-private-token"] != token || cfg.Transports.Private.TunnelID != testTunnel1 {
		t.Fatal("the token of a refused configuration was kept")
	}
}

// Every address a transport names goes into the HTTPS certificate, so enabling another transport re-issues it
// and the answer tells the owner to export again; a change that adds no name keeps it.
func TestTransportEditReissuesTheHTTPSCertificate(t *testing.T) {
	s := managedServer(t)
	o := newOwner(t, s)
	o.applied("PUT", "/api/v1/transports/private", `{"token":"`+connectorToken(t, testAccount, testTunnel1)+`","policy_verified":true}`)
	o.applied("POST", "/api/v1/clients", `{"name":"me","service":"https"}`)
	o.applied("PUT", "/api/v1/services/https", `{"enabled":true}`)
	_, before := o.stored()
	if !admin.CertMatches(before.Values["https-cert"], time.Now(), "172.30.255.254") || admin.CertMatches(before.Values["https-cert"], time.Now(), "cloudy.example.com") {
		t.Fatal("fixture: the certificate should name the private address only")
	}
	public := `{"token":"` + connectorToken(t, testAccount, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb") + `","hostname":"cloudy.example.com","policy_verified":true}`
	v := o.applied("PUT", "/api/v1/transports/public-wss", public)
	_, after := o.stored()
	if v["https_certificate_generated"] != true || !admin.CertMatches(after.Values["https-cert"], time.Now(), "cloudy.example.com", "172.30.255.254") || after.Values["client-me-ca"] != after.Values["https-ca"] || after.Values["https-ca"] == before.Values["https-ca"] {
		t.Fatalf("the certificate was not re-issued for the new address: %v", v)
	}
	if v = o.applied("PUT", "/api/v1/transports/public-wss", public); v["https_certificate_generated"] != false {
		t.Fatalf("an unchanged address re-issued the certificate: %v", v)
	}
	if v = o.applied("DELETE", "/api/v1/transports/public-wss", ``); v["https_certificate_generated"] != false {
		t.Fatalf("turning a transport off re-issued the certificate: %v", v)
	}
}

// The plain inner mode of public-wss is refused without the typed acknowledgement and stored with it.
func TestPublicWSSPlainModeNeedsTheAcknowledgement(t *testing.T) {
	s := managedServer(t)
	o := newOwner(t, s)
	public := `{"token":"` + connectorToken(t, testAccount, testTunnel1) + `","hostname":"cloudy.example.com","policy_verified":true,"inner":"http"`
	o.refused("PUT", "/api/v1/transports/public-wss", public+`}`, 422, "public-wss-insecure-unacknowledged")
	o.refused("PUT", "/api/v1/transports/public-wss", strings.Replace(public, `"http"`, `"socks"`, 1)+`,"insecure_accepted":true}`, 422, "public-wss-inner-invalid")
	if cfg, _ := o.stored(); cfg.Transports.PublicWSS.Enabled {
		t.Fatal("a refused request enabled the transport")
	}
	o.applied("PUT", "/api/v1/transports/public-wss", public+`,"insecure_accepted":true}`)
	if cfg, _ := o.stored(); cfg.Transports.PublicWSS.Inner != "http" || !cfg.Transports.PublicWSS.InsecureAccepted || len(cfg.Offering("http")) != 1 || len(cfg.Offering("https")) != 0 {
		t.Fatalf("plain mode not stored: %+v", cfg.Transports.PublicWSS)
	}
}

// A refused change undoes only its own edit of the secrets: a revocation another writer recorded meanwhile
// is never undone (a revocation must stay revoked).
func TestRefusedChangeNeverUndoesAConcurrentRevocation(t *testing.T) {
	dir := t.TempDir()
	raw, _ := json.Marshal(config.Defaults())
	armed := false
	c, e := supervisor.New(dir, raw, backend{}, func(r json.RawMessage) ([]byte, error) {
		if armed { // while the change is applied another writer revokes a client; then the change is refused
			store, _ := secrets.Load(dir)
			store.Values["revoked-client-bob"] = "1"
			_ = secrets.Save(dir, store)
			return nil, errors.New("refused")
		}
		_, e := config.Decode(r)
		return r, e
	})
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := secrets.Hash(goodPassword)
	if e = secrets.Save(dir, secrets.Store{OwnerHash: hash, Values: map[string]string{"engine-api": "engine-sentinel"}}); e != nil {
		t.Fatal(e)
	}
	s := New(c, hash, "127.0.0.1:18888", web.Handler())
	s.PrivateDir = dir
	o := newOwner(t, s)
	armed = true
	token := connectorToken(t, testAccount, testTunnel1)
	if code, _ := o.do("PUT", "/api/v1/transports/private", `{"token":"`+token+`","policy_verified":true}`); code != 422 {
		t.Fatalf("the change should have been refused: %d", code)
	}
	_, store := o.stored()
	if store.Values["revoked-client-bob"] != "1" {
		t.Fatal("the rollback restored an old snapshot and undid a revocation")
	}
	if store.Values["cf-private-token"] != "" {
		t.Fatal("the refused change left its secret behind")
	}
}

// Both panels (loopback and TLS) are separate Servers over one store: every load-modify-save section takes the
// store's one lock and loads inside it, so a revocation can no longer be saved from a copy read before another
// writer's save.
func TestSecretStoreSectionsShareOneLockAcrossServers(t *testing.T) {
	a := managedServer(t)
	b := New(a.Controller, a.OwnerHash, "127.0.0.1:18888", web.Handler())
	b.PrivateDir = a.PrivateDir
	oa := newOwner(t, a)
	oa.applied("PUT", "/api/v1/transports/private", `{"token":"`+connectorToken(t, testAccount, testTunnel1)+`","policy_verified":true}`)
	oa.applied("POST", "/api/v1/clients", `{"name":"me","service":"https"}`)
	cookie, csrf := login(t, b)
	unlock := secrets.Lock() // another section is in the middle of its own load-modify-save
	done := make(chan int, 1)
	go func() {
		done <- request(b, "POST", "/api/v1/clients/me/revoke", `{"password":"`+goodPassword+`"}`, mutationHeaders(cookie, csrf, "shared-lock-revoke-01")).Code
	}()
	select {
	case code := <-done:
		t.Fatalf("a revocation ran inside another store section: %d", code)
	case <-time.After(2 * time.Second): // long enough for the password check (a slow key derivation) to be done
	}
	unlock()
	if code := <-done; code != 200 {
		t.Fatalf("revocation after the lock was released: %d", code)
	}
	if _, store := oa.stored(); store.Values["revoked-client-me"] != "1" {
		t.Fatal("revocation not recorded")
	}
}
