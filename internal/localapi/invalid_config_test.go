package localapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"github.com/DonkPryous/Cloudy/web"
)

const invalidWireGuard = `{"version":1,"services":[{"id":"wireguard","enabled":true,"port":51821,"private_key_ref":"wg-key","peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.73.0.2/32"]}]}],"cloudflare":{"enabled":true,"mode":"private","token_ref":"cf-token","account_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tunnel_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","virtual_ip":"172.30.255.254","policy_verified":true}}`

// serverWithInvalidStoredConfig mimics `cloudy serve` over a state file whose
// configuration the controller now rejects while forwarding was desired.
func serverWithInvalidStoredConfig(t *testing.T, stored string) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	state, _ := json.Marshal(supervisor.State{Desired: true, Generation: 4, Revision: 2, Config: json.RawMessage(stored)})
	if e := os.WriteFile(filepath.Join(dir, "state.json"), state, 0600); e != nil {
		t.Fatal(e)
	}
	c, e := supervisor.New(dir, nil, backend{}, func(r json.RawMessage) ([]byte, error) { _, e := config.Decode(r); return r, e })
	if e != nil {
		t.Fatalf("an invalid stored configuration must not prevent the panel: %v", e)
	}
	hash, _ := secrets.Hash("a sufficiently long owner password")
	return New(c, hash, "127.0.0.1:18888", web.Handler()), dir
}

func mutationHeaders(cookie, csrf, key string) map[string]string {
	return map[string]string{"Cookie": cookie, "Origin": "http://127.0.0.1:18888", "Content-Type": "application/json", "X-CSRF-Token": csrf, "Idempotency-Key": key}
}

func TestPanelStaysAvailableAndReportsInvalidStoredConfiguration(t *testing.T) {
	s, dir := serverWithInvalidStoredConfig(t, invalidWireGuard)
	before, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	cookie, csrf := login(t, s)
	st := statusOf(t, s, cookie, csrf)
	controller := st["controller"].(map[string]any)
	if controller["desired_running"] != false || controller["observed"] != "stopped" || controller["last_error"] != "stored-config-invalid:wireguard-wildcard-udp-bind-unacknowledged" {
		t.Fatalf("controller %v", controller)
	}
	ce, _ := controller["config_error"].(map[string]any)
	message, _ := ce["message"].(string)
	if ce["code"] != "wireguard-wildcard-udp-bind-unacknowledged" || !strings.Contains(message, "wildcard_udp_bind_accepted") {
		t.Fatalf("config_error %v", ce)
	}
	if transport := st["transport"].(map[string]any); transport["state"] != "invalid" {
		t.Fatalf("transport %v", transport)
	}
	headers := readHeaders(cookie, csrf)
	if w := request(s, "GET", "/api/v1/services", "", headers); w.Code != 200 || !strings.Contains(w.Body.String(), "wireguard") {
		t.Fatalf("services must list the rejected configuration: %d %s", w.Code, w.Body.String())
	}
	if w := request(s, "GET", "/api/v1/config", "", headers); w.Code != 200 || w.Body.String() != string(config.Normalize([]byte(invalidWireGuard))) || !strings.Contains(w.Body.String(), `"version": 2`) {
		t.Fatalf("the owner must be able to read the stored configuration: %d", w.Code)
	}
	// Fail closed: nothing starts, and nothing is rewritten.
	for i, path := range []string{"/api/v1/services/wireguard/start", "/api/v1/services/wireguard/restart", "/api/v1/services/http/start"} {
		w := request(s, "POST", path, `{}`, mutationHeaders(cookie, csrf, "invalid-config-key-0"+string(rune('1'+i))))
		if w.Code != 409 || !strings.Contains(w.Body.String(), "stored-config-invalid") {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "state.json")); string(after) != string(before) {
		t.Fatal("stored state was rewritten")
	}
	// Validation returns the specific, panel-explainable code.
	if w := request(s, "POST", "/api/v1/config/validate", invalidWireGuard, mutationHeaders(cookie, csrf, "invalid-config-key-10")); w.Code != 422 || !strings.Contains(w.Body.String(), "wireguard-wildcard-udp-bind-unacknowledged") {
		t.Fatalf("validate: %d %s", w.Code, w.Body.String())
	}
	noTransport := `{"version":1,"services":[{"id":"http","enabled":true,"port":18080,"username":"u","password_ref":"p"}],"cloudflare":{"enabled":false,"policy_verified":false}}`
	if w := request(s, "POST", "/api/v1/config/validate", noTransport, mutationHeaders(cookie, csrf, "invalid-config-key-11")); w.Code != 422 || !strings.Contains(w.Body.String(), `"transport-missing"`) {
		t.Fatalf("transport code: %d %s", w.Code, w.Body.String())
	}
	unverified := strings.Replace(invalidWireGuard, `"policy_verified":true`, `"policy_verified":false`, 1)
	unverified = strings.Replace(unverified, `"private_key_ref":"wg-key"`, `"private_key_ref":"wg-key","wildcard_udp_bind_accepted":true`, 1)
	if w := request(s, "PUT", "/api/v1/config", unverified, mutationHeaders(cookie, csrf, "invalid-config-key-12")); w.Code != 428 {
		t.Fatalf("If-Match is required: %d", w.Code)
	}
	put := mutationHeaders(cookie, csrf, "invalid-config-key-13")
	put["If-Match"] = `"2"`
	if w := request(s, "PUT", "/api/v1/config", unverified, put); w.Code != 422 || !strings.Contains(w.Body.String(), "cloudflare-policy-unverified") {
		t.Fatalf("policy code: %d %s", w.Code, w.Body.String())
	}
}

func TestOwnerFixesInvalidStoredConfigurationThroughPUT(t *testing.T) {
	s, dir := serverWithInvalidStoredConfig(t, invalidWireGuard)
	cookie, csrf := login(t, s)
	fixed := strings.Replace(invalidWireGuard, `"private_key_ref":"wg-key"`, `"private_key_ref":"wg-key","wildcard_udp_bind_accepted":true`, 1)
	headers := mutationHeaders(cookie, csrf, "invalid-config-fix-01")
	headers["If-Match"] = `"2"`
	w := request(s, "PUT", "/api/v1/config", fixed, headers)
	if w.Code != 200 {
		t.Fatalf("repair refused: %d %s", w.Code, w.Body.String())
	}
	st := statusOf(t, s, cookie, csrf)["controller"].(map[string]any)
	if _, present := st["config_error"]; present || st["last_error"] != nil && st["last_error"] != "" {
		t.Fatalf("error must clear after the repair: %v", st)
	}
	if st["desired_running"] != false || st["observed"] != "stopped" {
		t.Fatalf("a repair must not start forwarding by itself: %v", st)
	}
	persisted, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if !strings.Contains(string(persisted), "wildcard_udp_bind_accepted") {
		t.Fatal("repair not persisted")
	}
}

func TestStoredLegacyTailscaleBlockDoesNotBreakThePanel(t *testing.T) {
	legacy := `{"version":1,"services":[{"id":"http","enabled":false,"port":18080},{"id":"tailscale-exit","enabled":false}],"tailscale":{"enabled":false},"cloudflare":{"enabled":false,"policy_verified":false}}`
	s, _ := serverWithInvalidStoredConfig(t, legacy)
	cookie, csrf := login(t, s)
	st := statusOf(t, s, cookie, csrf)
	if _, present := st["controller"].(map[string]any)["config_error"]; present {
		t.Fatal("disabled legacy elements are ignored, not an error")
	}
	w := request(s, "GET", "/api/v1/services", "", readHeaders(cookie, csrf))
	if w.Code != 200 || strings.Contains(w.Body.String(), "tailscale") {
		t.Fatalf("legacy service must not be listed: %d %s", w.Code, w.Body.String())
	}
	enabled := strings.Replace(legacy, `"tailscale":{"enabled":false}`, `"tailscale":{"enabled":true}`, 1)
	s2, _ := serverWithInvalidStoredConfig(t, enabled)
	cookie2, csrf2 := login(t, s2)
	c2 := statusOf(t, s2, cookie2, csrf2)["controller"].(map[string]any)
	if c2["last_error"] != "stored-config-invalid:tailscale-removed" {
		t.Fatalf("enabled legacy transport: %v", c2)
	}
}

// A stored configuration that does not even parse (unknown field) must not take the
// panel down: status and services answer 200 with a machine-readable config_error,
// the raw text is readable with its ETag, and PUT repairs it.
func TestStructurallyInvalidStoredConfigurationKeepsPanelUsableAndRepairable(t *testing.T) {
	broken := `{"version":1,"services":[],"cloudflare":{"enabled":false},"surprise":true}`
	s, dir := serverWithInvalidStoredConfig(t, broken)
	cookie, csrf := login(t, s)
	headers := readHeaders(cookie, csrf)
	st := statusOf(t, s, cookie, csrf)
	top, _ := st["config_error"].(map[string]any)
	if top["code"] != "invalid-configuration-json" || top["message"] == "" {
		t.Fatalf("top-level config_error %v", st["config_error"])
	}
	controller := st["controller"].(map[string]any)
	inner, _ := controller["config_error"].(map[string]any)
	if inner["code"] != "invalid-configuration-json" || controller["desired_running"] != false {
		t.Fatalf("controller %v", controller)
	}
	w := request(s, "GET", "/api/v1/services", "", headers)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"invalid-configuration-json"`) || !strings.Contains(w.Body.String(), `"services":[]`) {
		t.Fatalf("services: %d %s", w.Code, w.Body.String())
	}
	w = request(s, "GET", "/api/v1/config", "", headers)
	if w.Code != 200 || w.Body.String() != broken || w.Header().Get("ETag") == "" {
		t.Fatalf("config: %d etag %q", w.Code, w.Header().Get("ETag"))
	}
	put := mutationHeaders(cookie, csrf, "structural-repair-01")
	put["If-Match"] = w.Header().Get("ETag")
	fixed := `{"version":1,"services":[{"id":"http","enabled":false,"port":18080}],"cloudflare":{"enabled":false,"policy_verified":false}}`
	if w = request(s, "PUT", "/api/v1/config", fixed, put); w.Code != 200 {
		t.Fatalf("repair: %d %s", w.Code, w.Body.String())
	}
	if _, present := statusOf(t, s, cookie, csrf)["controller"].(map[string]any)["config_error"]; present {
		t.Fatal("config_error must clear after the repair")
	}
	if persisted, _ := os.ReadFile(filepath.Join(dir, "state.json")); strings.Contains(string(persisted), "surprise") {
		t.Fatal("repair not persisted")
	}
}
