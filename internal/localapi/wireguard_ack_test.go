package localapi

import (
	"encoding/json"
	"testing"

	"github.com/DonkPryous/Cloudy/internal/config"
)

func TestWireGuardWildcardAcknowledgementErrorCode(t *testing.T) {
	s := testServer(t)
	cookie, csrf := login(t, s)
	headers := map[string]string{"Cookie": cookie, "Origin": "http://127.0.0.1:18888", "Content-Type": "application/json", "X-CSRF-Token": csrf, "Idempotency-Key": "wg-ack-validate-01"}
	c := config.Defaults()
	c.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-token", AccountID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
	for i := range c.Services {
		if c.Services[i].ID == "wireguard" {
			c.Services[i].Enabled = true
			c.Services[i].PrivateKeyRef = "wg-key"
			c.Services[i].Peers = []config.Peer{{ID: "p", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", AllowedIPs: []string{"10.73.0.2/32"}}}
		}
	}
	body, _ := json.Marshal(c)
	w := request(s, "POST", "/api/v1/config/validate", string(body), headers)
	var v map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	if w.Code != 422 || v["code"] != "wireguard-wildcard-udp-bind-unacknowledged" {
		t.Fatalf("unacknowledged WireGuard must return the stable code, got %d %s", w.Code, w.Body.String())
	}
	for i := range c.Services {
		if c.Services[i].ID == "wireguard" {
			c.Services[i].WildcardUDPBindAccepted = true
		}
	}
	body, _ = json.Marshal(c)
	headers["Idempotency-Key"] = "wg-ack-validate-02"
	if w = request(s, "POST", "/api/v1/config/validate", string(body), headers); w.Code != 200 {
		t.Fatalf("acknowledged WireGuard rejected: %d %s", w.Code, w.Body.String())
	}
}
