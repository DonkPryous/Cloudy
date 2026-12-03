//go:build vpnlab

package engine

// Lab fixture generator for tools/vpnlab. It is compiled only with `-tags vpnlab`, so normal
// `go test ./...` runs never include it.
//
// It renders the SERVER engine configuration with the production Render function (WireGuard,
// OpenVPN UDP and OpenVPN TCP enabled, nothing else) and writes matching standard-client files
// built from the same fields cloudy-provision exports (address, server public key, endpoint,
// DNS, MTU). All keys and certificates are generated at run time into VPNLAB_FIXTURE_DIR, which
// run.sh points at a private tmpfs. Nothing generated here is ever committed or printed.
//
// This proves the lab harness only. It is NOT phone acceptance.

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
)

const (
	labServerName = "cloudy.lab"
	labEndpoint   = "198.18.250.1"
)

type labPKI struct {
	caPEM, caKeyPEM []byte
	ca              *x509.Certificate
	caKey           *ecdsa.PrivateKey
}

func labNewCA(t *testing.T, cn string) labPKI {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(6 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	kd, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return labPKI{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), ca: parsed, caKey: key}
}

// issue signs a fresh P-256 leaf. Client leaves mirror provisionOVPN (CN=id, clientAuth only).
func (p labPKI) issue(t *testing.T, cn string, server bool) (certPEM, keyPEM []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: cn}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(5 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if server {
		tmpl.DNSNames = []string{cn}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if e != nil {
		t.Fatal(e)
	}
	kd, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

func labRandom(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		t.Fatal(e)
	}
	return hex.EncodeToString(b)
}

func labWrite(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if e := os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
		t.Fatal(e)
	}
}

func labOVPN(proto string, port uint16, ca, cert, key []byte, user, pass string) []byte {
	// Client keeps its tunnel/routes when the transport drops (persist-tun) so a dead helper never
	// falls back to a direct path. The server pushes redirect-gateway and DNS.
	return []byte(fmt.Sprintf(`client
dev tun
proto %s
remote %s %d
nobind
resolv-retry infinite
connect-retry 2 5
persist-key
persist-tun
remote-cert-tls server
verify-x509-name %s name
tls-version-min 1.2
tls-cert-profile preferred
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth-nocache
tun-mtu 1200
mssfix 1160
ping 5
ping-restart 20
verb 3
disable-dco
%s<ca>
%s</ca>
<cert>
%s</cert>
<key>
%s</key>
<auth-user-pass>
%s
%s
</auth-user-pass>
`, proto, labEndpoint, port, labServerName, map[bool]string{true: "explicit-exit-notify 1\n", false: ""}[proto == "udp"], ca, cert, key, user, pass))
}

func labWG(priv, serverPub, address string, port uint16) []byte {
	return []byte(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nMTU = 1200\nDNS = 10.73.0.1\n\n[Peer]\nPublicKey = %s\nEndpoint = %s:%d\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 5\n", priv, address, serverPub, labEndpoint, port))
}

func TestVPNLabFixture(t *testing.T) {
	out := os.Getenv("VPNLAB_FIXTURE_DIR")
	if out == "" {
		t.Skip("VPNLAB_FIXTURE_DIR not set (non-secret directory path)")
	}
	if !filepath.IsAbs(out) {
		t.Fatal("VPNLAB_FIXTURE_DIR must be absolute")
	}
	server := filepath.Join(out, "server")
	client := filepath.Join(out, "client")
	for _, d := range []string{out, server, client, filepath.Join(server, "state")} {
		if e := os.MkdirAll(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	c := config.Defaults()
	// Validate requires a qualified private transport; the lab replaces it below by a local loopback path.
	c.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: "lab-cf", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
	pki := labNewCA(t, "cloudy lab CA")
	rogue := labNewCA(t, "cloudy lab rogue CA")
	serverCert, serverKey := pki.issue(t, labServerName, true)
	clientCert, clientKey := pki.issue(t, "lab", false)
	rogueCert, rogueKey := rogue.issue(t, "lab", false)
	curve := ecdh.X25519()
	wgServer, e := curve.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	wgClient, e := curve.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	wgWrong, e := curve.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	password := labRandom(t, 24)
	secrets := map[string]string{"lab-password": password, "lab-cert": string(serverCert), "lab-key": string(serverKey), "lab-ca": string(pki.caPEM), "lab-cf": fixtureTunnelToken(c.Transports.Private.Tunnel), "lab-wg-key": base64.StdEncoding.EncodeToString(wgServer.Bytes())}
	ports := map[string]uint16{}
	for i := range c.Services {
		s := &c.Services[i]
		// Client-facing (helper) ports stay the documented ones. In the self-test the server shares the
		// container root namespace with the helper, so its listeners move +100 to avoid a wildcard-vs-
		// 198.18.250.1 bind conflict; run.sh points the helper remote port there. Phone mode is unaffected.
		ports[s.ID] = s.Port
		s.Port += 100
		switch s.ID {
		case "wireguard":
			s.Enabled = true
			s.PrivateKeyRef = "lab-wg-key"
			s.WildcardUDPBindAccepted = true // lab-only acknowledgement of wildcard UDP bind
			s.Peers = []config.Peer{{ID: "lab", PublicKey: base64.StdEncoding.EncodeToString(wgClient.PublicKey().Bytes()), AllowedIPs: []string{"10.73.0.2/32"}}}
		case "openvpn-udp", "openvpn-tcp":
			s.Enabled = true
			s.Users = []config.User{{ID: "lab", Username: "lab", PasswordRef: "lab-password"}}
			s.CertificateRef, s.PrivateKeyRef, s.ClientCARef = "lab-cert", "lab-key", "lab-ca"
		}
	}
	raw, e := Render(c, secrets, Options{StateDir: filepath.Join(server, "state"), APISecret: labRandom(t, 24)})
	if e != nil {
		t.Fatal(e)
	}
	// Remove only the transport-specific parts (the Cloudflare tunnel inbound and its routing rules).
	// Service endpoints, DNS resolve, private/IPv6/host-address rejection and per-service egress stay exactly
	// as Render produced them.
	var doc map[string]any
	if e = json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	keep := []any{}
	for _, in := range doc["inbounds"].([]any) {
		if in.(map[string]any)["tag"] != "cf-private" {
			keep = append(keep, in)
		}
	}
	doc["inbounds"] = keep
	route := doc["route"].(map[string]any)
	rules := []any{}
	for _, r := range route["rules"].([]any) {
		if in, ok := r.(map[string]any)["inbound"].([]any); ok && len(in) == 1 && in[0] == "cf-private" {
			continue
		}
		rules = append(rules, r)
	}
	// Production Render already contains the VPN port-53 hijack-dns rule. The lab-only legacy variant
	// strips it to reproduce the pre-fix behaviour for regression comparison.
	if os.Getenv("VPNLAB_SERVER_VARIANT") == "legacy-no-hijack" {
		kept := []any{}
		for _, r := range rules {
			if m, ok := r.(map[string]any); ok && m["action"] == "hijack-dns" {
				continue
			}
			kept = append(kept, r)
		}
		rules = kept
	}
	route["rules"] = rules
	raw, e = json.MarshalIndent(doc, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	labWrite(t, server, "engine.json", raw)

	wgPub := base64.StdEncoding.EncodeToString(wgServer.PublicKey().Bytes())
	labWrite(t, client, "wg.conf", labWG(base64.StdEncoding.EncodeToString(wgClient.Bytes()), wgPub, "10.73.0.2/32", ports["wireguard"]))
	labWrite(t, client, "wg.neg-wrongkey.conf", labWG(base64.StdEncoding.EncodeToString(wgWrong.Bytes()), wgPub, "10.73.0.3/32", ports["wireguard"]))
	for _, p := range []struct{ id, proto string }{{"ovpn-udp", "udp"}, {"ovpn-tcp", "tcp"}} {
		port := ports["openvpn-"+p.proto]
		labWrite(t, client, p.id+".ovpn", labOVPN(p.proto, port, pki.caPEM, clientCert, clientKey, "lab", password))
		// Revoked-user equivalent: valid certificate but the server no longer accepts this password.
		labWrite(t, client, p.id+".neg-revoked-user.ovpn", labOVPN(p.proto, port, pki.caPEM, clientCert, clientKey, "lab", labRandom(t, 24)))
		// Identity from a CA the server does not trust.
		labWrite(t, client, p.id+".neg-rogue-cert.ovpn", labOVPN(p.proto, port, pki.caPEM, rogueCert, rogueKey, "lab", password))
	}
	info, _ := json.Marshal(map[string]any{"server_name": labServerName, "endpoint": labEndpoint, "ports": ports, "server_port_offset": 100, "resolver_wg": "10.73.0.1", "resolver_ovpn": "1.1.1.1"})
	labWrite(t, out, "lab-info.json", info)
}
