package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
)

func fakeToken(t *testing.T, account, tunnel string, secretLen int) string {
	t.Helper()
	s := make([]byte, secretLen)
	rand.Read(s)
	raw, _ := json.Marshal(map[string]any{"a": account, "t": tunnel, "s": s})
	return base64.StdEncoding.EncodeToString(raw)
}

func parseCert(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(p))
	if b == nil {
		t.Fatal("no PEM")
	}
	c, e := x509.ParseCertificate(b.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	return c
}

func TestTokenPinRejected(t *testing.T) {
	for name, tok := range map[string]string{
		"garbage":      "not base64!",
		"wrong tunnel": fakeToken(t, account, "cf4797e4-b008-456c-8997-dc3e4cb2bf73", 32),
		"wrong acct":   fakeToken(t, strings.Repeat("a", 32), tunnel, 32),
		"short secret": fakeToken(t, account, tunnel, 8),
	} {
		if _, e := generate(tok, time.Now()); e == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestGeneratedArtifacts(t *testing.T) {
	token := fakeToken(t, account, tunnel, 64)
	now := time.Now()
	files, e := generate(token, now)
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range outputNames {
		if len(files[n]) == 0 {
			t.Fatalf("missing %s", n)
		}
	}
	var cfg config.Config
	if e = json.Unmarshal(files[configFile], &cfg); e != nil {
		t.Fatal(e)
	}
	if _, e = config.Decode(files[configFile]); e != nil {
		t.Fatal(e)
	}
	if !cfg.Transports.Private.Enabled || cfg.Transports.Private.VirtualIP != "172.30.255.254" || cfg.Transports.Private.TunnelID != tunnel {
		t.Fatal("private Cloudflare target wrong")
	}
	enabled := map[string]bool{}
	for _, s := range cfg.Services {
		enabled[s.ID] = s.Enabled
	}
	if !enabled["socks"] || enabled["wireguard"] || enabled["openvpn-udp"] || enabled["openvpn-tcp"] || enabled["http"] || enabled["https"] {
		t.Fatalf("unexpected enabled services %v", enabled)
	}
	// The lead can enable each service later: every one must validate.
	for _, id := range []string{"wireguard", "openvpn-udp", "openvpn-tcp"} {
		c := cfg
		c.Services = append([]config.Service(nil), cfg.Services...)
		for i := range c.Services {
			if c.Services[i].ID == id {
				c.Services[i].Enabled = true
				if id == "wireguard" {
					if c.Services[i].WildcardUDPBindAccepted {
						t.Fatal("wildcard UDP bind acknowledgement must default to false")
					}
					// Without the explicit acknowledgement WireGuard must be refused.
					if e := config.Validate(c); !errors.Is(e, config.ErrWildcardUDPBind) {
						t.Fatalf("unacknowledged WireGuard accepted: %v", e)
					}
					c.Services[i].WildcardUDPBindAccepted = true
				}
			}
		}
		if e := config.Validate(c); e != nil {
			t.Fatalf("%s cannot be enabled: %v", id, e)
		}
	}

	var store secrets.Store
	if e = json.Unmarshal(files[secretFile], &store); e != nil {
		t.Fatal(e)
	}
	var admin map[string]string
	json.Unmarshal(files[adminFile], &admin)
	if !secrets.Verify(store.OwnerHash, admin["password"]) {
		t.Fatal("admin bundle does not match owner hash")
	}
	var ca map[string]string
	if e = json.Unmarshal(files[caFile], &ca); e != nil {
		t.Fatal(e)
	}
	// CA private key must be absent from every phone-bound artifact.
	keyBlock, _ := pem.Decode([]byte(ca["ca_private_key_pem"]))
	if keyBlock == nil {
		t.Fatal("CA key file lacks key")
	}
	caKey, e := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	caSigner := caKey.(*ecdsa.PrivateKey)
	for _, name := range []string{configFile, stateFile} {
		if bytes.Contains(files[name], []byte("PRIVATE KEY")) || bytes.Contains(files[name], []byte("ca_private_key")) {
			t.Fatalf("key material in %s", name)
		}
	}
	if _, ok := store.Values["ovpn-client-ca-key"]; ok {
		t.Fatal("CA key reference present in phone store")
	}
	for k, v := range store.Values {
		rest := []byte(v)
		for {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type != "PRIVATE KEY" {
				continue
			}
			if parsed, e := x509.ParsePKCS8PrivateKey(blk.Bytes); e == nil {
				if pk, ok := parsed.(*ecdsa.PrivateKey); ok && pk.Equal(caSigner) {
					t.Fatalf("CA key present in phone store as %s", k)
				}
			}
		}
	}
	if store.Values["cf-private-token"] != token {
		t.Fatal("connector token missing from phone store")
	}
	// PKI checks.
	caCert := parseCert(t, ca["ca_certificate_pem"])
	if !caSigner.PublicKey.Equal(caCert.PublicKey) || !caCert.IsCA {
		t.Fatal("CA key/certificate mismatch")
	}
	if store.Values["ovpn-client-ca"] != ca["ca_certificate_pem"] {
		t.Fatal("phone CA certificate mismatch")
	}
	server := parseCert(t, store.Values["ovpn-server-cert"])
	if server.CheckSignatureFrom(caCert) != nil || len(server.ExtKeyUsage) != 1 || server.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("server certificate invalid")
	}
	if server.VerifyHostname("172.30.255.254") != nil {
		t.Fatal("server certificate lacks private endpoint SAN")
	}

	var bundle struct {
		Transport string
		Endpoint  string
		Profiles  map[string]map[string]any
	}
	raw := files[clientFile]
	if e = json.Unmarshal(raw, &bundle); e != nil {
		t.Fatal(e)
	}
	if bundle.Endpoint != "172.30.255.254" || bundle.Transport != "cloudflare-private" || len(bundle.Profiles) != 4 {
		t.Fatal("client bundle shape wrong")
	}
	// Client bundle must never hold server, CA, admin or tunnel secrets.
	for _, forbidden := range []string{store.Values["ovpn-server-key"], store.Values["wireguard-server-key"], store.Values["engine-api"], ca["ca_private_key_pem"], admin["password"], token, store.OwnerHash} {
		if forbidden != "" && bytes.Contains(raw, []byte(strings.TrimSpace(forbidden))) {
			t.Fatal("client bundle contains non-client secret")
		}
		if forbidden != "" && bytes.Contains(raw, mustJSONString(forbidden)) {
			t.Fatal("client bundle contains escaped non-client secret")
		}
	}
	for _, id := range []string{"openvpn-udp", "openvpn-tcp"} {
		p := bundle.Profiles[id]
		cert := parseCert(t, p["client_certificate_pem"].(string))
		if cert.CheckSignatureFrom(caCert) != nil || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || cert.NotAfter.Sub(now) > 90*24*time.Hour+time.Minute {
			t.Fatalf("%s client certificate invalid", id)
		}
		if p["password"].(string) == "" {
			t.Fatal("OpenVPN password missing")
		}
	}
	if bundle.Profiles["openvpn-udp"]["client_certificate_pem"] == bundle.Profiles["openvpn-tcp"]["client_certificate_pem"] {
		t.Fatal("OpenVPN profiles share a client identity")
	}
	// WireGuard identity consistency.
	wg := bundle.Profiles["wireguard"]
	var peerKey string
	for _, s := range cfg.Services {
		if s.ID == "wireguard" {
			peerKey = s.Peers[0].PublicKey
		}
	}
	if wg["client_private_key"] == "" || wg["server_public_key"] == "" || wg["server_public_key"] == peerKey {
		t.Fatal("WireGuard bundle invalid")
	}
	var state supervisor.State
	if e = json.Unmarshal(files[stateFile], &state); e != nil || state.Desired || state.Revision != 1 {
		t.Fatal("state must start stopped")
	}
	if _, e = config.Decode(state.Config); e != nil {
		t.Fatal(e)
	}
}

func mustJSONString(s string) []byte {
	b, _ := json.Marshal(s)
	return bytes.Trim(b, `"`)
}

func TestRefuseExistingAndNoPartialWrites(t *testing.T) {
	dir := t.TempDir()
	if e := refuseExisting(dir); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, caFile), []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	if refuseExisting(dir) == nil {
		t.Fatal("existing artifact accepted")
	}
	// A pre-existing file during write removes only files created by the call.
	dir2 := t.TempDir()
	os.WriteFile(filepath.Join(dir2, caFile), []byte("keep"), 0600)
	files := map[string][]byte{}
	for _, n := range outputNames {
		files[n] = []byte("p")
	}
	if writeAll(dir2, files) == nil {
		t.Fatal("overwrite accepted")
	}
	if b, _ := os.ReadFile(filepath.Join(dir2, caFile)); string(b) != "keep" {
		t.Fatal("foreign file modified")
	}
	for _, n := range outputNames[:5] {
		if _, e := os.Lstat(filepath.Join(dir2, n)); e == nil {
			t.Fatalf("partial output %s left", n)
		}
	}
}
