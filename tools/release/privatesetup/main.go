// privatesetup creates only protected local provisioning artifacts for the
// private Cloudflare One/WARP profile. The connector credential arrives on
// stdin; no secret is written to stdout, stderr or process arguments.
//
// SOCKS (TCP plus UDP-over-TCP v2) is enabled. WireGuard and OpenVPN UDP/TCP
// server material is generated but those services stay DISABLED so the owner
// can enable each one for a bounded test. The dedicated OpenVPN issuing CA
// private key is written ONLY to the separate private-openvpn-ca.dpapi file and
// never enters the phone secret store.
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
)

const (
	account   = "d279042021ed17656b496b0e6fa49ce5"
	tunnel    = "ec79223f-3377-4a5b-b45b-d5964e2f46dd"
	virtualIP = "172.30.255.254"
	// Address the fixed-destination helper binds in the Linux namespace profile
	// (docs/client-profiles.md); included so a namespace VPN client can verify it.
	namespaceHelperIP = "198.18.250.1"
	tokenRef          = "cf-private-token"
	clientCARef       = "ovpn-client-ca" // tools/client would look for clientCARef+"-key" in the PHONE store; intentionally absent
	caCertValidity    = 180 * 24 * time.Hour
	serverValidity    = 90 * 24 * time.Hour
	clientValidity    = 90 * 24 * time.Hour
)

// Output names. caFile is deliberately a distinct, owner-only artifact.
const (
	configFile = "private-phone-config.dpapi"
	secretFile = "private-phone-secrets.dpapi"
	stateFile  = "private-phone-state.dpapi"
	clientFile = "private-client.bundle.dpapi"
	adminFile  = "private-admin.bundle.dpapi"
	caFile     = "private-openvpn-ca.dpapi"
)

var outputNames = []string{configFile, secretFile, stateFile, clientFile, adminFile, caFile}

// protector is replaced in tests; production is Windows CurrentUser DPAPI.
var protector = protect

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "cloudy-privatesetup:", e)
		os.Exit(1)
	}
}

func run() error {
	out := flag.String("output-dir", "", "existing restricted CurrentUser provisioning directory")
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if !filepath.IsAbs(*out) {
		return errors.New("absolute protected directory required")
	}
	st, e := os.Lstat(*out)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("protected directory unavailable")
	}
	input, e := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	defer zero(input)
	if e != nil || len(input) > 65536 {
		return errors.New("bounded connector input required")
	}
	if e = refuseExisting(*out); e != nil {
		return e
	}
	files, e := generate(strings.TrimSpace(string(input)), time.Now())
	if e != nil {
		return e
	}
	defer func() {
		for _, b := range files {
			zero(b)
		}
	}()
	protected := map[string][]byte{}
	for _, name := range outputNames {
		p, e := protector(files[name])
		if e != nil {
			return e
		}
		protected[name] = p
	}
	if e = writeAll(*out, protected); e != nil {
		return e
	}
	fmt.Println("Protected private-profile artifacts created; no credentials printed.")
	return nil
}

func refuseExisting(dir string) error {
	for _, name := range outputNames {
		if _, e := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(e) {
			return errors.New("provisioning artifacts already exist; inspect before retry")
		}
	}
	return nil
}

// writeAll creates every file exclusively and removes only files this call
// created if a later write fails.
func writeAll(dir string, files map[string][]byte) error {
	created := []string{}
	for _, name := range outputNames {
		path := filepath.Join(dir, name)
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e == nil {
			created = append(created, path)
			if _, e = f.Write(files[name]); e == nil {
				e = f.Sync()
			}
			if c := f.Close(); e == nil {
				e = c
			}
		}
		if e != nil {
			for _, p := range created {
				os.Remove(p)
			}
			return errors.New("protected artifact write failed")
		}
	}
	return nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func verifyToken(token string) error {
	decoded, e := base64.StdEncoding.DecodeString(token)
	if e != nil {
		return errors.New("connector token encoding invalid")
	}
	defer zero(decoded)
	var pin struct {
		Account string `json:"a"`
		Tunnel  string `json:"t"`
		Secret  []byte `json:"s"`
	}
	if e = json.Unmarshal(decoded, &pin); e != nil || pin.Account != account || !strings.EqualFold(pin.Tunnel, tunnel) {
		return errors.New("connector token immutable target mismatch")
	}
	defer zero(pin.Secret)
	if len(pin.Secret) < 32 {
		return errors.New("connector token secret malformed")
	}
	return nil
}

// generate returns the plaintext JSON of each artifact. Callers must protect and
// zero the buffers.
func generate(token string, now time.Time) (map[string][]byte, error) {
	if e := verifyToken(token); e != nil {
		return nil, e
	}
	admin := secrets.Random()
	hash, e := secrets.Hash(admin)
	if e != nil {
		return nil, e
	}
	store := secrets.Store{OwnerHash: hash, Values: map[string]string{"engine-api": secrets.Random(), tokenRef: token}}
	cfg := config.Defaults()
	cfg.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: tokenRef, AccountID: account, TunnelID: tunnel, PolicyVerified: true}, VirtualIP: virtualIP}
	profiles := map[string]any{}

	// OpenVPN PKI: dedicated Cloudy P-256 CA, a server certificate, and one
	// client certificate per OpenVPN profile.
	ca, err := newCA(now)
	if err != nil {
		return nil, err
	}
	serverCert, serverKey, serverFingerprint, err := ca.issueServer(now)
	if err != nil {
		return nil, err
	}
	store.Values["ovpn-server-cert"] = serverCert
	store.Values["ovpn-server-key"] = serverKey
	store.Values[clientCARef] = ca.certPEM // certificate only

	for i := range cfg.Services {
		s := &cfg.Services[i]
		switch s.ID {
		case "socks":
			id, password := "psocks", secrets.Random()
			ref := "client-" + id + "-password"
			store.Values[ref] = password
			s.Enabled = true
			s.Users = []config.User{{ID: id, Username: id, PasswordRef: ref}}
			profiles["socks"] = map[string]any{"service": "socks", "port": s.Port, "network": "tcp+uot-v2", "username": id, "password": password}
		case "wireguard":
			p, e := provisionWireGuard(&store, s, "pwg")
			if e != nil {
				return nil, e
			}
			profiles["wireguard"] = p
		case "openvpn-udp", "openvpn-tcp":
			id := "povpn-udp"
			if s.ID == "openvpn-tcp" {
				id = "povpn-tcp"
			}
			p, e := provisionOpenVPN(&store, s, ca, id, serverFingerprint, now)
			if e != nil {
				return nil, e
			}
			profiles[s.ID] = p
		}
	}
	// WireGuard stays provisioned but disabled, and the wildcard UDP bind
	// acknowledgement stays false: only the owner may accept that exposure later.
	for _, s := range cfg.Services {
		if s.ID == "wireguard" && (s.Enabled || s.WildcardUDPBindAccepted) {
			return nil, errors.New("WireGuard must remain disabled without owner acknowledgement")
		}
	}
	if e = config.Validate(cfg); e != nil {
		return nil, errors.New("pinned private configuration validation failed")
	}
	raw, e := json.Marshal(cfg)
	if e != nil {
		return nil, e
	}
	state := supervisor.State{Desired: false, Generation: 1, Revision: 1, Config: raw}
	client := map[string]any{"transport": "cloudflare-private", "endpoint": virtualIP, "namespace_helper_ip": namespaceHelperIP, "profiles": profiles}
	caArtifact := map[string]string{"purpose": "dedicated Cloudy OpenVPN issuing CA; owner Windows only, never import to the phone", "ca_certificate_pem": ca.certPEM, "ca_private_key_pem": ca.keyPEM}

	result := map[string][]byte{}
	for name, value := range map[string]any{configFile: cfg, secretFile: store, stateFile: state, clientFile: client, adminFile: map[string]string{"password": admin}, caFile: caArtifact} {
		b, e := json.Marshal(value)
		if e != nil {
			return nil, e
		}
		result[name] = b
	}
	return result, nil
}

func provisionWireGuard(store *secrets.Store, svc *config.Service, id string) (map[string]any, error) {
	curve := ecdh.X25519()
	server, e := curve.GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}
	client, e := curve.GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}
	svc.PrivateKeyRef = "wireguard-server-key"
	store.Values[svc.PrivateKeyRef] = base64.StdEncoding.EncodeToString(server.Bytes())
	address := "10.73.0.2/32"
	clientPublic := base64.StdEncoding.EncodeToString(client.PublicKey().Bytes())
	clientPrivate := base64.StdEncoding.EncodeToString(client.Bytes())
	svc.Peers = []config.Peer{{ID: id, PublicKey: clientPublic, AllowedIPs: []string{address}}}
	prefix := "client-" + id + "-"
	store.Values[prefix+"private-key"] = clientPrivate
	serverPublic := base64.StdEncoding.EncodeToString(server.PublicKey().Bytes())
	public, _ := json.Marshal(map[string]any{"address": address, "server_public_key": serverPublic, "endpoint": net.JoinHostPort(virtualIP, fmt.Sprint(svc.Port)), "allowed_ips": []string{"0.0.0.0/0"}, "dns": "10.73.0.1", "mtu": 1200, "client_profile": "linux-namespace"})
	store.Values[prefix+"public-profile"] = string(public)
	return map[string]any{"service": "wireguard", "port": svc.Port, "network": "udp", "address": address, "client_private_key": clientPrivate, "server_public_key": serverPublic, "endpoint": net.JoinHostPort(virtualIP, fmt.Sprint(svc.Port)), "allowed_ips": []string{"0.0.0.0/0"}, "dns": "10.73.0.1", "mtu": 1200}, nil
}

func provisionOpenVPN(store *secrets.Store, svc *config.Service, ca *authority, id, serverFingerprint string, now time.Time) (map[string]any, error) {
	svc.CertificateRef = "ovpn-server-cert"
	svc.PrivateKeyRef = "ovpn-server-key"
	svc.ClientCARef = clientCARef
	certPEM, keyPEM, e := ca.issueClient(id, now)
	if e != nil {
		return nil, e
	}
	password := secrets.Random()
	prefix := "client-" + id + "-"
	store.Values[prefix+"private-key"] = keyPEM
	store.Values[prefix+"certificate"] = certPEM
	store.Values[prefix+"ca"] = ca.certPEM
	store.Values[prefix+"password"] = password
	svc.Users = []config.User{{ID: id, Username: id, PasswordRef: prefix + "password"}}
	public, _ := json.Marshal(map[string]any{"service": svc.ID, "endpoint": virtualIP, "port": svc.Port, "server_fingerprint_sha256": serverFingerprint, "client_profile": "linux-namespace", "tls_min": "1.2", "cipher": "AES-256-GCM"})
	store.Values[prefix+"public-profile"] = string(public)
	network := "udp"
	if svc.ID == "openvpn-tcp" {
		network = "tcp"
	}
	return map[string]any{"service": svc.ID, "port": svc.Port, "network": network, "username": id, "password": password, "client_certificate_pem": certPEM, "client_private_key_pem": keyPEM, "ca_certificate_pem": ca.certPEM, "server_fingerprint_sha256": serverFingerprint, "tls_min": "1.2", "cipher": "AES-256-GCM"}, nil
}

type authority struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM string
	keyPEM  string
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func newCA(now time.Time) (*authority, error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return nil, e
	}
	sn, e := serial()
	if e != nil {
		return nil, e
	}
	template := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "cloudy owner private OpenVPN CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(caCertValidity), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if e != nil {
		return nil, e
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		return nil, e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, e
	}
	return &authority{cert: cert, key: key, certPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), keyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))}, nil
}

func (a *authority) sign(template *x509.Certificate, subject *ecdsa.PrivateKey) (string, string, []byte, error) {
	der, e := x509.CreateCertificate(rand.Reader, template, a.cert, subject.Public(), a.key)
	if e != nil {
		return "", "", nil, e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(subject)
	if e != nil {
		return "", "", nil, e
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), der, nil
}

func (a *authority) issueServer(now time.Time) (string, string, string, error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", "", e
	}
	sn, e := serial()
	if e != nil {
		return "", "", "", e
	}
	template := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "cloudy-private-vpn"}, DNSNames: []string{"cloudy-private-vpn"}, IPAddresses: []net.IP{net.ParseIP(virtualIP), net.ParseIP(namespaceHelperIP)}, NotBefore: now.Add(-time.Minute), NotAfter: notAfter(now, serverValidity, a.cert), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	certPEM, keyPEM, der, e := a.sign(template, key)
	if e != nil {
		return "", "", "", e
	}
	sum := sha256.Sum256(der)
	return certPEM, keyPEM, hex.EncodeToString(sum[:]), nil
}

func (a *authority) issueClient(id string, now time.Time) (string, string, error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", e
	}
	sn, e := serial()
	if e != nil {
		return "", "", e
	}
	template := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: id}, NotBefore: now.Add(-time.Minute), NotAfter: notAfter(now, clientValidity, a.cert), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	certPEM, keyPEM, _, e := a.sign(template, key)
	return certPEM, keyPEM, e
}

// notAfter never outlives the issuing CA, matching tools/client behaviour.
func notAfter(now time.Time, validity time.Duration, ca *x509.Certificate) time.Time {
	end := now.Add(validity)
	if end.After(ca.NotAfter) {
		return ca.NotAfter
	}
	return end
}
