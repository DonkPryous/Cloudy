package clients

// OpenVPN public-key material for the phone-only flow.
//
// Both OpenVPN services (openvpn-udp and openvpn-tcp) share one client-issuing
// CA, one server certificate and one server key. EnsureOVPNPKI creates them on
// the phone when, and only when, none exists. A CA whose certificate is stored
// without its key was provisioned off the phone (tools/release/privatesetup keeps
// that key on the owner's Windows machine): it is never replaced, because doing
// so would silently invalidate every client issued from it.
//
// Nothing here logs or returns secret material. Callers persist the store only
// after the whole configuration validates.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// Secret references used when the configuration does not name any. They match
// the names the Windows privatesetup path writes. The CA private key is stored
// as OVPNClientCARef+"-key"; the engine never references it.
const (
	OVPNClientCARef   = "ovpn-client-ca"
	OVPNServerCertRef = "ovpn-server-cert"
	OVPNServerKeyRef  = "ovpn-server-key"
)

const (
	ovpnServerCN       = "cloudy-openvpn-server"
	ovpnClientValidity = 90 * 24 * time.Hour
	ovpnRenewWindow    = 30 * 24 * time.Hour
)

// ErrOVPNCANotOnPhone says the issuing CA key is not in the phone secret store.
var ErrOVPNCANotOnPhone = config.Input("ovpn-ca-not-on-phone", "BLOCKED: the OpenVPN client CA certificate is stored without its key (it was provisioned off the phone), so the phone cannot issue client certificates; issue them where that key lives, or store <client-ca-ref>-key through protected setup")

// IsOVPN reports whether id names an OpenVPN service.
func IsOVPN(id string) bool { return id == "openvpn-udp" || id == "openvpn-tcp" }

// PKIResult describes what EnsureOVPNPKI did.
type PKIResult struct {
	CAGenerated  bool     // a new CA (certificate and key) was created
	ServerIssued bool     // a new server certificate and key were created
	CanIssue     bool     // the CA key is on the phone, so clients can be issued
	Retargeted   []string // clients whose saved server fingerprint was refreshed
}

// ValidEndpoint accepts a bare hostname or IP address (no scheme, port or path).
func ValidEndpoint(s string) bool { return config.ValidHost(s) }

// EnsureOVPNPKI points both OpenVPN services at one shared set of secret
// references (keeping any the configuration already names) and creates the
// missing material in store. endpoint only decorates a newly issued server
// certificate: clients pin its fingerprint, not its name, so an address change
// never forces a new certificate.
func EnsureOVPNPKI(cfg *config.Config, store *secrets.Store, endpoint string, now time.Time) (PKIResult, error) {
	var res PKIResult
	if !ValidEndpoint(endpoint) {
		return res, errors.New("endpoint must be a hostname or IP without scheme/port")
	}
	if store.Values == nil {
		store.Values = map[string]string{}
	}
	var idx []int
	caRef, certRef, keyRef := "", "", ""
	for i, s := range cfg.Services {
		if !IsOVPN(s.ID) {
			continue
		}
		idx = append(idx, i)
		if caRef == "" {
			caRef = s.ClientCARef
		}
		if certRef == "" {
			certRef = s.CertificateRef
		}
		if keyRef == "" {
			keyRef = s.PrivateKeyRef
		}
	}
	if len(idx) == 0 {
		return res, errors.New("no OpenVPN service in the configuration")
	}
	for ref, def := range map[*string]string{&caRef: OVPNClientCARef, &certRef: OVPNServerCertRef, &keyRef: OVPNServerKeyRef} {
		if *ref == "" {
			*ref = def
		}
	}
	done := map[[3]string]bool{}
	for _, i := range idx {
		s := &cfg.Services[i]
		if s.ClientCARef == "" {
			s.ClientCARef = caRef
		}
		if s.CertificateRef == "" {
			s.CertificateRef = certRef
		}
		if s.PrivateKeyRef == "" {
			s.PrivateKeyRef = keyRef
		}
		triple := [3]string{s.ClientCARef, s.CertificateRef, s.PrivateKeyRef}
		if done[triple] {
			continue
		}
		done[triple] = true
		for _, r := range triple {
			if !config.IDPattern.MatchString(r) {
				return res, errors.New("invalid OpenVPN secret reference")
			}
		}
		r, e := ensureTriple(store, triple[0], triple[1], triple[2], endpoint, now)
		res.CAGenerated = res.CAGenerated || r.CAGenerated
		res.ServerIssued = res.ServerIssued || r.ServerIssued
		res.CanIssue = res.CanIssue || r.CanIssue
		if e != nil {
			return res, e
		}
	}
	if res.ServerIssued {
		// A new server certificate has a new fingerprint: keep the saved public
		// profiles of existing clients pinned to the certificate now in use.
		res.Retargeted = refreshFingerprints(store, cfg)
	}
	return res, nil
}

func ensureTriple(store *secrets.Store, caRef, certRef, keyRef, endpoint string, now time.Time) (PKIResult, error) {
	var res PKIResult
	caPEM, caKeyPEM := store.Values[caRef], store.Values[caRef+"-key"]
	switch {
	case caPEM == "" && caKeyPEM == "":
		cert, key, e := newOVPNCA(now)
		if e != nil {
			return res, e
		}
		store.Values[caRef], store.Values[caRef+"-key"] = cert, key
		caPEM, caKeyPEM = cert, key
		res.CAGenerated = true
	case caPEM != "" && caKeyPEM == "":
		if store.Values[certRef] == "" || store.Values[keyRef] == "" {
			return res, ErrOVPNCANotOnPhone
		}
		return res, nil // managed off the phone: leave everything as provisioned
	case caPEM == "":
		return res, errors.New("the OpenVPN client CA key is stored without its certificate; remove " + caRef + "-key through protected setup or restore the certificate")
	}
	ca, signer, e := parseOVPNCA(caPEM, caKeyPEM, now)
	if e != nil {
		return res, e
	}
	res.CanIssue = true
	if ovpnServerUsable(store.Values[certRef], store.Values[keyRef], ca, now) {
		return res, nil
	}
	cert, key, e := issueOVPNServer(ca, signer, endpoint, now)
	if e != nil {
		return res, e
	}
	store.Values[certRef], store.Values[keyRef] = cert, key
	res.ServerIssued = true
	return res, nil
}

func newOVPNSerial() (*big.Int, error) {
	v, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if e != nil {
		return nil, e
	}
	return v.Add(v, big.NewInt(1)), nil
}

func encodePEM(t string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: t, Bytes: der}))
}

func newOVPNCA(now time.Time) (certPEM, keyPEM string, err error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", e
	}
	sn, e := newOVPNSerial()
	if e != nil {
		return "", "", e
	}
	tpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "cloudy phone OpenVPN CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(3, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if e != nil {
		return "", "", e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return "", "", e
	}
	return encodePEM("CERTIFICATE", der), encodePEM("PRIVATE KEY", keyDER), nil
}

// parseOVPNCA validates the issuing CA exactly as cloudy-provision always has:
// a current CA certificate with certSign and a matching ECDSA PKCS8 key.
func parseOVPNCA(caPEM, keyPEM string, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	caBlock, _ := pem.Decode([]byte(caPEM))
	keyBlock, _ := pem.Decode([]byte(keyPEM))
	if caBlock == nil || keyBlock == nil {
		return nil, nil, errors.New("invalid protected certificate material")
	}
	ca, e := x509.ParseCertificate(caBlock.Bytes)
	if e != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(ca.NotBefore) || now.After(ca.NotAfter) {
		return nil, nil, errors.New("invalid or expired issuing CA")
	}
	key, e := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if e != nil {
		return nil, nil, errors.New("issuing CA key must be protected PKCS8")
	}
	signer, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("initial issuing CA profile requires ECDSA PKCS8")
	}
	expected, _ := x509.MarshalPKIXPublicKey(ca.PublicKey)
	actual, _ := x509.MarshalPKIXPublicKey(signer.Public())
	if string(expected) != string(actual) {
		return nil, nil, errors.New("issuing CA key mismatch")
	}
	return ca, signer, nil
}

func capNotAfter(ca *x509.Certificate, end time.Time) time.Time {
	if end.After(ca.NotAfter) {
		return ca.NotAfter
	}
	return end
}

func issueOVPNServer(ca *x509.Certificate, signer *ecdsa.PrivateKey, endpoint string, now time.Time) (certPEM, keyPEM string, err error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", e
	}
	sn, e := newOVPNSerial()
	if e != nil {
		return "", "", e
	}
	tpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: ovpnServerCN}, NotBefore: now.Add(-time.Minute), NotAfter: capNotAfter(ca, now.AddDate(1, 0, 0)), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip, pe := netip.ParseAddr(endpoint); pe == nil {
		tpl.IPAddresses = []net.IP{ip.AsSlice()}
	} else {
		tpl.DNSNames = []string{strings.ToLower(endpoint)}
	}
	der, e := x509.CreateCertificate(rand.Reader, tpl, ca, key.Public(), signer)
	if e != nil {
		return "", "", e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return "", "", e
	}
	return encodePEM("CERTIFICATE", der), encodePEM("PRIVATE KEY", keyDER), nil
}

// ovpnServerUsable reports whether the stored server certificate and key are a
// matching pair signed by ca that stays valid for at least the renewal window.
func ovpnServerUsable(certPEM, keyPEM string, ca *x509.Certificate, now time.Time) bool {
	cb, _ := pem.Decode([]byte(certPEM))
	kb, _ := pem.Decode([]byte(keyPEM))
	if cb == nil || kb == nil {
		return false
	}
	cert, e := x509.ParseCertificate(cb.Bytes)
	if e != nil || cert.CheckSignatureFrom(ca) != nil || now.Before(cert.NotBefore) || cert.NotAfter.Before(now.Add(ovpnRenewWindow)) {
		return false
	}
	serverAuth := false
	for _, u := range cert.ExtKeyUsage {
		serverAuth = serverAuth || u == x509.ExtKeyUsageServerAuth
	}
	key, e := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if e != nil || !serverAuth {
		return false
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return false
	}
	a, _ := x509.MarshalPKIXPublicKey(cert.PublicKey)
	b, _ := x509.MarshalPKIXPublicKey(signer.Public())
	return string(a) == string(b)
}

// ServerFingerprint is the sha256 of the stored server certificate, lower-case hex.
func ServerFingerprint(certPEM string) (string, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("invalid server certificate")
	}
	if _, e := x509.ParseCertificate(block.Bytes); e != nil {
		return "", errors.New("invalid server certificate")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:]), nil
}

// refreshFingerprints rewrites server_fingerprint_sha256 in the saved public
// profile of every OpenVPN client to the fingerprint of the certificate its
// service now uses. It returns the client IDs it changed.
func refreshFingerprints(store *secrets.Store, cfg *config.Config) []string {
	var changed []string
	for _, s := range cfg.Services {
		if !IsOVPN(s.ID) {
			continue
		}
		fp, e := ServerFingerprint(store.Values[s.CertificateRef])
		if e != nil {
			continue
		}
		for _, u := range s.Users {
			key := "client-" + u.ID + "-public-profile"
			var m map[string]any
			if json.Unmarshal([]byte(store.Values[key]), &m) != nil || m == nil || m["server_fingerprint_sha256"] == fp {
				continue
			}
			m["server_fingerprint_sha256"] = fp
			raw, e := json.Marshal(m)
			if e != nil {
				continue
			}
			store.Values[key] = string(raw)
			changed = append(changed, u.ID)
		}
	}
	sort.Strings(changed)
	return changed
}

// IssueOVPNClient creates one client's isolated material (certificate valid for
// at most 90 days and never beyond the CA, private key, password) from the
// issuing CA stored under svc.ClientCARef and adds the user to svc. Nothing is
// written to store unless every step succeeds. random supplies the password.
func IssueOVPNClient(store *secrets.Store, svc *config.Service, id, endpoint string, now time.Time, random func() string) error {
	prefix := "client-" + id + "-"
	caPEM := store.Values[svc.ClientCARef]
	keyPEM := store.Values[svc.ClientCARef+"-key"]
	serverPEM := store.Values[svc.CertificateRef]
	if svc.ClientCARef == "" || caPEM == "" || keyPEM == "" || serverPEM == "" {
		return errors.New("BLOCKED: provide client CA certificate, matching <client-ca-ref>-key and server certificate through protected setup (cloudy configure or cloudy client add create them on the phone)")
	}
	ca, signer, e := parseOVPNCA(caPEM, keyPEM, now)
	if e != nil {
		return e
	}
	serverBlock, _ := pem.Decode([]byte(serverPEM))
	if serverBlock == nil {
		return errors.New("invalid protected certificate material")
	}
	server, e := x509.ParseCertificate(serverBlock.Bytes)
	if e != nil || server.CheckSignatureFrom(ca) != nil {
		return errors.New("initial profile requires server certificate signed by the same issuing CA")
	}
	client, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return e
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: id}, NotBefore: now.Add(-time.Minute), NotAfter: capNotAfter(ca, now.Add(ovpnClientValidity)), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tpl, ca, client.Public(), signer)
	if e != nil {
		return e
	}
	private, e := x509.MarshalPKCS8PrivateKey(client)
	if e != nil {
		return e
	}
	fingerprint := sha256.Sum256(server.Raw)
	profile, _ := json.Marshal(map[string]any{"service": svc.ID, "endpoint": endpoint, "port": svc.Port, "server_fingerprint_sha256": hex.EncodeToString(fingerprint[:]), "client_profile": "linux-namespace", "tls_min": "1.2", "cipher": "AES-256-GCM"})
	store.Values[prefix+"private-key"] = encodePEM("PRIVATE KEY", private)
	store.Values[prefix+"certificate"] = encodePEM("CERTIFICATE", der)
	store.Values[prefix+"ca"] = caPEM
	ref := prefix + "password"
	store.Values[ref] = random()
	svc.Users = append(svc.Users, config.User{ID: id, Username: id, PasswordRef: ref})
	store.Values[prefix+"public-profile"] = string(profile)
	return nil
}

// OVPNProfile builds a ready inline .ovpn profile for the official OpenVPN 2.7
// clients (Windows tested). The server certificate is pinned by fingerprint in
// addition to the CA chain and the serverAuth key usage. The server pushes the
// default route and a DNS server; the profile accepts both (add route-nopull
// and explicit routes for split tunnelling). Every field is validated so a
// stored value can never inject an extra directive.
func OVPNProfile(service, endpoint string, port int, fingerprint, user, password, ca, cert, key string) (string, error) {
	if !IsOVPN(service) {
		return "", errors.New("not an OpenVPN service")
	}
	if !ValidEndpoint(endpoint) || port < 1 || port > 65535 {
		return "", errors.New("invalid OpenVPN endpoint")
	}
	fp := strings.ToUpper(fingerprint)
	if len(fp) != 64 {
		return "", errors.New("profile lacks the server certificate fingerprint")
	}
	if _, e := hex.DecodeString(fp); e != nil {
		return "", errors.New("profile lacks the server certificate fingerprint")
	}
	if !config.IDPattern.MatchString(user) || len(password) < 8 || len(password) > 256 || strings.Trim(password, "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~") != "" {
		return "", errors.New("invalid OpenVPN credentials")
	}
	cleanPEM := func(s, typ string) (string, error) {
		block, rest := pem.Decode([]byte(s))
		if block == nil || block.Type != typ || strings.TrimSpace(string(rest)) != "" {
			return "", errors.New("OpenVPN PEM material malformed")
		}
		return strings.TrimSpace(string(pem.EncodeToMemory(block))), nil
	}
	caP, e := cleanPEM(ca, "CERTIFICATE")
	if e != nil {
		return "", e
	}
	certP, e := cleanPEM(cert, "CERTIFICATE")
	if e != nil {
		return "", e
	}
	keyP, e := cleanPEM(key, "PRIVATE KEY")
	if e != nil {
		return "", e
	}
	var colon []string
	for i := 0; i < 64; i += 2 {
		colon = append(colon, fp[i:i+2])
	}
	proto, mtuExtra := "udp", "explicit-exit-notify 1\n"
	if service == "openvpn-tcp" {
		proto, mtuExtra = "tcp-client", ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Cloudy %s profile for the official OpenVPN 2.7 client. Contains secrets: keep it private.\n", service)
	b.WriteString("client\ndev tun\nwindows-driver wintun\ndisable-dco\n")
	fmt.Fprintf(&b, "proto %s\nremote %s %s\n", proto, endpoint, strconv.Itoa(port))
	b.WriteString("nobind\nresolv-retry 0\nconnect-retry 2 5\nconnect-retry-max 3\npersist-key\npersist-tun\nremote-cert-tls server\n")
	fmt.Fprintf(&b, "peer-fingerprint %s\n", strings.Join(colon, ":"))
	b.WriteString("tls-version-min 1.2\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\nauth-nocache\nauth-retry none\ntun-mtu 1200\nmssfix 1160\nping 5\nping-restart 20\nverb 3\nscript-security 0\n")
	b.WriteString(mtuExtra)
	fmt.Fprintf(&b, "<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n<auth-user-pass>\n%s\n%s\n</auth-user-pass>\n", caP, certP, keyP, user, password)
	return b.String(), nil
}
