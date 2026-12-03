// publicsetup creates only protected local provisioning artifacts. Connector
// credentials arrive on stdin; secrets are never written to stdout or argv.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const account = "d279042021ed17656b496b0e6fa49ce5"
const tunnel = "cf4797e4-b008-456c-8997-dc3e4cb2bf73"
const hostname = "cloudy.aventus2.pl"

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "cloudy-publicsetup:", e)
		os.Exit(1)
	}
}
func run() error {
	out := flag.String("output-dir", "", "existing restricted CurrentUser provisioning directory")
	flag.Parse()
	if !filepath.IsAbs(*out) {
		return errors.New("absolute protected directory required")
	}
	st, e := os.Lstat(*out)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("protected directory unavailable")
	}
	input, e := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	if e != nil || len(input) > 65536 {
		return errors.New("bounded connector input required")
	}
	token := strings.TrimSpace(string(input))
	decoded, e := base64.StdEncoding.DecodeString(token)
	if e != nil {
		return errors.New("connector token encoding invalid")
	}
	var pin struct {
		Account string `json:"a"`
		Tunnel  string `json:"t"`
	}
	if e = json.Unmarshal(decoded, &pin); e != nil || pin.Account != account || pin.Tunnel != tunnel {
		return errors.New("connector token immutable target mismatch")
	}
	for _, name := range []string{"public-phone-config.dpapi", "public-phone-secrets.dpapi", "public-phone-state.dpapi", "public-client.bundle.dpapi", "public-admin.bundle.dpapi", "public-ca.pem"} {
		if _, e = os.Lstat(filepath.Join(*out, name)); !os.IsNotExist(e) {
			return errors.New("provisioning artifacts already exist; inspect before retry")
		}
	}
	ca, cert, key, e := certificate()
	if e != nil {
		return e
	}
	admin := secrets.Random()
	hash, e := secrets.Hash(admin)
	if e != nil {
		return e
	}
	password := secrets.Random()
	store := secrets.Store{OwnerHash: hash, Values: map[string]string{"engine-api": secrets.Random(), "cf-public-token": token, "public-cert": cert, "public-key": key, "client-remote-password": password}}
	cfg := config.Defaults()
	cfg.Transports.PublicWSS = config.PublicWSS{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-public-token", AccountID: account, TunnelID: tunnel, PolicyVerified: true}, Hostname: hostname, CarrierPort: 48081}
	for i := range cfg.Services {
		if cfg.Services[i].ID == "https" {
			cfg.Services[i].Enabled = true
			cfg.Services[i].Port = 48443
			cfg.Services[i].CertificateRef = "public-cert"
			cfg.Services[i].PrivateKeyRef = "public-key"
			cfg.Services[i].Users = []config.User{{ID: "remote", Username: "cloudy-remote", PasswordRef: "client-remote-password"}}
		}
	}
	if e = config.Validate(cfg); e != nil {
		return errors.New("pinned public configuration validation failed")
	}
	raw, e := json.Marshal(cfg)
	if e != nil {
		return e
	}
	state := supervisor.State{Desired: false, Generation: 1, Revision: 1, Config: raw}
	client := map[string]any{"hostname": hostname, "server_name": hostname, "username": "cloudy-remote", "password": password, "ca_pem": ca, "transport": "gost-wss-mandatory-inner-https", "local_http": "127.0.0.1:28080", "local_socks": "127.0.0.1:21080"}
	for name, value := range map[string]any{"public-phone-config.dpapi": cfg, "public-phone-secrets.dpapi": store, "public-phone-state.dpapi": state, "public-client.bundle.dpapi": client, "public-admin.bundle.dpapi": map[string]string{"password": admin}} {
		b, e := json.Marshal(value)
		if e != nil {
			return e
		}
		protected, e := protect(b)
		if e != nil {
			return e
		}
		if e = os.WriteFile(filepath.Join(*out, name), protected, 0600); e != nil {
			return errors.New("protected artifact write failed")
		}
	}
	if e = os.WriteFile(filepath.Join(*out, "public-ca.pem"), []byte(ca), 0600); e != nil {
		return e
	}
	fmt.Println("Protected pinned public profile artifacts created; no credentials printed.")
	return nil
}
func certificate() (string, string, string, error) {
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", "", e
	}
	serial := func() *big.Int { v, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128)); return v }
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "cloudy owner public profile CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if e != nil {
		return "", "", "", e
	}
	serverKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", "", e
	}
	server := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: hostname}, DNSNames: []string{hostname}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	serverDER, e := x509.CreateCertificate(rand.Reader, server, ca, serverKey.Public(), caKey)
	if e != nil {
		return "", "", "", e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(serverKey)
	if e != nil {
		return "", "", "", e
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), nil
}
