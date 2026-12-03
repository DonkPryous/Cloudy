package hostbridge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Pair creates distinct host and guest identities. The CA private key is never exported.
func Pair(hostDir, guestDir string) error {
	for _, dir := range []string{hostDir, guestDir} {
		if _, e := os.Stat(dir); !os.IsNotExist(e) {
			return errors.New("pair directories must not exist")
		}
	}
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cloudy private bridge CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		return e
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for _, dir := range []string{hostDir, guestDir} {
		if e = secrets.AtomicWrite(filepath.Join(dir, "ca.pem"), caPEM); e != nil {
			return e
		}
	}
	for i, role := range []string{"server", "client"} {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return e
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: "cloudy-bridge"}, DNSNames: []string{"cloudy-bridge"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
		dir := hostDir
		if role == "server" {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			dir = guestDir
		}
		der, e := x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, caKey)
		if e != nil {
			return e
		}
		encoded, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			return e
		}
		if e = secrets.AtomicWrite(filepath.Join(dir, role+".pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); e != nil {
			return e
		}
		if e = secrets.AtomicWrite(filepath.Join(dir, role+"-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})); e != nil {
			return e
		}
	}
	return nil
}
