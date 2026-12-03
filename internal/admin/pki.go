package admin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/netip"
	"time"
)

// CertMatches reports whether certPEM is an unexpired certificate (more than 30 days
// left) that covers every name.
func CertMatches(certPEM string, now time.Time, names ...string) bool {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return false
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil || cert.NotAfter.Before(now.Add(30*24*time.Hour)) {
		return false
	}
	for _, name := range names {
		if cert.VerifyHostname(name) != nil {
			return false
		}
	}
	return true
}

// GeneratePKI creates a private CA and a server certificate for names (the first is the
// common name); IP names become IP SANs.
func GeneratePKI(names []string, now time.Time) (caPEM, certPEM, keyPEM string, err error) {
	serial := func() *big.Int {
		v, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		return v.Add(v, big.NewInt(1))
	}
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", "", e
	}
	ca := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "cloudy owner CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(3, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if e != nil {
		return "", "", "", e
	}
	caCert, e := x509.ParseCertificate(caDER)
	if e != nil {
		return "", "", "", e
	}
	serverKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", "", e
	}
	server := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: names[0]}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, name := range names {
		if ip, pe := netip.ParseAddr(name); pe == nil {
			server.IPAddresses = append(server.IPAddresses, ip.AsSlice())
		} else {
			server.DNSNames = append(server.DNSNames, name)
		}
	}
	serverDER, e := x509.CreateCertificate(rand.Reader, server, caCert, serverKey.Public(), caKey)
	if e != nil {
		return "", "", "", e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(serverKey)
	if e != nil {
		return "", "", "", e
	}
	enc := func(t string, b []byte) string { return string(pem.EncodeToMemory(&pem.Block{Type: t, Bytes: b})) }
	return enc("CERTIFICATE", caDER), enc("CERTIFICATE", serverDER), enc("PRIVATE KEY", keyDER), nil
}
