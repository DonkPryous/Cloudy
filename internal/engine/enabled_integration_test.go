package engine

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/config"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func pinnedBinary(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux patched engine")
	}
	p, e := filepath.Abs(filepath.Join("..", "..", ".cache", "cloudy-net"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(p); e != nil {
		t.Skip("build pinned patched engine first")
	}
	return p
}
func enabledFixture(t *testing.T) (config.Config, map[string]string) {
	t.Helper()
	c := config.Defaults()
	c.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: "test-cf", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Cloudy test CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "cloudy.test"}, DNSNames: []string{"cloudy.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	certDER, e := x509.CreateCertificate(rand.Reader, cert, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(caKey)
	if e != nil {
		t.Fatal(e)
	}
	wg, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	peer, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	secrets := map[string]string{"test-cf": fixtureTunnelToken(c.Transports.Private.Tunnel), "test-password": "test-only-owner-password", "test-cert": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})), "test-ca": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), "test-tls-key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), "test-wg-key": base64.StdEncoding.EncodeToString(wg.Bytes())}
	for i := range c.Services {
		s := &c.Services[i]
		s.Enabled = true
		s.Users = []config.User{{ID: "test-owner", Username: "test-owner", PasswordRef: "test-password"}}
		s.CertificateRef = "test-cert"
		s.PrivateKeyRef = "test-tls-key"
		s.ClientCARef = "test-ca"
		if s.ID == "wireguard" {
			s.PrivateKeyRef = "test-wg-key"
			s.WildcardUDPBindAccepted = true // lab-only acknowledgement of wildcard UDP bind
			s.Peers = []config.Peer{{ID: "test-peer", PublicKey: base64.StdEncoding.EncodeToString(peer.PublicKey().Bytes()), AllowedIPs: []string{"10.73.0.2/32"}}}
		}
	}
	return c, secrets
}
func TestPinnedEnabledProfiles(t *testing.T) {
	binary := pinnedBinary(t)
	c, secrets := enabledFixture(t)
	root := t.TempDir()
	os.Chmod(root, 0700)
	raw, e := Render(c, secrets, Options{StateDir: root, APISecret: strings.Repeat("A", 32)})
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(root, "engine.json")
	if e = os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if output, e := exec.CommandContext(ctx, binary, "check", "-c", p).CombinedOutput(); e != nil {
		t.Fatalf("enabled fixture check: %s", output)
	}
}
func freeTCP(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}
func TestPinnedControlledCumulativeTraffic(t *testing.T) {
	binary := pinnedBinary(t)
	root := t.TempDir()
	os.Chmod(root, 0700)
	target, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer target.Close()
	go func() {
		for {
			c, e := target.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	c, secrets := enabledFixture(t)
	for i := range c.Services {
		c.Services[i].Enabled = c.Services[i].ID == "http"
	}
	raw, e := Render(c, secrets, Options{StateDir: root, APISecret: strings.Repeat("A", 32)})
	if e != nil {
		t.Fatal(e)
	}
	// Local-only controlled fixture, not a production policy: remove all cloud
	// endpoints and allow only this test's exact loopback target and port.
	var doc map[string]any
	if e = json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	proxyPort := freeTCP(t)
	doc["endpoints"] = []any{}
	dropTunnelInbound(doc)
	doc["services"] = []any{}
	doc["dns"] = map[string]any{}
	doc["inbounds"].([]any)[0].(map[string]any)["listen_port"] = proxyPort
	doc["outbounds"] = []any{map[string]any{"type": "direct", "tag": "egress-http"}, map[string]any{"type": "direct", "tag": "carrier"}}
	doc["route"] = map[string]any{"rules": []any{map[string]any{"inbound": []string{"svc-http"}, "ip_cidr": []string{"127.0.0.1/32"}, "port": []int{target.Addr().(*net.TCPAddr).Port}, "action": "route", "outbound": "egress-http"}, map[string]any{"action": "reject"}}}
	raw, e = json.Marshal(doc)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(root, "engine.json")
	if e = os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "-c", p)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { cancel(); <-done }()
	socket := filepath.Join(root, "stats.sock")
	ready := false
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		qctx, qcancel := context.WithTimeout(ctx, 200*time.Millisecond)
		_, e = ReadTraffic(qctx, socket, []string{"http"})
		qcancel()
		if e == nil {
			ready = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatal("engine statistics did not become ready")
	}
	const count = 1101
	payload := strings.Repeat("cloudy-test-data!", 4)
	errors := make(chan error, count)
	var workers sync.WaitGroup
	jobs := make(chan int)
	for worker := 0; worker < 8; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range jobs {
				func() {
					conn, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), time.Second)
					if e != nil {
						errors <- e
						return
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(5 * time.Second))
					auth := base64.StdEncoding.EncodeToString([]byte("test-owner:test-only-owner-password"))
					fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target.Addr(), target.Addr(), auth)
					reader := bufio.NewReader(conn)
					line, e := reader.ReadString('\n')
					if e != nil || !strings.Contains(line, " 200 ") {
						errors <- fmt.Errorf("CONNECT rejected: %q %v", line, e)
						return
					}
					for {
						line, e = reader.ReadString('\n')
						if e != nil {
							errors <- e
							return
						}
						if line == "\r\n" {
							break
						}
					}
					if _, e = io.WriteString(conn, payload); e != nil {
						errors <- e
						return
					}
					got := make([]byte, len(payload))
					if _, e = io.ReadFull(reader, got); e != nil {
						errors <- e
						return
					}
					if string(got) != payload {
						errors <- fmt.Errorf("payload mismatch")
					}
				}()
			}
		}()
	}
	// Do not read telemetry during the entire burst: cumulative counters must not
	// depend on an event subscriber keeping up or its 1000-closure history.
	for i := 0; i < count; i++ {
		jobs <- i
	}
	close(jobs)
	workers.Wait()
	close(errors)
	for e := range errors {
		t.Error(e)
	}
	if t.Failed() {
		return
	}
	expected := uint64(count * len(payload))
	var observed Traffic
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		qctx, qcancel := context.WithTimeout(ctx, time.Second)
		totals, e := ReadTraffic(qctx, socket, []string{"http"})
		qcancel()
		if e != nil {
			t.Fatal(e)
		}
		observed = totals["http"]
		if observed.Upload == expected && observed.Download == expected {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if observed.Upload != expected || observed.Download != expected {
		t.Fatalf("cumulative payload counters %+v; want %d each", observed, expected)
	}
}

// dropTunnelInbound removes the Cloudflare tunnel inbound from a rendered
// document so a local-only fixture never dials the provider edge.
func dropTunnelInbound(doc map[string]any) {
	keep := []any{}
	for _, in := range doc["inbounds"].([]any) {
		if in.(map[string]any)["tag"] != "cf-private" {
			keep = append(keep, in)
		}
	}
	doc["inbounds"] = keep
}
