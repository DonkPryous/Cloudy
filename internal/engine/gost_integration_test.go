package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/config"
	"io"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The HTTPS reverse-proxy fixture emulates only an edge TLS/WebSocket hop;
// this test provides no Cloudflare provider or Android qualification.
type credentialLogGuard struct {
	mu     sync.Mutex
	leaked bool
}

func (g *credentialLogGuard) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if strings.Contains(string(p), "test-only-owner-password") || strings.Contains(string(p), "wrong-test-password") {
		g.leaked = true
	}
	return len(p), nil
}
func TestPinnedGOSTWSSInnerTLS(t *testing.T) {
	guard := new(credentialLogGuard)
	t.Cleanup(func() {
		guard.mu.Lock()
		defer guard.mu.Unlock()
		if guard.leaked {
			t.Error("credential appeared in child process output")
		}
	})
	binary := pinnedBinary(t)
	gost, e := filepath.Abs(filepath.Join("..", "..", ".cache", "gost-linux-amd64", "gost"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(gost); e != nil {
		t.Skip("verified GOST binary unavailable")
	}
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	c, secrets := enabledFixture(t)

	c.Transports.Private = config.Private{}
	c.Transports.PublicWSS = config.PublicWSS{Tunnel: config.Tunnel{Enabled: true, TokenRef: "cf-test", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, Hostname: "proxy.example.com"}
	secrets["cf-test"] = fixtureTunnelToken(c.Transports.PublicWSS.Tunnel)
	for i := range c.Services {
		c.Services[i].Enabled = c.Services[i].ID == "https"
	}
	target, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer target.Close()
	go func() {
		for {
			conn, e := target.Accept()
			if e != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	raw, e := Render(c, secrets, Options{StateDir: dir, APISecret: strings.Repeat("A", 32)})
	if e != nil {
		t.Fatal(e)
	}
	var engineDoc map[string]any
	json.Unmarshal(raw, &engineDoc)
	engineDoc["endpoints"] = []any{}
	engineDoc["services"] = []any{}
	engineDoc["dns"] = map[string]any{}
	engineDoc["experimental"] = map[string]any{}
	engineDoc["inbounds"] = []any{engineDoc["inbounds"].([]any)[1]}
	engineDoc["outbounds"] = []any{map[string]any{"type": "direct", "tag": "egress-https"}}
	engineDoc["route"] = map[string]any{"rules": []any{map[string]any{"inbound": []string{"svc-https"}, "ip_cidr": []string{"127.0.0.1/32"}, "port": []int{target.Addr().(*net.TCPAddr).Port}, "action": "route", "outbound": "egress-https"}, map[string]any{"action": "reject"}}}
	save := func(name string, document any) string {
		t.Helper()
		b, e := json.Marshal(document)
		if e != nil {
			t.Fatal(e)
		}
		p := filepath.Join(dir, name)
		if e = os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	start := func(exe string, args ...string) func() {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Stdout = guard
		cmd.Stderr = guard
		if e = cmd.Start(); e != nil {
			cancel()
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		return func() { cancel(); <-done }
	}
	wait := func(addr string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			conn, e := net.DialTimeout("tcp", addr, 100*time.Millisecond)
			if e == nil {
				conn.Close()
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("listener %s unavailable", addr)
	}
	stopEngine := start(binary, "run", "-c", save("engine.json", engineDoc))
	defer stopEngine()
	wait("127.0.0.1:18443")
	carrier, e := RenderCarrier(c)
	if e != nil {
		t.Fatal(e)
	}
	carrierPath := filepath.Join(dir, "carrier.json")
	os.WriteFile(carrierPath, carrier, 0600)
	stopCarrier := start(gost, "-C", carrierPath)
	defer stopCarrier()
	wait("127.0.0.1:18081")
	origin, _ := url.Parse("http://127.0.0.1:18081")
	edge := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(origin))
	defer edge.Close()
	ca := filepath.Join(dir, "inner-ca.pem")
	os.WriteFile(ca, []byte(secrets["test-ca"]), 0600)
	credential := save("client-credential.json", map[string]string{"username": "test-owner", "password": "test-only-owner-password"})
	profile := filepath.Join(dir, "client.json")
	command := exec.Command("go", "run", "../../client", "-mode", "gost-wss", "-hostname", "proxy.example.com", "-server-name", "cloudy.test", "-ca-file", ca, "-credential-file", credential, "-output", profile)
	if output, e := command.CombinedOutput(); e != nil {
		t.Fatalf("client generator: %s", output)
	}
	profileBytes, e := os.ReadFile(profile)
	if e != nil {
		t.Fatal(e)
	}
	var clientDoc map[string]any
	json.Unmarshal(profileBytes, &clientDoc)
	chains := clientDoc["chains"].([]any)
	node := func(i int) map[string]any {
		return chains[i].(map[string]any)["hops"].([]any)[0].(map[string]any)["nodes"].([]any)[0].(map[string]any)
	}
	outer := node(0)
	outer["addr"] = edge.Listener.Addr().String()
	outerCA := filepath.Join(dir, "edge-ca.pem")
	os.WriteFile(outerCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: edge.Certificate().Raw}), 0600)
	outerTLS := outer["dialer"].(map[string]any)["tls"].(map[string]any)
	outerTLS["caFile"] = outerCA
	outerTLS["serverName"] = "example.com"
	innerTLS := node(1)["dialer"].(map[string]any)["tls"].(map[string]any)
	transfer := func() error {
		conn, e := net.DialTimeout("tcp", "127.0.0.1:28080", time.Second)
		if e != nil {
			return e
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target.Addr(), target.Addr())
		reader := bufio.NewReader(conn)
		line, e := reader.ReadString('\n')
		if e != nil {
			return e
		}
		if !strings.Contains(line, " 200 ") {
			return fmt.Errorf("proxy refused")
		}
		for {
			line, e = reader.ReadString('\n')
			if e != nil {
				return e
			}
			if line == "\r\n" {
				break
			}
		}
		payload := "real-gost-wss-inner-tls-test"
		if _, e = io.WriteString(conn, payload); e != nil {
			return e
		}
		b := make([]byte, len(payload))
		if _, e = io.ReadFull(reader, b); e != nil {
			return e
		}
		if string(b) != payload {
			return fmt.Errorf("payload mismatch")
		}
		return nil
	}
	for _, tc := range []struct {
		name    string
		alter   func()
		success bool
	}{
		{"valid", func() { innerTLS["caFile"] = ca; innerTLS["serverName"] = "cloudy.test" }, true},
		{"wrong-inner-ca", func() { innerTLS["caFile"] = outerCA; innerTLS["serverName"] = "cloudy.test" }, false},
		{"wrong-inner-name", func() { innerTLS["caFile"] = ca; innerTLS["serverName"] = "wrong.example.com" }, false},
		{"wrong-credentials", func() {
			innerTLS["serverName"] = "cloudy.test"
			node(1)["connector"].(map[string]any)["auth"] = map[string]string{"username": "test-owner", "password": "wrong-test-password"}
		}, false}, {"wrong-outer-ca", func() {
			node(1)["connector"].(map[string]any)["auth"] = map[string]string{"username": "test-owner", "password": "test-only-owner-password"}
			innerTLS["serverName"] = "cloudy.test"
			outerTLS["caFile"] = ca
		}, false},
		{"wrong-outer-name", func() { outerTLS["caFile"] = outerCA; outerTLS["serverName"] = "wrong.invalid" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.alter()
			stop := start(gost, "-C", save(tc.name+".json", clientDoc))
			defer stop()
			wait("127.0.0.1:28080")
			err := transfer()
			if tc.success && err != nil {
				t.Fatal(err)
			}
			if !tc.success && err == nil {
				t.Fatal("invalid security parameter accepted")
			}
		})
	}
}
