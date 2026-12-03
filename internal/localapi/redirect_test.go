package localapi

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/admin"
)

// tlsPanel serves a remote panel over a real TLS listener with the sniffing wrapper.
func tlsPanel(t *testing.T) (s *Server, addr string, pool *x509.CertPool) {
	t.Helper()
	ca, certPEM, keyPEM, e := admin.GeneratePKI([]string{"127.0.0.1"}, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	cert, e := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if e != nil {
		t.Fatal(e)
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr = l.Addr().String()
	s = testServer(t)
	s.Remote([]string{addr})
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second}
	listener := s.TLSListener(l, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(ca))
	return s, addr, pool
}

// plain sends raw bytes to addr and returns the response head and body.
func plain(t *testing.T, addr, raw string) (status string, header http.Header, body string) {
	t.Helper()
	c, e := net.DialTimeout("tcp", addr, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = io.WriteString(c, raw); e != nil {
		t.Fatal(e)
	}
	resp, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatalf("no HTTP answer: %v", e)
	}
	b, _ := io.ReadAll(resp.Body)
	return resp.Status, resp.Header, string(b)
}

func TestPlainHTTPOnTheTLSPortIsRedirected(t *testing.T) {
	_, addr, pool := tlsPanel(t)
	status, h, body := plain(t, addr, "GET /api/v1/status?x=1 HTTP/1.1\r\nHost: "+addr+"\r\n\r\n")
	if !strings.HasPrefix(status, "307") || h.Get("Location") != "https://"+addr+"/api/v1/status?x=1" || body != "" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("redirect: %q %v %q", status, h, body)
	}
	// Only the panel's own addresses are redirected; anything else is a plain 400 with no content.
	port := strings.Split(addr, ":")[1]
	for _, raw := range []string{
		"GET / HTTP/1.1\r\nHost: evil.invalid\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: evil.invalid:" + port + "\r\n\r\n",
		"GET http://evil.invalid/ HTTP/1.1\r\nHost: evil.invalid\r\n\r\n",
		"CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n\r\n",
		"GET / HTTP/1.1\r\n\r\n",
		"BREW / HTP/9\r\n\r\n",
	} {
		status, h, body = plain(t, addr, raw)
		if !strings.HasPrefix(status, "400") || h.Get("Location") != "" || body != "" {
			t.Fatalf("%q: %q %v %q", raw, status, h, body)
		}
	}
	// A target that is not an absolute path cannot make the Location point elsewhere.
	status, h, _ = plain(t, addr, "GET //evil.invalid/x HTTP/1.1\r\nHost: "+addr+"\r\n\r\n")
	if !strings.HasPrefix(status, "307") || h.Get("Location") != "https://"+addr+"//evil.invalid/x" {
		t.Fatalf("double slash: %q %q", status, h.Get("Location"))
	}
	// Real TLS clients are served by the same port; the handler still demands a session.
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, e := client.Get("https://" + addr + "/api/v1/status")
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("https: %d", resp.StatusCode)
	}
}

func TestSilentConnectionsDoNotBlockTLS(t *testing.T) {
	_, addr, pool := tlsPanel(t)
	// Connections that never send a byte do not stop the listener from accepting others.
	var silent []net.Conn
	for i := 0; i < 10; i++ {
		c, e := net.Dial("tcp", addr)
		if e != nil {
			t.Fatal(e)
		}
		silent = append(silent, c)
	}
	defer func() {
		for _, c := range silent {
			c.Close()
		}
	}()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, e := client.Get("https://" + addr + "/api/v1/status")
	if e != nil {
		t.Fatalf("TLS blocked behind silent connections: %v", e)
	}
	resp.Body.Close()
}
