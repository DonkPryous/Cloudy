package hostbridge

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

func TestYamuxConfigIsAccepted(t *testing.T) {
	if e := yamux.VerifyConfig(config()); e != nil {
		t.Fatal(e)
	}
}

// The host proxies a real owner HTTP request over a yamux session to the
// guest-side handler, exactly as Host.Serve/Connect wire it up.
func TestHostHandlerReachesGuestOverSession(t *testing.T) {
	hostEnd, guestEnd := net.Pipe()
	hostSession, e := yamux.Client(hostEnd, config())
	if e != nil {
		t.Fatal(e)
	}
	guestSession, e := yamux.Server(guestEnd, config())
	if e != nil {
		t.Fatal(e)
	}
	defer hostSession.Close()
	defer guestSession.Close()
	guest := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "guest:"+r.URL.Path)
	})}
	go func() { _ = guest.Serve(sessionListener{guestSession}) }()
	h := &Host{session: hostSession}
	req := httptest.NewRequest("GET", "http://127.0.0.1:18888/api/v1/status", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Host = "127.0.0.1:18888"
	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "guest:/api/v1/status" {
		t.Fatalf("bridge did not reach guest: %d %q", rec.Code, rec.Body.String())
	}
	foreign := httptest.NewRequest("GET", "http://127.0.0.1:18888/", nil)
	foreign.RemoteAddr = "127.0.0.1:50001"
	foreign.Host = "evil.example"
	rec = httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, foreign)
	if rec.Code != 403 {
		t.Fatalf("foreign Host accepted: %d", rec.Code)
	}
}

func TestPairRequiresMutualCertificateAndDoesNotExportServerKey(t *testing.T) {
	base := t.TempDir()
	host := filepath.Join(base, "host")
	guest := filepath.Join(base, "guest")
	if e := Pair(host, guest); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(guest, "server-key.pem")); !os.IsNotExist(e) {
		t.Fatal("server secret exported")
	}
	server, e := loadTLS(host, "server")
	if e != nil {
		t.Fatal(e)
	}
	client, e := loadTLS(guest, "client")
	if e != nil {
		t.Fatal(e)
	}
	listener, e := tls.Listen("tcp4", "127.0.0.1:0", server)
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	done := make(chan error, 2)
	go func() {
		for i := 0; i < 2; i++ {
			c, e := listener.Accept()
			if e != nil {
				done <- e
				continue
			}
			tc := c.(*tls.Conn)
			_ = tc.SetDeadline(time.Now().Add(time.Second))
			done <- tc.Handshake()
			_ = tc.Close()
		}
	}()
	good, e := tls.Dial("tcp4", listener.Addr().String(), client)
	if e != nil {
		t.Fatal(e)
	}
	good.Close()
	if e = <-done; e != nil {
		t.Fatal("valid paired client rejected")
	}
	bad := client.Clone()
	bad.Certificates = nil
	c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp4", listener.Addr().String(), bad)
	if e == nil {
		_ = c.Close()
	}
	if e = <-done; e == nil {
		t.Fatal("unauthenticated bridge accepted")
	}
	if e = Pair(host, guest); e == nil {
		t.Fatal("existing identity overwritten")
	}
}
