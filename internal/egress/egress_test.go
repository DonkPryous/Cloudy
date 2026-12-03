package egress

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const sentinelIP = "203.0.113.77"

var testKey = DeriveKey("engine-api-fixture-secret")

func digest(ip string) string {
	m := hmac.New(sha256.New, testKey)
	m.Write([]byte(ip))
	return hex.EncodeToString(m.Sum(nil))
}

func direct() Path { return Path{Source: SourceDirect, DigestKey: testKey} }

func fake(t *testing.T, handler http.HandlerFunc) (*httptest.Server, target) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return server, target{url: server.URL + "/cdn-cgi/trace", roots: pool}
}

func trace(w http.ResponseWriter, _ *http.Request) {
	_, _ = io.WriteString(w, "fl=1f1\nvisit_scheme=https\nip="+sentinelIP+"\nloc=ZZ\ntls=TLSv1.3\n")
}

func TestProductionTargetIsCompiledConstant(t *testing.T) {
	if reflector != "https://1.1.1.1/cdn-cgi/trace" {
		t.Fatal("production reflector changed")
	}
}

func TestDirectProbeReturnsOnlyDigestAndFamily(t *testing.T) {
	_, tg := fake(t, trace)
	got, err := probeWith(context.Background(), direct(), tg)
	if err != nil {
		t.Fatal(err)
	}
	if got.AddressFamily != "ipv4" || got.DigestHMAC != digest(sentinelIP) {
		t.Fatalf("unexpected result %+v", got)
	}
	if strings.Contains(got.AddressFamily+got.DigestHMAC, sentinelIP) {
		t.Fatal("raw address leaked")
	}
}

func TestDigestIsKeyedAndStable(t *testing.T) {
	a := mustParse(t, "ip=1.2.3.4\n")
	plain := sha256.Sum256([]byte("1.2.3.4"))
	if a.DigestHMAC == hex.EncodeToString(plain[:]) {
		t.Fatal("unkeyed SHA-256 exposed; IPv4 digests would be brute-forceable")
	}
	if a.DigestHMAC != digest("1.2.3.4") || a.DigestHMAC == mustParse(t, "ip=1.2.3.5\n").DigestHMAC {
		t.Fatal("digest not stable or not discriminating")
	}
	other, _ := parse("ip=1.2.3.4\n", DeriveKey("a-different-secret"))
	if other.DigestHMAC == a.DigestHMAC {
		t.Fatal("digest independent of key")
	}
	if got := mustParse(t, "ip=2606:4700:4700::1111\n"); got.AddressFamily != "ipv6" || got.DigestHMAC != digest("2606:4700:4700::1111") {
		t.Fatal("ipv6 handling")
	}
	if DeriveKey("") != nil {
		t.Fatal("empty secret produced a key")
	}
}

func mustParse(t *testing.T, body string) Result {
	t.Helper()
	r, err := parse(body, testKey)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFailureReasonsAreStableAndStripped(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		reason  string
	}{
		{"status", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }, ReasonStatus},
		{"redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "https://example.invalid/", 302) }, ReasonStatus},
		{"oversize", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ip="+sentinelIP+"\n"+strings.Repeat("x", MaxBodyBytes+10))
		}, ReasonTooLarge},
		{"noip", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "loc=ZZ\n") }, ReasonUnparseable},
		{"garbage", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ip=not-an-address\n") }, ReasonUnparseable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, tg := fake(t, tc.handler)
			_, err := probeWith(context.Background(), direct(), tg)
			if Code(err) != tc.reason || err.Error() != tc.reason {
				t.Fatalf("got %v want %s", err, tc.reason)
			}
		})
	}
}

func TestStrictTLSNoSystemTrustForFakeAuthority(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(trace))
	defer server.Close()
	_, err := probeWith(context.Background(), direct(), target{url: server.URL})
	if Code(err) != ReasonTLS {
		t.Fatalf("untrusted certificate accepted or misclassified: %v", err)
	}
}

func TestDeadlineIsBounded(t *testing.T) {
	_, tg := fake(t, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := probeWith(ctx, direct(), tg)
	if Code(err) != ReasonTimeout || time.Since(start) > 3*time.Second {
		t.Fatalf("not bounded: %v after %s", err, time.Since(start))
	}
}

func TestInvalidPathsRejected(t *testing.T) {
	_, tg := fake(t, trace)
	for _, p := range []Path{{Source: "arbitrary", DigestKey: testKey}, {Source: SourceEngineHTTP, Port: 80, Username: "u", DigestKey: testKey}, {Source: SourceEngineHTTP, Port: 18080, DigestKey: testKey}, {Source: SourceEngineSOCKS, Port: 11080, DigestKey: testKey}, {Source: SourceDirect}} {
		if _, err := probeWith(context.Background(), p, tg); Code(err) != ReasonBadPath {
			t.Fatalf("path %+v accepted: %v", p, err)
		}
	}
}

// connectProxy is a minimal authenticated HTTP CONNECT proxy used only by tests.
func connectProxy(t *testing.T, user, pass string, hits *atomic.Int64) uint16 {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		u, p, ok := r.BasicAuth()
		if !ok {
			u, p, ok = parseProxyAuth(r.Header.Get("Proxy-Authorization"))
		}
		if !ok || u != user || p != pass {
			w.Header().Set("Proxy-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		if r.Method != http.MethodConnect {
			w.WriteHeader(405)
			return
		}
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = client.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() { _, _ = io.Copy(upstream, client); upstream.Close() }()
		go func() { _, _ = io.Copy(client, upstream); client.Close() }()
	}))
	t.Cleanup(server.Close)
	return portOf(t, server.Listener.Addr())
}

func parseProxyAuth(header string) (string, string, bool) {
	r := &http.Request{Header: http.Header{"Authorization": []string{header}}}
	return r.BasicAuth()
}

func portOf(t *testing.T, a net.Addr) uint16 {
	t.Helper()
	_, p, _ := net.SplitHostPort(a.String())
	n, _ := strconv.Atoi(p)
	return uint16(n)
}

func TestEngineHTTPPathUsesCredentialsAndRejectsWrongOnes(t *testing.T) {
	_, tg := fake(t, trace)
	var hits atomic.Int64
	port := connectProxy(t, "owner-user", "proxy-sentinel-secret", &hits)
	got, err := probeWith(context.Background(), Path{Source: SourceEngineHTTP, Port: port, Username: "owner-user", Password: "proxy-sentinel-secret", DigestKey: testKey}, tg)
	if err != nil || got.DigestHMAC != digest(sentinelIP) || hits.Load() == 0 {
		t.Fatalf("proxy path failed: %v hits=%d", err, hits.Load())
	}
	_, err = probeWith(context.Background(), Path{Source: SourceEngineHTTP, Port: port, Username: "owner-user", Password: "wrong", DigestKey: testKey}, tg)
	if Code(err) != ReasonProxyDenied {
		t.Fatalf("wrong proxy credentials classified %v", err)
	}
	if strings.Contains(err.Error(), "wrong") || strings.Contains(err.Error(), "proxy-sentinel-secret") {
		t.Fatal("credential in error")
	}
}

// socksProxy is a minimal RFC 1928/1929 server (CONNECT only) used by tests.
func socksProxy(t *testing.T, user, pass string) uint16 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 262)
				if _, err := io.ReadFull(c, buf[:2]); err != nil || buf[0] != 5 {
					return
				}
				if _, err := io.ReadFull(c, buf[:int(buf[1])]); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 2})
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				n := int(buf[1])
				if _, err := io.ReadFull(c, buf[:n+1]); err != nil {
					return
				}
				u := string(buf[:n])
				m := int(buf[n])
				if _, err := io.ReadFull(c, buf[:m]); err != nil {
					return
				}
				if u != user || string(buf[:m]) != pass {
					_, _ = c.Write([]byte{1, 1})
					return
				}
				_, _ = c.Write([]byte{1, 0})
				if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[1] != 1 {
					return
				}
				var host string
				switch buf[3] {
				case 1:
					if _, err := io.ReadFull(c, buf[:4]); err != nil {
						return
					}
					host = net.IP(buf[:4]).String()
				case 3:
					if _, err := io.ReadFull(c, buf[:1]); err != nil {
						return
					}
					k := int(buf[0])
					if _, err := io.ReadFull(c, buf[:k]); err != nil {
						return
					}
					host = string(buf[:k])
				default:
					return
				}
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(buf[:2])
				up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
				if err != nil {
					_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go func() { _, _ = io.Copy(up, c); up.Close() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return portOf(t, l.Addr())
}

func TestEngineSOCKSPath(t *testing.T) {
	_, tg := fake(t, trace)
	port := socksProxy(t, "owner-user", "socks-sentinel-secret")
	got, err := probeWith(context.Background(), Path{Source: SourceEngineSOCKS, Port: port, Username: "owner-user", Password: "socks-sentinel-secret", DigestKey: testKey}, tg)
	if err != nil || got.DigestHMAC != digest(sentinelIP) {
		t.Fatalf("socks path failed: %v", err)
	}
	_, err = probeWith(context.Background(), Path{Source: SourceEngineSOCKS, Port: port, Username: "owner-user", Password: "bad", DigestKey: testKey}, tg)
	if Code(err) != ReasonProxyDenied {
		t.Fatalf("wrong socks credentials classified %v", err)
	}
}
