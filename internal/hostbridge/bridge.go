// Package hostbridge carries only the fixed owner HTTP interface over mutually authenticated reverse streams.
package hostbridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/hashicorp/yamux"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

func config() *yamux.Config {
	c := yamux.DefaultConfig()
	c.AcceptBacklog = 16
	// yamux rejects any window below its 256 KiB initial stream window
	// (VerifyConfig), which made every bridge session fail right after TLS.
	c.MaxStreamWindowSize = 256 * 1024
	c.ConnectionWriteTimeout = 10 * time.Second
	c.LogOutput = io.Discard
	return c
}
func loadTLS(dir, role string) (*tls.Config, error) {
	ca, e := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid bridge CA")
	}
	cert, e := tls.LoadX509KeyPair(filepath.Join(dir, role+".pem"), filepath.Join(dir, role+"-key.pem"))
	if e != nil {
		return nil, e
	}
	c := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	if role == "server" {
		c.ClientCAs = pool
		c.ClientAuth = tls.RequireAndVerifyClientCert
	} else {
		c.RootCAs = pool
		c.ServerName = "cloudy-bridge"
	}
	return c, nil
}

type Host struct {
	mu      sync.Mutex
	session *yamux.Session
}

func (h *Host) Serve(ctx context.Context, dir string) error {
	cfg, e := loadTLS(dir, "server")
	if e != nil {
		return e
	}
	listener, e := tls.Listen("tcp4", "127.0.0.1:18889", cfg)
	if e != nil {
		return e
	}
	defer listener.Close()
	go func() {
		<-ctx.Done()
		_ = listener.Close()
		h.mu.Lock()
		if h.session != nil {
			_ = h.session.Close()
		}
		h.mu.Unlock()
	}()
	for {
		conn, e := listener.Accept()
		if e != nil {
			return e
		}
		go func() {
			tc := conn.(*tls.Conn)
			_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
			if e := tc.HandshakeContext(ctx); e != nil {
				_ = tc.Close()
				return
			}
			_ = tc.SetDeadline(time.Time{})
			session, e := yamux.Client(tc, config())
			if e != nil {
				_ = tc.Close()
				return
			}
			h.mu.Lock()
			if h.session != nil && !h.session.IsClosed() {
				h.mu.Unlock()
				_ = session.Close()
				return
			}
			h.session = session
			h.mu.Unlock()
		}()
	}
}
func (h *Host) Handler() http.Handler {
	target, _ := url.Parse("http://127.0.0.1:18888")
	p := httputil.NewSingleHostReverseProxy(target)
	p.Transport = &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		h.mu.Lock()
		session := h.session
		h.mu.Unlock()
		if session == nil || session.IsClosed() {
			return nil, errors.New("backend unavailable")
		}
		return session.Open()
	}, ResponseHeaderTimeout: 330 * time.Second, MaxConnsPerHost: 16} // guest engine start may take minutes under Podroid UML
	p.ErrorHandler = func(w http.ResponseWriter, r *http.Request, e error) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(503)
		_, _ = io.WriteString(w, `{"code":"controller-unavailable"}`)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil || !net.ParseIP(host).IsLoopback() || r.Host != "127.0.0.1:18888" {
			http.Error(w, "local origin required", 403)
			return
		}
		p.ServeHTTP(w, r)
	})
}

type localConn struct{ net.Conn }

func (c localConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18889}
}

type sessionListener struct{ session *yamux.Session }

func (l sessionListener) Accept() (net.Conn, error) {
	c, e := l.session.Accept()
	if e != nil {
		return nil, e
	}
	return localConn{c}, nil
}
func (l sessionListener) Close() error { return l.session.Close() }
func (l sessionListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18888}
}
func Connect(ctx context.Context, dir, address string, handler http.Handler) error {
	host, port, e := net.SplitHostPort(address)
	if e != nil || host != "10.0.2.2" || port != "18889" {
		return errors.New("reverse endpoint must be QEMU host alias 10.0.2.2:18889")
	}
	cfg, e := loadTLS(dir, "client")
	if e != nil {
		return e
	}
	for {
		dialer := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: 10 * time.Second}}
		raw, e := dialer.DialContext(ctx, "tcp4", address)
		if e == nil {
			session, e := yamux.Server(raw, config())
			if e == nil {
				server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
				go func() {
					select {
					case <-ctx.Done():
						_ = session.Close()
					case <-session.CloseChan():
					}
				}()
				_ = server.Serve(sessionListener{session})
				_ = session.Close()
			} else {
				_ = raw.Close()
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}
