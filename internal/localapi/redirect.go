package localapi

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"
)

const (
	sniffTimeout = 5 * time.Second
	maxSniffing  = 64
	// maxPlainRequest bounds what is read from a client that did not speak TLS.
	maxPlainRequest = 16 << 10
)

// TLSListener serves TLS with cfg on l. A client that sends plain HTTP to the same
// port is answered with a redirect to https://the-same-host:port, but only when its
// Host header is one of the panel's addresses (Hosts); any other plain request gets
// 400 and nothing else is served over plain HTTP. The first byte tells them apart:
// a TLS handshake starts with 0x16, an HTTP request with a method name.
func (s *Server) TLSListener(l net.Listener, cfg *tls.Config) net.Listener {
	t := &sniffListener{Listener: l, cfg: cfg, hosts: s.Hosts, conns: make(chan net.Conn), done: make(chan struct{}), pending: make(chan struct{}, maxSniffing)}
	go t.accept()
	return t
}

type sniffListener struct {
	net.Listener
	cfg     *tls.Config
	hosts   []string
	conns   chan net.Conn
	done    chan struct{}
	pending chan struct{} // bounds the connections still being sniffed
	err     error
	once    sync.Once
}

func (t *sniffListener) Accept() (net.Conn, error) {
	if c, ok := <-t.conns; ok {
		return c, nil
	}
	return nil, t.err
}

func (t *sniffListener) Close() error {
	t.once.Do(func() { close(t.done) })
	return t.Listener.Close()
}

func (t *sniffListener) accept() {
	defer close(t.conns)
	for {
		c, e := t.Listener.Accept()
		if e != nil {
			t.err = e
			return
		}
		select {
		case t.pending <- struct{}{}:
			go t.sniff(c)
		default:
			_ = c.Close() // too many connections still silent
		}
	}
}

// peeked replays the bytes already read while sniffing.
type peeked struct {
	net.Conn
	r io.Reader
}

func (p *peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

func (t *sniffListener) sniff(c net.Conn) {
	defer func() { <-t.pending }()
	_ = c.SetReadDeadline(time.Now().Add(sniffTimeout))
	br := bufio.NewReader(c)
	first, e := br.Peek(1)
	if e != nil {
		_ = c.Close()
		return
	}
	if first[0] == 0x16 {
		_ = c.SetReadDeadline(time.Time{})
		select {
		case t.conns <- tls.Server(&peeked{c, br}, t.cfg):
		case <-t.done:
			_ = c.Close()
		}
		return
	}
	t.redirect(c, bufio.NewReader(io.LimitReader(&peeked{c, br}, maxPlainRequest)))
}

// redirect answers one plain-HTTP request and closes the connection.
func (t *sniffListener) redirect(c net.Conn, r *bufio.Reader) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(sniffTimeout))
	h := http.Header{"Cache-Control": {"no-store"}}
	status := http.StatusBadRequest
	if req, e := http.ReadRequest(r); e == nil && req.Method != http.MethodConnect && slices.Contains(t.hosts, req.Host) {
		uri := req.URL.RequestURI()
		if uri == "" || uri[0] != '/' {
			uri = "/"
		}
		status = http.StatusTemporaryRedirect
		h.Set("Location", "https://"+req.Host+uri)
	}
	resp := &http.Response{StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Header: h, Close: true}
	_ = resp.Write(c)
}
