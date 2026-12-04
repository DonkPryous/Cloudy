// httpsproxyprobe performs one request through an HTTPS (TLS) proxy whose
// certificate is issued by a private CA. Windows curl (Schannel) cannot skip the
// revocation check for a proxy certificate, and a private CA publishes no CRL,
// so the qualification uses this probe for the https service.
//
// The proxy URL, username, password and CA path come from a JSON file (never
// argv or environment). Output is one line: "http_code down up seconds exit".
//
// Every request, including one for an http:// URL, goes through a CONNECT tunnel
// (like curl --proxytunnel), so a refused destination shows as a failed CONNECT
// (code 0, exit 1) rather than as a forward-proxy error page.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

type conf struct {
	Proxy    string `json:"proxy"`
	Username string `json:"username"`
	Password string `json:"password"`
	CAFile   string `json:"ca_file"`
}

func main() {
	cfgPath := flag.String("config", "", "private JSON config file")
	target := flag.String("url", "", "request URL")
	method := flag.String("method", "GET", "GET or POST")
	upload := flag.String("upload", "", "file to POST")
	timeout := flag.Duration("timeout", 60*time.Second, "overall timeout")
	flag.Parse()
	start := time.Now()
	code, down, up, err := run(*cfgPath, *target, *method, *upload, *timeout)
	exit := 0
	if err != nil {
		exit = 1
	}
	fmt.Printf("%d %d %d %.6f %d\n", code, down, up, time.Since(start).Seconds(), exit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "httpsproxyprobe:", err)
	}
}

func run(cfgPath, target, method, upload string, timeout time.Duration) (int, int64, int64, error) {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return 0, 0, 0, err
	}
	var c conf
	if err = json.Unmarshal(raw, &c); err != nil {
		return 0, 0, 0, fmt.Errorf("config: %w", err)
	}
	pu, err := url.Parse(c.Proxy)
	if err != nil || pu.Scheme != "https" {
		return 0, 0, 0, fmt.Errorf("proxy must be an https URL")
	}
	pu.User = url.UserPassword(c.Username, c.Password)
	caPEM, err := os.ReadFile(c.CAFile)
	if err != nil {
		return 0, 0, 0, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(caPEM) {
		return 0, 0, 0, fmt.Errorf("no CA certificate in the CA file")
	}
	proxyTLS := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: pu.Hostname()}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Username+":"+c.Password))
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return tunnel(ctx, pu.Host, proxyTLS, auth, addr)
		},
		TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   false,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 20 * time.Second,
	}
	client := &http.Client{Transport: tr, Timeout: timeout}
	var body io.Reader
	var up int64
	if method == "POST" && upload != "" {
		f, err := os.Open(upload)
		if err != nil {
			return 0, 0, 0, err
		}
		defer f.Close()
		st, _ := f.Stat()
		up = st.Size()
		body = f
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		return 0, 0, 0, err
	}
	if body != nil {
		req.ContentLength = up
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, 0, err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if method != "POST" {
		up = 0
	}
	return resp.StatusCode, n, up, err
}

// tunnel opens a TLS connection to the proxy and a CONNECT tunnel to addr.
func tunnel(ctx context.Context, proxy string, cfg *tls.Config, auth, addr string) (net.Conn, error) {
	d := tls.Dialer{Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", addr, addr, auth)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("proxy CONNECT refused: %s", resp.Status)
	}
	if err == nil && br.Buffered() > 0 {
		err = fmt.Errorf("proxy sent data before the tunnel opened")
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
