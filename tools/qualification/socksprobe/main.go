// socksprobe exercises a Cloudy SOCKS inbound from inside the same network
// namespace (for example a helper container started with
// --network container:cloudy-app). It reads "username\npassword\n" from a
// private file, never prints them, and reports only booleans and counts.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

func main() {
	addr := flag.String("socks", "127.0.0.1:11080", "SOCKS5 inbound")
	creds := flag.String("creds", "", "private file: username line, password line")
	flag.Parse()
	user, pass, e := readCreds(*creds)
	if e != nil {
		fmt.Fprintln(os.Stderr, "socksprobe:", e)
		os.Exit(1)
	}
	out := map[string]any{"observed_at": time.Now().UTC().Format(time.RFC3339)}
	get := func(u, p, target string, limit int64) (int, int64, bool, error) {
		d, e := proxy.SOCKS5("tcp", *addr, &proxy.Auth{User: u, Password: p}, &net.Dialer{Timeout: 10 * time.Second})
		if e != nil {
			return 0, 0, false, e
		}
		cd := d.(proxy.ContextDialer)
		tr := &http.Transport{DialContext: cd.DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: false}
		c := &http.Client{Transport: tr, Timeout: 60 * time.Second}
		defer tr.CloseIdleConnections()
		r, e := c.Get(target)
		if e != nil {
			return 0, 0, false, e
		}
		defer r.Body.Close()
		var sb strings.Builder
		n, e := io.Copy(io.MultiWriter(io.Discard, &limited{&sb, 4096}), io.LimitReader(r.Body, limit))
		return r.StatusCode, n, strings.Contains(sb.String(), "\nip="), e
	}
	code, _, trace, e := get(user, pass, "https://1.1.1.1/cdn-cgi/trace", 1<<16)
	out["internet_trace"] = e == nil && code == 200 && trace
	code, n, _, e := get(user, pass, "https://speed.cloudflare.com/__down?bytes=5000000", 6<<20)
	out["download_bytes"] = n
	out["download_ok"] = e == nil && code == 200 && n == 5000000
	neg := func(name, u, p, target string) {
		code, _, _, e := get(u, p, target, 1<<12)
		out["negative_"+name+"_rejected"] = e != nil || code == 0
	}
	neg("wrong_password", user, pass+"x", "https://1.1.1.1/cdn-cgi/trace")
	neg("android_panel_via_slirp", user, pass, "http://10.0.2.2:18888/")
	neg("android_bridge_via_slirp", user, pass, "https://10.0.2.2:18889/")
	neg("guest_gateway", user, pass, "http://10.88.0.1:22/")
	neg("rfc1918_lan", user, pass, "http://192.168.0.1/")
	neg("loopback_engine_api", user, pass, "http://127.0.0.1:18890/")
	neg("mapped_ipv6_loopback", user, pass, "http://[::ffff:127.0.0.1]:18890/")
	// UDP is not offered over plain SOCKS here; record TCP-only scope.
	out["scope"] = "tcp via SOCKS5 inside the container network namespace"
	raw, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(raw))
}

type limited struct {
	w *strings.Builder
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.w.Len() < l.n {
		rest := l.n - l.w.Len()
		if rest > len(p) {
			rest = len(p)
		}
		l.w.Write(p[:rest])
	}
	return len(p), nil
}

func readCreds(path string) (string, string, error) {
	if path == "" {
		return "", "", errors.New("--creds required")
	}
	f, e := os.Open(path)
	if e != nil {
		return "", "", errors.New("credentials unavailable")
	}
	defer f.Close()
	s := bufio.NewScanner(io.LimitReader(f, 4096))
	var lines []string
	for s.Scan() {
		lines = append(lines, strings.TrimRight(s.Text(), "\r"))
	}
	if len(lines) < 2 || lines[0] == "" || lines[1] == "" {
		return "", "", errors.New("credentials malformed")
	}
	return lines[0], lines[1], nil
}
