package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func dnsName(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// writeGOST carries mandatory inner HTTP-proxy TLS as opaque TCP through WSS.
// The outer TLS connection and inner TLS connection verify independently.
func writeGOST(out, hostname, serverName, caFile, credentialFile string) error {
	if out == "" || !dnsName(hostname) || !dnsName(serverName) {
		return errors.New("output and explicit public/inner DNS names required")
	}
	ca, e := filepath.Abs(caFile)
	if e != nil || caFile == "" {
		return errors.New("trusted CA file required")
	}
	st, e := os.Lstat(ca)
	if e != nil || !st.Mode().IsRegular() {
		return errors.New("trusted CA must be a regular file")
	}
	st, e = os.Lstat(credentialFile)
	if e != nil || !st.Mode().IsRegular() {
		return errors.New("protected credential file required")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return errors.New("credential file must have mode0600")
	}
	b, e := os.ReadFile(credentialFile)
	if e != nil {
		return errors.New("cannot read credential file")
	}
	var c credential
	if e = json.Unmarshal(b, &c); e != nil || c.Username == "" || c.Password == "" {
		return errors.New("invalid credential file")
	}
	null := "/dev/null"
	if runtime.GOOS == "windows" {
		null = "NUL"
	}
	chain := func(name string, node any) map[string]any {
		return map[string]any{"name": name, "hops": []any{map[string]any{"name": name + "-hop", "nodes": []any{node}}}}
	}
	services := []any{
		map[string]any{"name": "opaque-wss-carrier", "addr": "127.0.0.1:19001", "handler": map[string]any{"type": "tcp", "chain": "wss-carrier"}, "listener": map[string]any{"type": "tcp"}, "forwarder": map[string]any{"nodes": []any{map[string]any{"name": "fixed-inner", "addr": "127.0.0.1:18443"}}}},
	}
	for _, s := range []struct{ Name, Addr, Protocol string }{{"local-http", "127.0.0.1:28080", "http"}, {"local-socks", "127.0.0.1:21080", "socks5"}} {
		services = append(services, map[string]any{"name": s.Name, "addr": s.Addr, "handler": map[string]any{"type": s.Protocol, "chain": "inner-https"}, "listener": map[string]any{"type": "tcp"}})
	}
	outer := map[string]any{"name": "public-wss", "addr": net.JoinHostPort(hostname, "443"), "connector": map[string]any{"type": "forward"}, "dialer": map[string]any{"type": "wss", "tls": map[string]any{"secure": true, "serverName": hostname}, "metadata": map[string]any{"path": "/ws"}}}
	inner := map[string]any{"name": "verified-inner-https", "addr": "127.0.0.1:19001", "connector": map[string]any{"type": "http", "auth": c}, "dialer": map[string]any{"type": "tls", "tls": map[string]any{"secure": true, "serverName": serverName, "caFile": ca, "options": map[string]any{"minVersion": "VersionTLS12"}}}}
	return writeConfig(out, map[string]any{"log": map[string]any{"output": null, "level": "fatal"}, "services": services, "chains": []any{chain("wss-carrier", outer), chain("inner-https", inner)}})
}
