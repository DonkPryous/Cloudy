// cloudy-client writes private configurations for the existing networking engine.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"runtime"
)

type credential struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func writeConfig(path string, config any) error {
	b, e := json.MarshalIndent(config, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		f.Close()
		os.Remove(path)
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	return f.Close()
}
func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "cloudy-client:", e)
		os.Exit(1)
	}
}
func run(args []string) error {
	f := flag.NewFlagSet("cloudy-client", flag.ContinueOnError)
	mode := f.String("mode", "socks-uot", "socks-uot, fixed-forward or gost-wss")
	phone := f.String("phone", "", "phone private endpoint IP (not a credential)")
	transport := f.String("transport", "", "cloudflare-private; private routing must be selected explicitly")
	out := f.String("output", "", "new private configuration file")
	credentials := f.String("credential-file", "", "protected username/password JSON file")
	listen := f.String("listen", "127.0.0.1", "local bind address; fixed-forward requires exact veth IPv4")
	port := f.Int("port", 21080, "local port")
	remotePort := f.Int("remote-port", 11080, "fixed remote data port")
	network := f.String("network", "tcp", "fixed-forward network: tcp or udp")
	hostname := f.String("hostname", "", "Cloudflare public hostname for gost-wss")
	serverName := f.String("server-name", "", "mandatory inner TLS certificate name")
	caFile := f.String("ca-file", "", "trusted inner CA file")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if *mode == "gost-wss" {
		return writeGOST(*out, *hostname, *serverName, *caFile, *credentials)
	}
	ip, e := netip.ParseAddr(*phone)
	if e != nil {
		return errors.New("phone must be an exact private transport address")
	}
	switch *transport {
	case "cloudflare-private":
		if !ip.Is4() || !ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			return errors.New("Cloudflare private endpoint must be an exact RFC1918 IPv4 address")
		}
	default:
		return errors.New("unsupported private transport")
	}
	bind, e := netip.ParseAddr(*listen)
	if e != nil || bind.IsUnspecified() || bind.IsMulticast() {
		return errors.New("exact local bind required")
	}
	if *out == "" || *port < 1024 || *port > 65535 || *remotePort < 1024 || *remotePort > 65535 {
		return errors.New("output and unprivileged ports required")
	}
	in := map[string]any{"tag": "local-client", "listen": bind.String(), "listen_port": *port}
	var outbound map[string]any
	switch *mode {
	case "socks-uot":
		if !bind.IsLoopback() {
			return errors.New("SOCKS client listener must bind loopback")
		}
		st, e := os.Lstat(*credentials)
		if e != nil || !st.Mode().IsRegular() {
			return errors.New("protected credential file required")
		}
		if runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
			return errors.New("credential file must have mode 0600")
		}
		b, e := os.ReadFile(*credentials)
		if e != nil {
			return errors.New("cannot read credentials")
		}
		var c credential
		if e = json.Unmarshal(b, &c); e != nil || c.Username == "" || c.Password == "" {
			return errors.New("invalid credential file")
		}
		in["type"] = "socks"
		outbound = map[string]any{"type": "socks", "tag": "phone", "server": ip.String(), "server_port": *remotePort, "version": "5", "username": c.Username, "password": c.Password, "udp_over_tcp": map[string]any{"enabled": true, "version": 2}}
	case "fixed-forward":
		if !bind.Is4() || bind.IsLoopback() {
			return errors.New("fixed forwarding must bind the isolated host veth IPv4")
		}
		if *network != "tcp" && *network != "udp" {
			return errors.New("network must be tcp or udp")
		}
		// Exactly one fixed service target; this is not a general proxy.
		in["type"] = "direct"
		in["network"] = *network
		in["override_address"] = ip.String()
		in["override_port"] = *remotePort
		outbound = map[string]any{"type": "direct", "tag": "phone"}
	default:
		return errors.New("unsupported client mode")
	}
	return writeConfig(*out, map[string]any{"log": map[string]any{"disabled": true}, "inbounds": []any{in}, "outbounds": []any{outbound}, "route": map[string]any{"final": "phone"}})
}
