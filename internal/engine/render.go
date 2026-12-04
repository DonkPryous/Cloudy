package engine

import (
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/egress"
	"github.com/DonkPryous/Cloudy/internal/hostaddr"
)

// APIAddress is the engine management API on loopback. Route policy rejects it as a destination.
const APIAddress = "127.0.0.1:18890"

// EgressCheckOutbound carries only owner egress checks. It is deliberately absent
// from the statistics counter list, so a check never changes service counters.
const EgressCheckOutbound = "egress-check"

type Options struct {
	StateDir  string
	APISecret string
	// Addresses lists the phone's current addresses; nil reads them from the host (hostaddr.Addresses).
	Addresses func() ([]netip.Addr, error)
}

var forbidden = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3", "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8"}

// Tags of the transport inbounds. Every one of them ends in a reject rule: a
// transport can only reach the loopback listeners of the enabled services it offers.
const (
	privateTag    = "cf-private"
	publicTag     = "cf-public"
	relayTag      = "direct-relay"
	directTagBase = "direct-"
)

// serviceRoute sends a transport inbound's traffic for one destination (ip:port) to
// the carrier outbound, which dials the loopback listener. Destinations other
// than the loopback itself (a private virtual IP, a relay tunnel address) are
// rewritten to 127.0.0.1.
func serviceRoute(inbound string, ip string, port uint16, network string) map[string]any {
	rule := map[string]any{"inbound": []string{inbound}, "ip_cidr": []string{ip + "/32"}, "port": []uint16{port}, "network": []string{network}, "action": "route", "outbound": "carrier"}
	if ip != "127.0.0.1" {
		rule["override_address"] = "127.0.0.1"
	}
	return rule
}

// DirectLANAbsent reports an enabled lan direct transport whose Listen address is not
// one of the phone's current addresses (it left the home Wi-Fi, or DHCP changed it).
// sing-box fails the whole start when an inbound cannot bind (the listener's bind error
// is returned from Inbound.Start), so Render leaves such inbounds out and the other
// transports keep running; the host-address guard re-renders when the address returns.
func DirectLANAbsent(d config.Direct, addresses []netip.Addr) bool {
	if !d.Enabled || d.Variant != config.DirectLAN {
		return false
	}
	listen, e := netip.ParseAddr(d.Listen)
	return e != nil || !slices.Contains(addresses, listen.Unmap())
}

// Render produces private engine input. Never return these bytes from a public API.
func Render(c config.Config, secrets map[string]string, o Options) ([]byte, error) {
	if err := config.Validate(c); err != nil {
		return nil, config.Reject(err)
	}
	if !filepath.IsAbs(o.StateDir) || len(o.APISecret) < 32 {
		return nil, errors.New("private state path and independent API secret required")
	}
	get := func(ref string) (string, error) {
		v := secrets[ref]
		if v == "" {
			return "", config.ErrSecretUnavailable
		}
		return v, nil
	}
	endpoints := []any{}
	inbounds := []any{}
	outbounds := []any{map[string]any{"type": "direct", "tag": "carrier"}}
	rules := []any{}
	counterTags := []string{}
	checkInbounds := []string{}
	t := c.Transports
	transportIn := []string{} // every transport inbound, for the final reject
	for _, cf := range []struct {
		tag    string
		tunnel config.Tunnel
	}{{privateTag, t.Private.Tunnel}, {publicTag, t.PublicWSS.Tunnel}} {
		if !cf.tunnel.Enabled {
			continue
		}
		token, e := get(cf.tunnel.TokenRef)
		if e != nil {
			return nil, e
		}
		if e = validateTunnelTarget(token, cf.tunnel); e != nil {
			return nil, config.Reject(e)
		}
		inbounds = append(inbounds, map[string]any{"type": "cloudflared", "tag": cf.tag, "token": token, "protocol": "quic", "edge_ip_version": 4, "ha_connections": 2})
		transportIn = append(transportIn, cf.tag)
	}
	relayRoutes := false
	hostAddresses := o.Addresses
	if hostAddresses == nil {
		hostAddresses = hostaddr.Addresses
	}
	addresses, addressErr := hostAddresses()
	directAbsent := DirectLANAbsent(t.Direct, addresses)
	for _, s := range c.Services {
		if !s.Enabled {
			continue
		}
		network := config.Network(s.ID)
		if t.Private.Enabled {
			rules = append(rules, serviceRoute(privateTag, t.Private.VirtualIP, s.Port, network))
		}
		if d := t.Direct; d.Enabled && d.Offers(s.ID) {
			switch {
			case d.Variant == config.DirectVPSRelay:
				rules = append(rules, serviceRoute(relayTag, d.Relay.Prefix().Addr().String(), s.Port, network))
				relayRoutes = true
			case s.ID != "wireguard" && !directAbsent: // the WireGuard endpoint already binds every interface
				tag := directTagBase + s.ID
				inbounds = append(inbounds, map[string]any{"type": "direct", "tag": tag, "listen": netip.MustParseAddr(d.Listen).Unmap().String(), "listen_port": s.Port, "network": network, "override_address": "127.0.0.1", "override_port": s.Port})
				rules = append(rules, serviceRoute(tag, "127.0.0.1", s.Port, network))
				transportIn = append(transportIn, tag)
			}
		}
		tag := "svc-" + s.ID
		switch s.ID {
		case "http", "https", "socks":
			users := []any{}
			if len(s.Users) > 0 {
				for _, u := range s.Users {
					password, err := get(u.PasswordRef)
					if err != nil {
						return nil, err
					}
					users = append(users, map[string]string{"username": u.Username, "password": password})
				}
			} else {
				password, err := get(s.PasswordRef)
				if err != nil {
					return nil, err
				}
				users = append(users, map[string]string{"username": s.Username, "password": password})
			}
			for _, u := range users {
				if u.(map[string]string)["username"] == egress.CheckUser {
					return nil, config.Reject(errors.New("reserved username"))
				}
			}
			typ := "http"
			if s.ID == "socks" {
				typ = "socks"
			}
			if s.ID != "https" {
				// Controller-only credential for owner egress checks, derived from the API
				// secret. Not offered on the TLS/public listener.
				users = append(users, map[string]string{"username": egress.CheckUser, "password": egress.CheckPassword(o.APISecret)})
				checkInbounds = append(checkInbounds, tag)
			}
			in := map[string]any{"type": typ, "tag": tag, "listen": "127.0.0.1", "listen_port": s.Port, "users": users}
			if s.ID == "https" {
				cert, e := get(s.CertificateRef)
				if e != nil {
					return nil, e
				}
				key, e := get(s.PrivateKeyRef)
				if e != nil {
					return nil, e
				}
				in["tls"] = map[string]any{"enabled": true, "certificate": []string{cert}, "key": []string{key}, "min_version": "1.2"}
			}
			inbounds = append(inbounds, in)
		case "wireguard":
			key, e := get(s.PrivateKeyRef)
			if e != nil {
				return nil, e
			}
			peers := []any{}
			for _, p := range s.Peers {
				peers = append(peers, map[string]any{"public_key": p.PublicKey, "allowed_ips": p.AllowedIPs})
			}
			endpoints = append(endpoints, map[string]any{"type": "wireguard", "tag": tag, "system": false, "mtu": 1200, "address": []string{"10.73.0.1/24"}, "private_key": key, "listen_port": s.Port, "peers": peers})
		case "openvpn-udp", "openvpn-tcp":
			cert, e := get(s.CertificateRef)
			if e != nil {
				return nil, e
			}
			key, e := get(s.PrivateKeyRef)
			if e != nil {
				return nil, e
			}
			ca, e := get(s.ClientCARef)
			if e != nil {
				return nil, e
			}
			users := []any{}
			for _, u := range s.Users {
				password, e := get(u.PasswordRef)
				if e != nil {
					return nil, e
				}
				users = append(users, map[string]string{"username": u.Username, "password": password})
			}
			if len(users) == 0 {
				password, e := get(s.PasswordRef)
				if e != nil {
					return nil, e
				}
				users = append(users, map[string]string{"username": s.Username, "password": password})
			}
			subnet := "10.74.0.1/24"
			if network == "tcp" {
				subnet = "10.75.0.1/24"
			}
			endpoints = append(endpoints, map[string]any{"type": "openvpn-server", "tag": tag, "listen": "127.0.0.1", "listen_port": s.Port, "network": network, "system": false, "mtu": 1200, "mode": "tls", "users": users, "address": []string{subnet}, "max_clients": 16, "duplicate_cn": false, "tls": map[string]any{"certificate": []string{cert}, "key": []string{key}, "client_certificate": []string{ca}, "verify_client_certificate": "require", "certificate_profile": "preferred", "version_min": "1.2"}, "data_ciphers": []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}, "push": map[string]any{"redirect_gateway": true, "dns": []string{"1.1.1.1"}}})
		}
	}
	if t.PublicWSS.Enabled {
		for _, svc := range c.Services {
			if svc.ID == t.PublicWSS.Service() && svc.Enabled {
				rules = append(rules, serviceRoute(publicTag, "127.0.0.1", config.EffectiveCarrierPort(t.PublicWSS), "tcp"))
			}
		}
	}
	if relayRoutes {
		d := t.Direct
		key, e := get(d.Relay.PrivateKeyRef)
		if e != nil {
			return nil, e
		}
		host, port := d.Relay.HostPort()
		endpoints = append(endpoints, map[string]any{"type": "wireguard", "tag": relayTag, "system": false, "mtu": d.Relay.TunnelMTU(), "address": []string{d.Relay.Address}, "private_key": key, "peers": []any{map[string]any{"address": host, "port": port, "public_key": d.Relay.ServerPublicKey, "allowed_ips": []string{d.Relay.PeerNetwork().String()}, "persistent_keepalive_interval": d.Relay.Keepalive()}}})
		transportIn = append(transportIn, relayTag)
	}
	if len(transportIn) > 0 {
		rules = append(rules, map[string]any{"inbound": transportIn, "action": "reject"})
	}
	// Resolve before filtering; sing-box preserves DestinationAddresses for the final dial.
	// IPv4 payload only until per-runtime IPv6 qualification.
	inner := []string{}
	for _, s := range c.Services {
		if s.Enabled {
			inner = append(inner, "svc-"+s.ID)
		}
	}
	// VPN clients use the in-tunnel server address (WireGuard 10.73.0.1) or the
	// pushed 1.1.1.1 as resolver. Every port-53 query from a VPN inbound is answered
	// by phone-dns (DoH), so plaintext DNS never leaves the phone and never reaches a
	// private resolver. An ip_cidr-restricted variant did not match the userspace
	// endpoint's own address in the vpnlab self-test, so the match is port-only.
	vpnIn := []string{}
	for _, s := range c.Services {
		if s.Enabled && (s.ID == "wireguard" || s.ID == "openvpn-udp" || s.ID == "openvpn-tcp") {
			vpnIn = append(vpnIn, "svc-"+s.ID)
		}
	}
	if len(vpnIn) > 0 {
		rules = append(rules, map[string]any{"inbound": vpnIn, "port": []uint16{53}, "action": "hijack-dns"})
	}
	rules = append(rules, map[string]any{"inbound": inner, "action": "resolve", "server": "phone-dns", "strategy": "ipv4_only", "disable_cache": true, "disable_optimistic_cache": true})
	blocked := append([]string{}, forbidden...)
	blocked = append(blocked, c.BlockedCIDRs...)
	if addressErr == nil {
		for _, ip := range addresses {
			suffix := "/128"
			if ip.Is4() {
				suffix = "/32"
			}
			blocked = append(blocked, ip.String()+suffix)
		}
	} else if len(inner) > 0 {
		return nil, errors.New("host addresses unavailable")
	}
	rules = append(rules, map[string]any{"ip_cidr": blocked, "action": "reject"}, map[string]any{"ip_is_private": true, "action": "reject"}, map[string]any{"ip_version": 6, "action": "reject"}, map[string]any{"port": []uint16{18888, 18889, 18890, 18893}, "action": "reject"})
	if len(checkInbounds) > 0 {
		// After every destination policy rule, before service routing: the controller's own
		// check credential takes the same direct dial through an uncounted outbound.
		outbounds = append(outbounds, map[string]any{"type": "direct", "tag": EgressCheckOutbound})
		rules = append(rules, map[string]any{"inbound": checkInbounds, "auth_user": []string{egress.CheckUser}, "action": "route", "outbound": EgressCheckOutbound})
	}
	for _, s := range c.Services {
		if !s.Enabled {
			continue
		}
		id := s.ID
		in := "svc-" + id
		out := "egress-" + id
		outbounds = append(outbounds, map[string]any{"type": "direct", "tag": out})
		counterTags = append(counterTags, out)
		rules = append(rules, map[string]any{"inbound": []string{in}, "action": "route", "outbound": out})
	}
	rules = append(rules, map[string]any{"action": "reject"})
	document := map[string]any{
		"log": map[string]any{"disabled": true}, "endpoints": endpoints, "inbounds": inbounds, "outbounds": outbounds,
		"dns":          map[string]any{"servers": []any{map[string]any{"type": "https", "tag": "phone-dns", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query", "tls": map[string]any{"enabled": true, "server_name": "cloudflare-dns.com", "insecure": false}}}, "final": "phone-dns", "strategy": "ipv4_only", "disable_cache": true},
		"route":        map[string]any{"rules": rules, "default_domain_resolver": "phone-dns"},
		"services":     []any{map[string]any{"type": "api", "listen": "127.0.0.1", "listen_port": 18890, "secret": o.APISecret, "dashboard": false, "access_control_allow_origin": []string{"http://127.0.0.1:18888"}, "access_control_allow_private_network": false}},
		"experimental": map[string]any{"v2ray_api": map[string]any{"listen": "unix://" + filepath.Join(o.StateDir, "stats.sock"), "stats": map[string]any{"enabled": true, "outbounds": counterTags}}},
	}
	raw, e := json.MarshalIndent(document, "", "  ")
	if e != nil {
		return nil, errors.New("cannot encode engine configuration")
	}
	return raw, nil
}

// SecretReferences lists only references, never secret material.
func SecretReferences(c config.Config) []string {
	seen := map[string]bool{}
	t := c.Transports
	if t.Private.Enabled {
		seen[t.Private.TokenRef] = true
	}
	if t.PublicWSS.Enabled {
		seen[t.PublicWSS.TokenRef] = true
	}
	if t.Direct.Enabled && t.Direct.Variant == config.DirectVPSRelay {
		seen[t.Direct.Relay.PrivateKeyRef] = true
	}
	for _, s := range c.Services {
		if s.Enabled {
			for _, u := range s.Users {
				seen[u.PasswordRef] = true
			}
			for _, r := range []string{s.PasswordRef, s.CertificateRef, s.PrivateKeyRef, s.ClientCARef} {
				if strings.TrimSpace(r) != "" {
					seen[r] = true
				}
			}
		}
	}
	out := []string{}
	for r := range seen {
		out = append(out, r)
	}
	return out
}
