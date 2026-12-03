package main

// The direct transport: what the owner must set up outside the phone. The guide
// is printed after `cloudy configure` and again by `cloudy direct snippet`.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// directSnippet is `cloudy direct snippet`. It reads only; the phone's relay
// private key is used to derive the public key and is never printed.
func (c *cli) directSnippet(dir string) error {
	store, e := secrets.Load(dir)
	if e != nil {
		return errors.New("private setup required: run cloudy setup first")
	}
	cfg, _, e := readStored(dir)
	if e != nil {
		return e
	}
	if e = config.Validate(cfg); e != nil {
		return errors.New("the stored configuration is invalid: " + describeValidation(e))
	}
	if !cfg.Transports.Direct.Enabled {
		return errors.New("the direct transport is not enabled; run cloudy configure and select it")
	}
	guide, e := directGuide(cfg, store)
	if e != nil {
		return e
	}
	c.say("%s", guide)
	return nil
}

// directGuide lists, for every enabled service the direct transport offers, what
// to forward: the router port-forward list (lan) or the VPS peer and nftables
// rules (vps-relay).
func directGuide(cfg config.Config, store secrets.Store) (string, error) {
	d := cfg.Transports.Direct
	var services []config.Service
	for _, s := range cfg.Services {
		if s.Enabled && d.Offers(s.ID) {
			services = append(services, s)
		}
	}
	if len(services) == 0 {
		return "No service is enabled on the direct transport yet; enable one (cloudy service enable ID), then run cloudy direct snippet again.", nil
	}
	var b strings.Builder
	if d.Variant == config.DirectLAN {
		fmt.Fprintf(&b, "Router port forwards (forward each public port to the phone; give the phone a fixed LAN address, for example a DHCP reservation for %s):\n", d.Listen)
		for _, s := range services {
			fmt.Fprintf(&b, "  %s  %d -> %s:%d   %s\n", strings.ToUpper(config.Network(s.ID)), d.PublicPort(s.ID, s.Port), d.Listen, s.Port, config.ServiceLabels[s.ID])
		}
		fmt.Fprintf(&b, "Clients connect to %s on the public ports.", d.Advertise)
		return b.String(), nil
	}
	r := d.Relay
	private := store.Values[r.PrivateKeyRef]
	if private == "" {
		return "", errors.New("the relay key " + r.PrivateKeyRef + " is not stored; run cloudy configure again")
	}
	public, e := clients.WireGuardPublicKey(private)
	if e != nil {
		return "", e
	}
	_, endpointPort := r.HostPort()
	phone, server := r.Prefix().Addr(), r.ServerAddress()
	fmt.Fprintf(&b, "VPS relay setup (Linux VPS with WireGuard and nftables; wg0 is the WireGuard interface name):\n\n")
	fmt.Fprintf(&b, "1. /etc/wireguard/wg0.conf on the VPS (add the [Peer] block if wg0 already exists):\n")
	fmt.Fprintf(&b, "   [Interface]\n   Address = %s/%d\n   ListenPort = %d\n   PrivateKey = <the VPS's own private key>\n\n", server, r.Prefix().Bits(), endpointPort)
	fmt.Fprintf(&b, "   [Peer]\n   # cloudy phone\n   PublicKey = %s\n   AllowedIPs = %s/32\n\n", public, phone)
	fmt.Fprintf(&b, "2. Forward the public ports into the tunnel (nft -f), and masquerade so the phone only sees tunnel addresses:\n")
	fmt.Fprintf(&b, "   table ip cloudy_relay {\n     chain prerouting {\n       type nat hook prerouting priority dstnat; policy accept;\n")
	for _, s := range services {
		fmt.Fprintf(&b, "       %s dport %d dnat to %s:%d   # %s\n", config.Network(s.ID), d.PublicPort(s.ID, s.Port), phone, s.Port, config.ServiceLabels[s.ID])
	}
	fmt.Fprintf(&b, "     }\n     chain postrouting {\n       type nat hook postrouting priority srcnat; policy accept;\n       oifname \"wg0\" masquerade\n     }\n   }\n\n")
	fmt.Fprintf(&b, "3. Enable forwarding (sysctl net.ipv4.ip_forward=1) and allow UDP %d and the public ports in the VPS firewall.\n", endpointPort)
	fmt.Fprintf(&b, "Clients connect to %s on the public ports.", d.Advertise)
	return b.String(), nil
}
