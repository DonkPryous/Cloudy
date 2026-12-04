// Package admin holds the owner's configuration changes: transports, services and
// their material. The command line (cloudy configure) and the owner panel API both
// call it, so a rule exists once. Every function changes only the cfg and store it
// is given, in memory; the caller validates (config.Validate) and saves, secrets
// first. Refusals are config.InputError values carrying a stable machine code.
package admin

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strings"

	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// The secret names of the transports' connector tokens and the relay key. Fixed,
// so a second run reuses them and a request cannot point a transport at another secret.
const (
	PrivateTokenRef  = "cf-private-token"
	PublicTokenRef   = "cf-public-token"
	RelayKeyRef      = "direct-relay-key"
	DefaultVirtualIP = "172.30.255.254"
)

// PrivateInput is the private transport (Cloudflare One/WARP). An empty Token keeps
// the stored connector token; the token is a secret and never read back.
type PrivateInput struct {
	Token          string `json:"token"`
	VirtualIP      string `json:"virtual_ip"`
	PolicyVerified bool   `json:"policy_verified"`
}

// PublicWSSInput is the public-wss transport. CarrierPort 0 keeps the current
// (or default) local origin port. Inner "" or "tls" keeps the TLS proxy with the
// private CA; "http" selects the plain HTTP proxy, which needs InsecureAccepted
// (the owner's typed yes), or validation fails with public-wss-insecure-unacknowledged.
type PublicWSSInput struct {
	Token            string `json:"token"`
	Hostname         string `json:"hostname"`
	CarrierPort      int    `json:"carrier_port"`
	PolicyVerified   bool   `json:"policy_verified"`
	Inner            string `json:"inner"`
	InsecureAccepted bool   `json:"insecure_accepted"`
}

// ParseConnectorToken extracts the account and tunnel pins from a Cloudflare
// connector token. It checks the same structure as the engine's target check
// (base64 JSON {a, t, s}); failures never include the token.
func ParseConnectorToken(token string) (account, tunnel string, err error) {
	bad := config.Input("connector-token-invalid", "connector token not recognised (paste the token shown for the tunnel in the Cloudflare dashboard)")
	token = strings.TrimSpace(token)
	if len(token) == 0 || len(token) > 8192 {
		return "", "", bad
	}
	decoded, e := base64.StdEncoding.DecodeString(token)
	if e != nil {
		return "", "", bad
	}
	var id struct {
		Account string `json:"a"`
		Tunnel  string `json:"t"`
		Secret  []byte `json:"s"`
	}
	if json.Unmarshal(decoded, &id) != nil || len(id.Secret) < 32 || len(id.Secret) > 4096 {
		return "", "", bad
	}
	account, tunnel = id.Account, strings.ToLower(id.Tunnel)
	if !config.ValidTunnelPins(account, tunnel) {
		return "", "", bad
	}
	return account, tunnel, nil
}

// tunnel checks a connector token (the stored one when token is empty) and returns the
// enabled tunnel it pins together with the token to store under ref.
func tunnel(store *secrets.Store, ref, token string, policyVerified bool) (config.Tunnel, string, error) {
	if token = strings.TrimSpace(token); token == "" {
		if token = store.Values[ref]; token == "" {
			return config.Tunnel{}, "", config.Input("connector-token-required", "a connector token is required")
		}
	}
	account, tunnelID, e := ParseConnectorToken(token)
	if e != nil {
		return config.Tunnel{}, "", e
	}
	return config.Tunnel{Enabled: true, TokenRef: ref, AccountID: account, TunnelID: tunnelID, PolicyVerified: policyVerified}, token, nil
}

// SetPrivate enables the private transport. PolicyVerified is the owner's typed
// confirmation; without it validation fails with cloudflare-policy-unverified.
func SetPrivate(cfg *config.Config, store *secrets.Store, in PrivateInput) error {
	t, token, e := tunnel(store, PrivateTokenRef, in.Token, in.PolicyVerified)
	if e != nil {
		return e
	}
	vip := in.VirtualIP
	if vip == "" {
		if vip = cfg.Transports.Private.VirtualIP; vip == "" {
			vip = DefaultVirtualIP
		}
	}
	ip, pe := netip.ParseAddr(vip)
	if pe != nil || !ip.Is4() || !ip.IsPrivate() {
		return config.Input("virtual-ip-invalid", "the virtual IP must be a private IPv4 address such as "+DefaultVirtualIP)
	}
	store.Values[PrivateTokenRef] = token
	cfg.Transports.Private = config.Private{Tunnel: t, VirtualIP: ip.String()}
	return nil
}

// SetPublicWSS enables the public-wss transport.
func SetPublicWSS(cfg *config.Config, store *secrets.Store, in PublicWSSInput) error {
	t, token, e := tunnel(store, PublicTokenRef, in.Token, in.PolicyVerified)
	if e != nil {
		return e
	}
	host := strings.ToLower(in.Hostname)
	if !config.ValidPublicHost(host) {
		return config.Input("public-hostname-invalid", "hostname must be a DNS name such as cloudy.example.com")
	}
	port := in.CarrierPort
	if port == 0 {
		port = int(config.EffectiveCarrierPort(cfg.Transports.PublicWSS))
	}
	if port < 1024 || port > 65535 {
		return config.Input("carrier-port-invalid", "the origin port must be a number between 1024 and 65535, the port in http://127.0.0.1:PORT of the tunnel's public hostname")
	}
	w := config.PublicWSS{Tunnel: t, Hostname: host, CarrierPort: uint16(port)}
	switch in.Inner {
	case "", config.PublicWSSInnerTLS:
	case config.PublicWSSInnerHTTP:
		w.Inner, w.InsecureAccepted = in.Inner, in.InsecureAccepted
	default:
		return config.Input("public-wss-inner-invalid", "inner protection must be tls (TLS proxy with the private CA) or http (plain HTTP proxy, not secure)")
	}
	store.Values[PublicTokenRef] = token
	cfg.Transports.PublicWSS = w
	return nil
}

// SetDirect enables the direct transport as described by d (the same fields as the
// stored block). The relay key reference is never taken from the caller: the phone's
// WireGuard key pair is created under RelayKeyRef (or the reference already stored)
// when missing; keyCreated reports that. The typed acknowledgements are d's own
// fields; without them validation fails with its direct-* codes.
func SetDirect(cfg *config.Config, store *secrets.Store, d config.Direct) (keyCreated bool, err error) {
	d.Enabled = true
	if d.Variant == config.DirectVPSRelay {
		if d.Relay.PrivateKeyRef = cfg.Transports.Direct.Relay.PrivateKeyRef; d.Relay.PrivateKeyRef == "" {
			d.Relay.PrivateKeyRef = RelayKeyRef
		}
		if store.Values[d.Relay.PrivateKeyRef] == "" {
			if store.Values[d.Relay.PrivateKeyRef], err = clients.NewWireGuardKey(); err != nil {
				return false, err
			}
			keyCreated = true
		}
	}
	cfg.Transports.Direct = d
	return keyCreated, nil
}

// DisableTransport turns one transport off and keeps its other settings.
func DisableTransport(cfg *config.Config, name string) error {
	t := &cfg.Transports
	switch name {
	case config.TransportPrivate:
		t.Private.Enabled = false
	case config.TransportPublicWSS:
		t.PublicWSS.Enabled = false
	case config.TransportDirect:
		t.Direct.Enabled = false
	default:
		return config.Input("transport-not-found", "unknown transport "+name)
	}
	return nil
}
