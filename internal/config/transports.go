package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// The transports are only entry paths into the same loopback services. They can
// all be enabled at the same time.
const (
	TransportPrivate   = "private"    // Cloudflare One/WARP clients reach the virtual IP
	TransportPublicWSS = "public-wss" // public Cloudflare hostname + GOST WebSocket carrier (one proxy: https, or plain http)
	TransportDirect    = "direct"     // the owner's router (lan) or own VPS (vps-relay), outside Cloudflare

	DirectLAN      = "lan"
	DirectVPSRelay = "vps-relay"

	// PublicWSSPort is the port a public-wss client dials (Cloudflare's HTTPS edge)
	// and PublicWSSPath the WebSocket path of the carrier.
	PublicWSSPort = 443
	PublicWSSPath = "/ws"

	// The proxy behind the public-wss carrier: the authenticated TLS proxy with the
	// private CA (default), or the plain HTTP proxy (not secure, see PublicWSS.Inner).
	PublicWSSInnerTLS  = "tls"
	PublicWSSInnerHTTP = "http"
)

var (
	// ErrTransportUnavailable: the transport is not enabled or does not offer the service.
	ErrTransportUnavailable = errors.New("transport-unavailable")
	// ErrTransportChoice: several enabled transports offer the service; the caller must choose.
	ErrTransportChoice = errors.New("transport-required")

	publicHostPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,63}$`)
	accountPattern    = regexp.MustCompile(`^[a-f0-9]{32}$`)
	tunnelPattern     = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
)

// Tunnel is the Cloudflare tunnel identity of a Cloudflare-backed transport. The
// connector token itself is a secret named by TokenRef.
type Tunnel struct {
	Enabled        bool   `json:"enabled"`
	TokenRef       string `json:"token_ref,omitempty"`
	AccountID      string `json:"account_id,omitempty"`
	TunnelID       string `json:"tunnel_id,omitempty"`
	PolicyVerified bool   `json:"policy_verified"`
}

// Private routes Cloudflare One/WARP clients to VirtualIP.
type Private struct {
	Tunnel
	VirtualIP string `json:"virtual_ip,omitempty"`
}

// PublicWSS reaches one proxy service through a public hostname; CarrierPort is
// the loopback origin port the tunnel's public hostname points at. Inner selects
// the proxy behind the carrier: empty or "tls" the https service, "http" the plain
// http service. The plain mode is not secure: Cloudflare terminates the outer TLS
// and can read the proxy credentials, CONNECT targets and any traffic that is not
// itself TLS. InsecureAccepted is the owner's typed acknowledgement of that.
type PublicWSS struct {
	Tunnel
	Hostname         string `json:"hostname,omitempty"`
	CarrierPort      uint16 `json:"carrier_port,omitempty"`
	Inner            string `json:"inner,omitempty"`
	InsecureAccepted bool   `json:"insecure_accepted,omitempty"`
}

// Service is the id of the one service the carrier forwards to.
func (p PublicWSS) Service() string {
	if p.Inner == PublicWSSInnerHTTP {
		return "http"
	}
	return "https"
}

// Direct publishes services outside Cloudflare. Variant lan: the engine listens
// on Listen (a specific address of this phone) and the owner's router forwards
// ports. Variant vps-relay: the engine keeps an outbound WireGuard tunnel to the
// owner's VPS, which forwards public ports into it (works through CGNAT and also
// inside Podroid, whose container publishes no ports; variant lan inside Podroid
// would need Podroid port forwards and is not supported yet).
type Direct struct {
	Enabled bool   `json:"enabled"`
	Variant string `json:"variant,omitempty"`
	// Listen is the phone address of the lan variant. It must be one specific
	// address: a wildcard listener cannot share a port with the loopback service.
	Listen string `json:"listen,omitempty"`
	// Advertise is the host or IP written into client profiles.
	Advertise string `json:"advertise,omitempty"`
	// PublicPorts maps a service id to the port the router or VPS exposes (default:
	// the service's own port).
	PublicPorts map[string]uint16 `json:"public_ports,omitempty"`
	// Services is the subset offered on direct (default: https, openvpn-udp,
	// openvpn-tcp, wireguard).
	Services []string `json:"services,omitempty"`
	// ExposureAccepted is the owner's typed acknowledgement that the services are
	// published outside Cloudflare. CleartextAccepted additionally acknowledges
	// http/socks, whose credentials travel unencrypted.
	ExposureAccepted  bool  `json:"exposure_accepted,omitempty"`
	CleartextAccepted bool  `json:"cleartext_accepted,omitempty"`
	Relay             Relay `json:"relay,omitzero"`
}

// Relay is the engine's WireGuard client to the owner's VPS. Address is the
// phone's tunnel address with the tunnel subnet prefix (for example 10.99.0.2/24);
// the VPS forwards (DNAT + masquerade) public ports to it, so the peer is
// accepted for that subnet only.
type Relay struct {
	Endpoint            string `json:"endpoint,omitempty"` // host:port of the VPS WireGuard server
	ServerPublicKey     string `json:"server_public_key,omitempty"`
	Address             string `json:"address,omitempty"`
	PrivateKeyRef       string `json:"private_key_ref,omitempty"` // X25519 key generated by Cloudy
	PersistentKeepalive uint16 `json:"persistent_keepalive,omitempty"`
	MTU                 uint16 `json:"mtu,omitempty"`
}

// Transports holds the optional transports; a zero sub-object is disabled.
type Transports struct {
	Private   Private   `json:"private,omitzero"`
	PublicWSS PublicWSS `json:"public_wss,omitzero"`
	Direct    Direct    `json:"direct,omitzero"`
}

// Endpoint is where a client reaches one service through one transport.
type Endpoint struct {
	Transport string
	Host      string
	Port      uint16
}

// Any reports whether at least one transport is enabled.
func (t Transports) Any() bool { return t.Private.Enabled || t.PublicWSS.Enabled || t.Direct.Enabled }

// Network is the transport protocol a service uses: "udp" or "tcp".
func Network(service string) string {
	if service == "wireguard" || service == "openvpn-udp" {
		return "udp"
	}
	return "tcp"
}

// Exposed lists the services offered on direct.
func (d Direct) Exposed() []string {
	if len(d.Services) > 0 {
		return d.Services
	}
	return []string{"https", "openvpn-udp", "openvpn-tcp", "wireguard"}
}

// Offers reports whether the direct transport carries the service.
func (d Direct) Offers(service string) bool {
	for _, id := range d.Exposed() {
		if id == service {
			return true
		}
	}
	return false
}

// PublicPort is the port clients dial for a service on direct.
func (d Direct) PublicPort(service string, servicePort uint16) uint16 {
	if p := d.PublicPorts[service]; p != 0 {
		return p
	}
	return servicePort
}

// Prefix is the parsed phone tunnel address (valid after Validate).
func (r Relay) Prefix() netip.Prefix {
	p, _ := netip.ParsePrefix(r.Address)
	return p
}

// PeerNetwork is the subnet the VPS peer may send from.
func (r Relay) PeerNetwork() netip.Prefix { return r.Prefix().Masked() }

// ServerAddress is the VPS's own tunnel address: the first host of the subnet that
// is not the phone's.
func (r Relay) ServerAddress() netip.Addr {
	phone := r.Prefix().Addr()
	server := r.PeerNetwork().Addr().Next()
	if server == phone {
		server = server.Next()
	}
	return server
}

// Keepalive is the persistent keepalive in seconds (default 25).
func (r Relay) Keepalive() uint16 {
	if r.PersistentKeepalive == 0 {
		return 25
	}
	return r.PersistentKeepalive
}

// TunnelMTU is the tunnel MTU (default 1280).
func (r Relay) TunnelMTU() uint16 {
	if r.MTU == 0 {
		return 1280
	}
	return r.MTU
}

// HostPort splits Endpoint (valid after Validate).
func (r Relay) HostPort() (string, uint16) {
	host, port, _ := net.SplitHostPort(r.Endpoint)
	n, _ := strconv.Atoi(port)
	return host, uint16(n)
}

// Offering lists, in fixed order, the enabled transports that carry the service.
func (c Config) Offering(service string) []string {
	var out []string
	t := c.Transports
	if t.Private.Enabled {
		out = append(out, TransportPrivate)
	}
	if t.PublicWSS.Enabled && service == t.PublicWSS.Service() {
		out = append(out, TransportPublicWSS)
	}
	if t.Direct.Enabled && t.Direct.Offers(service) {
		out = append(out, TransportDirect)
	}
	return out
}

// Endpoint resolves where clients reach a service. An empty transport means the
// only enabled transport that offers the service.
func (c Config) Endpoint(transport, service string) (Endpoint, error) {
	offered := c.Offering(service)
	if transport == "" {
		switch len(offered) {
		case 0:
			return Endpoint{}, ErrTransportUnavailable
		case 1:
			transport = offered[0]
		default:
			return Endpoint{}, ErrTransportChoice
		}
	}
	found := false
	for _, name := range offered {
		found = found || name == transport
	}
	if !found {
		return Endpoint{}, ErrTransportUnavailable
	}
	var port uint16
	for _, s := range c.Services {
		if s.ID == service {
			port = s.Port
		}
	}
	t := c.Transports
	switch transport {
	case TransportPrivate:
		return Endpoint{transport, t.Private.VirtualIP, port}, nil
	case TransportPublicWSS:
		return Endpoint{transport, t.PublicWSS.Hostname, PublicWSSPort}, nil
	}
	return Endpoint{transport, t.Direct.Advertise, t.Direct.PublicPort(service, port)}, nil
}

// Hosts lists the names clients use to reach the enabled transports (virtual IP,
// public hostname, advertised host); a server certificate must cover all of them.
func (c Config) Hosts() []string {
	var out []string
	t := c.Transports
	for _, h := range []struct {
		on   bool
		name string
	}{{t.Private.Enabled, t.Private.VirtualIP}, {t.PublicWSS.Enabled, t.PublicWSS.Hostname}, {t.Direct.Enabled, t.Direct.Advertise}} {
		if h.on && h.name != "" {
			out = append(out, h.name)
		}
	}
	return out
}

// ValidPublicHost accepts a public DNS host name with a top-level domain.
func ValidPublicHost(s string) bool { return publicHostPattern.MatchString(s) }

// ValidHost accepts a bare hostname or IP address (no scheme, port or path).
func ValidHost(s string) bool {
	if len(s) == 0 || len(s) > 253 || strings.ContainsAny(s, "/\\\r\n\t ") {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	if strings.Contains(s, ":") {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if p == "" || len(p) > 63 || p[0] == '-' || p[len(p)-1] == '-' {
			return false
		}
		for _, c := range p {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ValidTunnelPins reports whether account and tunnel look like a Cloudflare
// account id (32 hex) and tunnel id (UUID).
func ValidTunnelPins(account, tunnel string) bool {
	return accountPattern.MatchString(account) && tunnelPattern.MatchString(tunnel)
}

func (t Tunnel) validate() error {
	if !t.PolicyVerified {
		return ErrPolicyUnverified
	}
	if !IDPattern.MatchString(t.TokenRef) || !ValidTunnelPins(t.AccountID, t.TunnelID) {
		return ErrCloudflareTargetPins
	}
	return nil
}

func validateTransports(c Config) error {
	t := c.Transports
	if p := t.Private; p.Enabled {
		if ip, e := netip.ParseAddr(p.VirtualIP); e != nil || !ip.Is4() || !ip.IsPrivate() {
			return errors.New("Cloudflare requires private IPv4 virtual /32")
		}
		if e := p.validate(); e != nil {
			return e
		}
	}
	if p := t.PublicWSS; p.Enabled {
		if port := EffectiveCarrierPort(p); port < 1024 || (port >= 18888 && port <= 18899) {
			return errors.New("invalid Cloudflare carrier port")
		}
		if !publicHostPattern.MatchString(p.Hostname) {
			return errors.New("public WSS requires existing DNS hostname")
		}
		switch p.Inner {
		case "", PublicWSSInnerTLS:
		case PublicWSSInnerHTTP:
			if !p.InsecureAccepted {
				return ErrPublicWSSInsecure
			}
		default:
			return errors.New("public WSS inner must be tls or http")
		}
		if e := p.validate(); e != nil {
			return e
		}
	}
	if t.Private.Enabled && t.PublicWSS.Enabled && t.Private.TunnelID == t.PublicWSS.TunnelID {
		return ErrTunnelShared
	}
	return t.Direct.validate(c)
}

func (d Direct) validate(c Config) error {
	if !d.Enabled {
		return nil
	}
	bad := func(why string) error { return fmt.Errorf("%s: %w", why, ErrDirectTarget) }
	if ip, e := netip.ParseAddr(d.Advertise); !ValidHost(d.Advertise) || (e == nil && (ip.IsLoopback() || ip.IsUnspecified())) {
		return bad("advertise must be a host name or non-loopback IP")
	}
	seen := map[string]bool{}
	for _, id := range d.Exposed() {
		if seen[id] || !knownService(id) {
			return bad("services must be distinct known service ids")
		}
		seen[id] = true
	}
	ports := map[string]bool{}
	for _, s := range c.Services {
		if seen[s.ID] {
			key := Network(s.ID) + strconv.Itoa(int(d.PublicPort(s.ID, s.Port)))
			if ports[key] {
				return bad("public ports must be distinct per protocol")
			}
			ports[key] = true
		}
	}
	for id, port := range d.PublicPorts {
		if !seen[id] || port == 0 {
			return bad("public_ports names a service that is not offered or a zero port")
		}
	}
	switch d.Variant {
	case DirectLAN:
		listen, e := netip.ParseAddr(d.Listen)
		listen = listen.Unmap() // ::ffff:0.0.0.0 is the IPv4 wildcard, ::ffff:127.0.0.1 is loopback
		if e != nil || !listen.Is4() || listen.IsLoopback() || listen.IsUnspecified() || listen.IsMulticast() || listen == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return bad("lan needs one specific unicast IPv4 listen address of the phone")
		}
		if d.Relay != (Relay{}) {
			return bad("relay settings belong to vps-relay")
		}
	case DirectVPSRelay:
		if d.Listen != "" {
			return bad("listen belongs to lan")
		}
		if e := d.Relay.validate(); e != nil {
			return bad(e.Error())
		}
	default:
		return bad("variant must be lan or vps-relay")
	}
	if !d.ExposureAccepted {
		return ErrDirectExposure
	}
	if (d.Offers("http") || d.Offers("socks")) && !d.CleartextAccepted {
		return ErrDirectCleartext
	}
	return nil
}

func (r Relay) validate() error {
	host, port, e := net.SplitHostPort(r.Endpoint)
	if n, pe := strconv.Atoi(port); e != nil || pe != nil || n < 1 || n > 65535 || !ValidHost(host) {
		return errors.New("relay endpoint must be host:port")
	}
	if key, e := base64.StdEncoding.DecodeString(r.ServerPublicKey); e != nil || len(key) != 32 {
		return errors.New("relay server_public_key must be a base64 WireGuard key")
	}
	// A subnet with room for the VPS's own tunnel address.
	if p, e := netip.ParsePrefix(r.Address); e != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 || p.Addr() == p.Masked().Addr() {
		return errors.New("relay address must be an IPv4 host address with its subnet prefix, for example 10.99.0.2/24")
	}
	if !IDPattern.MatchString(r.PrivateKeyRef) {
		return errors.New("relay private_key_ref required")
	}
	if r.MTU != 0 && (r.MTU < 576 || r.MTU > 1500) {
		return errors.New("relay mtu must be 576 to 1500")
	}
	return nil
}

func knownService(id string) bool {
	switch id {
	case "http", "https", "socks", "wireguard", "openvpn-udp", "openvpn-tcp":
		return true
	}
	return false
}

// legacyCloudflare is the version 1 single "cloudflare" block.
type legacyCloudflare struct {
	CarrierPort uint16 `json:"carrier_port,omitempty"`
	Mode        string `json:"mode,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	Tunnel
	VirtualIP string `json:"virtual_ip,omitempty"`
}

// migrate maps the version 1 block to the transport its mode names. A disabled
// block keeps its values under the transport it would have enabled.
func (l legacyCloudflare) migrate() (Transports, error) {
	switch {
	case l.Mode == TransportPublicWSS:
		return Transports{PublicWSS: PublicWSS{Tunnel: l.Tunnel, Hostname: l.Hostname, CarrierPort: l.CarrierPort}}, nil
	case l.Mode == TransportPrivate || (l.Mode == "" && !l.Enabled):
		return Transports{Private: Private{Tunnel: l.Tunnel, VirtualIP: l.VirtualIP}}, nil
	case l.Enabled:
		return Transports{}, fmt.Errorf("Cloudflare mode must be private or public-wss: %w", ErrInvalidJSON)
	}
	return Transports{}, nil
}

// ServiceIndex is the position of a service id in Services, or -1.
func (c Config) ServiceIndex(id string) int {
	for i, s := range c.Services {
		if s.ID == id {
			return i
		}
	}
	return -1
}
