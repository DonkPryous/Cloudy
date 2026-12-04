package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"regexp"
)

// Version 2 replaced the single "cloudflare" block with "transports". Version 1
// documents are migrated on load (legacyCloudflare.migrate) and written back as
// version 2 the next time they are saved.
const (
	Version       = 2
	legacyVersion = 1
)

var IDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ErrWildcardUDPBind is the stable validation failure for enabling WireGuard
// without the explicit exposure acknowledgement. Its text is the API error code.
var ErrWildcardUDPBind = errors.New("wireguard-wildcard-udp-bind-unacknowledged")

// Stable validation failures that the owner panel can explain. ErrorCode maps
// each of them to the machine code exposed by the local API.
var (
	ErrTransportRequired    = errors.New("enabled services require an enabled transport")
	ErrServiceUnreachable   = errors.New("an enabled service is not offered by any enabled transport")
	ErrPolicyUnverified     = errors.New("Cloudflare effective policy qualification required")
	ErrCloudflareTargetPins = errors.New("Cloudflare target pins and token reference required")
	ErrTunnelShared         = errors.New("the private and public-wss transports need two different tunnels")
	ErrPublicWSSInsecure    = errors.New("public-wss plain HTTP inner proxy not acknowledged")
	ErrDirectExposure       = errors.New("direct transport exposure not acknowledged")
	ErrDirectCleartext      = errors.New("direct transport exposes http or socks without the cleartext acknowledgement")
	ErrDirectTarget         = errors.New("direct transport settings are incomplete or invalid")
	ErrTailscaleRemoved     = errors.New("the Tailscale transport and tailscale-exit service were removed; the stored configuration still enables them")
	ErrSecretUnavailable    = errors.New("required secret is unavailable")
	ErrClientRequired       = errors.New("proxy credentials required")
	// ErrInvalidJSON is the structural failure of a stored configuration (not JSON,
	// unknown fields, too large, trailing data). Its text is the legacy message.
	ErrInvalidJSON            = errors.New("invalid configuration JSON")
	codeTransportRequired     = "transport-missing"
	codeServiceUnreachable    = "service-unreachable"
	codePolicyUnverified      = "cloudflare-policy-unverified"
	codeCloudflareTargetPins  = "cloudflare-target-incomplete"
	codeTunnelShared          = "cloudflare-tunnel-shared"
	codePublicWSSInsecure     = "public-wss-insecure-unacknowledged"
	codeDirectExposure        = "direct-exposure-unacknowledged"
	codeDirectCleartext       = "direct-cleartext-unacknowledged"
	codeDirectTarget          = "direct-target-incomplete"
	codeTailscaleRemoved      = "tailscale-removed"
	codeSecretUnavailable     = "required-secret-unavailable"
	codeClientRequired        = "client-required"
	codeConfigurationInvalid  = "configuration-invalid"
	codeInvalidConfigJSONText = "invalid-configuration-json"
)

// ErrorCode returns the stable machine code for a validation error. Errors that
// have no dedicated code map to the generic "configuration-invalid"; nil maps
// to the empty string.
func ErrorCode(err error) string {
	var input *InputError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &input):
		return input.Code
	case errors.Is(err, ErrWildcardUDPBind):
		return ErrWildcardUDPBind.Error()
	case errors.Is(err, ErrTransportRequired):
		return codeTransportRequired
	case errors.Is(err, ErrServiceUnreachable):
		return codeServiceUnreachable
	case errors.Is(err, ErrPolicyUnverified):
		return codePolicyUnverified
	case errors.Is(err, ErrCloudflareTargetPins):
		return codeCloudflareTargetPins
	case errors.Is(err, ErrTunnelShared):
		return codeTunnelShared
	case errors.Is(err, ErrPublicWSSInsecure):
		return codePublicWSSInsecure
	case errors.Is(err, ErrDirectExposure):
		return codeDirectExposure
	case errors.Is(err, ErrDirectCleartext):
		return codeDirectCleartext
	case errors.Is(err, ErrDirectTarget):
		return codeDirectTarget
	case errors.Is(err, ErrTailscaleRemoved):
		return codeTailscaleRemoved
	case errors.Is(err, ErrSecretUnavailable):
		return codeSecretUnavailable
	case errors.Is(err, ErrClientRequired):
		return codeClientRequired
	case errors.Is(err, ErrInvalidJSON):
		return codeInvalidConfigJSONText
	}
	return codeConfigurationInvalid
}

// Explain returns a short human explanation for a machine code from ErrorCode.
// It never contains configuration values or secrets.
func Explain(code string) string {
	switch code {
	case ErrWildcardUDPBind.Error():
		return "WireGuard is enabled but its UDP listener (port 51821 by default) binds every phone network interface, not only loopback. Set wildcard_udp_bind_accepted to true on the wireguard service to acknowledge this exposure, or disable WireGuard."
	case codeTransportRequired:
		return "A service is enabled but no transport is enabled. Enable private, public_wss or direct in the transports block, or disable the service."
	case codeServiceUnreachable:
		return "A service is enabled but no enabled transport offers it (public_wss carries only the https service, or the http service with inner http; direct carries only the services listed under direct.services). Enable another transport or disable the service."
	case codePolicyUnverified:
		return "A Cloudflare transport is enabled but its effective access policy is not qualified. Set policy_verified to true only after verifying the policy, or disable the transport."
	case codeCloudflareTargetPins:
		return "A Cloudflare transport needs a token reference, a 32-hex account_id and a tunnel_id."
	case codeTunnelShared:
		return "The private and public_wss transports name the same tunnel. Each needs its own tunnel and connector token, because the connectors of one tunnel share its traffic."
	case codePublicWSSInsecure:
		return "The public_wss transport has inner http: its carrier forwards to the plain HTTP proxy. That is not secure. Cloudflare terminates the outer TLS and can read the proxy username and password, the CONNECT targets and any traffic that is not itself TLS, and anyone can reach the public hostname. Set insecure_accepted to true only after understanding that, or set inner to tls."
	case codeDirectExposure:
		return "The direct transport publishes services outside Cloudflare, to the local network or an own VPS. Set exposure_accepted to true only after understanding that exposure, or disable the transport."
	case codeDirectCleartext:
		return "The direct transport offers the http or socks service, whose proxy credentials travel unencrypted. Set cleartext_accepted to true, or remove http and socks from direct.services (https, openvpn and wireguard encrypt them)."
	case codeDirectTarget:
		return "The direct transport needs variant lan (one specific, non-loopback listen address) or vps-relay (a complete relay block), an advertise host, and valid services and public_ports."
	case codeTailscaleRemoved:
		return "The stored configuration still enables the removed Tailscale transport or tailscale-exit service. Remove the tailscale block and tailscale-exit service, and use the Cloudflare transport."
	case codeClientRequired:
		return "An enabled service has no client. Add a client first, then enable the service."
	case codeSecretUnavailable:
		return "An enabled service refers to a secret that is not stored. Import it with the private setup command, then restart the controller."
	case codeInvalidConfigJSONText:
		return "The stored configuration is not valid Cloudy configuration JSON."
	case "":
		return ""
	}
	return "The stored configuration failed validation."
}

// InputError is an owner request refused before it reaches validation (a malformed
// token, port or client name). Code is the stable machine code exposed by the local
// API; Message is the owner-readable text the command line prints.
type InputError struct{ Code, Message string }

func (e *InputError) Error() string { return e.Message }

// Input builds an InputError.
func Input(code, message string) error { return &InputError{code, message} }

// SpecificCode returns the machine code only when the error has a dedicated
// explanation, otherwise the empty string.
func SpecificCode(err error) string {
	if c := ErrorCode(err); c != codeConfigurationInvalid && c != codeInvalidConfigJSONText {
		return c
	}
	return ""
}

type Config struct {
	Version      int        `json:"version"`
	Services     []Service  `json:"services"`
	Transports   Transports `json:"transports"`
	BlockedCIDRs []string   `json:"blocked_cidrs,omitempty"`
}
type User struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	PasswordRef string `json:"password_ref"`
}
type Service struct {
	Users          []User `json:"users,omitempty"`
	ID             string `json:"id"`
	Enabled        bool   `json:"enabled"`
	Port           uint16 `json:"port"`
	Username       string `json:"username,omitempty"`
	PasswordRef    string `json:"password_ref,omitempty"`
	CertificateRef string `json:"certificate_ref,omitempty"`
	PrivateKeyRef  string `json:"private_key_ref,omitempty"`
	ClientCARef    string `json:"client_ca_ref,omitempty"`
	Peers          []Peer `json:"peers,omitempty"`
	// WildcardUDPBindAccepted is the owner's explicit acknowledgement that the
	// pinned userspace WireGuard endpoint has no listen-address option and binds
	// its UDP port on every phone interface (LAN/Wi-Fi/mobile), not only loopback.
	// Enabling "wireguard" is refused unless this is true. Default false; it is
	// meaningless (and rejected) on every other service. Cloudy never patches the
	// engine to remove the exposure.
	WildcardUDPBindAccepted bool `json:"wildcard_udp_bind_accepted,omitempty"`
}
type Peer struct {
	ID         string   `json:"id,omitempty"`
	PublicKey  string   `json:"public_key"`
	AllowedIPs []string `json:"allowed_ips"`
}

// ServiceOrder is the order services are listed in; ServiceLabels names them.
var (
	ServiceOrder  = []string{"http", "https", "socks", "wireguard", "openvpn-udp", "openvpn-tcp"}
	ServiceLabels = map[string]string{"http": "HTTP proxy", "https": "HTTPS proxy (TLS to proxy)", "socks": "SOCKS5 proxy", "wireguard": "WireGuard VPN", "openvpn-udp": "OpenVPN over UDP", "openvpn-tcp": "OpenVPN over TCP"}
)

func Defaults() Config {
	return Config{Version: Version, Services: []Service{
		{ID: "http", Port: 18080}, {ID: "https", Port: 18443}, {ID: "socks", Port: 11080},
		{ID: "wireguard", Port: 51821}, {ID: "openvpn-udp", Port: 11194}, {ID: "openvpn-tcp", Port: 11195},
	}}
}

// stripLegacy removes the retired Tailscale transport block and tailscale-exit
// service from a stored JSON object so that older config.json/state.json files
// keep loading. It reports whether any removed element was still enabled; such
// a configuration must not be started. Input without those elements (and
// anything that is not a JSON object) is returned unchanged.
func stripLegacy(raw []byte) (out []byte, enabled bool) {
	if !bytes.Contains(raw, []byte("tailscale")) {
		return raw, false
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return raw, false
	}
	changed := false
	if block, ok := doc["tailscale"]; ok {
		var peek struct {
			Enabled bool `json:"enabled"`
		}
		if json.Unmarshal(block, &peek) != nil || peek.Enabled {
			enabled = true
		}
		delete(doc, "tailscale")
		changed = true
	}
	if list, ok := doc["services"]; ok {
		var services []json.RawMessage
		if json.Unmarshal(list, &services) == nil {
			kept := make([]json.RawMessage, 0, len(services))
			for _, item := range services {
				var peek struct {
					ID      string `json:"id"`
					Enabled bool   `json:"enabled"`
				}
				if json.Unmarshal(item, &peek) == nil && peek.ID == "tailscale-exit" {
					if peek.Enabled {
						enabled = true
					}
					changed = true
					continue
				}
				kept = append(kept, item)
			}
			if changed {
				if encoded, e := json.Marshal(kept); e == nil {
					doc["services"] = encoded
				}
			}
		}
	}
	if !changed {
		return raw, false
	}
	encoded, e := json.Marshal(doc)
	if e != nil {
		return raw, false
	}
	return encoded, enabled
}

// Normalize drops the retired Tailscale block and service from stored JSON and
// upgrades a version 1 document to the current format. It returns the input
// byte-for-byte when there is nothing to change.
func Normalize(raw []byte) []byte {
	out, _ := stripLegacy(raw)
	var peek struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(out, &peek) == nil && peek.Version == legacyVersion {
		if c, _, e := parse(out); e == nil {
			if upgraded, e := json.MarshalIndent(c, "", "  "); e == nil {
				return upgraded
			}
		}
	}
	return out
}

// Parse decodes structure only, without semantic validation. It is used to
// display a stored configuration that Validate rejects. Retired Tailscale
// elements are dropped.
func Parse(raw []byte) (Config, error) {
	c, _, e := parse(raw)
	return c, e
}
func parse(raw []byte) (c Config, legacyEnabled bool, err error) {
	if len(raw) > 65536 {
		return c, false, fmt.Errorf("configuration exceeds 64 KiB: %w", ErrInvalidJSON)
	}
	raw, legacyEnabled = stripLegacy(raw)
	var doc struct {
		Config
		Cloudflare *legacyCloudflare `json:"cloudflare"` // version 1 only
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&doc); err != nil {
		return c, legacyEnabled, ErrInvalidJSON
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return c, legacyEnabled, fmt.Errorf("configuration must contain one JSON object: %w", ErrInvalidJSON)
	}
	c = doc.Config
	if doc.Cloudflare != nil && (c.Version != legacyVersion || !reflect.ValueOf(c.Transports).IsZero()) {
		return c, legacyEnabled, fmt.Errorf("the cloudflare block exists only in version 1 documents: %w", ErrInvalidJSON)
	}
	if c.Version == legacyVersion {
		if doc.Cloudflare != nil {
			var e error
			if c.Transports, e = doc.Cloudflare.migrate(); e != nil {
				return c, legacyEnabled, e
			}
		}
		c.Version = Version
	}
	return c, legacyEnabled, nil
}

// Decode parses and validates. A disabled legacy Tailscale block or service is
// ignored; an enabled one yields ErrTailscaleRemoved.
func Decode(raw []byte) (Config, error) {
	c, legacyEnabled, err := parse(raw)
	if err != nil {
		return c, &rejection{err}
	}
	if legacyEnabled {
		return c, &rejection{ErrTailscaleRemoved}
	}
	if err := Validate(c); err != nil {
		return c, &rejection{err}
	}
	return c, nil
}

// rejection marks an error as the verdict on the configuration itself (as
// opposed to an I/O or environment failure while preparing it). It keeps the
// wrapped error's text and identity for errors.Is.
type rejection struct{ err error }

func (r *rejection) Error() string { return r.err.Error() }
func (r *rejection) Unwrap() error { return r.err }

// Reject marks err as a verdict on the configuration itself (see Rejected).
func Reject(err error) error {
	if err == nil || Rejected(err) {
		return err
	}
	return &rejection{err}
}

// Rejected reports whether err says the configuration itself is unusable:
// a Decode/Validate failure or a required secret that is not stored. Transient
// failures (secret store I/O, host address lookup, rendering) are not rejections
// and must be retried, never presented as an invalid configuration.
func Rejected(err error) bool {
	var r *rejection
	return err != nil && (errors.As(err, &r) || errors.Is(err, ErrSecretUnavailable))
}
func Validate(c Config) error {
	if c.Version != Version {
		return errors.New("unsupported configuration version")
	}
	if len(c.Services) > 6 {
		return errors.New("too many services")
	}
	seen := map[string]bool{}
	ports := map[uint16]bool{}
	for _, s := range c.Services {
		if seen[s.ID] {
			return errors.New("duplicate service")
		}
		seen[s.ID] = true
		switch s.ID {
		case "http", "https", "socks", "wireguard", "openvpn-udp", "openvpn-tcp":
		default:
			return errors.New("unknown service")
		}
		if s.Port < 1024 {
			return errors.New("service port must be unprivileged")
		}
		if s.Port == EffectiveCarrierPort(c.Transports.PublicWSS) {
			return errors.New("carrier port is reserved")
		}
		if s.Port >= 18888 && s.Port <= 18899 {
			return errors.New("management ports are reserved")
		}
		if ports[s.Port] {
			return errors.New("service ports must be distinct")
		}
		ports[s.Port] = true
		if s.WildcardUDPBindAccepted && s.ID != "wireguard" {
			return errors.New("wildcard UDP bind acknowledgement applies only to wireguard")
		}
		if !s.Enabled {
			continue
		}
		if s.ID == "wireguard" && !s.WildcardUDPBindAccepted {
			return ErrWildcardUDPBind
		}
		if !c.Transports.Any() {
			return ErrTransportRequired
		}
		if len(c.Offering(s.ID)) == 0 {
			return ErrServiceUnreachable
		}
		switch s.ID {
		case "http", "https", "socks", "openvpn-udp", "openvpn-tcp":
			if len(s.Users) == 0 {
				if s.Username == "" || !IDPattern.MatchString(s.PasswordRef) {
					return ErrClientRequired
				}
			} else {
				ids := map[string]bool{}
				names := map[string]bool{}
				if len(s.Users) > 16 {
					return errors.New("too many proxy users")
				}
				for _, u := range s.Users {
					if !IDPattern.MatchString(u.ID) || u.Username == "" || !IDPattern.MatchString(u.PasswordRef) || ids[u.ID] || names[u.Username] {
						return errors.New("invalid or duplicate proxy user")
					}
					ids[u.ID] = true
					names[u.Username] = true
				}
			}
		}
		if s.ID == "https" || s.ID == "openvpn-udp" || s.ID == "openvpn-tcp" {
			if !IDPattern.MatchString(s.CertificateRef) || !IDPattern.MatchString(s.PrivateKeyRef) {
				return errors.New("TLS secret references required")
			}
		}
		if s.ID == "openvpn-udp" || s.ID == "openvpn-tcp" {
			if !IDPattern.MatchString(s.ClientCARef) {
				return errors.New("client CA reference required")
			}
		}
		if s.ID == "wireguard" {
			if len(s.Peers) == 0 {
				return ErrClientRequired
			}
			if !IDPattern.MatchString(s.PrivateKeyRef) || len(s.Peers) > 16 {
				return errors.New("WireGuard key reference and one to sixteen peers required")
			}
			peerIPs := map[string]bool{}
			peerKeys := map[string]bool{}
			for _, p := range s.Peers {
				key, e := base64.StdEncoding.DecodeString(p.PublicKey)
				if e != nil || len(key) != 32 || peerKeys[p.PublicKey] {
					return errors.New("invalid or duplicate WireGuard peer key")
				}
				peerKeys[p.PublicKey] = true
				if p.PublicKey == "" || len(p.AllowedIPs) == 0 {
					return errors.New("WireGuard peer identity required")
				}
				for _, a := range p.AllowedIPs {
					pr, e := netip.ParsePrefix(a)
					if e != nil || pr.Bits() != 32 || !netip.MustParsePrefix("10.73.0.0/24").Contains(pr.Addr()) || pr.Addr() == netip.MustParseAddr("10.73.0.1") || peerIPs[a] {
						return errors.New("WireGuard peer requires a unique IPv4 /32 in 10.73.0.0/24")
					}
					peerIPs[a] = true
				}
			}
		}
	}
	if e := validateTransports(c); e != nil {
		return e
	}
	for _, p := range c.BlockedCIDRs {
		if _, e := netip.ParsePrefix(p); e != nil {
			return fmt.Errorf("invalid blocked prefix")
		}
	}
	return nil
}

func EffectiveCarrierPort(c PublicWSS) uint16 {
	if c.CarrierPort == 0 {
		return 18081
	}
	return c.CarrierPort
}

// LegacyEnabled reports whether the stored JSON still ENABLES the retired
// Tailscale transport or tailscale-exit service. Parse and Normalize silently drop
// those elements; a writer must not persist that drop without the owner knowing.
func LegacyEnabled(raw []byte) bool {
	_, enabled := stripLegacy(raw)
	return enabled
}
