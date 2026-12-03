package clients

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/DonkPryous/Cloudy/internal/config"
)

const WarpNativeFormat = "warp-native"

// WarpNativeProfile renders only private Cloudflare profiles. Direct, relay,
// and public transports continue to use their existing export formats.
func WarpNativeProfile(p Profile, ep config.Endpoint) (extension, text string, err error) {
	remote, e := netip.ParseAddr(ep.Host)
	if ep.Transport != config.TransportPrivate || ep.Port == 0 || e != nil || !remote.Is4() || !remote.IsPrivate() {
		return "", "", errors.New("native WARP profiles require a private Cloudflare endpoint")
	}
	if IsOVPN(p.Service) {
		profile := p.Material["ovpn"]
		remote := fmt.Sprintf("\nremote %s %d\n", ep.Host, ep.Port)
		if !strings.Contains(profile, remote) {
			return "", "", errors.New("OpenVPN profile unavailable for the selected endpoint")
		}
		profile = strings.Replace(profile, "\nwindows-driver wintun\n", "\nsetenv opt windows-driver wintun\n", 1)
		return ".ovpn", "# Cloudy private WARP profile\npull-filter ignore \"redirect-gateway\"\nredirect-gateway def1 local ipv6\nifconfig-ipv6 fd43:6c6f:7564:1::2/64 fd43:6c6f:7564:1::1\nblock-ipv6\n" + profile, nil
	}
	if p.Service != "wireguard" {
		return "", "", errors.New("native WARP profiles require WireGuard or OpenVPN")
	}
	var pub struct {
		Address   string `json:"address"`
		ServerKey string `json:"server_public_key"`
		MTU       int    `json:"mtu"`
	}
	if json.Unmarshal([]byte(p.Material["public-profile"]), &pub) != nil {
		return "", "", errors.New("invalid WireGuard public profile")
	}
	if pub.MTU == 0 {
		pub.MTU = 1200
	}
	addr, e := netip.ParsePrefix(pub.Address)
	if e != nil || !addr.Addr().Is4() || addr.Bits() != 32 || pub.MTU < 576 || pub.MTU > 1500 {
		return "", "", errors.New("invalid WireGuard address or MTU")
	}
	private := p.Material["private-key"]
	for _, key := range []string{private, pub.ServerKey} {
		decoded, e := base64.StdEncoding.DecodeString(key)
		if e != nil || len(decoded) != 32 || base64.StdEncoding.EncodeToString(decoded) != key {
			return "", "", errors.New("invalid WireGuard key")
		}
	}
	return ".conf", fmt.Sprintf("# Cloudy private WARP profile\n[Interface]\nPrivateKey = %s\nAddress = %s, fd43:6c6f:7564:2::2/128\nDNS = 10.73.0.1\nMTU = %d\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1\nPersistentKeepalive = 5\n", private, addr, pub.MTU, pub.ServerKey, net.JoinHostPort(ep.Host, strconv.Itoa(int(ep.Port)))), nil
}
