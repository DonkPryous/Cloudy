package clients

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// maxClients is the per-service limit of users (or WireGuard peers).
const maxClients = 16

// DefaultEndpoint is the address a new client's saved profile starts with: the
// first enabled transport that offers the service. Export re-targets it to the
// transport the owner picks, so this only matters while no transport is enabled.
func DefaultEndpoint(cfg config.Config, service string) string {
	if offered := cfg.Offering(service); len(offered) > 0 {
		ep, _ := cfg.Endpoint(offered[0], service)
		return ep.Host
	}
	return ""
}

// CheckNew refuses a client name that is malformed, revoked or already used by
// any service, or whose secret namespace is occupied.
func CheckNew(cfg *config.Config, store *secrets.Store, id string) error {
	if !config.IDPattern.MatchString(id) || len(id) > 13 {
		return config.Input("client-name-invalid", "client name must be 1 to 13 characters: a-z, 0-9 and -, starting with a letter")
	}
	if store.Values["revoked-client-"+id] == "1" {
		return config.Input("client-name-revoked", "client name "+id+" was revoked; choose a new unique name")
	}
	prefix := "client-" + id + "-"
	for k := range store.Values {
		if strings.HasPrefix(k, prefix) {
			return config.Input("client-name-in-use", "client material for "+id+" already exists")
		}
	}
	for _, s := range cfg.Services {
		for _, u := range s.Users {
			if u.ID == id {
				return config.Input("client-name-in-use", "client name "+id+" is already used")
			}
		}
		for _, p := range s.Peers {
			if p.ID == id {
				return config.Input("client-name-in-use", "client name "+id+" is already used")
			}
		}
	}
	return nil
}

// Add creates one client of a service and its isolated secret material (the layout
// ExportVia reads). It changes only cfg and store in memory: the caller validates
// and saves them, secrets first. endpoint defaults to the address of an enabled
// transport. For OpenVPN it also makes sure the shared PKI exists; the result says
// what that generated.
func Add(cfg *config.Config, store *secrets.Store, service, id, endpoint string, now time.Time, random func() string) (PKIResult, error) {
	var res PKIResult
	if e := CheckNew(cfg, store, id); e != nil {
		return res, e
	}
	index := cfg.ServiceIndex(service)
	if index < 0 {
		return res, config.Input("service-not-found", "unknown service "+service+" (known: http, https, socks, wireguard, openvpn-udp, openvpn-tcp)")
	}
	svc := &cfg.Services[index]
	if len(svc.Users) >= maxClients || len(svc.Peers) >= maxClients {
		return res, config.Input("client-limit-reached", "client limit reached")
	}
	if endpoint == "" {
		endpoint = DefaultEndpoint(*cfg, service)
	}
	if endpoint == "" {
		return res, config.Input("no-transport-offers-service", "no enabled transport offers "+service+" yet (public WSS carries one proxy: https, or http in its insecure plain mode); run cloudy configure, or pass --endpoint HOST_OR_IP")
	}
	if !ValidEndpoint(endpoint) {
		return res, config.Input("endpoint-invalid", "endpoint must be a hostname or IP without scheme/port")
	}
	switch {
	case service == "wireguard":
		return res, addWireGuard(store, svc, id, endpoint)
	case IsOVPN(service):
		res, e := EnsureOVPNPKI(cfg, store, endpoint, now)
		if e != nil {
			return res, e
		}
		if !res.CanIssue {
			return res, ErrOVPNCANotOnPhone
		}
		return res, IssueOVPNClient(store, svc, id, endpoint, now, random)
	}
	addProxyUser(store, svc, id, endpoint, random)
	return res, nil
}

// addProxyUser adds one password client to http, https or socks.
func addProxyUser(store *secrets.Store, svc *config.Service, id, endpoint string, random func() string) {
	prefix := "client-" + id + "-"
	ref := prefix + "password"
	store.Values[ref] = random()
	svc.Users = append(svc.Users, config.User{ID: id, Username: id, PasswordRef: ref})
	profile := map[string]any{"service": svc.ID, "endpoint": endpoint, "port": svc.Port}
	if svc.ID == "https" {
		profile["server_name"] = endpoint
		if ca := store.Values["https-ca"]; ca != "" {
			store.Values[prefix+"ca"] = ca
		}
	}
	raw, _ := json.Marshal(profile)
	store.Values[prefix+"public-profile"] = string(raw)
}

// addWireGuard adds a peer with a new X25519 identity and the next unused
// 10.73.0.x/32 address, creating the server key when none is stored.
func addWireGuard(store *secrets.Store, svc *config.Service, id, endpoint string) error {
	curve := ecdh.X25519()
	client, e := curve.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	if svc.PrivateKeyRef == "" {
		svc.PrivateKeyRef = "wireguard-server-key"
	}
	if store.Values[svc.PrivateKeyRef] == "" {
		if store.Values[svc.PrivateKeyRef], e = NewWireGuardKey(); e != nil {
			return e
		}
	}
	keyBytes, e := base64.StdEncoding.DecodeString(store.Values[svc.PrivateKeyRef])
	if e != nil {
		return config.Input("server-key-invalid", "invalid server WireGuard key")
	}
	server, e := curve.NewPrivateKey(keyBytes)
	if e != nil {
		return config.Input("server-key-invalid", "invalid server WireGuard key")
	}
	used := map[string]bool{}
	for _, p := range svc.Peers {
		for _, a := range p.AllowedIPs {
			used[a] = true
		}
	}
	address := ""
	for n := 2; n < 255 && address == ""; n++ {
		if candidate := fmt.Sprintf("10.73.0.%d/32", n); !used[candidate] {
			address = candidate
		}
	}
	if address == "" {
		return config.Input("client-limit-reached", "peer address pool exhausted")
	}
	prefix := "client-" + id + "-"
	svc.Peers = append(svc.Peers, config.Peer{ID: id, PublicKey: base64.StdEncoding.EncodeToString(client.PublicKey().Bytes()), AllowedIPs: []string{address}})
	store.Values[prefix+"private-key"] = base64.StdEncoding.EncodeToString(client.Bytes())
	profile, _ := json.Marshal(map[string]any{"address": address, "server_public_key": base64.StdEncoding.EncodeToString(server.PublicKey().Bytes()), "endpoint": net.JoinHostPort(endpoint, fmt.Sprint(svc.Port)), "allowed_ips": []string{"0.0.0.0/0"}, "dns": "10.73.0.1", "mtu": 1200, "client_profile": "linux-namespace"})
	store.Values[prefix+"public-profile"] = string(profile)
	return nil
}
