// Package clients exports only a selected client's own material and revokes
// identities through the typed configuration. It never exports a server key.
package clients

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// PlainWSSWarning is written into a public-wss profile of the plain HTTP proxy.
const PlainWSSWarning = "NOT secure: Cloudflare terminates the outer TLS and can read the proxy username and password, the CONNECT targets and any traffic that is not itself TLS. ws://HOST:80 also works, but then everything is plaintext on the Internet. Anyone can reach the public hostname: keep a long random password."

type Profile struct {
	ID       string            `json:"id"`
	Service  string            `json:"service"`
	Material map[string]string `json:"material"`
}

// Export is ExportVia on the only transport that offers the client's service.
func Export(c config.Config, store secrets.Store, id string) (Profile, error) {
	return ExportVia(c, store, id, "")
}

// ExportVia intentionally returns sensitive client material, with the profile's
// endpoint and port taken from the named transport (empty: the only enabled
// transport that offers the client's service; config.ErrTransportChoice when
// several do). Without any enabled transport the saved profile is returned as
// stored. Callers must require fresh owner authentication and no-store; never
// log the result.
func ExportVia(c config.Config, store secrets.Store, id, transport string) (Profile, error) {
	p := Profile{ID: id, Material: map[string]string{}}
	if store.Values["revoked-client-"+id] == "1" {
		return p, errors.New("client-revoked")
	}
	if !config.IDPattern.MatchString(id) {
		return p, errors.New("invalid-client-id")
	}
	for _, s := range c.Services {
		for _, peer := range s.Peers {
			if peer.ID == id {
				if p.Service != "" {
					return p, errors.New("ambiguous-client-id")
				}
				p.Service = s.ID
				p.Material["public-key"] = peer.PublicKey
			}
		}
		for _, u := range s.Users {
			if u.ID != id {
				continue
			}
			if u.PasswordRef != "client-"+id+"-password" {
				return p, errors.New("client-material-not-isolated")
			}
			password, ok := store.Values[u.PasswordRef]
			if !ok {
				return p, errors.New("client-material-unavailable")
			}
			if p.Service != "" {
				return p, errors.New("ambiguous-client-id")
			}
			p.Service = s.ID
			p.Material["username"] = u.Username
			p.Material["password"] = password
		}
	}
	// Additional key/certificate fields are strictly selected from this client's
	// namespace. Administrative, tunnel and server references are never followed.
	for _, field := range []string{"private-key", "certificate", "ca", "public-profile"} {
		if v, ok := store.Values["client-"+id+"-"+field]; ok {
			p.Material[field] = v
		}
	}
	if p.Service == "" {
		return p, errors.New("client-not-found")
	}
	if ep, e := c.Endpoint(transport, p.Service); e == nil {
		if p.Material["public-profile"], e = retarget(p.Material["public-profile"], p.Service, ep); e != nil {
			return p, e
		}
		if ep.Transport == config.TransportPublicWSS && p.Service == "http" {
			// One GOST command for the plain inner mode: a local proxy forwarding over wss.
			remote := url.URL{Scheme: "wss", User: url.UserPassword(p.Material["username"], p.Material["password"]), Host: net.JoinHostPort(ep.Host, strconv.Itoa(int(ep.Port))), RawQuery: "path=" + config.PublicWSSPath}
			p.Material["gost-command"] = `gost -L http://127.0.0.1:1083 -F "` + remote.String() + `"`
		}
	} else if transport != "" || !errors.Is(e, config.ErrTransportUnavailable) {
		return p, e
	}
	if IsOVPN(p.Service) {
		// A ready inline profile for the official client. Older material without a
		// server fingerprint simply has none.
		var pub struct {
			Endpoint    string `json:"endpoint"`
			Port        int    `json:"port"`
			Fingerprint string `json:"server_fingerprint_sha256"`
		}
		m := p.Material
		if json.Unmarshal([]byte(m["public-profile"]), &pub) == nil {
			if text, e := OVPNProfile(p.Service, pub.Endpoint, pub.Port, pub.Fingerprint, m["username"], m["password"], m["ca"], m["certificate"], m["private-key"]); e == nil {
				m["ovpn"] = text
			}
		}
	}
	return p, nil
}

// retarget points a saved public profile at the endpoint of a transport. Other
// facts (service, keys, server fingerprint) are kept.
func retarget(profile, service string, ep config.Endpoint) (string, error) {
	if profile == "" {
		return "", nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(profile), &m) != nil || m == nil {
		return "", errors.New("client-profile-invalid")
	}
	switch {
	case m["server_public_key"] != nil: // WireGuard: endpoint is host:port
		m["endpoint"] = net.JoinHostPort(ep.Host, strconv.Itoa(int(ep.Port)))
	default:
		m["endpoint"], m["port"] = ep.Host, ep.Port
		if service == "https" {
			m["server_name"] = ep.Host
		}
		switch {
		case ep.Transport != config.TransportPublicWSS:
			delete(m, "transport")
		case service == "http":
			m["transport"], m["path"], m["warning"] = "gost-ws-plain-http-INSECURE", config.PublicWSSPath, PlainWSSWarning
		default:
			m["transport"], m["path"] = "gost-wss-mandatory-inner-https", config.PublicWSSPath
		}
	}
	raw, e := json.Marshal(m)
	return string(raw), e
}

// Revoke removes a client's credentials; stop forwarding BEFORE calling the
// configuration update so failed validation cannot preserve live access.
func Revoke(c config.Config, id string) (config.Config, error) {
	if !config.IDPattern.MatchString(id) {
		return c, errors.New("invalid-client-id")
	}
	raw, _ := json.Marshal(c)
	var out config.Config
	if e := json.Unmarshal(raw, &out); e != nil {
		return c, e
	}
	found := false
	for i := range out.Services {
		s := &out.Services[i]
		peers := s.Peers[:0]
		for _, peer := range s.Peers {
			if peer.ID == id {
				found = true
				continue
			}
			peers = append(peers, peer)
		}
		if len(peers) != len(s.Peers) && len(peers) == 0 {
			s.Enabled = false
		}
		s.Peers = peers
		users := s.Users[:0]
		for _, u := range s.Users {
			if u.ID == id {
				found = true
				continue
			}
			users = append(users, u)
		}
		if len(users) != len(s.Users) && len(users) == 0 {
			s.Enabled = false
			s.Username = ""
			s.PasswordRef = ""
		}
		s.Users = users
	}
	if !found {
		return c, errors.New("client-not-found")
	}
	return out, nil
}

func DeleteMaterial(store *secrets.Store, id string) {
	for _, field := range []string{"password", "private-key", "certificate", "ca", "public-profile"} {
		delete(store.Values, "client-"+id+"-"+field)
	}
}

// ApplyRevocations prevents stale configuration or an ordinary rollback from
// restoring identities whose removal could not finish during an interruption.
func ApplyRevocations(c config.Config, store secrets.Store) config.Config {
	for _, service := range c.Services {
		for _, u := range service.Users {
			if store.Values["revoked-client-"+u.ID] == "1" {
				if next, e := Revoke(c, u.ID); e == nil {
					c = next
				}
			}
		}
		for _, p := range service.Peers {
			if store.Values["revoked-client-"+p.ID] == "1" {
				if next, e := Revoke(c, p.ID); e == nil {
					c = next
				}
			}
		}
	}
	return c
}
