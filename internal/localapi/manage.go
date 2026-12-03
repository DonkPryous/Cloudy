package localapi

// The graphical equivalent of the numbered installer: transports, services and
// clients. Every handler decodes a strict body, edits copies of the stored
// configuration and secrets through internal/admin and internal/clients (the code
// the command line uses), validates, and applies through Controller.Update, so a
// change restarts forwarding exactly like PUT /api/v1/config. Secrets in a request
// are stored, never echoed.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"sort"

	"github.com/DonkPryous/Cloudy/internal/admin"
	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// decodeBody parses a strict request body: one object, no unknown fields.
func decodeBody(body []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	return len(body) > 0 && d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}

// editFailure maps an edit refused before it was applied: a malformed body is 400, an unknown service or
// transport is 404, any other refusal 422 with its code.
func editFailure(e error) (int, any) {
	code := config.SpecificCode(e)
	switch code {
	case "":
		return refuse(422, "configuration-invalid")
	case "invalid-request":
		return refuse(400, code)
	case "service-not-found", "transport-not-found":
		return refuse(404, code)
	}
	return refuse(422, code)
}

// change applies one edit of the stored configuration and secrets. The secrets are
// saved before the configuration is applied (the engine reads them while preparing
// it) and, when the configuration is refused, only this edit is reverted (unless it was applied after all):
// anything written to the store meanwhile, a revocation marker above all, stays.
func (s *Server) change(ctx context.Context, edit func(*config.Config, *secrets.Store) (map[string]any, error)) (int, any) {
	defer secrets.Lock()()
	raw, rev := s.Controller.Config()
	cfg, e := config.Decode(raw)
	if e != nil {
		return refuse(409, "stored-config-invalid")
	}
	if s.PrivateDir == "" {
		return refuse(503, "private-store-unavailable")
	}
	store, e := secrets.Load(s.PrivateDir)
	if e != nil {
		return refuse(503, "private-store-unavailable")
	}
	work := secrets.Store{OwnerHash: store.OwnerHash, Values: maps.Clone(store.Values)}
	extra, e := edit(&cfg, &work)
	if e == nil {
		e = config.Validate(cfg)
	}
	if e != nil {
		return editFailure(e)
	}
	encoded, _ := json.Marshal(cfg)
	if secrets.Save(s.PrivateDir, work) != nil {
		return refuse(503, "private-store-write-failed")
	}
	if e = s.Controller.Update(ctx, encoded, rev); e != nil {
		if _, now := s.Controller.Config(); now == rev {
			_ = secrets.Revert(s.PrivateDir, store, work) // refused: the previous secrets stay
		}
		return updateFailure(e)
	}
	return s.completed(extra)
}

// setTransport is PUT (enable and configure) and DELETE (disable) of one transport. The HTTPS
// certificate names every address the transports use, so an enabled HTTPS service is prepared
// again afterwards: a changed address re-issues it and the answer tells the owner to export again.
func (s *Server) setTransport(ctx context.Context, method, name string, body []byte) (int, any) {
	if kind, ok := instanceKind(name); !ok || kind != kindTransport {
		return refuse(404, "transport-not-found")
	}
	return s.change(ctx, func(cfg *config.Config, store *secrets.Store) (map[string]any, error) {
		extra, e := editTransport(cfg, store, method, name, body)
		if i := cfg.ServiceIndex("https"); e != nil || i < 0 || !cfg.Services[i].Enabled || len(cfg.Offering("https")) == 0 {
			return extra, e
		}
		prepared, e := admin.PrepareService(cfg, store, "https", s.now())
		if extra == nil {
			extra = map[string]any{}
		}
		maps.Copy(extra, preparedFields(prepared))
		return extra, e
	})
}

func editTransport(cfg *config.Config, store *secrets.Store, method, name string, body []byte) (map[string]any, error) {
	if method == "DELETE" {
		return nil, admin.DisableTransport(cfg, name)
	}
	bad := config.Input("invalid-request", "the request body does not match the transport's fields")
	switch name {
	case config.TransportPrivate:
		var in admin.PrivateInput
		if !decodeBody(body, &in) {
			return nil, bad
		}
		return nil, admin.SetPrivate(cfg, store, in)
	case config.TransportPublicWSS:
		var in admin.PublicWSSInput
		if !decodeBody(body, &in) {
			return nil, bad
		}
		return nil, admin.SetPublicWSS(cfg, store, in)
	}
	var in config.Direct
	if !decodeBody(body, &in) {
		return nil, bad
	}
	created, e := admin.SetDirect(cfg, store, in)
	return map[string]any{"relay_key_created": created}, e
}

// preparedFields reports what enabling a service generated, for the panel to tell the owner.
func preparedFields(p admin.Prepared) map[string]any {
	reissue := p.PKI.Retargeted
	if reissue == nil {
		reissue = []string{}
	}
	return map[string]any{"https_certificate_generated": p.HTTPSGenerated, "openvpn_pki_generated": p.PKI.CAGenerated || p.PKI.ServerIssued, "reissue_required": reissue}
}

// setService is PUT /api/v1/services/{id}: switch, port and the WireGuard acknowledgement.
func (s *Server) setService(ctx context.Context, id string, body []byte) (int, any) {
	var in admin.ServiceInput
	if !decodeBody(body, &in) {
		return refuse(400, "invalid-request")
	}
	return s.change(ctx, func(cfg *config.Config, store *secrets.Store) (map[string]any, error) {
		prepared, e := admin.SetService(cfg, store, id, in, s.now())
		return preparedFields(prepared), e
	})
}

// addClient is POST /api/v1/clients. The credentials are created and stored; they
// leave the controller only through the fresh-authentication export.
func (s *Server) addClient(ctx context.Context, body []byte) (int, any) {
	var in struct {
		Name     string `json:"name"`
		Service  string `json:"service"`
		Endpoint string `json:"endpoint"`
	}
	if !decodeBody(body, &in) {
		return refuse(400, "invalid-request")
	}
	return s.change(ctx, func(cfg *config.Config, store *secrets.Store) (map[string]any, error) {
		res, e := clients.Add(cfg, store, in.Service, in.Name, in.Endpoint, s.now(), secrets.Random)
		fields := preparedFields(admin.Prepared{PKI: res})
		fields["client"] = map[string]string{"id": in.Name, "service": in.Service}
		return fields, e
	})
}

// clientList lists the clients (never their credentials) and the transports that offer each.
func (s *Server) clientList(w http.ResponseWriter) {
	raw, _ := s.Controller.Config()
	cfg, _ := config.Parse(raw)
	list := []map[string]any{}
	for _, svc := range cfg.Services {
		ids := []string{}
		for _, u := range svc.Users {
			ids = append(ids, u.ID)
		}
		for _, p := range svc.Peers {
			ids = append(ids, p.ID)
		}
		sort.Strings(ids)
		for _, id := range ids {
			list = append(list, map[string]any{"id": id, "service": svc.ID, "transports": cfg.Offering(svc.ID)})
		}
	}
	s.json(w, 200, map[string]any{"clients": list})
}

// cloudflare reports which transports need Cloudflare and whether each is set up.
// It reads the stored configuration and secret names only and makes no provider call.
func (s *Server) cloudflare(w http.ResponseWriter) {
	raw, _ := s.Controller.Config()
	cfg, _ := config.Parse(raw)
	var stored secrets.Store
	if s.PrivateDir != "" {
		stored, _ = secrets.Load(s.PrivateDir)
	}
	hint := func(value string, n int) string {
		if len(value) < n {
			return ""
		}
		return value[:n]
	}
	list, configured, off := []map[string]any{}, []string{}, []string{}
	for _, name := range transportNames {
		item := map[string]any{"id": name, "needs_cloudflare": name != config.TransportDirect, "enabled": transportEnabled(cfg, name)}
		if tunnel, ok := cloudflareTunnel(cfg, name); ok {
			item["token_stored"] = tunnel.TokenRef != "" && stored.Values[tunnel.TokenRef] != ""
			item["policy_verified"] = tunnel.PolicyVerified
			item["account_hint"], item["tunnel_hint"] = hint(tunnel.AccountID, 6), hint(tunnel.TunnelID, 8)
			if tunnel.Enabled {
				configured = append(configured, name)
			} else {
				off = append(off, name)
			}
		}
		list = append(list, item)
	}
	s.json(w, 200, map[string]any{"transports": list, "configured": configured, "off": off})
}

// cloudflareTunnel returns the tunnel of a Cloudflare-backed transport.
func cloudflareTunnel(c config.Config, name string) (config.Tunnel, bool) {
	switch name {
	case config.TransportPrivate:
		return c.Transports.Private.Tunnel, true
	case config.TransportPublicWSS:
		return c.Transports.PublicWSS.Tunnel, true
	}
	return config.Tunnel{}, false
}
