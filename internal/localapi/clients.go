package localapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"net/http"
	"strings"
)

func (s *Server) operation(w http.ResponseWriter, r *http.Request, sessionID string) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/operations/")
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.replays[sessionID] {
		if v.ID == id {
			s.json(w, 200, map[string]any{"id": id, "completed": true, "http_status": v.Status})
			return
		}
	}
	s.fail(w, 404, "operation-not-found")
}

func (s *Server) clientRequest(w http.ResponseWriter, r *http.Request, sessionID string) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/clients/"), "/")
	if len(parts) != 2 || !config.IDPattern.MatchString(parts[0]) || (parts[1] != "export" && parts[1] != "revoke") {
		s.fail(w, 404, "client-operation-not-found")
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if len(key) < 16 || len(key) > 128 {
		s.fail(w, 400, "idempotency-key-required")
		return
	}
	if !s.ownerPassword(w, r, "fresh-owner-authentication-required") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer secrets.Lock()()
	store, e := secrets.Load(s.PrivateDir)
	if e != nil {
		s.fail(w, 503, "private-store-unavailable")
		return
	}
	raw, rev := s.Controller.Config()
	cfg, e := config.Decode(raw)
	if e != nil {
		s.fail(w, 500, "stored-config-invalid")
		return
	}
	query := r.URL.Query()
	sum := sha256.Sum256([]byte(r.URL.Path + "?" + query.Encode()))
	hash := hex.EncodeToString(sum[:])
	if prior, ok := s.replayOf(sessionID, key); ok {
		if prior.Hash != hash {
			s.fail(w, 409, "idempotency-conflict")
			return
		}
		if parts[1] == "export" {
			s.fail(w, 409, "export-already-delivered-use-new-key")
			return
		}
		s.json(w, prior.Status, map[string]any{"completed": true, "operation_id": prior.ID})
		return
	}
	if parts[1] == "export" {
		profile, e := clients.ExportVia(cfg, store, parts[0], query.Get("transport"))
		if errors.Is(e, config.ErrTransportChoice) {
			s.fail(w, 409, config.ErrTransportChoice.Error()) // several transports offer it: choose with ?transport=
			return
		}
		if errors.Is(e, config.ErrTransportUnavailable) {
			s.fail(w, 422, config.ErrTransportUnavailable.Error())
			return
		}
		if e != nil {
			s.fail(w, 404, "client-profile-unavailable")
			return
		}
		var result any = profile
		if format := query.Get("format"); format != "" {
			if format != clients.WarpNativeFormat {
				s.fail(w, 400, "invalid-request")
				return
			}
			ep, e := cfg.Endpoint(query.Get("transport"), profile.Service)
			if e != nil {
				s.fail(w, 422, "transport-unavailable")
				return
			}
			ext, text, e := clients.WarpNativeProfile(profile, ep)
			if e != nil {
				s.fail(w, 422, "client-profile-unavailable")
				return
			}
			result = map[string]string{"extension": ext, "profile": text}
		}
		s.remember(sessionID, key, replay{Hash: hash, Status: 200, ID: secrets.Random()})
		s.json(w, 200, result)
		return
	}
	if status, code := s.revokeClient(r.Context(), store, cfg, rev, parts[0]); status != 0 {
		s.fail(w, status, code)
		return
	}
	id := secrets.Random()
	response := map[string]any{"completed": true, "operation_id": id, "disruption_scope": "all-managed-data-sessions"}
	b, _ := json.Marshal(response)
	s.remember(sessionID, key, replay{Hash: hash, Body: b, Status: 200, ID: id})
	s.json(w, 200, response)
}

// revokeClient removes a client and its material. Forwarding stops first and is
// restored only once the revocation is durable, and only when it was desired. It
// returns the HTTP status and code of a failure, or 0.
func (s *Server) revokeClient(ctx context.Context, store secrets.Store, cfg config.Config, rev uint64, id string) (int, string) {
	candidate, e := clients.Revoke(cfg, id)
	if e != nil {
		return 404, "client-not-found"
	}
	ctx, cancel := context.WithTimeout(ctx, s.mutateLimit())
	defer cancel()
	desired := s.Controller.Snapshot().Desired
	if s.Controller.Stop(ctx) != nil {
		return 500, "revocation-stop-failed"
	}
	store.Values["revoked-client-"+id] = "1"
	if secrets.Save(s.PrivateDir, store) != nil {
		return 503, "revocation-persistence-failed-forwarding-stopped"
	}
	encoded, _ := json.Marshal(candidate)
	if s.Controller.Update(ctx, encoded, rev) != nil {
		return 503, "revocation-pending-forwarding-stopped"
	}
	clients.DeleteMaterial(&store, id)
	if secrets.Save(s.PrivateDir, store) != nil {
		return 503, "revoked-secret-cleanup-pending"
	}
	if desired {
		any := false
		for _, svc := range candidate.Services {
			any = any || svc.Enabled
		}
		if any && s.Controller.Start(ctx) != nil {
			return 503, "revoked-forwarding-restart-failed"
		}
	}
	return 0, ""
}
