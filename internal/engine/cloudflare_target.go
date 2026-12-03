package engine

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/DonkPryous/Cloudy/internal/config"
	"strings"
)

// validateTunnelTarget checks the credential's immutable target before any
// engine process can use it. Failure never includes supplied credential bytes.
func validateTunnelTarget(token string, target config.Tunnel) error {
	reject := func() error { return errors.New("Cloudflare credential target verification failed") }
	if len(token) == 0 || len(token) > 8192 {
		return reject()
	}
	decoded, e := base64.StdEncoding.DecodeString(token)
	if e != nil {
		return reject()
	}
	var identity struct {
		Account string `json:"a"`
		Tunnel  string `json:"t"`
		Secret  []byte `json:"s"`
	}
	// Provider-managed tunnels currently issue 64-byte secrets; locally created
	// tunnels may use 32. Preserve minimum entropy without assuming one length.
	if e = json.Unmarshal(decoded, &identity); e != nil || len(identity.Secret) < 32 || len(identity.Secret) > 4096 || identity.Account != target.AccountID || !strings.EqualFold(identity.Tunnel, target.TunnelID) {
		return reject()
	}
	return nil
}
