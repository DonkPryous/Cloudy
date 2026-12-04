package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/config"
)

// RenderCarrier produces the only supported GOST server: a fixed WS byte carrier
// into the existing authenticated proxy that public-wss carries (the TLS HTTP
// proxy, or the plain HTTP proxy in the insecure inner http mode). It has no
// dynamic target/API.
func RenderCarrier(c config.Config) ([]byte, error) {
	if err := config.Validate(c); err != nil {
		return nil, err
	}
	if !c.Transports.PublicWSS.Enabled {
		return nil, errors.New("public WSS carrier not selected")
	}
	p := c.Transports.PublicWSS
	var target uint16
	for _, s := range c.Services {
		if s.ID == p.Service() && s.Enabled {
			target = s.Port
		}
	}
	if target == 0 {
		return nil, nil
	}
	return json.MarshalIndent(map[string]any{"log": map[string]any{"level": "fatal", "output": "stderr"}, "services": []any{map[string]any{"name": "cloudy-ws-carrier", "addr": fmt.Sprintf("127.0.0.1:%d", config.EffectiveCarrierPort(p)), "handler": map[string]any{"type": "tcp"}, "listener": map[string]any{"type": "ws", "metadata": map[string]any{"path": config.PublicWSSPath}}, "forwarder": map[string]any{"nodes": []any{map[string]any{"name": "inner-" + p.Service() + "-proxy", "addr": fmt.Sprintf("127.0.0.1:%d", target)}}}}}}, "", "  ")
}
