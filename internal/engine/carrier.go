package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/config"
)

// RenderCarrier produces the only supported GOST server: a fixed WS byte carrier
// into the existing authenticated TLS HTTP proxy. It has no dynamic target/API.
func RenderCarrier(c config.Config) ([]byte, error) {
	if err := config.Validate(c); err != nil {
		return nil, err
	}
	if !c.Transports.PublicWSS.Enabled {
		return nil, errors.New("public WSS carrier not selected")
	}
	var target uint16
	for _, s := range c.Services {
		if s.ID == "https" && s.Enabled {
			target = s.Port
		}
	}
	if target == 0 {
		return nil, nil
	}
	return json.MarshalIndent(map[string]any{"log": map[string]any{"level": "fatal", "output": "stderr"}, "services": []any{map[string]any{"name": "cloudy-ws-carrier", "addr": fmt.Sprintf("127.0.0.1:%d", config.EffectiveCarrierPort(c.Transports.PublicWSS)), "handler": map[string]any{"type": "tcp"}, "listener": map[string]any{"type": "ws", "metadata": map[string]any{"path": "/ws"}}, "forwarder": map[string]any{"nodes": []any{map[string]any{"name": "inner-tls-proxy", "addr": fmt.Sprintf("127.0.0.1:%d", target)}}}}}}, "", "  ")
}
