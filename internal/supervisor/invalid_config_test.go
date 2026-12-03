package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
)

const (
	unacknowledgedWireGuard = `{"version":1,"services":[{"id":"wireguard","enabled":true,"port":51821,"private_key_ref":"wg-key","peers":[{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.73.0.2/32"]}]}],"cloudflare":{"enabled":true,"mode":"private","token_ref":"cf-token","account_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","tunnel_id":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","virtual_ip":"172.30.255.254","policy_verified":true}}`
	idleConfig              = `{"version":1,"services":[{"id":"http","enabled":false,"port":18080}],"cloudflare":{"enabled":false,"policy_verified":false}}`
)

func decodePrepare(raw json.RawMessage) ([]byte, error) { _, e := config.Decode(raw); return raw, e }

// invalidStored writes the on-disk state a previous controller version left
// behind: forwarding desired, configuration now rejected.
func invalidStored(t *testing.T, stored string) (dir string, before []byte) {
	t.Helper()
	dir = t.TempDir()
	state, _ := json.Marshal(State{Desired: true, Generation: 7, Revision: 3, Config: json.RawMessage(stored)})
	if e := os.WriteFile(filepath.Join(dir, "state.json"), state, 0600); e != nil {
		t.Fatal(e)
	}
	return dir, state
}

func TestInvalidStoredConfigurationStartsStoppedWithMachineCode(t *testing.T) {
	cases := map[string]struct{ stored, code string }{
		"wildcard bind":       {unacknowledgedWireGuard, "wireguard-wildcard-udp-bind-unacknowledged"},
		"transport missing":   {`{"version":1,"services":[{"id":"http","enabled":true,"port":18080,"username":"u","password_ref":"p"}],"cloudflare":{"enabled":false,"policy_verified":false}}`, "transport-missing"},
		"enabled legacy ts":   {`{"version":1,"services":[],"tailscale":{"enabled":true},"cloudflare":{"enabled":false}}`, "tailscale-removed"},
		"enabled legacy exit": {`{"version":1,"services":[{"id":"tailscale-exit","enabled":true}],"cloudflare":{"enabled":false}}`, "tailscale-removed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir, before := invalidStored(t, tc.stored)
			b := &fakeBackend{}
			c, e := New(dir, nil, b, decodePrepare)
			if e != nil {
				t.Fatalf("an invalid stored configuration must not stop the controller: %v", e)
			}
			s := c.Snapshot()
			if s.Desired || s.Observed != "stopped" || s.LastError != "stored-config-invalid:"+tc.code {
				t.Fatalf("snapshot %+v", s)
			}
			if s.ConfigError == nil || s.ConfigError.Code != tc.code || s.ConfigError.Message == "" {
				t.Fatalf("config error %+v", s.ConfigError)
			}
			if raw, _ := c.Config(); string(raw) != tc.stored {
				t.Fatal("stored configuration must stay readable verbatim so the owner can repair it")
			}
			// Every route that could start forwarding stays closed.
			if e = c.Start(context.Background()); !errors.Is(e, ErrStoredConfigInvalid) {
				t.Fatalf("start must be refused: %v", e)
			}
			if e = c.Restart(context.Background()); !errors.Is(e, ErrStoredConfigInvalid) {
				t.Fatalf("restart must be refused: %v", e)
			}
			if e = c.Stop(context.Background()); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			c.Run(ctx) // one supervisor tick: desired is false, so nothing may start
			cancel()
			if b.starts != 0 || c.Snapshot().Observed != "stopped" {
				t.Fatalf("forwarding started with an invalid configuration: starts=%d", b.starts)
			}
			after, e := os.ReadFile(filepath.Join(dir, "state.json"))
			if e != nil || string(after) != string(before) {
				t.Fatal("the stored state file was silently rewritten")
			}
			if _, e = os.Stat(filepath.Join(dir, "engine.json")); e == nil {
				t.Fatal("engine input written for an invalid configuration")
			}
		})
	}
}

func TestOwnerRepairsInvalidStoredConfigurationWithUpdate(t *testing.T) {
	dir, _ := invalidStored(t, unacknowledgedWireGuard)
	b := &fakeBackend{}
	c, e := New(dir, nil, b, decodePrepare)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	rev := c.Snapshot().Revision
	// A candidate that is still invalid changes nothing.
	if e = c.Update(ctx, json.RawMessage(unacknowledgedWireGuard), rev); !errors.Is(e, config.ErrWildcardUDPBind) {
		t.Fatalf("still-invalid candidate: %v", e)
	}
	if c.Snapshot().ConfigError == nil || c.Snapshot().Revision != rev {
		t.Fatal("a rejected repair must leave the controller in the invalid state")
	}
	if e = c.Update(ctx, json.RawMessage(idleConfig), rev+1); e == nil || e.Error() != "revision-conflict" {
		t.Fatalf("stale revision accepted: %v", e)
	}
	// A valid configuration repairs the controller but does not start forwarding.
	if e = c.Update(ctx, json.RawMessage(idleConfig), rev); e != nil {
		t.Fatal(e)
	}
	s := c.Snapshot()
	if s.ConfigError != nil || s.LastError != "" || s.Desired || s.Observed != "stopped" || s.Revision != rev+1 || b.starts != 0 {
		t.Fatalf("after repair: %+v starts=%d", s, b.starts)
	}
	if _, e = os.Stat(filepath.Join(dir, "known-good.json")); e == nil {
		t.Fatal("the invalid configuration must never be recorded as known-good")
	}
	persisted, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if !strings.Contains(string(persisted), `"http"`) || strings.Contains(string(persisted), "wireguard") {
		t.Fatalf("repair not persisted: %s", persisted)
	}
	// Forwarding is started explicitly, never as a side effect of the repair.
	if e = c.Start(ctx); e != nil || b.starts != 1 || c.Snapshot().Observed != "running" {
		t.Fatalf("explicit start after repair failed: %v", e)
	}
	_ = c.Shutdown(ctx)
}

func TestUpdateDropsDisabledLegacyTailscaleFromPersistedConfiguration(t *testing.T) {
	b := &fakeBackend{}
	c, e := New(t.TempDir(), json.RawMessage(idleConfig), b, decodePrepare)
	if e != nil {
		t.Fatal(e)
	}
	legacy := `{"version":1,"services":[{"id":"http","enabled":false,"port":18080},{"id":"tailscale-exit","enabled":false}],"tailscale":{"enabled":false,"hostname":"cloudy","tag":"tag:cloudy"},"cloudflare":{"enabled":false,"policy_verified":false}}`
	if e = c.Update(context.Background(), json.RawMessage(legacy), 1); e != nil {
		t.Fatal(e)
	}
	raw, _ := c.Config()
	if strings.Contains(string(raw), "tailscale") {
		t.Fatalf("legacy elements persisted: %s", raw)
	}
	// An enabled legacy transport is not a valid candidate.
	enabled := strings.Replace(legacy, `"tailscale":{"enabled":false`, `"tailscale":{"enabled":true`, 1)
	if e = c.Update(context.Background(), json.RawMessage(enabled), 2); !errors.Is(e, config.ErrTailscaleRemoved) {
		t.Fatalf("enabled legacy transport accepted: %v", e)
	}
}

func TestStoredLegacyDisabledTailscaleLoadsAsValid(t *testing.T) {
	legacy := `{"version":1,"services":[{"id":"tailscale-exit","enabled":false}],"tailscale":{"enabled":false},"cloudflare":{"enabled":false}}`
	dir, _ := invalidStored(t, legacy)
	c, e := New(dir, nil, &fakeBackend{}, decodePrepare)
	if e != nil {
		t.Fatal(e)
	}
	if s := c.Snapshot(); s.ConfigError != nil || !s.Desired {
		t.Fatalf("disabled legacy remnants must not invalidate the configuration: %+v", s)
	}
}
