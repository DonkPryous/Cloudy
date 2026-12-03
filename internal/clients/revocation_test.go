package clients

import (
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"testing"
)

func TestRevocationFenceBlocksStaleConfiguration(t *testing.T) {
	c := config.Defaults()
	c.Services[0].Enabled = true
	c.Services[0].Users = []config.User{{ID: "alice", Username: "alice", PasswordRef: "client-alice-password"}}
	s := secrets.Store{Values: map[string]string{"revoked-client-alice": "1", "client-alice-password": "old-fixture"}}
	if _, e := Export(c, s, "alice"); e == nil {
		t.Fatal("revoked stale identity exported")
	}
	fenced := ApplyRevocations(c, s)
	if fenced.Services[0].Enabled || len(fenced.Services[0].Users) != 0 {
		t.Fatal("interrupted revocation restored old identity")
	}
	if !c.Services[0].Enabled || len(c.Services[0].Users) != 1 {
		t.Fatal("fencing mutated source configuration")
	}
}
