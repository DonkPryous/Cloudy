package clients

import (
	"encoding/json"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"strings"
	"testing"
)

func TestExportCannotFollowAdminReference(t *testing.T) {
	c := config.Defaults()
	c.Services[0].Users = []config.User{{ID: "alice", Username: "alice", PasswordRef: "admin-key"}}
	if _, e := Export(c, secrets.Store{Values: map[string]string{"admin-key": "sentinel"}}, "alice"); e == nil {
		t.Fatal("followed administrative reference")
	}
}
func TestExportIsolationAndRevokeLastIdentity(t *testing.T) {
	c := config.Defaults()
	c.Services[0].Enabled = true
	c.Services[0].Users = []config.User{{ID: "alice", Username: "alice", PasswordRef: "client-alice-password"}}
	store := secrets.Store{Values: map[string]string{"client-alice-password": "own", "client-bob-private-key": "other-sentinel", "engine-api": "admin-sentinel"}}
	p, e := Export(c, store, "alice")
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), "sentinel") {
		t.Fatal("cross-client/server secret exported")
	}
	r, e := Revoke(c, "alice")
	if e != nil || r.Services[0].Enabled || len(r.Services[0].Users) != 0 {
		t.Fatal("last identity did not disable listener")
	}
	if len(c.Services[0].Users) != 1 {
		t.Fatal("mutated caller configuration")
	}
}
