// cloudy-provision creates one client's isolated material while the controller is stopped.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"os"
	"path/filepath"
	"time"
)

func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "cloudy-provision:", e)
		os.Exit(1)
	}
}
func run(args []string) error {
	f := flag.NewFlagSet("cloudy-provision", flag.ContinueOnError)
	dir := f.String("dir", "", "private controller data directory")
	id := f.String("id", "", "unique short client ID")
	service := f.String("service", "", "http|https|socks|wireguard|openvpn-udp|openvpn-tcp")
	endpoint := f.String("endpoint", "", "phone private endpoint hostname/IP")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if *dir == "" || !config.IDPattern.MatchString(*id) || len(*id) > 13 {
		return errors.New("private dir and unique client ID (1..13 characters) required")
	}
	if !validEndpoint(*endpoint) {
		return errors.New("endpoint must be a hostname or IP without scheme/port")
	}
	st, e := os.Lstat(*dir)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("private setup directory required")
	}
	unlock, e := lockFile(filepath.Join(*dir, "controller.lock"))
	if e != nil {
		return errors.New("stop controller before provisioning")
	}
	defer unlock()
	var state *supervisor.State
	var raw []byte
	stateRaw, stateErr := os.ReadFile(filepath.Join(*dir, "state.json"))
	if stateErr == nil {
		state = &supervisor.State{}
		if e = json.Unmarshal(stateRaw, state); e != nil {
			return errors.New("canonical state invalid")
		}
		raw = state.Config
	} else if os.IsNotExist(stateErr) {
		raw, e = os.ReadFile(filepath.Join(*dir, "config.json"))
		if e != nil {
			return errors.New("configuration unavailable")
		}
	} else {
		return errors.New("canonical state unavailable")
	}
	cfg, e := config.Decode(raw)
	if e != nil {
		return e
	}
	store, e := secrets.Load(*dir)
	if e != nil {
		return errors.New("secret store unavailable")
	}
	if store.Values["revoked-client-"+*id] == "1" {
		return errors.New("client ID revoked; choose a new unique ID")
	}
	if e = provision(&cfg, &store, *id, *service, *endpoint); e != nil {
		return e
	}
	if e = config.Validate(cfg); e != nil {
		return e
	}
	// New secret material is durable first. An interruption may leave unreferenced
	// private material, but cannot grant access without the configuration write.
	if e = secrets.Save(*dir, store); e != nil {
		return e
	}
	raw, e = json.MarshalIndent(cfg, "", "  ")
	if e != nil {
		return e
	}
	if state != nil {
		state.Config = raw
		state.Revision++
		state.Generation++
		canonical, e := json.Marshal(state)
		if e != nil {
			return e
		}
		if e = secrets.AtomicWrite(filepath.Join(*dir, "state.json"), canonical); e != nil {
			return e
		}
	}
	if e = secrets.AtomicWrite(filepath.Join(*dir, "config.json"), raw); e != nil {
		return e
	}
	fmt.Println("Client provisioned. Export through the authenticated owner API; services remain at their previous desired state.")
	return nil
}
func validEndpoint(s string) bool { return clients.ValidEndpoint(s) }
func provision(c *config.Config, s *secrets.Store, id, service, endpoint string) error {
	if !validEndpoint(endpoint) {
		return errors.New("invalid client parameters")
	}
	if !clients.IsOVPN(service) {
		_, e := clients.Add(c, s, service, id, endpoint, time.Now(), secrets.Random)
		return e
	}
	// OpenVPN is issued from an issuing CA that already exists in the protected
	// store. This tool never invents a CA: a missing or off-phone CA is BLOCKED.
	// The phone-only flow (cloudy configure, cloudy client add) creates the CA first.
	if e := clients.CheckNew(c, s, id); e != nil {
		return e
	}
	i := c.ServiceIndex(service)
	if i < 0 {
		return errors.New("unknown service")
	}
	if len(c.Services[i].Users) >= 16 {
		return errors.New("client limit reached")
	}
	return clients.IssueOVPNClient(s, &c.Services[i], id, endpoint, time.Now(), secrets.Random)
}
