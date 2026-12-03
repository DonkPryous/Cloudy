package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// serviceToggle is the non-interactive `cloudy service enable|disable ID`.
func (c *cli) serviceToggle(dir, id string, enable bool) error {
	if !config.IDPattern.MatchString(id) {
		return errors.New("unknown service id")
	}
	unlock, e := c.stopLock(dir)
	if e != nil {
		return e
	}
	defer unlock()
	cfg, state, e := readStoredWritable(dir)
	if e != nil {
		return e
	}
	i := cfg.ServiceIndex(id)
	if i < 0 {
		return errors.New("service " + id + " is not in the configuration (known: http, https, socks, wireguard, openvpn-udp, openvpn-tcp)")
	}
	cfg.Services[i].Enabled = enable
	if e = config.Validate(cfg); e != nil {
		msg := describeValidation(e)
		if errors.Is(e, config.ErrClientRequired) {
			msg += " Add a client first: cloudy client add NAME --service " + id
		}
		return errors.New("cannot " + map[bool]string{true: "enable", false: "disable"}[enable] + " " + id + ": " + msg)
	}
	if e = writeStored(dir, cfg, state); e != nil {
		return e
	}
	c.say("Service %s %sd. Restart forwarding (cloudy restart) for the change to take effect.", id, map[bool]string{true: "enable", false: "disable"}[enable])
	return nil
}

// clientAdd is `cloudy client add ID --service S`: any service, WireGuard and
// OpenVPN included. It takes the same stop lock as every other state change.
func (c *cli) clientAdd(dir, id, service, endpoint string) error {
	if service == "" {
		return errors.New("--service http|https|socks|wireguard|openvpn-udp|openvpn-tcp required")
	}
	unlock, e := c.stopLock(dir)
	if e != nil {
		return e
	}
	defer unlock()
	store, e := secrets.Load(dir)
	if e != nil {
		return errors.New("private setup required: run cloudy setup first")
	}
	cfg, state, e := readStoredWritable(dir)
	if e != nil {
		return e
	}
	res, e := clients.Add(&cfg, &store, service, id, endpoint, c.now(), c.random)
	if e != nil {
		return e
	}
	if e = config.Validate(cfg); e != nil {
		return errors.New("configuration would be invalid: " + describeValidation(e))
	}
	// Secrets first: an interruption can leave unreferenced material but never
	// grants access without the configuration write.
	if e = secrets.Save(dir, store); e != nil {
		return e
	}
	if e = writeStored(dir, cfg, state); e != nil {
		return e
	}
	c.reportOpenVPNPKI(res)
	if !clients.IsOVPN(service) {
		c.say("Client %q added to %s. Export it with: cloudy client export %s --out FILE", id, service, id)
		return nil
	}
	c.say("Client %q added to %s.", id, service)
	if !cfg.Services[cfg.ServiceIndex(service)].Enabled {
		c.say("The service is still disabled. Enable it with: cloudy service enable %s   (then cloudy start, or cloudy restart if forwarding runs)", service)
	}
	c.say("Export its OpenVPN profile with: cloudy client export %s --out %s.ovpn", id, id)
	return nil
}

// clientExport writes one client's profile for the given transport (empty: the
// only enabled transport that offers its service).
func (c *cli) clientExport(dir, id, out, transport string) error {
	return c.clientExportFormat(dir, id, out, transport, "")
}

func (c *cli) clientExportFormat(dir, id, out, transport, format string) error {
	if format != "" && format != clients.WarpNativeFormat {
		return errors.New("unsupported client profile format")
	}
	if out == "" {
		return errors.New("--out FILE required: client material is written only to a new private file, never printed")
	}
	if _, e := os.Lstat(out); e == nil {
		return errors.New("refusing to overwrite an existing file; choose a new --out path")
	}
	store, e := secrets.Load(dir)
	if e != nil {
		return errors.New("private setup required: run cloudy setup first")
	}
	cfg, _, e := readStored(dir)
	if e != nil {
		return e
	}
	profile, e := clients.ExportVia(cfg, store, id, transport)
	if errors.Is(e, config.ErrTransportChoice) {
		return errors.New("cannot export client: " + "several transports offer " + profile.Service + " (" + strings.Join(cfg.Offering(profile.Service), ", ") + "); choose one with --transport NAME")
	}
	if e != nil {
		return errors.New("cannot export client: " + e.Error())
	}
	var raw []byte
	ovpn := strings.EqualFold(filepath.Ext(out), ".ovpn")
	if format == clients.WarpNativeFormat {
		ep, e := cfg.Endpoint(transport, profile.Service)
		if e != nil {
			return e
		}
		ext, text, e := clients.WarpNativeProfile(profile, ep)
		if e != nil {
			return e
		}
		if !strings.EqualFold(filepath.Ext(out), ext) {
			return errors.New("native WARP profile requires an output filename ending in " + ext)
		}
		raw = []byte(text)
	} else if ovpn {
		// A ready profile for the official OpenVPN client, not the JSON envelope.
		text := profile.Material["ovpn"]
		if text == "" {
			return errors.New("cannot export client: only openvpn-udp and openvpn-tcp clients with a saved server fingerprint have an .ovpn profile; choose another file extension for the JSON export")
		}
		raw = []byte(text)
	} else if raw, e = json.MarshalIndent(profile, "", "  "); e != nil {
		return e
	}
	abs, e := filepath.Abs(out)
	if e != nil {
		return e
	}
	if e = secrets.AtomicWrite(abs, raw); e != nil {
		return e
	}
	c.say("Client profile written to %s (mode 0600). Move it to the client over a trusted channel, then delete this copy.", abs)
	if ovpn && format == "" {
		c.say("Import it into the OpenVPN 2.7 client (Windows: OpenVPN GUI, Import file). It routes all traffic through the phone as the server pushes; add route-nopull plus explicit routes for split tunnelling.")
	}
	return nil
}

func (c *cli) clientRevoke(dir, id string) error {
	unlock, e := c.stopLock(dir)
	if e != nil {
		return e
	}
	defer unlock()
	store, e := secrets.Load(dir)
	if e != nil {
		return errors.New("private setup required: run cloudy setup first")
	}
	cfg, state, e := readStoredWritable(dir)
	if e != nil {
		return e
	}
	candidate, e := clients.Revoke(cfg, id)
	if e != nil {
		return errors.New("cannot revoke: " + e.Error())
	}
	store.Values["revoked-client-"+id] = "1"
	if e = secrets.Save(dir, store); e != nil {
		return e
	}
	if e = writeStored(dir, candidate, state); e != nil {
		return errors.New("revocation recorded but the configuration could not be rewritten; rerun the command")
	}
	clients.DeleteMaterial(&store, id)
	if e = secrets.Save(dir, store); e != nil {
		return errors.New("revoked, but secret cleanup is pending; rerun cloudy client revoke " + id)
	}
	c.say("Client %q revoked. Services left without clients were disabled; start forwarding when ready.", id)
	return nil
}

func (c *cli) clientList(dir string) error {
	cfg, _, e := readStored(dir)
	if e != nil {
		return e
	}
	var lines []string
	for _, s := range cfg.Services {
		for _, u := range s.Users {
			lines = append(lines, u.ID+"\t"+s.ID)
		}
		for _, p := range s.Peers {
			lines = append(lines, p.ID+"\t"+s.ID)
		}
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		c.say("No clients yet. Add one with: cloudy client add NAME --service https")
		return nil
	}
	for _, l := range lines {
		c.say("%s", l)
	}
	return nil
}
