package main

import (
	"errors"
	"os"
	"strconv"
	"strings"

	"github.com/DonkPryous/Cloudy/internal/admin"
	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
)

const openvpnNote = `OpenVPN note: the engine listens on loopback only and is reached through the
enabled transports. Cloudy generates its certificate authority, the server
certificate and the client certificates on this phone (no Windows step needed).`

const wireguardWarning = `WireGuard note: the pinned userspace WireGuard endpoint cannot be limited to
loopback. Its UDP port (default 51821) listens on EVERY network interface of
this phone (Wi-Fi, mobile data and LAN). Only peers holding a registered key can
use it, but the port is reachable from any network the phone is on.`

const transportMenu = `
Transports (any combination):
  1  private     Cloudflare One/WARP clients reach the phone on a private address
  2  public-wss  any client reaches https://HOST/ws through a public Cloudflare hostname (one proxy: HTTPS, or plain HTTP)
  3  direct      no Cloudflare: your router forwards ports to the phone, or your own VPS relays them`

const publicWSSInner = `Inner protection behind the public hostname:
  1  TLS with private CA (recommended)   the HTTPS proxy; Cloudflare sees only encrypted bytes
  2  plain HTTP proxy (NOT secure)       one GOST command: gost -L http://127.0.0.1:1083 -F "wss://USER:PASS@HOST:443?path=/ws"`

const publicWSSPlain = `The plain HTTP proxy is NOT secure. Cloudflare terminates the outer TLS and can see
the proxy username and password, the CONNECT targets and any traffic that is not
itself TLS. With ws:// on port 80 everything, credentials included, is plaintext
on the Internet. The public hostname is reachable by anyone, so use a long random
password (Cloudy generates one for each client).`

const directExposure = `Direct transport: the selected services are reachable from OUTSIDE Cloudflare. With a
router (lan) the router's port forwards put them on the Internet; with a VPS
relay the VPS does. Anyone who can reach the address can try your credentials,
so use strong ones. The management panel and engine API never go through any
transport. Inside Podroid the lan variant needs Podroid port forwards and is not
supported yet; the VPS relay works there (it only makes outbound connections).`

const directCleartext = `http and socks send their proxy username and password unencrypted. Anyone on the
path to the router or VPS can read them. https, OpenVPN and WireGuard encrypt them.`

const setupMenu = `
How much do you want to be asked?
  1  quick   defaults for ports and names: only the essential questions (HTTPS and SOCKS5 proxies)
  2  full    every question: all services, ports, the virtual IP, public ports`

const tokenHelp = `A connector token comes from Cloudflare (it is optional: the direct transport needs none):
  1. Log in at https://dash.cloudflare.com and open Zero Trust > Networks > Tunnels.
  2. Open your Cloudy tunnel, or create one (connector: Cloudflared), and copy the token
     from the install command on its page (the long text after --token or "service install").
  3. Paste it here, or save it in a file only you can read (mode 0600) and answer 2.
Cloudy cannot enroll your devices or set the WARP and Gateway policy for the private
transport, and it never changes your tunnels or DNS: do that in the same dashboard.`

// askQuick asks whether to run the quick setup or the full guided configuration.
func (c *cli) askQuick() (bool, error) {
	c.say("%s", setupMenu)
	n, e := c.askNumbers("Setup", []int{1}, 2, true)
	if e != nil {
		return false, e
	}
	return n[0] == 1, nil
}

// configure is the interactive guided configuration. It changes nothing until
// every answer is collected and the result validates.
func (c *cli) configure(dir, tokenFile string) error {
	return c.configureWith(dir, tokenFile, false, false)
}

// configureWith is configure with an optional reset: when reset is true the stored
// configuration is replaced by the defaults (an unreadable one cannot be edited),
// while the secret store is untouched. With quick set it asks only the essential
// questions: defaults are taken for ports, the virtual IP, the direct services and
// public ports and the first client names, and only the HTTPS and SOCKS5 proxies
// are enabled; the other services stay as they are.
func (c *cli) configureWith(dir, tokenFile string, reset, quick bool) error {
	unlock, e := c.stopLock(dir)
	if e != nil {
		return e
	}
	defer unlock()
	store, e := secrets.Load(dir)
	if e != nil {
		return errors.New("private setup required: run cloudy setup first")
	}
	var cfg config.Config
	var state *supervisor.State
	if reset {
		_, st, raw, e := readStoredRaw(dir)
		if raw == nil {
			return e // no canonical state or configuration at all: nothing to reset
		}
		c.say("--reset replaces the stored configuration (services, ports, the clients it lists and the transports) with the defaults. Secrets stay stored, but a client that is no longer listed has to be added again under a new name.")
		ok, e := c.confirmYes("Replace the stored configuration?")
		if e != nil {
			return e
		}
		if !ok {
			return errors.New("reset not confirmed; nothing was changed")
		}
		cfg, state = config.Defaults(), st
	} else if cfg, state, e = readStoredWritable(dir); e != nil {
		return e
	}
	have := map[string]bool{}
	for _, s := range cfg.Services {
		have[s.ID] = true
	}
	for _, s := range config.Defaults().Services {
		if !have[s.ID] {
			cfg.Services = append(cfg.Services, s)
		}
	}
	values := map[string]string{}
	for k, v := range store.Values {
		values[k] = v
	}
	store.Values = values // work on a copy; nothing is saved before validation

	c.say("Cloudy guided configuration. Nothing is saved until the final step.")
	picked, e := c.askTransports(cfg.Transports)
	if e != nil {
		return e
	}
	if tokenFile != "" && picked[config.TransportPrivate] && picked[config.TransportPublicWSS] {
		return errors.New("--token-file holds one connector token; configure the private and public-wss transports one at a time, or answer the token prompts")
	}
	t := &cfg.Transports
	t.Private.Enabled, t.PublicWSS.Enabled, t.Direct.Enabled = false, false, false
	if picked[config.TransportPrivate] {
		if e = c.askPrivate(&cfg, &store, tokenFile, quick); e != nil {
			return e
		}
	}
	if picked[config.TransportPublicWSS] {
		if e = c.askPublicWSS(&cfg, &store, tokenFile, quick); e != nil {
			return e
		}
		c.say("\nPublic WSS carries a TCP proxy only: it offers just the %s. The other services are offered only by the other transports you selected.", config.ServiceLabels[cfg.Transports.PublicWSS.Service()])
	}
	if picked[config.TransportDirect] {
		d, e := c.askDirect(cfg, quick)
		if e != nil {
			return e
		}
		created, e := admin.SetDirect(&cfg, &store, d)
		if e != nil {
			return e
		}
		if created {
			c.say("A WireGuard key pair for the phone was generated; the VPS snippet below carries its public key.")
		}
	}
	hosts := cfg.Hosts()

	var created []string
	for _, id := range config.ServiceOrder {
		svc := &cfg.Services[cfg.ServiceIndex(id)]
		if len(cfg.Offering(id)) == 0 {
			if svc.Enabled {
				svc.Enabled = false
				c.say("Disabled %s (no selected transport offers it).", config.ServiceLabels[id])
			}
			continue
		}
		if quick && id != "https" && id != "socks" {
			continue // the other services need peers or certificates: the full guide asks for them
		}
		c.say("\n%s", config.ServiceLabels[id])
		if !quick {
			more, e := c.askService(id, svc)
			if e != nil {
				return e
			}
			if !more {
				continue
			}
		}
		svc.Enabled = true
		if clients.IsOVPN(id) {
			if e = c.setupOpenVPN(&cfg, &store, svc, &created); e != nil {
				return e
			}
			continue
		}
		if id == "https" {
			prepared, e := admin.PrepareService(&cfg, &store, id, c.now())
			if e != nil {
				return e
			}
			if prepared.HTTPSGenerated {
				c.say("A new private certificate authority and server certificate for %s were generated. Existing HTTPS clients must export their profile again.", strings.Join(hosts, ", "))
			}
		}
		if len(svc.Users) == 0 && (svc.Username == "" || svc.PasswordRef == "") {
			client := "me-" + id
			if !quick {
				if client, e = c.ask("Name for the first "+id+" client (a-z, 0-9, -; at most 13 characters)", client); e != nil {
					return e
				}
			}
			if _, e = clients.Add(&cfg, &store, id, client, "", c.now(), c.random); e != nil {
				return e
			}
			created = append(created, client)
		}
	}
	if e = config.Validate(cfg); e != nil {
		return errors.New("the answers do not form a valid configuration; nothing was changed: " + describeValidation(e))
	}
	if e = secrets.Save(dir, store); e != nil {
		return e
	}
	if e = writeStored(dir, cfg, state); e != nil {
		return e
	}
	c.say("\nConfiguration saved. Secret values were stored privately and are not shown.")
	for _, id := range created {
		file := "FILE"
		for _, s := range cfg.Services {
			for _, u := range s.Users {
				if u.ID == id && clients.IsOVPN(s.ID) {
					file = id + ".ovpn"
				}
			}
		}
		c.say("Client %q created. Export its credentials to a private file with: cloudy client export %s --out %s   (add --transport NAME when several transports offer it)", id, id, file)
	}
	if cfg.Transports.Direct.Enabled {
		guide, e := directGuide(cfg, store)
		if e != nil {
			return e
		}
		c.say("\n%s", guide)
	}
	c.say("Start forwarding with: cloudy start   (panel: http://127.0.0.1:18888)")
	return nil
}

// askService asks whether to enable a service and on which port. It reports
// whether the caller should go on to set the service up: false when the service
// stays disabled or (WireGuard) still lacks a peer.
func (c *cli) askService(id string, svc *config.Service) (bool, error) {
	if id == "wireguard" {
		c.say("%s", wireguardWarning)
	}
	if clients.IsOVPN(id) {
		c.say("%s", openvpnNote)
	}
	enable, e := c.askYes("Enable "+config.ServiceLabels[id]+"?", svc.Enabled)
	if e != nil {
		return false, e
	}
	if !enable {
		svc.Enabled = false
		if id == "wireguard" {
			svc.WildcardUDPBindAccepted = false
		}
		return false, nil
	}
	port, e := c.ask("Port", strconv.Itoa(int(svc.Port)))
	if e != nil {
		return false, e
	}
	p, pe := strconv.Atoi(port)
	if pe != nil || p < 1024 || p > 65535 {
		return false, errors.New("port must be a number from 1024 to 65535")
	}
	svc.Port = uint16(p)
	if id != "wireguard" {
		return true, nil
	}
	accepted, e := c.confirmYes("Accept that WireGuard listens on all phone interfaces?")
	if e != nil {
		return false, e
	}
	svc.WildcardUDPBindAccepted = accepted
	svc.Enabled = accepted && len(svc.Peers) > 0
	if !accepted {
		c.say("WireGuard stays disabled.")
	} else if !svc.Enabled {
		c.say("Acknowledgement recorded. WireGuard needs a peer first: cloudy client add NAME --service wireguard, then cloudy service enable wireguard.")
	}
	return false, nil
}

// askNumbers asks for numbers from 1 to n separated by commas or spaces. With
// single exactly one is required. def is the answer for an empty line.
func (c *cli) askNumbers(prompt string, def []int, n int, single bool) ([]int, error) {
	shown := make([]string, len(def))
	for i, d := range def {
		shown[i] = strconv.Itoa(d)
	}
	for i := 0; i < 5; i++ {
		answer, e := c.ask(prompt, strings.Join(shown, ","))
		if e != nil {
			return nil, e
		}
		var picked []int
		ok := true
		for _, field := range strings.FieldsFunc(answer, func(r rune) bool { return r == ',' || r == ' ' }) {
			v, pe := strconv.Atoi(field)
			if pe != nil || v < 1 || v > n {
				ok = false
				break
			}
			if !containsInt(picked, v) {
				picked = append(picked, v)
			}
		}
		if ok && len(picked) > 0 && (!single || len(picked) == 1) {
			return picked, nil
		}
		c.say("Please answer with %s from 1 to %d.", map[bool]string{true: "one number", false: "numbers separated by commas"}[single], n)
	}
	return nil, errors.New("no valid answer given")
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// askTransports asks which transports to enable; the default is what is enabled
// now (the private transport on a first run).
func (c *cli) askTransports(old config.Transports) (map[string]bool, error) {
	names := []string{config.TransportPrivate, config.TransportPublicWSS, config.TransportDirect}
	var def []int
	for i, on := range []bool{old.Private.Enabled, old.PublicWSS.Enabled, old.Direct.Enabled} {
		if on {
			def = append(def, i+1)
		}
	}
	if len(def) == 0 {
		def = []int{1}
	}
	c.say("%s", transportMenu)
	picked, e := c.askNumbers("Transports to enable (numbers, for example 1,3)", def, len(names), false)
	if e != nil {
		return nil, e
	}
	out := map[string]bool{}
	for _, n := range picked {
		out[names[n-1]] = true
	}
	return out, nil
}

// askToken reads and checks a Cloudflare connector token (a stored one may be kept).
// The same secret references the provisioned profiles use (privatesetup/publicsetup)
// make a re-run reuse them.
func (c *cli) askToken(store secrets.Store, ref, tokenFile string) (string, error) {
	token, e := c.readToken(store, ref, tokenFile)
	if e != nil {
		return "", e
	}
	account, tunnel, e := admin.ParseConnectorToken(token)
	if e != nil {
		return "", e
	}
	c.say("Connector token accepted (account %s…, tunnel %s…).", account[:6], tunnel[:8])
	return token, nil
}

// confirmPolicy asks the owner to confirm the Cloudflare access policy of a transport.
func (c *cli) confirmPolicy(what string) (bool, error) {
	c.say("\nPolicy check. Cloudy cannot see your Cloudflare dashboard, so you must confirm it.\n%s", what)
	ok, e := c.confirmYes("Have you verified this policy?")
	if e == nil && !ok {
		e = errors.New("policy not confirmed; nothing was changed (verify the policy, then run cloudy configure again)")
	}
	return ok, e
}

// askPrivate collects the private transport into cfg. The token goes into store, which
// the caller saves only once the whole configuration validates.
func (c *cli) askPrivate(cfg *config.Config, store *secrets.Store, tokenFile string, quick bool) error {
	c.say("\nPrivate transport (Cloudflare One/WARP)")
	token, e := c.askToken(*store, admin.PrivateTokenRef, tokenFile)
	if e != nil {
		return e
	}
	vip := cfg.Transports.Private.VirtualIP
	if vip == "" {
		vip = admin.DefaultVirtualIP
	}
	if !quick {
		if vip, e = c.ask("Private virtual IP the phone answers on", vip); e != nil {
			return e
		}
	}
	if e = admin.SetPrivate(cfg, store, admin.PrivateInput{Token: token, VirtualIP: vip}); e != nil {
		return e
	}
	cfg.Transports.Private.PolicyVerified, e = c.confirmPolicy("Only your own enrolled devices may reach " + cfg.Transports.Private.VirtualIP + " through the tunnel (Zero Trust device enrollment and Gateway/Access policy).")
	return e
}

// askPublicWSS collects the public-wss transport. The quick setup keeps the
// recommended TLS inner proxy; the full guide also offers the insecure plain one.
func (c *cli) askPublicWSS(cfg *config.Config, store *secrets.Store, tokenFile string, quick bool) error {
	c.say("\nPublic WSS transport (public Cloudflare hostname)")
	old := cfg.Transports.PublicWSS
	token, e := c.askToken(*store, admin.PublicTokenRef, tokenFile)
	if e != nil {
		return e
	}
	host, e := c.ask("Public hostname routed to this tunnel (already exists in Cloudflare DNS)", old.Hostname)
	if e != nil {
		return e
	}
	c.say("Check the origin service for this hostname in Cloudflare (Networks > Tunnels > your tunnel > Public hostname > Service).")
	ps, e := c.ask("Port from that origin service (http://127.0.0.1:PORT)", strconv.Itoa(int(config.EffectiveCarrierPort(old))))
	if e != nil {
		return e
	}
	port, pe := strconv.Atoi(ps)
	if pe != nil {
		port = -1 // refused by SetPublicWSS with its message
	}
	in := admin.PublicWSSInput{Token: token, Hostname: host, CarrierPort: port}
	if !quick {
		c.say("%s", publicWSSInner)
		def := 1
		if old.Inner == config.PublicWSSInnerHTTP {
			def = 2
		}
		n, e := c.askNumbers("Inner protection", []int{def}, 2, true)
		if e != nil {
			return e
		}
		if n[0] == 2 {
			c.say("\n%s", publicWSSPlain)
			if in.InsecureAccepted, e = c.confirmYes("Use the plain HTTP proxy anyway?"); e != nil {
				return e
			}
			if !in.InsecureAccepted {
				return errors.New("plain HTTP inner proxy not confirmed; nothing was changed (choose 1 for the TLS proxy)")
			}
			in.Inner = config.PublicWSSInnerHTTP
		}
	}
	if e = admin.SetPublicWSS(cfg, store, in); e != nil {
		return e
	}
	cfg.Transports.PublicWSS.PolicyVerified, e = c.confirmPolicy("Only intended traffic may reach " + cfg.Transports.PublicWSS.Hostname + ": Access must not intercept the " + config.PublicWSSPath + " WebSocket path, and the inner proxy credentials are the real gate.")
	return e
}

// askDirect collects the direct transport: variant, addresses, services, public
// ports and the typed acknowledgements.
func (c *cli) askDirect(cfg config.Config, quick bool) (config.Direct, error) {
	old := cfg.Transports.Direct
	d := config.Direct{Enabled: true, Variant: config.DirectLAN}
	c.say("\nDirect transport\n  1  router/LAN   the phone listens on its LAN address; your router forwards ports to it\n  2  own VPS      the phone keeps an outbound WireGuard tunnel to your VPS, which forwards public ports into it")
	defVariant := 1
	if old.Variant == config.DirectVPSRelay {
		defVariant = 2
	}
	variant, e := c.askNumbers("Variant", []int{defVariant}, 2, true)
	if e != nil {
		return old, e
	}
	if variant[0] == 1 {
		listen := old.Listen
		if listen == "" {
			listen = c.suggestListen()
		}
		if d.Listen, e = c.ask("Phone address the services listen on (one specific address, not 0.0.0.0)", listen); e != nil {
			return old, e
		}
	} else {
		d.Variant = config.DirectVPSRelay
		if d.Relay, e = c.askRelay(old.Relay); e != nil {
			return old, e
		}
	}
	advertise := old.Advertise
	if advertise == "" {
		advertise = d.Listen
	}
	prompt := "Host or IP clients connect to (the router's public address or DNS name)"
	if d.Variant == config.DirectVPSRelay {
		prompt = "Host or IP clients connect to (the VPS's public address or DNS name)"
	}
	if d.Advertise, e = c.ask(prompt, advertise); e != nil {
		return old, e
	}

	if quick {
		d.Services, d.PublicPorts = old.Services, old.PublicPorts
	} else if e = c.askDirectServices(cfg, old, &d); e != nil {
		return old, e
	}

	c.say("\n%s", directExposure)
	if d.ExposureAccepted, e = c.confirmYes("Do you accept this exposure?"); e != nil {
		return old, e
	}
	if !d.ExposureAccepted {
		return old, errors.New("direct exposure not confirmed; nothing was changed")
	}
	if d.Offers("http") || d.Offers("socks") {
		c.say("\n%s", directCleartext)
		if d.CleartextAccepted, e = c.confirmYes("Offer http/socks on direct anyway?"); e != nil {
			return old, e
		}
		if !d.CleartextAccepted {
			var kept []string
			for _, id := range d.Services {
				if id != "http" && id != "socks" {
					kept = append(kept, id)
				}
			}
			if len(kept) == 0 {
				return old, errors.New("no service is left for the direct transport; nothing was changed")
			}
			d.Services = kept
			c.say("http and socks are not offered on direct.")
		}
	}
	return d, nil
}

// askDirectServices collects the services offered on direct and their public ports.
func (c *cli) askDirectServices(cfg config.Config, old config.Direct, d *config.Direct) error {
	var defServices []int
	for i, id := range config.ServiceOrder {
		if old.Offers(id) {
			defServices = append(defServices, i+1)
		}
	}
	c.say("\nServices offered on direct (https, openvpn and wireguard encrypt credentials; http and socks do not):")
	for i, id := range config.ServiceOrder {
		c.say("  %d  %s", i+1, config.ServiceLabels[id])
	}
	chosen, e := c.askNumbers("Services (numbers, for example 2,4,5,6)", defServices, len(config.ServiceOrder), false)
	if e != nil {
		return e
	}
	for _, n := range chosen {
		d.Services = append(d.Services, config.ServiceOrder[n-1])
	}
	same, e := c.askYes("Does the router/VPS expose the same port numbers as the services use?", len(old.PublicPorts) == 0)
	if e != nil {
		return e
	}
	if !same {
		d.PublicPorts = map[string]uint16{}
		for _, id := range d.Services {
			svc := cfg.Services[cfg.ServiceIndex(id)]
			ps, e := c.ask("Public port for "+config.ServiceLabels[id], strconv.Itoa(int(old.PublicPort(id, svc.Port))))
			if e != nil {
				return e
			}
			port, pe := strconv.Atoi(ps)
			if pe != nil || port < 1 || port > 65535 {
				return errors.New("a public port must be a number from 1 to 65535")
			}
			d.PublicPorts[id] = uint16(port)
		}
	}
	return nil
}

// askRelay collects the VPS WireGuard details; admin.SetDirect creates the phone's key pair.
func (c *cli) askRelay(old config.Relay) (config.Relay, error) {
	r := old
	var e error
	if r.Endpoint, e = c.ask("VPS WireGuard endpoint (host:port)", old.Endpoint); e != nil {
		return old, e
	}
	if r.ServerPublicKey, e = c.ask("VPS WireGuard server public key (base64)", old.ServerPublicKey); e != nil {
		return old, e
	}
	address := old.Address
	if address == "" {
		address = "10.99.0.2/24"
	}
	if r.Address, e = c.ask("Phone tunnel address with the tunnel's subnet prefix", address); e != nil {
		return old, e
	}
	return r, nil
}

// suggestListen proposes the phone's private IPv4 address (the LAN address),
// or nothing when there is none.
func (c *cli) suggestListen() string {
	addresses, e := c.addresses()
	if e != nil {
		return ""
	}
	for _, a := range addresses {
		if a.Is4() && a.IsPrivate() {
			return a.String()
		}
	}
	return ""
}

// readTokenFile reads a connector token from a private file.
func readTokenFile(file string) (string, error) {
	if e := checkPrivateFile(file); e != nil {
		return "", e
	}
	b, e := os.ReadFile(file)
	if e != nil {
		return "", errors.New("cannot read token file")
	}
	return strings.TrimSpace(string(b)), nil
}

// readToken obtains the connector token from a private file (--token-file or the
// prompt's choice 2), the stored secret (when the owner keeps it) or a hidden
// prompt (choice 1: just paste it). Choice 3 explains where to get one. It is
// never echoed.
func (c *cli) readToken(store secrets.Store, ref, file string) (string, error) {
	if file != "" {
		return readTokenFile(file)
	}
	if existing := store.Values[ref]; existing != "" {
		keep, e := c.askYes("A connector token is already stored. Keep it?", true)
		if e != nil {
			return "", e
		}
		if keep {
			return existing, nil
		}
	}
	for i := 0; i < 5; i++ {
		token, e := c.secret("Connector token (paste it, hidden; 2 = read it from a file, 3 = how to get one): ")
		if e != nil {
			return "", e
		}
		switch token = strings.TrimSpace(token); token {
		case "2":
			path, e := c.ask("Token file (a private file, mode 0600)", "")
			if e != nil {
				return "", e
			}
			return readTokenFile(path)
		case "3":
			c.say("%s", tokenHelp)
		default:
			return token, nil
		}
	}
	return "", errors.New("no connector token given")
}
