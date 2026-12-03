package main

// The opt-in LAN panel of a Podroid-only install. Podroid user port forwards bind
// every phone interface, so reaching the panel from the phone's own browser means
// publishing it to the LAN. The owner decides that consciously: `cloudy panel enable`
// explains it and needs a typed yes, then stores a private CA and server certificate
// in the secret store (the same admin.GeneratePKI as the HTTPS proxy) and the browser
// addresses in panel.json. cloudy-podroid publishes the port only while panel.json
// exists and passes --panel-listen; serve then answers on it over TLS only.

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DonkPryous/Cloudy/internal/admin"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

// panelVMPort is the port the container publishes (packaging/podroid/run.sh passes the same one).
const panelVMPort = 18893

var panelSecrets = []string{"panel-ca", "panel-cert", "panel-key"}

// readPanel returns the browser addresses (host:port) stored by `cloudy panel enable`.
func readPanel(dir string) ([]string, error) {
	raw, e := os.ReadFile(filepath.Join(dir, "panel.json"))
	if e != nil {
		return nil, errors.New("the panel is not enabled: run cloudy panel enable")
	}
	var p struct {
		Hosts []string `json:"hosts"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || len(p.Hosts) == 0 {
		return nil, errors.New("panel.json is invalid: run cloudy panel enable again")
	}
	for _, h := range p.Hosts {
		if _, e := panelName(h); e != nil {
			return nil, e
		}
	}
	return p.Hosts, nil
}

// panelName checks a browser address (host:port, port 1024-65535) and returns its host.
func panelName(hostport string) (string, error) {
	host, port, e := net.SplitHostPort(hostport)
	n, pe := strconv.Atoi(port)
	if e != nil || pe != nil || n < 1024 || n > 65535 || !config.ValidHost(host) {
		return "", errors.New("invalid panel address " + strconv.Quote(hostport))
	}
	return host, nil
}

// panelListener opens the remote panel's port and returns it with its TLS 1.3 configuration (the stored
// certificate); the caller serves TLS through localapi.Server.TLSListener, which never serves plain HTTP.
func panelListener(dir, addr string, store secrets.Store) (net.Listener, *tls.Config, []string, error) {
	hosts, e := readPanel(dir)
	if e != nil {
		return nil, nil, nil, e
	}
	cert, e := tls.X509KeyPair([]byte(store.Values["panel-cert"]), []byte(store.Values["panel-key"]))
	if e != nil {
		return nil, nil, nil, errors.New("the panel certificate is missing: run cloudy panel enable")
	}
	l, e := net.Listen("tcp4", addr)
	if e != nil {
		return nil, nil, nil, errors.New("panel port unavailable")
	}
	return l, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, hosts, nil
}

// certFingerprint is the SHA-256 of a stored panel certificate (the CA or the
// server certificate), formatted like browsers show it.
func certFingerprint(certPEM string) (string, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return "", errors.New("no panel certificate stored")
	}
	if _, e := x509.ParseCertificate(block.Bytes); e != nil {
		return "", errors.New("the stored panel certificate is invalid")
	}
	sum := sha256.Sum256(block.Bytes)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":"), nil
}

func (c *cli) panelEnable(dir string) error {
	unlock, e := c.stopLock(dir)
	if e != nil {
		return e
	}
	defer unlock()
	store, e := secrets.Load(dir)
	if e != nil {
		return errors.New("private setup required")
	}
	c.say(`The panel is normally reachable only from inside the container. Enabling it publishes it on a
Podroid port forward, and Podroid binds every forward to ALL phone interfaces: every device on your
Wi-Fi or hotspot can then reach the login page. What protects it: HTTPS with a private CA created
here, your owner password (a long random one, at least 16 characters), a login backoff per source
address plus a global attempt cap, Secure/HttpOnly/SameSite=Strict session cookies, and Host/Origin
checks that accept only the addresses below. The engine API and every other management port stay
unreachable. Disable it again with: cloudy panel disable`)
	yes, e := c.confirmYes("Make the panel visible on the LAN?")
	if e != nil {
		return e
	}
	if !yes {
		return errors.New("the panel was not enabled")
	}
	port, e := c.ask("Phone port of the Podroid forward (1024-65535)", strconv.Itoa(panelVMPort))
	if e != nil {
		return e
	}
	list, e := c.ask("Addresses you will type in the browser, comma separated (phone itself: 127.0.0.1; add the phone's LAN IP or a name for other devices)", "127.0.0.1")
	if e != nil {
		return e
	}
	var hosts, names []string
	for _, a := range strings.Split(list, ",") {
		hp := net.JoinHostPort(strings.TrimSpace(a), port)
		name, e := panelName(hp)
		if e != nil {
			return e
		}
		hosts, names = append(hosts, hp), append(names, name)
	}
	changed := false
	if !(admin.CertMatches(store.Values["panel-cert"], c.now(), names...) && store.Values["panel-key"] != "" && store.Values["panel-ca"] != "") {
		ca, cert, key, e := admin.GeneratePKI(names, c.now())
		if e != nil {
			return e
		}
		store.Values["panel-ca"], store.Values["panel-cert"], store.Values["panel-key"] = ca, cert, key
		if e = secrets.Save(dir, store); e != nil {
			return e
		}
		changed = true
	}
	raw, _ := json.Marshal(map[string][]string{"hosts": hosts})
	if e = secrets.AtomicWrite(filepath.Join(dir, "panel.json"), raw); e != nil {
		return e
	}
	if changed {
		c.say("A new private CA and certificate were created.")
	}
	return c.panelStatus(dir)
}

func (c *cli) panelDisable(dir string) error {
	unlock, e := c.stopLock(dir)
	if e != nil {
		return e
	}
	defer unlock()
	store, e := secrets.Load(dir)
	if e != nil {
		return errors.New("private setup required")
	}
	if e = os.Remove(filepath.Join(dir, "panel.json")); e != nil && !os.IsNotExist(e) {
		return e
	}
	for _, k := range panelSecrets {
		delete(store.Values, k)
	}
	if e = secrets.Save(dir, store); e != nil {
		return e
	}
	c.say("The panel is disabled. Remove the Podroid port forward you added for it.")
	return nil
}

func (c *cli) panelStatus(dir string) error {
	hosts, e := readPanel(dir)
	if e != nil {
		c.say("panel: disabled (loopback only)")
		return nil
	}
	store, e := secrets.Load(dir)
	if e != nil {
		return errors.New("private setup required")
	}
	fp, e := certFingerprint(store.Values["panel-ca"])
	if e != nil {
		return e
	}
	serverFP, e := certFingerprint(store.Values["panel-cert"])
	if e != nil {
		return e
	}
	_, port, _ := net.SplitHostPort(hosts[0])
	c.say("panel: enabled, HTTPS, visible on the LAN through your Podroid forward")
	c.say("add in the Podroid app (Settings > Port forwards): phone port %s -> VM port %d, TCP", port, panelVMPort)
	for _, h := range hosts {
		c.say("open: https://%s", h)
	}
	// The panel serves only its server certificate, so a browser shows that
	// fingerprint (issued by "cloudy owner CA"), not the CA's.
	c.say("server certificate SHA-256 (shown in the browser's certificate details):\n%s", serverFP)
	c.say("CA SHA-256 (to check the CA you install from `cloudy-podroid panel ca`):\n%s", fp)
	return nil
}

func (c *cli) panelCA(dir string) error {
	store, e := secrets.Load(dir)
	if e != nil || store.Values["panel-ca"] == "" {
		return errors.New("no panel CA stored: run cloudy panel enable")
	}
	fmt.Fprint(c.out, store.Values["panel-ca"])
	return nil
}
