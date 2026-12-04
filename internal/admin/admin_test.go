package admin

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

const (
	testAccount = "0123456789abcdef0123456789abcdef"
	testTunnel  = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
)

func connectorToken(t *testing.T, a, tun string) string {
	t.Helper()
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	raw, _ := json.Marshal(map[string]any{"a": a, "t": tun, "s": secret})
	return base64.StdEncoding.EncodeToString(raw)
}

func fresh() (config.Config, *secrets.Store) {
	return config.Defaults(), &secrets.Store{Values: map[string]string{}}
}

func code(e error) string { return config.ErrorCode(e) }

func TestParseConnectorToken(t *testing.T) {
	a, tun, e := ParseConnectorToken("  " + connectorToken(t, testAccount, strings.ToUpper(testTunnel)) + "\n")
	if e != nil || a != testAccount || tun != testTunnel {
		t.Fatalf("%q %q %v", a, tun, e)
	}
	for _, bad := range []string{"", "!!!", base64.StdEncoding.EncodeToString([]byte("{}")), connectorToken(t, "short", testTunnel), connectorToken(t, testAccount, "not-a-tunnel"), strings.Repeat("A", 9000)} {
		if _, _, e := ParseConnectorToken(bad); code(e) != "connector-token-invalid" || strings.Contains(e.Error(), bad) && bad != "" {
			t.Fatalf("token %.12q: %v", bad, e)
		}
	}
}

func TestSetPrivateAndPublicWSS(t *testing.T) {
	cfg, store := fresh()
	tok := connectorToken(t, testAccount, testTunnel)
	if e := SetPrivate(&cfg, store, PrivateInput{VirtualIP: "172.30.255.254"}); code(e) != "connector-token-required" {
		t.Fatalf("no token: %v", e)
	}
	if e := SetPrivate(&cfg, store, PrivateInput{Token: tok, VirtualIP: "1.1.1.1"}); code(e) != "virtual-ip-invalid" || len(store.Values) != 0 {
		t.Fatalf("refused virtual IP: %v, %d values stored", e, len(store.Values))
	}
	cfg, store = fresh()
	if e := SetPrivate(&cfg, store, PrivateInput{Token: tok, PolicyVerified: true}); e != nil {
		t.Fatal(e)
	}
	p := cfg.Transports.Private
	if !p.Enabled || p.VirtualIP != DefaultVirtualIP || p.TokenRef != PrivateTokenRef || p.AccountID != testAccount || p.TunnelID != testTunnel || !p.PolicyVerified || store.Values[PrivateTokenRef] != tok {
		t.Fatalf("%+v", p)
	}
	// An empty token keeps the stored one and the configured address.
	if e := SetPrivate(&cfg, store, PrivateInput{VirtualIP: "10.9.8.7"}); e != nil || cfg.Transports.Private.VirtualIP != "10.9.8.7" || cfg.Transports.Private.PolicyVerified {
		t.Fatalf("keep token: %v %+v", e, cfg.Transports.Private)
	}
	if e := SetPrivate(&cfg, store, PrivateInput{}); e != nil || cfg.Transports.Private.VirtualIP != "10.9.8.7" {
		t.Fatalf("keep address: %v", e)
	}

	if e := SetPublicWSS(&cfg, store, PublicWSSInput{Token: tok, Hostname: "Proxy.Example.com", PolicyVerified: true}); e != nil {
		t.Fatal(e)
	}
	w := cfg.Transports.PublicWSS
	if w.Hostname != "proxy.example.com" || w.CarrierPort != 18081 || w.TokenRef != PublicTokenRef || !w.Enabled {
		t.Fatalf("%+v", w)
	}
	for in, want := range map[PublicWSSInput]string{
		{Token: tok, Hostname: "nodots"}:                            "public-hostname-invalid",
		{Token: tok, Hostname: "a.example.com", CarrierPort: 80}:    "carrier-port-invalid",
		{Token: tok, Hostname: "a.example.com", CarrierPort: -1}:    "carrier-port-invalid",
		{Token: tok, Hostname: "a.example.com", CarrierPort: 70000}: "carrier-port-invalid",
		{Token: tok, Hostname: "a.example.com", Inner: "socks"}:     "public-wss-inner-invalid",
	} {
		if e := SetPublicWSS(&cfg, store, in); code(e) != want {
			t.Fatalf("%+v: %v", in, e)
		}
	}
}

// TestSetPublicWSSInner: tls stores no extra fields; http keeps the owner's
// acknowledgement exactly as given (validation refuses it when missing).
func TestSetPublicWSSInner(t *testing.T) {
	cfg, store := fresh()
	tok := connectorToken(t, testAccount, testTunnel)
	for _, in := range []PublicWSSInput{{Inner: "tls", InsecureAccepted: true}, {Inner: "http"}, {Inner: "http", InsecureAccepted: true}} {
		in.Token, in.Hostname, in.PolicyVerified = tok, "proxy.example.com", true
		if e := SetPublicWSS(&cfg, store, in); e != nil {
			t.Fatal(e)
		}
		w := cfg.Transports.PublicWSS
		want := config.PublicWSS{Inner: "http", InsecureAccepted: in.InsecureAccepted}
		if in.Inner == "tls" {
			want = config.PublicWSS{}
		}
		if w.Inner != want.Inner || w.InsecureAccepted != want.InsecureAccepted || w.Service() != map[string]string{"": "https", "http": "http"}[want.Inner] {
			t.Fatalf("%+v -> %+v", in, w)
		}
	}
}

func TestSetDirectCreatesTheRelayKeyOnceAndOwnsItsReference(t *testing.T) {
	cfg, store := fresh()
	serverKey := make([]byte, 32)
	_, _ = rand.Read(serverKey)
	d := config.Direct{Variant: config.DirectVPSRelay, Advertise: "vps.example.com", ExposureAccepted: true, Relay: config.Relay{Endpoint: "vps.example.com:51820", ServerPublicKey: base64.StdEncoding.EncodeToString(serverKey), Address: "10.99.0.2/24", PrivateKeyRef: "engine-api"}}
	created, e := SetDirect(&cfg, store, d)
	if e != nil || !created || cfg.Transports.Direct.Relay.PrivateKeyRef != RelayKeyRef || store.Values[RelayKeyRef] == "" || !cfg.Transports.Direct.Enabled {
		t.Fatalf("%v %v %+v", created, e, cfg.Transports.Direct)
	}
	if e = config.Validate(cfg); e != nil {
		t.Fatal(e)
	}
	key := store.Values[RelayKeyRef]
	if created, e = SetDirect(&cfg, store, d); e != nil || created || store.Values[RelayKeyRef] != key {
		t.Fatal("the key was regenerated")
	}
	lan := config.Direct{Variant: config.DirectLAN, Listen: "192.168.1.20", Advertise: "home.example.org", ExposureAccepted: true}
	if created, e = SetDirect(&cfg, store, lan); e != nil || created || config.Validate(cfg) != nil {
		t.Fatalf("lan: %v", e)
	}
	// The typed acknowledgements are the caller's: without them validation fails.
	lan.ExposureAccepted = false
	_, _ = SetDirect(&cfg, store, lan)
	if code(config.Validate(cfg)) != "direct-exposure-unacknowledged" {
		t.Fatal("exposure acknowledgement not enforced")
	}
	if e = DisableTransport(&cfg, config.TransportDirect); e != nil || cfg.Transports.Direct.Enabled || cfg.Transports.Direct.Advertise == "" {
		t.Fatal("disable must keep the settings")
	}
	if code(DisableTransport(&cfg, "nonsense")) != "transport-not-found" {
		t.Fatal("unknown transport")
	}
}

func enabledPrivate(t *testing.T) (config.Config, *secrets.Store) {
	t.Helper()
	cfg, store := fresh()
	if e := SetPrivate(&cfg, store, PrivateInput{Token: connectorToken(t, testAccount, testTunnel), PolicyVerified: true}); e != nil {
		t.Fatal(e)
	}
	return cfg, store
}

func yes(v bool) *bool { return &v }

func TestSetServiceAndPrepareService(t *testing.T) {
	now := time.Now()
	cfg, store := fresh()
	if _, e := SetService(&cfg, store, "https", ServiceInput{Enabled: yes(true)}, now); !errors.Is(e, config.ErrTransportRequired) {
		t.Fatalf("no transport: %v", e)
	}
	cfg, store = enabledPrivate(t)
	if _, e := SetService(&cfg, store, "nonsense", ServiceInput{Enabled: yes(true)}, now); code(e) != "service-not-found" {
		t.Fatal(e)
	}
	if _, e := SetService(&cfg, store, "https", ServiceInput{}, now); code(e) != "enabled-required" {
		t.Fatal(e)
	}
	for _, port := range []int{80, 1023, 65536, -5} {
		if _, e := SetService(&cfg, store, "https", ServiceInput{Enabled: yes(true), Port: port}, now); code(e) != "port-invalid" {
			t.Fatalf("port %d: %v", port, e)
		}
	}
	// Public WSS offers only https: enabling socks with only that transport is unreachable.
	only := config.Defaults()
	only.Transports.PublicWSS = config.PublicWSS{Tunnel: config.Tunnel{Enabled: true}, Hostname: "proxy.example.com"}
	if _, e := SetService(&only, store, "socks", ServiceInput{Enabled: yes(true)}, now); !errors.Is(e, config.ErrServiceUnreachable) {
		t.Fatalf("unreachable: %v", e)
	}

	prepared, e := SetService(&cfg, store, "https", ServiceInput{Enabled: yes(true), Port: 18444}, now)
	https := cfg.Services[cfg.ServiceIndex("https")]
	if e != nil || !prepared.HTTPSGenerated || !https.Enabled || https.Port != 18444 || https.CertificateRef != "https-cert" || store.Values["https-ca"] == "" || !CertMatches(store.Values["https-cert"], now, DefaultVirtualIP) {
		t.Fatalf("https: %v %+v %+v", e, prepared, https)
	}
	if code(config.Validate(cfg)) != "client-required" {
		t.Fatal("a service without a client must fail validation with client-required")
	}
	if prepared, e = SetService(&cfg, store, "https", ServiceInput{Enabled: yes(true)}, now); e != nil || prepared.HTTPSGenerated {
		t.Fatalf("regenerated: %v", e)
	}
	// A client for it, then it validates; disabling needs no material.
	if _, e = clients.Add(&cfg, store, "https", "me", "", now, secrets.Random); e != nil {
		t.Fatal(e)
	}
	if e = config.Validate(cfg); e != nil {
		t.Fatal(e)
	}
	if _, e = SetService(&cfg, store, "https", ServiceInput{Enabled: yes(false)}, now); e != nil || cfg.Services[cfg.ServiceIndex("https")].Enabled {
		t.Fatal("disable")
	}

	// WireGuard keeps its acknowledgement unless told; it is meaningless elsewhere.
	if _, e = SetService(&cfg, store, "wireguard", ServiceInput{Enabled: yes(false), WildcardUDPBindAccepted: yes(true)}, now); e != nil || !cfg.Services[cfg.ServiceIndex("wireguard")].WildcardUDPBindAccepted {
		t.Fatalf("ack: %v", e)
	}
	if _, e = SetService(&cfg, store, "http", ServiceInput{Enabled: yes(false), WildcardUDPBindAccepted: yes(true)}, now); e != nil || config.Validate(cfg) == nil {
		t.Fatal("the acknowledgement on another service must fail validation")
	}
	cfg.Services[cfg.ServiceIndex("http")].WildcardUDPBindAccepted = false

	// OpenVPN gets its PKI when enabled (clients come with it or after).
	prepared, e = SetService(&cfg, store, "openvpn-tcp", ServiceInput{Enabled: yes(true)}, now)
	if e != nil || !prepared.PKI.CAGenerated || store.Values["ovpn-client-ca-key"] == "" {
		t.Fatalf("openvpn: %v %+v", e, prepared)
	}
	if code(config.Validate(cfg)) != "client-required" {
		t.Fatal("openvpn without a client")
	}
}

func TestClientAddWithoutTransportNeedsAnEndpoint(t *testing.T) {
	cfg, store := fresh()
	now := time.Now()
	for _, service := range []string{"https", "wireguard", "openvpn-udp"} {
		if _, e := clients.Add(&cfg, store, service, "me", "", now, secrets.Random); code(e) != "no-transport-offers-service" {
			t.Fatalf("%s: %v", service, e)
		}
	}
	if len(store.Values) != 0 {
		t.Fatal("a refused client left material behind")
	}
	if _, e := clients.Add(&cfg, store, "wireguard", "me", "phone.example.org", now, secrets.Random); e != nil {
		t.Fatal(e)
	}
	if _, e := clients.Add(&cfg, store, "wireguard", "me", "phone.example.org", now, secrets.Random); code(e) != "client-name-in-use" {
		t.Fatal(e)
	}
}
