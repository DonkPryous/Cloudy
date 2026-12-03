package clients

import (
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

var ovpnNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func ovpnFixture(t *testing.T) (config.Config, *secrets.Store) {
	t.Helper()
	cfg := config.Defaults()
	store := &secrets.Store{Values: map[string]string{}}
	res, e := EnsureOVPNPKI(&cfg, store, "172.30.255.254", ovpnNow)
	if e != nil || !res.CAGenerated || !res.ServerIssued || !res.CanIssue {
		t.Fatalf("first ensure: %+v %v", res, e)
	}
	return cfg, store
}

func indexOfService(cfg config.Config, id string) int {
	for i, s := range cfg.Services {
		if s.ID == id {
			return i
		}
	}
	return -1
}

func TestEnsureOVPNPKIIsIdempotentAndShared(t *testing.T) {
	cfg, store := ovpnFixture(t)
	snapshot := map[string]string{}
	for k, v := range store.Values {
		snapshot[k] = v
	}
	for _, id := range []string{"openvpn-udp", "openvpn-tcp"} {
		s := cfg.Services[indexOfService(cfg, id)]
		if s.ClientCARef != OVPNClientCARef || s.CertificateRef != OVPNServerCertRef || s.PrivateKeyRef != OVPNServerKeyRef {
			t.Fatalf("%s refs %+v", id, s)
		}
	}
	res, e := EnsureOVPNPKI(&cfg, store, "198.18.0.9", ovpnNow.Add(24*time.Hour))
	if e != nil || res.CAGenerated || res.ServerIssued || !res.CanIssue {
		t.Fatalf("second ensure: %+v %v", res, e)
	}
	for k, v := range snapshot {
		if store.Values[k] != v {
			t.Fatalf("%s changed", k)
		}
	}
	if len(store.Values) != len(snapshot) {
		t.Fatal("extra material created")
	}
}

func TestEnsureOVPNPKIKeepsConfiguredRefsAndRefusesBadMaterial(t *testing.T) {
	cfg := config.Defaults()
	i := indexOfService(cfg, "openvpn-udp")
	cfg.Services[i].ClientCARef, cfg.Services[i].CertificateRef, cfg.Services[i].PrivateKeyRef = "my-ca", "my-cert", "my-key"
	store := &secrets.Store{Values: map[string]string{}}
	if _, e := EnsureOVPNPKI(&cfg, store, "172.30.255.254", ovpnNow); e != nil {
		t.Fatal(e)
	}
	if store.Values["my-ca"] == "" || store.Values["my-ca-key"] == "" || store.Values["my-cert"] == "" || store.Values["my-key"] == "" || store.Values[OVPNClientCARef] != "" {
		t.Fatal("configured refs not honoured")
	}
	if cfg.Services[indexOfService(cfg, "openvpn-tcp")].ClientCARef != "my-ca" {
		t.Fatal("the TCP service does not share the CA")
	}
	// A key without its certificate, a mismatched pair and an expired CA are refused, never replaced.
	half := &secrets.Store{Values: map[string]string{"x-key": store.Values["my-ca-key"]}}
	cfg2 := config.Defaults()
	cfg2.Services[indexOfService(cfg2, "openvpn-udp")].ClientCARef = "x"
	if _, e := EnsureOVPNPKI(&cfg2, half, "172.30.255.254", ovpnNow); e == nil {
		t.Fatal("CA key without certificate accepted")
	}
	_, other := ovpnFixture(t)
	cfg3 := config.Defaults()
	mismatch := &secrets.Store{Values: map[string]string{OVPNClientCARef: other.Values[OVPNClientCARef], OVPNClientCARef + "-key": store.Values["my-ca-key"]}}
	if _, e := EnsureOVPNPKI(&cfg3, mismatch, "172.30.255.254", ovpnNow); e == nil || !strings.Contains(e.Error(), "mismatch") {
		t.Fatalf("mismatched CA key: %v", e)
	}
	expired := &secrets.Store{Values: map[string]string{OVPNClientCARef: other.Values[OVPNClientCARef], OVPNClientCARef + "-key": other.Values[OVPNClientCARef+"-key"]}}
	if _, e := EnsureOVPNPKI(&cfg3, expired, "172.30.255.254", ovpnNow.AddDate(4, 0, 0)); e == nil || !strings.Contains(e.Error(), "expired") {
		t.Fatalf("expired CA must not be replaced silently: %v", e)
	}
	if expired.Values[OVPNClientCARef] != other.Values[OVPNClientCARef] {
		t.Fatal("expired CA was replaced")
	}
}

func TestEnsureOVPNPKILeavesOffPhoneCAAlone(t *testing.T) {
	cfg, store := ovpnFixture(t)
	delete(store.Values, OVPNClientCARef+"-key")
	before := map[string]string{}
	for k, v := range store.Values {
		before[k] = v
	}
	res, e := EnsureOVPNPKI(&cfg, store, "172.30.255.254", ovpnNow.AddDate(2, 0, 0))
	if e != nil || res.CanIssue || res.CAGenerated || res.ServerIssued {
		t.Fatalf("%+v %v", res, e)
	}
	for k, v := range before {
		if store.Values[k] != v {
			t.Fatalf("%s changed", k)
		}
	}
	svc := cfg.Services[indexOfService(cfg, "openvpn-udp")]
	if e = IssueOVPNClient(store, &svc, "alice", "172.30.255.254", ovpnNow, secrets.Random); e == nil || !strings.HasPrefix(e.Error(), "BLOCKED") {
		t.Fatalf("issuing without the CA key: %v", e)
	}
	if _, ok := store.Values["client-alice-password"]; ok || len(svc.Users) != 0 {
		t.Fatal("partial credentials saved")
	}
	delete(store.Values, OVPNServerKeyRef)
	if _, e = EnsureOVPNPKI(&cfg, store, "172.30.255.254", ovpnNow); e != ErrOVPNCANotOnPhone {
		t.Fatalf("missing server key with an off-phone CA: %v", e)
	}
}

func TestOVPNProfileRejectsInjection(t *testing.T) {
	cfg, store := ovpnFixture(t)
	svc := &cfg.Services[indexOfService(cfg, "openvpn-udp")]
	if e := IssueOVPNClient(store, svc, "alice", "172.30.255.254", ovpnNow, secrets.Random); e != nil {
		t.Fatal(e)
	}
	fp, _ := ServerFingerprint(store.Values[OVPNServerCertRef])
	m := func(k string) string { return store.Values["client-alice-"+k] }
	pw := m("password")
	profile := func(service, endpoint string, port int, fingerprint, user, password, ca, cert, key string) error {
		_, e := OVPNProfile(service, endpoint, port, fingerprint, user, password, ca, cert, key)
		return e
	}
	if e := profile("openvpn-udp", "172.30.255.254", 11194, fp, "alice", pw, m("ca"), m("certificate"), m("private-key")); e != nil {
		t.Fatal(e)
	}
	for name, e := range map[string]error{
		"endpoint line break":      profile("openvpn-udp", "1.2.3.4\nscript-security 2", 11194, fp, "alice", pw, m("ca"), m("certificate"), m("private-key")),
		"endpoint with port":       profile("openvpn-udp", "1.2.3.4:5", 11194, fp, "alice", pw, m("ca"), m("certificate"), m("private-key")),
		"short fingerprint":        profile("openvpn-udp", "1.2.3.4", 11194, fp[:60], "alice", pw, m("ca"), m("certificate"), m("private-key")),
		"non hex fingerprint":      profile("openvpn-udp", "1.2.3.4", 11194, strings.Repeat("zz", 32), "alice", pw, m("ca"), m("certificate"), m("private-key")),
		"password with newline":    profile("openvpn-udp", "1.2.3.4", 11194, fp, "alice", "goodpassword\n</auth-user-pass>", m("ca"), m("certificate"), m("private-key")),
		"username with newline":    profile("openvpn-udp", "1.2.3.4", 11194, fp, "alice\nx", pw, m("ca"), m("certificate"), m("private-key")),
		"data after certificate":   profile("openvpn-udp", "1.2.3.4", 11194, fp, "alice", pw, m("ca"), m("certificate")+"\nroute 0.0.0.0", m("private-key")),
		"swapped PEM types":        profile("openvpn-udp", "1.2.3.4", 11194, fp, "alice", pw, m("private-key"), m("certificate"), m("ca")),
		"port zero":                profile("openvpn-tcp", "1.2.3.4", 0, fp, "alice", pw, m("ca"), m("certificate"), m("private-key")),
		"not an openvpn service":   profile("socks", "1.2.3.4", 11080, fp, "alice", pw, m("ca"), m("certificate"), m("private-key")),
		"short password":           profile("openvpn-udp", "1.2.3.4", 11194, fp, "alice", "short", m("ca"), m("certificate"), m("private-key")),
		"space inside the secret":  profile("openvpn-udp", "1.2.3.4", 11194, fp, "alice", "has a space in it", m("ca"), m("certificate"), m("private-key")),
		"uppercase user name":      profile("openvpn-udp", "1.2.3.4", 11194, fp, "Alice", pw, m("ca"), m("certificate"), m("private-key")),
		"CA block given as a cert": profile("openvpn-udp", "1.2.3.4", 11194, fp, "alice", pw, "", m("certificate"), m("private-key")),
	} {
		if e == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestExportAddsOVPNProfileOnlyWhenComplete(t *testing.T) {
	cfg, store := ovpnFixture(t)
	i := indexOfService(cfg, "openvpn-tcp")
	if e := IssueOVPNClient(store, &cfg.Services[i], "alice", "172.30.255.254", ovpnNow, secrets.Random); e != nil {
		t.Fatal(e)
	}
	p, e := Export(cfg, *store, "alice")
	if e != nil || !strings.Contains(p.Material["ovpn"], "proto tcp-client\nremote 172.30.255.254 11195\n") {
		t.Fatalf("export: %v %q", e, p.Material["ovpn"])
	}
	for _, k := range []string{OVPNClientCARef + "-key", OVPNServerKeyRef} {
		if strings.Contains(p.Material["ovpn"], strings.TrimSpace(strings.Split(store.Values[k], "\n")[1])) {
			t.Fatalf("%s exported", k)
		}
	}
	// Material provisioned before a fingerprint was recorded simply has no ready profile.
	store.Values["client-alice-public-profile"] = `{"service":"openvpn-tcp","endpoint":"172.30.255.254","port":11195}`
	if p, e = Export(cfg, *store, "alice"); e != nil || p.Material["ovpn"] != "" {
		t.Fatalf("profile without fingerprint: %v", e)
	}
}
