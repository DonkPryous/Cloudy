package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/admin"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

func panelFiles(dir string) bool {
	_, e := os.Stat(filepath.Join(dir, "panel.json"))
	return e == nil
}

func TestPanelEnableNeedsTypedYes(t *testing.T) {
	for _, answers := range []string{"no\n", "\n", "y\ny\ny\n", "yes please\n"} {
		dir := setupDir(t)
		c, out := newTestCLI(t, answers, "")
		if e := c.panelEnable(dir); e == nil {
			t.Fatalf("answers %q enabled the panel", answers)
		}
		store, _ := secrets.Load(dir)
		if panelFiles(dir) || store.Values["panel-cert"] != "" {
			t.Fatalf("answers %q left panel material behind", answers)
		}
		if !strings.Contains(out.String(), "ALL phone interfaces") {
			t.Fatalf("the LAN exposure was not explained:\n%s", out)
		}
	}
}

func TestPanelEnableStatusDisable(t *testing.T) {
	dir := setupDir(t)
	c, out := newTestCLI(t, "yes\n18900\n127.0.0.1, 192.168.1.20,phone.lan\n", "")
	if e := c.panelEnable(dir); e != nil {
		t.Fatalf("enable: %v\n%s", e, out)
	}
	hosts, e := readPanel(dir)
	if e != nil || strings.Join(hosts, " ") != "127.0.0.1:18900 192.168.1.20:18900 phone.lan:18900" {
		t.Fatalf("hosts %v %v", hosts, e)
	}
	store, _ := secrets.Load(dir)
	if !admin.CertMatches(store.Values["panel-cert"], c.now(), "127.0.0.1", "192.168.1.20", "phone.lan") || store.Values["panel-key"] == "" {
		t.Fatal("certificate does not cover the panel addresses")
	}
	fp, e := certFingerprint(store.Values["panel-ca"])
	serverFP, e2 := certFingerprint(store.Values["panel-cert"])
	shown := out.String()
	if e != nil || e2 != nil || !strings.Contains(shown, fp) || !strings.Contains(shown, serverFP) || !strings.Contains(shown, "phone port 18900 -> VM port 18893, TCP") || !strings.Contains(shown, "https://192.168.1.20:18900") {
		t.Fatalf("summary lacks the fingerprint or the forward to add:\n%s", shown)
	}
	if strings.Contains(shown, "PRIVATE KEY") || strings.Contains(shown, store.Values["panel-key"]) {
		t.Fatal("the private key was printed")
	}
	// The same answers keep the CA (its fingerprint is what the owner verified); a new address replaces it.
	c2, _ := newTestCLI(t, "yes\n18900\n127.0.0.1\n", "")
	if e := c2.panelEnable(dir); e != nil {
		t.Fatal(e)
	}
	if again, _ := secrets.Load(dir); again.Values["panel-ca"] != store.Values["panel-ca"] {
		t.Fatal("re-enabling for covered addresses replaced the CA")
	}
	c3, _ := newTestCLI(t, "yes\n18900\n10.9.9.9\n", "")
	if e := c3.panelEnable(dir); e != nil {
		t.Fatal(e)
	}
	if moved, _ := secrets.Load(dir); moved.Values["panel-ca"] == store.Values["panel-ca"] || !admin.CertMatches(moved.Values["panel-cert"], c.now(), "10.9.9.9") {
		t.Fatal("a new address did not get a certificate")
	}
	ca, out2 := newTestCLI(t, "", "")
	if e := ca.panelCA(dir); e != nil || !strings.HasPrefix(out2.String(), "-----BEGIN CERTIFICATE-----") || strings.Contains(out2.String(), "PRIVATE") {
		t.Fatalf("panel ca: %v %q", e, out2)
	}
	d, out3 := newTestCLI(t, "", "")
	if e := d.panelDisable(dir); e != nil || !strings.Contains(out3.String(), "Remove the Podroid port forward") {
		t.Fatalf("disable: %v %s", e, out3)
	}
	gone, _ := secrets.Load(dir)
	if panelFiles(dir) || gone.Values["panel-ca"] != "" || gone.Values["panel-cert"] != "" || gone.Values["panel-key"] != "" || gone.Values["engine-api"] == "" {
		t.Fatal("disable left panel material or removed other secrets")
	}
	if _, e := readPanel(dir); e == nil {
		t.Fatal("a disabled panel can still be read")
	}
	s, out4 := newTestCLI(t, "", "")
	if e := s.panelStatus(dir); e != nil || !strings.Contains(out4.String(), "disabled (loopback only)") {
		t.Fatalf("status after disable: %v %s", e, out4)
	}
}

func TestPanelEnableRejectsBadInput(t *testing.T) {
	for _, answers := range []string{"yes\n80\n\n", "yes\nabc\n\n", "yes\n70000\n\n", "yes\n18893\nbad host\n", "yes\n18893\n127.0.0.1,\n", "yes\n18893\nhttp://1.2.3.4\n"} {
		dir := setupDir(t)
		c, _ := newTestCLI(t, answers, "")
		if e := c.panelEnable(dir); e == nil {
			t.Fatalf("answers %q accepted", answers)
		}
		if store, _ := secrets.Load(dir); panelFiles(dir) || store.Values["panel-cert"] != "" {
			t.Fatalf("answers %q left panel material behind", answers)
		}
	}
	dir := setupDir(t)
	c, _ := newTestCLI(t, "yes\n\n\n", "")
	c.lock = func(string) (func(), error) { return nil, errors.New("held") }
	if e := c.panelEnable(dir); e == nil || !strings.Contains(e.Error(), "stop it first") {
		t.Fatalf("enable while the controller runs: %v", e)
	}
}

// The panel answers TLS 1.3 only, with the stored private-CA certificate, on the given address.
func TestPanelListenerIsTLSOnly(t *testing.T) {
	dir := setupDir(t)
	c, _ := newTestCLI(t, "yes\n18900\n127.0.0.1\n", "")
	if e := c.panelEnable(dir); e != nil {
		t.Fatal(e)
	}
	store, _ := secrets.Load(dir)
	raw, cfg, hosts, e := panelListener(dir, "127.0.0.1:0", store)
	if e != nil || len(hosts) != 1 || hosts[0] != "127.0.0.1:18900" {
		t.Fatalf("listener: %v %v", e, hosts)
	}
	l := tls.NewListener(raw, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveOn(ctx, l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "panel") }), time.Second)
	}()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(store.Values["panel-ca"]))
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, e := client.Get("https://" + l.Addr().String() + "/")
	if e != nil {
		t.Fatalf("https with the stored CA: %v", e)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "panel" || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("body %q tls %x", body, resp.TLS.Version)
	}
	// An unrelated CA does not validate it, TLS 1.2 is refused, and plain HTTP gets nothing useful.
	other := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}
	if _, e := other.Get("https://" + l.Addr().String() + "/"); e == nil {
		t.Fatal("certificate validated without the stored CA")
	}
	old := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS12}}}
	if _, e := old.Get("https://" + l.Addr().String() + "/"); e == nil {
		t.Fatal("TLS 1.2 accepted")
	}
	if r, e := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + l.Addr().String() + "/"); e == nil {
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if strings.Contains(string(body), "panel") {
			t.Fatal("plain HTTP reached the panel")
		}
	}
	cancel()
	if e := <-done; e != nil {
		t.Fatalf("serveOn: %v", e)
	}
}

// Nothing is opened unless the owner enabled the panel and the certificate exists.
func TestPanelListenerFailsClosed(t *testing.T) {
	dir := setupDir(t)
	store, _ := secrets.Load(dir)
	if l, _, _, e := panelListener(dir, "127.0.0.1:0", store); e == nil {
		l.Close()
		t.Fatal("listener opened without panel.json")
	}
	if e := secrets.AtomicWrite(filepath.Join(dir, "panel.json"), []byte(`{"hosts":["127.0.0.1:18893"]}`)); e != nil {
		t.Fatal(e)
	}
	if l, _, _, e := panelListener(dir, "127.0.0.1:0", store); e == nil {
		l.Close()
		t.Fatal("listener opened without a certificate")
	}
	for _, bad := range []string{`{"hosts":[]}`, `{"hosts":["127.0.0.1"]}`, `{"hosts":["127.0.0.1:80"]}`, `{"hosts":["a b:18893"]}`, `{"hosts":["127.0.0.1:18893"],"x":1}`, `nonsense`} {
		_ = secrets.AtomicWrite(filepath.Join(dir, "panel.json"), []byte(bad))
		if _, e := readPanel(dir); e == nil {
			t.Fatalf("panel.json %s accepted", bad)
		}
	}
}
