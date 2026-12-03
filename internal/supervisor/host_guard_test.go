package supervisor

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHostGuardChecksActualRejectCoverage(t *testing.T) {
	raw := []byte(`{"route":{"rules":[{"action":"route","ip_cidr":["0.0.0.0/0"],"outbound":"carrier"},{"action":"reject","inbound":["transport"],"ip_cidr":["0.0.0.0/0"]},{"action":"reject","ip_cidr":["10.0.0.0/8","8.8.8.8/32","::1/128"]}]}}`)
	for _, ip := range []string{"10.1.2.3", "8.8.8.8", "::1"} {
		ok, e := policyCoversAddresses(raw, []netip.Addr{netip.MustParseAddr(ip)})
		if e != nil || !ok {
			t.Fatalf("covered host rejected: %v", e)
		}
	}
	if ok, e := policyCoversAddresses(raw, []netip.Addr{netip.MustParseAddr("9.9.9.9")}); e != nil || ok {
		t.Fatal("new public host address or carrier allow incorrectly treated as rejected")
	}
	if ok, e := policyCoversAddresses(raw, []netip.Addr{netip.MustParseAddr("2001:4860::1")}); e != nil || ok {
		t.Fatal("new IPv6 host address incorrectly treated as rejected")
	}
}

func TestHostGuardStopsForwardingOnMalformedRuntimePolicy(t *testing.T) {
	backend := &fakeBackend{}
	c := controller(t, backend)
	if e := c.Start(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(c.dir, "engine-main.json"), []byte(`not-json`), 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.WatchHostAddresses(ctx)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		s := c.Snapshot()
		if !s.Desired && s.LastError == "host-address-policy-inspection-failed" {
			select {
			case <-backend.process.Done():
				return
			default:
				t.Fatal("guard claimed stop while forwarding remained active")
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("unreadable/malformed runtime policy did not stop forwarding")
}
func TestHostGuardMalformedPoliciesFailClosed(t *testing.T) {
	for _, raw := range []string{`{`, `{}`, `{"route":{"rules":[{"action":"reject","ip_cidr":["bad"]}]}}`, `{"route":{"rules":[{"action":"reject","ip_cidr":"0.0.0.0/0"}]}}`} {
		if _, e := policyCoversAddresses([]byte(raw), []netip.Addr{netip.MustParseAddr("8.8.8.8")}); e == nil {
			t.Fatal("malformed policy accepted")
		}
	}
	path := filepath.Join(t.TempDir(), "engine-main.json")
	if _, e := readHostPolicy(path); e == nil {
		t.Fatal("missing runtime policy accepted")
	}
	if e := os.WriteFile(path, []byte(`broken`), 0600); e != nil {
		t.Fatal(e)
	}
	raw, e := readHostPolicy(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = policyCoversAddresses(raw, []netip.Addr{netip.MustParseAddr("8.8.8.8")}); e == nil {
		t.Fatal("malformed actual file accepted")
	}
}
