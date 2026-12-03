package engine

import (
	"encoding/base64"
	"encoding/json"
	"github.com/DonkPryous/Cloudy/internal/config"
	"strings"
	"testing"
)

func fixtureTunnelToken(target config.Tunnel) string {
	b, _ := json.Marshal(map[string]any{"a": target.AccountID, "t": target.TunnelID, "s": []byte(strings.Repeat("F", 32))})
	return base64.StdEncoding.EncodeToString(b)
}
func TestCloudflareCredentialTargetGuard(t *testing.T) {
	target := config.Tunnel{AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}
	if e := validateTunnelTarget(fixtureTunnelToken(target), target); e != nil {
		t.Fatal(e)
	}
	other := target
	other.AccountID = strings.Repeat("b", 32)
	if e := validateTunnelTarget(fixtureTunnelToken(other), target); e == nil {
		t.Fatal("cross-account credential accepted")
	}
	other = target
	other.TunnelID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	if e := validateTunnelTarget(fixtureTunnelToken(other), target); e == nil {
		t.Fatal("cross-tunnel credential accepted")
	}
	for _, token := range []string{"", "not-base64", base64.StdEncoding.EncodeToString([]byte(`{"a":"secret-sentinel"}`)), strings.Repeat("X", 8193)} {
		e := validateTunnelTarget(token, target)
		if e == nil || strings.Contains(e.Error(), "secret-sentinel") {
			t.Fatal("malformed credential not safely rejected")
		}
	}
}

func TestProviderManagedSecretLength(t *testing.T) {
	target := config.Tunnel{AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"}
	for _, n := range []int{31, 32, 64} {
		raw, _ := json.Marshal(map[string]any{"a": target.AccountID, "t": target.TunnelID, "s": make([]byte, n)})
		err := validateTunnelTarget(base64.StdEncoding.EncodeToString(raw), target)
		if (err == nil) != (n >= 32) {
			t.Fatalf("secret length %d result mismatch", n)
		}
	}
}
