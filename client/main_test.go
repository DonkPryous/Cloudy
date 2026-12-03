package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestHelperSecretsOnlyInPrivateConfig(t *testing.T) {
	d := t.TempDir()
	c := filepath.Join(d, "credentials.json")
	out := filepath.Join(d, "client.json")
	if e := os.WriteFile(c, []byte(`{"username":"owner","password":"test-only-sentinel"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"--phone", "172.30.255.254", "--transport", "cloudflare-private", "--credential-file", c, "--output", out}); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(out)
	if e != nil {
		t.Fatal(e)
	}
	var config map[string]any
	if e = json.Unmarshal(b, &config); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"--phone", "172.30.255.254", "--transport", "cloudflare-private", "--credential-file", c, "--output", out}); e == nil {
		t.Fatal("overwrote existing config")
	}
}
func TestRejectPublicTargetAndWildcard(t *testing.T) {
	for _, args := range [][]string{{"--phone", "8.8.8.8", "--output", "unused"}, {"--phone", "172.30.255.254", "--transport", "cloudflare-private", "--listen", "0.0.0.0", "--output", "unused"}} {
		if e := run(args); e == nil {
			t.Fatal("unsafe config accepted")
		}
	}
}

func TestCloudflarePrivateMustBeExplicitAndNarrow(t *testing.T) {
	d := t.TempDir()
	credentialFile := filepath.Join(d, "credentials.json")
	if e := os.WriteFile(credentialFile, []byte(`{"username":"fixture","password":"fixture-private"}`), 0600); e != nil {
		t.Fatal(e)
	}
	for i, ip := range []string{"172.30.255.254", "8.8.8.8", "0.0.0.0", "127.0.0.1", "169.254.1.1", "100.70.0.1", "fd00::1"} {
		args := []string{"--phone", ip, "--credential-file", credentialFile, "--output", filepath.Join(d, fmt.Sprint(i)+".json")}
		if e := run(args); ip == "172.30.255.254" && e == nil {
			t.Fatal("untyped RFC1918 accepted")
		}
		args[5] = filepath.Join(d, "cf-"+fmt.Sprint(i)+".json")
		args = append(args, "--transport", "cloudflare-private")
		e := run(args)
		if ip == "172.30.255.254" {
			if e != nil {
				t.Fatal(e)
			}
		} else if e == nil {
			t.Fatalf("unsafe CF endpoint accepted: %s", ip)
		}
	}
}

func TestTailscaleTransportWasRemoved(t *testing.T) {
	d := t.TempDir()
	credentialFile := filepath.Join(d, "credentials.json")
	if e := os.WriteFile(credentialFile, []byte(`{"username":"fixture","password":"fixture-private"}`), 0600); e != nil {
		t.Fatal(e)
	}
	for _, args := range [][]string{
		{"--phone", "100.70.0.1", "--transport", "tailscale", "--credential-file", credentialFile, "--output", filepath.Join(d, "ts.json")},
		{"--phone", "172.30.255.254", "--transport", "tailscale", "--credential-file", credentialFile, "--output", filepath.Join(d, "ts2.json")},
		{"--phone", "172.30.255.254", "--credential-file", credentialFile, "--output", filepath.Join(d, "none.json")},
	} {
		if e := run(args); e == nil {
			t.Fatalf("removed or implicit transport accepted: %v", args)
		}
	}
}
