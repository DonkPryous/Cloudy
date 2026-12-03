package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPinnedCloudflareModesCheck(t *testing.T) {
	binary := pinnedBinary(t)
	for _, mode := range []string{"private", "public-wss"} {
		t.Run(mode, func(t *testing.T) {
			c, secrets := enabledFixture(t)

			tunnel := config.Tunnel{Enabled: true, TokenRef: "cf-test", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}
			if mode == "public-wss" {
				c.Transports.Private = config.Private{}
				c.Transports.PublicWSS = config.PublicWSS{Tunnel: tunnel, Hostname: "proxy.example.com"}
				for i := range c.Services {
					c.Services[i].Enabled = c.Services[i].ID == "https"
				}
			}
			token, _ := json.Marshal(map[string]any{"a": tunnel.AccountID, "t": tunnel.TunnelID, "s": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("F", 32)))})
			secrets["cf-test"] = base64.StdEncoding.EncodeToString(token)
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			raw, e := Render(c, secrets, Options{StateDir: dir, APISecret: strings.Repeat("A", 32)})
			if e != nil {
				t.Fatal(e)
			}
			p := filepath.Join(dir, "engine.json")
			if e = os.WriteFile(p, raw, 0600); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if output, e := exec.CommandContext(ctx, binary, "check", "-c", p).CombinedOutput(); e != nil {
				t.Fatalf("Cloudflare %s check: %s", mode, output)
			}
		})
	}
}

// All three transports at once, with each direct variant, through the pinned engine's own `check`.
func TestPinnedMultiTransportCheck(t *testing.T) {
	binary := pinnedBinary(t)
	for _, variant := range []string{config.DirectLAN, config.DirectVPSRelay} {
		t.Run(variant, func(t *testing.T) {
			c, secrets := enabledFixture(t)
			public := config.Tunnel{Enabled: true, TokenRef: "test-cf-public", AccountID: strings.Repeat("b", 32), TunnelID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", PolicyVerified: true}
			c.Transports.PublicWSS = config.PublicWSS{Tunnel: public, Hostname: "proxy.example.com"}
			secrets["test-cf-public"] = fixtureTunnelToken(public)
			c.Transports.Direct = config.Direct{Enabled: true, Variant: variant, Advertise: "home.example.org", ExposureAccepted: true, CleartextAccepted: true, Services: []string{"http", "https", "socks", "wireguard", "openvpn-udp", "openvpn-tcp"}}
			if variant == config.DirectLAN {
				c.Transports.Direct.Listen = "192.168.1.20"
			} else {
				key, e := clients.NewWireGuardKey()
				if e != nil {
					t.Fatal(e)
				}
				peer, e := clients.NewWireGuardKey()
				if e != nil {
					t.Fatal(e)
				}
				serverPub, e := clients.WireGuardPublicKey(peer)
				if e != nil {
					t.Fatal(e)
				}
				c.Transports.Direct.Relay = config.Relay{Endpoint: "203.0.113.9:51820", ServerPublicKey: serverPub, Address: "10.99.0.2/24", PrivateKeyRef: "test-relay-key"}
				secrets["test-relay-key"] = key
			}
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			raw, e := Render(c, secrets, Options{StateDir: dir, APISecret: strings.Repeat("A", 32), Addresses: lanHost})
			if e != nil {
				t.Fatal(e)
			}
			p := filepath.Join(dir, "engine.json")
			if e = os.WriteFile(p, raw, 0600); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if output, e := exec.CommandContext(ctx, binary, "check", "-c", p).CombinedOutput(); e != nil {
				t.Fatalf("multi-transport %s check: %s", variant, output)
			}
		})
	}
}
func TestPinnedSOCKSUDPCumulativeTraffic(t *testing.T) {
	binary := pinnedBinary(t)
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	target, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if e != nil {
		t.Fatal(e)
	}
	defer target.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, addr, e := target.ReadFromUDP(b)
			if e != nil {
				return
			}
			target.WriteToUDP(b[:n], addr)
		}
	}()
	c, secrets := enabledFixture(t)
	for i := range c.Services {
		c.Services[i].Enabled = c.Services[i].ID == "socks"
	}
	raw, e := Render(c, secrets, Options{StateDir: dir, APISecret: strings.Repeat("A", 32)})
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	json.Unmarshal(raw, &doc)
	port := freeTCP(t)
	doc["endpoints"] = []any{}
	dropTunnelInbound(doc)
	doc["services"] = []any{}
	doc["dns"] = map[string]any{}
	doc["inbounds"].([]any)[0].(map[string]any)["listen_port"] = port
	doc["outbounds"] = []any{map[string]any{"type": "direct", "tag": "egress-socks"}}
	doc["route"] = map[string]any{"rules": []any{map[string]any{"inbound": []string{"svc-socks"}, "ip_cidr": []string{"127.0.0.1/32"}, "port": []int{target.LocalAddr().(*net.UDPAddr).Port}, "network": []string{"udp"}, "action": "route", "outbound": "egress-socks"}, map[string]any{"action": "reject"}}}
	raw, _ = json.Marshal(doc)
	p := filepath.Join(dir, "engine.json")
	os.WriteFile(p, raw, 0600)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "-c", p)
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { cancel(); <-done }()
	var control net.Conn
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		control, e = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if e == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if e != nil {
		t.Fatal(e)
	}
	defer control.Close()
	control.SetDeadline(time.Now().Add(5 * time.Second))
	// Minimal standards-wire exchange belongs only to this interoperability test.
	control.Write([]byte{5, 1, 2})
	reply := make([]byte, 2)
	if _, e = io.ReadFull(control, reply); e != nil || reply[1] != 2 {
		t.Fatal("SOCKS authentication method")
	}
	username, password := "test-owner", "test-only-owner-password"
	auth := append([]byte{1, byte(len(username))}, []byte(username)...)
	auth = append(auth, byte(len(password)))
	auth = append(auth, []byte(password)...)
	control.Write(auth)
	if _, e = io.ReadFull(control, reply); e != nil || reply[1] != 0 {
		t.Fatal("SOCKS authentication")
	}
	control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	header := make([]byte, 4)
	if _, e = io.ReadFull(control, header); e != nil || header[1] != 0 {
		t.Fatal("UDP ASSOCIATE rejected")
	}
	if header[3] != 1 {
		t.Fatal("fixture expects IPv4 relay")
	}
	address := make([]byte, 6)
	if _, e = io.ReadFull(control, address); e != nil {
		t.Fatal(e)
	}
	relay := &net.UDPAddr{IP: net.IP(address[:4]), Port: int(address[4])<<8 | int(address[5])}
	udp, e := net.DialUDP("udp4", nil, relay)
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(5 * time.Second))
	targetPort := target.LocalAddr().(*net.UDPAddr).Port
	payload := []byte(strings.Repeat("U", 128))
	packet := append([]byte{0, 0, 0, 1, 127, 0, 0, 1, byte(targetPort >> 8), byte(targetPort)}, payload...)
	receive := make([]byte, 2048)
	const count = 100
	for i := 0; i < count; i++ {
		if _, e = udp.Write(packet); e != nil {
			t.Fatal(e)
		}
		n, e := udp.Read(receive)
		if e != nil {
			t.Fatal(e)
		}
		if n != len(payload)+10 || string(receive[10:n]) != string(payload) {
			t.Fatal("UDP echo mismatch")
		}
	}
	expected := uint64(count * len(payload))
	socket := filepath.Join(dir, "stats.sock")
	var observed Traffic
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		qctx, qcancel := context.WithTimeout(ctx, time.Second)
		values, e := ReadTraffic(qctx, socket, []string{"socks"})
		qcancel()
		if e != nil {
			t.Fatal(e)
		}
		observed = values["socks"]
		if observed.Upload == expected && observed.Download == expected {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if observed.Upload != expected || observed.Download != expected {
		t.Fatalf("UDP cumulative counters %+v want %d each", observed, expected)
	}
}

// The rendered direct (lan) inbound forwards to the loopback service in the real engine. The LAN address
// is stood in for by 127.0.0.2, a different address of the same loopback, so the test needs no network.
// A wildcard listener on the same port cannot coexist with the loopback service, which is why
// config.Validate refuses 0.0.0.0 for lan.
func TestPinnedDirectLANForwardsToLoopbackService(t *testing.T) {
	binary := pinnedBinary(t)
	for _, listen := range []string{"127.0.0.2", "0.0.0.0"} {
		t.Run(listen, func(t *testing.T) {
			c, secrets := enabledFixture(t)
			port := freeTCP(t)
			for i := range c.Services {
				c.Services[i].Enabled = c.Services[i].ID == "http"
				if c.Services[i].ID == "http" {
					c.Services[i].Port = uint16(port)
				}
			}
			c.Transports.Direct = config.Direct{Enabled: true, Variant: config.DirectLAN, Listen: "192.168.1.20", Advertise: "home.example.org", ExposureAccepted: true, CleartextAccepted: true, Services: []string{"http"}}
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			raw, e := Render(c, secrets, Options{StateDir: dir, APISecret: strings.Repeat("A", 32), Addresses: lanHost})
			if e != nil {
				t.Fatal(e)
			}
			var doc map[string]any
			if e = json.Unmarshal(raw, &doc); e != nil {
				t.Fatal(e)
			}
			dropTunnelInbound(doc)
			for _, in := range doc["inbounds"].([]any) {
				if m := in.(map[string]any); m["tag"] == "direct-http" {
					m["listen"] = listen
				}
			}
			if raw, e = json.Marshal(doc); e != nil {
				t.Fatal(e)
			}
			p := filepath.Join(dir, "engine.json")
			if e = os.WriteFile(p, raw, 0600); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "run", "-c", p)
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			exited := false
			defer func() {
				cancel()
				if !exited {
					<-done
				}
			}()
			var answer string
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline) && answer == ""; time.Sleep(50 * time.Millisecond) {
				select {
				case <-done:
					exited = true
					if listen == "0.0.0.0" && strings.Contains(strings.ToLower(output.String()), "address already in use") {
						return // the expected failure
					}
					t.Fatalf("engine exited: %s", output.String())
				default:
				}
				conn, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.2:%d", port), 500*time.Millisecond)
				if e != nil {
					continue
				}
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				fmt.Fprintf(conn, "GET http://example.invalid/ HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
				line, _ := bufio.NewReader(conn).ReadString('\n')
				conn.Close()
				answer = line
			}
			if listen == "0.0.0.0" {
				t.Fatalf("a wildcard listener must not coexist with the loopback service: %q", answer)
			}
			if !strings.Contains(answer, " 407 ") {
				t.Fatalf("the service did not answer through the direct inbound: %q\n%s", answer, output.String())
			}
		})
	}
}
