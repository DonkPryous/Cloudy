package engine

// Real-engine statistics qualification (Linux, pinned patched engine).
//
// The fixture is produced by the production Render function. Only transport and the loopback
// part of the destination policy are changed so a local sink can be reached; routing, user
// handling, counters and the engine API stay exactly as rendered. A second run keeps the policy
// intact and proves the owner-check credential cannot reach loopback either.
//
// Proves: upload/download are not swapped, each service counts only its own traffic, counters
// read right after a transfer completes already cover the payload, owner egress checks never
// change service counters or connection counts, active connection counts follow the engine's
// own connection table, rates match measured elapsed time and a restart resets the epoch.
// Does not prove: phone, Cloudflare, VPN endpoints or Android behaviour.

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/egress"
	"github.com/DonkPryous/Cloudy/internal/metrics"
	"golang.org/x/net/proxy"
)

const (
	labUpload   = 3 << 20
	labDownload = 7 << 20
	// labOverheadBound is the largest amount by which a counter may exceed the payload it
	// carried: HTTP request/response headers, proxy-forwarding rewrites and TLS-free handshake
	// remnants are all far below this. Counters count routed application bytes after the proxy
	// handshake, so anything beyond payload+64 KiB would indicate double counting.
	labOverheadBound = 64 << 10
	labAPISecret     = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
)

type sink struct {
	l        net.Listener
	received atomic.Int64
	sent     atomic.Int64
}

func startSink(t *testing.T) *sink {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	s := &sink{l: l}
	block := make([]byte, 32<<10)
	rand.New(rand.NewSource(7)).Read(block)
	mux := http.NewServeMux()
	mux.HandleFunc("/up", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		s.received.Add(n)
		fmt.Fprintf(w, "received %d", n)
	})
	mux.HandleFunc("/down", func(w http.ResponseWriter, r *http.Request) {
		var n int
		fmt.Sscanf(r.URL.Query().Get("n"), "%d", &n)
		w.Header().Set("Content-Length", fmt.Sprint(n))
		for left := n; left > 0; {
			c := len(block)
			if c > left {
				c = left
			}
			w.Write(block[:c])
			s.sent.Add(int64(c))
			left -= c
		}
	})
	mux.HandleFunc("/paced", func(w http.ResponseWriter, r *http.Request) {
		var n, rate int
		fmt.Sscanf(r.URL.Query().Get("n"), "%d", &n)
		fmt.Sscanf(r.URL.Query().Get("rate"), "%d", &rate)
		w.Header().Set("Content-Length", fmt.Sprint(n))
		chunk := 16 << 10
		start := time.Now()
		for off := 0; off < n; off += chunk {
			c := chunk
			if c > n-off {
				c = n - off
			}
			w.Write(block[:c])
			w.(http.Flusher).Flush()
			time.Sleep(time.Until(start.Add(time.Duration(float64(off+c) / float64(rate) * float64(time.Second)))))
		}
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return s
}

func (s *sink) addr() string { return s.l.Addr().String() }

type lab struct {
	t       *testing.T
	root    string
	ports   map[string]int
	ca      []byte
	sink    *sink
	cancel  context.CancelFunc
	done    chan error
	socket  string
	relaxed bool
}

// relaxLoopback removes only the loopback part of the destination policy.
func relaxLoopback(doc map[string]any) {
	route := doc["route"].(map[string]any)
	kept := []any{}
	for _, r := range route["rules"].([]any) {
		m := r.(map[string]any)
		if m["action"] == "reject" {
			if _, ok := m["ip_is_private"]; ok {
				continue
			}
			if cidrs, ok := m["ip_cidr"].([]any); ok {
				filtered := []any{}
				for _, c := range cidrs {
					if !strings.HasPrefix(c.(string), "127.") {
						filtered = append(filtered, c)
					}
				}
				m["ip_cidr"] = filtered
			}
		}
		kept = append(kept, m)
	}
	route["rules"] = kept
}

// startLab renders and starts the pinned engine with http, https and socks only.
func startLab(t *testing.T, s *sink, relax bool, root string) *lab {
	t.Helper()
	binary := pinnedBinary(t)
	c, secrets := enabledFixture(t)
	ports := map[string]int{}
	for i := range c.Services {
		svc := &c.Services[i]
		svc.Enabled = svc.ID == "http" || svc.ID == "https" || svc.ID == "socks"
		if svc.Enabled {
			svc.Port = uint16(freeTCP(t))
			ports[svc.ID] = int(svc.Port)
		}
	}
	raw, e := Render(c, secrets, Options{StateDir: root, APISecret: labAPISecret})
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	if e = json.Unmarshal(raw, &doc); e != nil {
		t.Fatal(e)
	}
	dropTunnelInbound(doc)
	route := doc["route"].(map[string]any)
	rules := []any{}
	for _, r := range route["rules"].([]any) {
		if in, ok := r.(map[string]any)["inbound"].([]any); ok && len(in) == 1 && in[0] == "cf-private" {
			continue
		}
		rules = append(rules, r)
	}
	route["rules"] = rules
	if relax {
		relaxLoopback(doc)
	}
	raw, e = json.Marshal(doc)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(root, "engine.json")
	if e = os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	os.Remove(filepath.Join(root, "stats.sock"))
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binary, "run", "-c", p)
	if e = cmd.Start(); e != nil {
		cancel()
		t.Fatal(e)
	}
	l := &lab{t: t, root: root, ports: ports, ca: []byte(secrets["test-ca"]), sink: s, cancel: cancel, done: make(chan error, 1), socket: filepath.Join(root, "stats.sock"), relaxed: relax}
	go func() { l.done <- cmd.Wait() }()
	t.Cleanup(l.stop)
	ready := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		qctx, qcancel := context.WithTimeout(ctx, 300*time.Millisecond)
		_, e = ReadTraffic(qctx, l.socket, []string{"http", "https", "socks"})
		qcancel()
		ok := e == nil
		for _, port := range ports {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
			if err != nil {
				ok = false
				break
			}
			conn.Close()
		}
		if ok {
			ready = true
			break
		}
	}
	if !ready {
		t.Fatal("engine did not become ready")
	}
	return l
}

func (l *lab) stop() {
	if l.cancel != nil {
		l.cancel()
		<-l.done
		l.cancel = nil
	}
}

func (l *lab) traffic() map[string]Traffic {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, e := ReadTraffic(ctx, l.socket, []string{"http", "https", "socks"})
	if e != nil {
		l.t.Fatal(e)
	}
	return out
}

type countConn struct {
	net.Conn
	read, wrote atomic.Int64
}

func (c *countConn) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	c.read.Add(int64(n))
	return n, e
}
func (c *countConn) Write(b []byte) (int, error) {
	n, e := c.Conn.Write(b)
	c.wrote.Add(int64(n))
	return n, e
}

func httpConnect(conn net.Conn, target, user, pass string) error {
	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, auth)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	var head []byte
	one := make([]byte, 1)
	for !strings.HasSuffix(string(head), "\r\n\r\n") {
		if _, e := conn.Read(one); e != nil {
			return e
		}
		head = append(head, one[0])
		if len(head) > 8192 {
			return fmt.Errorf("oversized CONNECT response")
		}
	}
	if !strings.Contains(string(head[:strings.Index(string(head), "\r\n")]), " 200") {
		return fmt.Errorf("CONNECT refused: %s", strings.SplitN(string(head), "\r\n", 2)[0])
	}
	return nil
}

// tunnel opens a proxied connection to the sink through the named inbound. The returned
// counter wraps the post-handshake application stream only.
func (l *lab) tunnel(kind, user, pass string) (*countConn, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", l.ports[kind])
	switch kind {
	case "socks":
		d, e := proxy.SOCKS5("tcp", addr, &proxy.Auth{User: user, Password: pass}, &net.Dialer{Timeout: 3 * time.Second})
		if e != nil {
			return nil, e
		}
		conn, e := d.Dial("tcp", l.sink.addr())
		if e != nil {
			return nil, e
		}
		return &countConn{Conn: conn}, nil
	case "http", "https":
		conn, e := net.DialTimeout("tcp", addr, 3*time.Second)
		if e != nil {
			return nil, e
		}
		if kind == "https" {
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(l.ca)
			tc := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: "cloudy.test", MinVersion: tls.VersionTLS12})
			if e = tc.Handshake(); e != nil {
				conn.Close()
				return nil, e
			}
			conn = tc
		}
		if e = httpConnect(conn, l.sink.addr(), user, pass); e != nil {
			conn.Close()
			return nil, e
		}
		return &countConn{Conn: conn}, nil
	}
	return nil, fmt.Errorf("unknown inbound")
}

// exchange performs one HTTP/1.1 request over an established tunnel and drains the response.
func exchange(c *countConn, method, path string, body int) (int64, error) {
	c.SetDeadline(time.Now().Add(30 * time.Second))
	req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: sink\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", method, path, body)
	if _, e := io.WriteString(c, req); e != nil {
		return 0, e
	}
	if body > 0 {
		if _, e := io.CopyN(c, zeroReader{}, int64(body)); e != nil {
			return 0, e
		}
	}
	resp, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		return 0, e
	}
	defer resp.Body.Close()
	n, e := io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != 200 {
		return n, fmt.Errorf("status %d", resp.StatusCode)
	}
	return n, e
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 'u'
	}
	return len(b), nil
}

// drive pushes labUpload bytes up and labDownload bytes down over separate connections.
func (l *lab) drive(kind string) (wireUp, wireDown int64) {
	l.t.Helper()
	up, e := l.tunnel(kind, "test-owner", "test-only-owner-password")
	if e != nil {
		l.t.Fatalf("%s upload tunnel: %v", kind, e)
	}
	if _, e = exchange(up, "POST", "/up", labUpload); e != nil {
		l.t.Fatalf("%s upload: %v", kind, e)
	}
	up.Close()
	down, e := l.tunnel(kind, "test-owner", "test-only-owner-password")
	if e != nil {
		l.t.Fatalf("%s download tunnel: %v", kind, e)
	}
	n, e := exchange(down, "GET", fmt.Sprintf("/down?n=%d", labDownload), 0)
	if e != nil || n != labDownload {
		l.t.Fatalf("%s download: %d bytes, %v", kind, n, e)
	}
	down.Close()
	return up.wrote.Load() + down.wrote.Load(), up.read.Load() + down.read.Load()
}

func within(t *testing.T, name string, got uint64, payload, bound int64) {
	t.Helper()
	if int64(got) < payload || int64(got) > payload+bound {
		t.Errorf("%s counter %d outside [%d, %d]", name, got, payload, payload+bound)
	}
}

func TestPinnedStatisticsDirectionIsolationAndEgressCheck(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	s := startSink(t)
	l := startLab(t, s, true, root)
	ids := []string{"http", "https", "socks"}
	prev := l.traffic()
	for _, id := range ids {
		if prev[id] != (Traffic{}) {
			t.Fatalf("%s counters not zero at start: %+v", id, prev[id])
		}
	}
	// One service at a time; the counters are read once, immediately after the last byte, with no polling:
	// a counter below the payload at this point would mean lag inside the engine.
	for _, kind := range ids {
		wireUp, wireDown := l.drive(kind)
		now := l.traffic()
		d := Traffic{now[kind].Upload - prev[kind].Upload, now[kind].Download - prev[kind].Download}
		t.Logf("%-5s payload up/down %d/%d wire up/down %d/%d counters up/down %d/%d (extra %d/%d)", kind, labUpload, labDownload, wireUp, wireDown, d.Upload, d.Download, int64(d.Upload)-labUpload, int64(d.Download)-labDownload)
		within(t, kind+" upload", d.Upload, labUpload, labOverheadBound)
		within(t, kind+" download", d.Download, labDownload, labOverheadBound)
		if d.Upload >= d.Download {
			t.Errorf("%s: directions swapped (up %d >= down %d)", kind, d.Upload, d.Download)
		}
		for _, other := range ids {
			if other != kind && now[other] != prev[other] {
				t.Errorf("traffic on %s changed %s: %+v -> %+v", kind, other, prev[other], now[other])
			}
		}
		prev = now
	}
	if got := s.received.Load(); got != int64(len(ids))*labUpload {
		t.Errorf("sink received %d bytes, want %d", got, len(ids)*labUpload)
	}

	// Plain-HTTP forwarding through the HTTP inbound (absolute-form request, not CONNECT).
	proxyURL := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", l.ports["http"]), User: url.UserPassword("test-owner", "test-only-owner-password")}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}, Timeout: 30 * time.Second}
	resp, e := client.Post("http://"+s.addr()+"/up", "application/octet-stream", io.LimitReader(zeroReader{}, labUpload))
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	resp, e = client.Get(fmt.Sprintf("http://%s/down?n=%d", s.addr(), labDownload))
	if e != nil {
		t.Fatal(e)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if n != labDownload {
		t.Fatalf("forwarded download %d", n)
	}
	now := l.traffic()
	d := Traffic{now["http"].Upload - prev["http"].Upload, now["http"].Download - prev["http"].Download}
	t.Logf("http-forward counters up/down %d/%d (extra %d/%d)", d.Upload, d.Download, int64(d.Upload)-labUpload, int64(d.Download)-labDownload)
	within(t, "http-forward upload", d.Upload, labUpload, labOverheadBound)
	within(t, "http-forward download", d.Download, labDownload, labOverheadBound)
	for _, other := range []string{"https", "socks"} {
		if now[other] != prev[other] {
			t.Errorf("http forwarding changed %s", other)
		}
	}
	prev = now

	// Owner egress checks: same destination policy, same direct dial, never counted.
	checkPass := egress.CheckPassword(labAPISecret)
	for _, kind := range []string{"http", "socks"} {
		c, e := l.tunnel(kind, egress.CheckUser, checkPass)
		if e != nil {
			t.Fatalf("%s check credential refused: %v", kind, e)
		}
		if _, e = exchange(c, "POST", "/up", 1<<20); e != nil {
			t.Fatal(e)
		}
		c.Close()
		c, e = l.tunnel(kind, egress.CheckUser, checkPass)
		if e != nil {
			t.Fatal(e)
		}
		if n, e = exchange(c, "GET", "/down?n=1048576", 0); e != nil || n != 1<<20 {
			t.Fatalf("check download %d %v", n, e)
		}
		c.Close()
	}
	if got, want := s.received.Load(), int64(len(ids))*labUpload+labUpload+2<<20; got != want {
		t.Fatalf("sink received %d bytes, want %d: the check traffic did not flow", got, want)
	}
	if now = l.traffic(); fmt.Sprint(now) != fmt.Sprint(prev) {
		t.Fatalf("egress-check traffic changed service counters: %v -> %v", prev, now)
	}
	// The check credential is controller-only: a wrong derived password is refused.
	if c, e := l.tunnel("http", egress.CheckUser, "wrong-"+checkPass); e == nil {
		c.Close()
		t.Error("wrong check password accepted")
	}
	// And a real egress.Probe-style request through the check path (HTTP proxy, absolute form).
	checkURL := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", l.ports["http"]), User: url.UserPassword(egress.CheckUser, checkPass)}
	cc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(checkURL), DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, e = cc.Get("http://" + s.addr() + "/down?n=4096")
	if e != nil {
		t.Fatalf("check forward: %v", e)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if now = l.traffic(); fmt.Sprint(now) != fmt.Sprint(prev) {
		t.Fatalf("egress-check forward changed counters: %v -> %v", prev, now)
	}
}

func TestPinnedEgressCheckCredentialKeepsDestinationPolicy(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	s := startSink(t)
	l := startLab(t, s, false, root) // production policy: loopback destinations are rejected
	checkPass := egress.CheckPassword(labAPISecret)
	for _, kind := range []string{"http", "socks"} {
		for _, creds := range [][2]string{{"test-owner", "test-only-owner-password"}, {egress.CheckUser, checkPass}} {
			c, e := l.tunnel(kind, creds[0], creds[1])
			if e != nil {
				t.Logf("%s as %s: refused at connect: %v", kind, creds[0], e)
			} else {
				// Some inbounds report success before the dial; no data may flow.
				_, e = exchange(c, "GET", "/down?n=4096", 0)
				c.Close()
				if e == nil {
					t.Errorf("%s as %s reached a loopback destination despite policy", kind, creds[0])
				}
			}
		}
	}
	if s.sent.Load() != 0 || s.received.Load() != 0 {
		t.Fatal("the sink saw traffic through the production policy")
	}
	for id, v := range l.traffic() {
		if v != (Traffic{}) {
			t.Errorf("%s counted rejected traffic: %+v", id, v)
		}
	}
}

func waitCounts(t *testing.T, tr *ConnectionTracker, want map[string]int) {
	t.Helper()
	var got map[string]int
	var ok bool
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		got, ok = tr.Counts([]string{"http", "https", "socks"})
		if ok && fmt.Sprint(got) == fmt.Sprint(want) {
			return
		}
	}
	t.Fatalf("connection counts %v (ok=%v), want %v", got, ok, want)
}

func TestPinnedActiveConnectionsFromEngineAPI(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	s := startSink(t)
	l := startLab(t, s, true, root)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tr := StartConnectionTracker(ctx, APIAddress, labAPISecret)
	defer tr.Close()
	waitCounts(t, tr, map[string]int{"http": 0, "https": 0, "socks": 0})
	// Hold connections open: an idle proxied connection is a live engine connection.
	var open []*countConn
	hold := func(kind, user, pass string) *countConn {
		c, e := l.tunnel(kind, user, pass)
		if e != nil {
			t.Fatal(e)
		}
		open = append(open, c)
		return c
	}
	defer func() {
		for _, c := range open {
			c.Close()
		}
	}()
	h1 := hold("http", "test-owner", "test-only-owner-password")
	hold("http", "test-owner", "test-only-owner-password")
	hold("socks", "test-owner", "test-only-owner-password")
	hold("https", "test-owner", "test-only-owner-password")
	waitCounts(t, tr, map[string]int{"http": 2, "https": 1, "socks": 1})
	// Owner egress-check connections are excluded while open.
	checkPass := egress.CheckPassword(labAPISecret)
	hold("http", egress.CheckUser, checkPass)
	hold("socks", egress.CheckUser, checkPass)
	time.Sleep(600 * time.Millisecond)
	waitCounts(t, tr, map[string]int{"http": 2, "https": 1, "socks": 1})
	// A close is observed.
	h1.Close()
	waitCounts(t, tr, map[string]int{"http": 1, "https": 1, "socks": 1})
	// A secret that does not match is never trusted: no counts, only unavailable.
	bad := StartConnectionTracker(ctx, APIAddress, "not-the-api-secret-not-the-api-secret")
	time.Sleep(800 * time.Millisecond)
	if _, ok := bad.Counts([]string{"http"}); ok {
		t.Error("tracker with a wrong secret claimed counts")
	}
	bad.Close()
	// Engine stops: counts become unavailable, never a stale number.
	l.stop()
	for deadline := time.Now().Add(8 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, ok := tr.Counts([]string{"http"}); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("tracker kept reporting counts after the engine stopped")
		}
	}
}

func TestDialLoopbackRefusesRemoteAPI(t *testing.T) {
	if _, e := dialLoopback("203.0.113.9:18890")(context.Background(), ""); e == nil {
		t.Fatal("non-loopback engine API accepted; the secret would leave the host")
	}
}

// The sampler wired as in cmd/cloudy, against the real engine: fresh read after completion,
// rate accuracy against a paced transfer, and epoch reset after an engine restart.
func TestPinnedSamplerFreshnessRateAndRestartEpoch(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	s := startSink(t)
	l := startLab(t, s, true, root)
	var mu sync.Mutex
	epoch := "epoch-1"
	running := true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The lab starts the engine itself and does not track its PID, so the listener proof
	// (unit-tested in listener_verify_test.go) is replaced by a fixture here.
	conns := &EpochConnections{Address: APIAddress, Context: ctx, Secret: func() (string, error) { return labAPISecret, nil },
		EnginePID: func() (string, int) { mu.Lock(); defer mu.Unlock(); return epoch, 1 }, Verify: func(string, int) error { return nil }}
	defer conns.Release()
	sampler := metrics.NewSampler(metrics.Source{
		Runtime: func() metrics.Runtime {
			mu.Lock()
			defer mu.Unlock()
			return metrics.Runtime{Running: running, Epoch: epoch}
		},
		EnabledServices: func() ([]string, error) { return []string{"http", "https", "socks"}, nil },
		Traffic: func(ctx context.Context, ids []string) (map[string]metrics.Counter, error) {
			totals, e := ReadTraffic(ctx, l.socket, ids)
			if e != nil {
				return nil, e
			}
			out := map[string]metrics.Counter{}
			for id, v := range totals {
				out[id] = metrics.Counter{Upload: v.Upload, Download: v.Download}
			}
			return out, nil
		},
		Connections: conns.Counts,
		Idle:        conns.Release,
	}, metrics.New())
	find := func(samples []metrics.Sample, id string) metrics.Sample {
		for _, x := range samples {
			if x.ServiceID == id {
				return x
			}
		}
		t.Fatalf("no sample for %s: %+v", id, samples)
		return metrics.Sample{}
	}
	atoi := func(p *string) uint64 {
		if p == nil {
			t.Fatal("null counter")
		}
		var v uint64
		fmt.Sscan(*p, &v)
		return v
	}
	first := sampler.Sample(context.Background())
	if x := find(first, "socks"); x.Complete || x.UploadRate != nil || x.DownloadRate != nil {
		t.Fatalf("first sample invented a rate: %+v", x)
	}

	// Freshness: a SOCKS download of 5,000,000 bytes (the 30 November field case). The panel read
	// happens immediately after the transfer; Fresh(0) must observe again, and the counter must cover the payload.
	c, e := l.tunnel("socks", "test-owner", "test-only-owner-password")
	if e != nil {
		t.Fatal(e)
	}
	n, e := exchange(c, "GET", "/down?n=5000000", 0)
	c.Close()
	if e != nil || n != 5000000 {
		t.Fatalf("download %d %v", n, e)
	}
	// The cached sample still predates the transfer: this is the 30 November mechanism (a panel read
	// served from the last tick shows a value from before or during the transfer).
	if cached := find(sampler.Latest(), "socks"); atoi(cached.DownloadBytes) >= 5000000 {
		t.Fatalf("cached sample unexpectedly current: %s", *cached.DownloadBytes)
	}
	// Forced refreshes are rate limited (MinRefresh), so wait out the floor like a panel read would.
	time.Sleep(sampler.MinRefresh + 50*time.Millisecond)
	x := find(sampler.Fresh(context.Background(), 0), "socks")
	if got := atoi(x.DownloadBytes); got < 5000000 || got > 5000000+labOverheadBound {
		t.Fatalf("fresh socks download counter %d, want 5000000..+%d", got, labOverheadBound)
	}
	// A cache younger than maxAge is returned as is (no new observation).
	again := find(sampler.Fresh(context.Background(), time.Hour), "socks")
	if !again.SampledAt.Equal(x.SampledAt) {
		t.Fatal("Fresh observed again inside its freshness bound")
	}
	// Active connections come from the engine and are zero once everything closed (allow the tracker to catch up).
	var conn0 *int
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		conn0 = find(sampler.Sample(context.Background()), "socks").ActiveConnections
		if conn0 != nil && *conn0 == 0 {
			break
		}
	}
	if conn0 == nil || *conn0 != 0 {
		t.Fatalf("active_connections after close: %v", conn0)
	}

	// Rate accuracy: 3 s paced download at 1 MiB/s, sampled every 400 ms.
	const rate = 1 << 20
	type obs struct {
		at   time.Time
		rate float64
	}
	var observed []obs
	pace, e := l.tunnel("socks", "test-owner", "test-only-owner-password")
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	started := time.Now()
	go func() { _, e := exchange(pace, "GET", fmt.Sprintf("/paced?n=%d&rate=%d", 3*rate, rate), 0); done <- e }()
	finished := false
	for !finished {
		select {
		case e = <-done:
			if e != nil {
				t.Fatal(e)
			}
			finished = true
		case <-time.After(400 * time.Millisecond):
			x := find(sampler.Sample(context.Background()), "socks")
			if x.Complete && x.DownloadRate != nil {
				observed = append(observed, obs{x.SampledAt, *x.DownloadRate})
			}
		}
	}
	elapsed := time.Since(started)
	pace.Close()
	var sum float64
	var count int
	for _, o := range observed {
		// Only windows entirely inside the transfer: not the first or the last partial interval.
		if o.at.Sub(started) > 900*time.Millisecond && o.at.Sub(started) < elapsed-100*time.Millisecond {
			sum += o.rate
			count++
			if o.rate < 0.6*rate || o.rate > 1.4*rate {
				t.Errorf("interior rate %.0f B/s is more than 40%% from %d", o.rate, rate)
			}
		}
	}
	if count < 3 {
		t.Fatalf("only %d interior rate samples in %v", count, elapsed)
	}
	if mean := sum / float64(count); mean < 0.8*rate || mean > 1.2*rate {
		t.Errorf("mean rate %.0f B/s not within 20%% of %d (%d samples)", mean, rate, count)
	}

	// Restart: the engine epoch changes, counters restart, the first sample claims no rate and the telemetry epoch moves.
	before := find(sampler.Sample(context.Background()), "socks")
	l.stop()
	mu.Lock()
	running = false
	mu.Unlock()
	if x := sampler.Sample(context.Background()); len(x) != 1 || x[0].UnavailableReason != metrics.ReasonEngineNotRunning {
		t.Fatalf("stopped engine did not publish its reason: %+v", x)
	}
	l2 := startLab(t, s, true, root)
	l.socket = l2.socket
	mu.Lock()
	running, epoch = true, "epoch-2"
	mu.Unlock()
	after := find(sampler.Sample(context.Background()), "socks")
	if after.Complete || after.UploadRate != nil || after.DownloadRate != nil {
		t.Fatalf("rate invented across a restart: %+v", after)
	}
	if after.TelemetryEpoch == before.TelemetryEpoch || after.EngineEpoch != "epoch-2" {
		t.Fatalf("epoch did not reset: %s/%s -> %s/%s", before.EngineEpoch, before.TelemetryEpoch, after.EngineEpoch, after.TelemetryEpoch)
	}
	if atoi(after.DownloadBytes) >= atoi(before.DownloadBytes) {
		t.Fatalf("counters did not restart: %s -> %s", *before.DownloadBytes, *after.DownloadBytes)
	}
	// The next sample is complete again within the new epoch.
	time.Sleep(300 * time.Millisecond)
	if x := find(sampler.Sample(context.Background()), "socks"); !x.Complete || x.UploadRate == nil {
		t.Fatalf("no rate in the second sample of the new epoch: %+v", x)
	}
}
