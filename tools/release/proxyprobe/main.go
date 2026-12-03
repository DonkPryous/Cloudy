// proxyprobe is an isolated local engine fixture, never a provider integration.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/engine"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"golang.org/x/net/proxy"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

const reflector = "https://1.1.1.1/cdn-cgi/trace"

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "proxyprobe:", e)
		os.Exit(1)
	}
}
func run() error {
	dir := flag.String("dir", "", "new absolute private fixture directory")
	binary := flag.String("binary", "", "pinned engine executable")
	flag.Parse()
	if !filepath.IsAbs(*dir) || *binary == "" || len(filepath.Join(*dir, "stats.sock")) > 100 {
		return errors.New("explicit short private paths required")
	}
	if _, e := os.Lstat(*dir); !os.IsNotExist(e) {
		return errors.New("test path exists; refusing overwrite")
	}
	for _, port := range []string{"48080", "48443", "41080", "18890"} {
		l, e := net.Listen("tcp4", "127.0.0.1:"+port)
		if e != nil {
			return errors.New("required local fixture port occupied")
		}
		l.Close()
	}
	// Direct baseline uses ordinary Android sockets and verified system trust.
	direct := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	baseline, e := egress(direct)
	if e != nil {
		return fmt.Errorf("verified direct HTTPS reflector prerequisite unavailable: %w", e)
	}
	defer direct.CloseIdleConnections()
	if e = os.MkdirAll(*dir, 0700); e != nil {
		return e
	}
	ca, cert, key, e := certificates()
	if e != nil {
		return e
	}
	password := secrets.Random()
	cfg := config.Defaults()
	// Fixture-only transport so Render accepts enabled services. The tunnel inbound and
	// its route rules are removed below; nothing ever dials the provider.
	cfg.Transports.Private = config.Private{Tunnel: config.Tunnel{Enabled: true, TokenRef: "fixture-unused-cf", AccountID: strings.Repeat("a", 32), TunnelID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", PolicyVerified: true}, VirtualIP: "172.30.255.254"}
	fixtureToken, _ := json.Marshal(map[string]any{"a": cfg.Transports.Private.AccountID, "t": cfg.Transports.Private.TunnelID, "s": []byte(strings.Repeat("F", 32))})
	values := map[string]string{"fixture-password": password, "fixture-cert": cert, "fixture-key": key, "fixture-unused-cf": base64.StdEncoding.EncodeToString(fixtureToken)}
	for i := range cfg.Services {
		svc := &cfg.Services[i]
		if svc.ID == "http" || svc.ID == "https" || svc.ID == "socks" {
			switch svc.ID {
			case "http":
				svc.Port = 48080
			case "https":
				svc.Port = 48443
			case "socks":
				svc.Port = 41080
			}
			svc.Enabled = true
			svc.Users = []config.User{{ID: "fixture", Username: "fixture", PasswordRef: "fixture-password"}}
			if svc.ID == "https" {
				svc.CertificateRef = "fixture-cert"
				svc.PrivateKeyRef = "fixture-key"
			}
		}
	}
	raw, e := engine.Render(cfg, values, engine.Options{StateDir: *dir, APISecret: secrets.Random()})
	if e != nil {
		return errors.New("production inner policy could not be prepared")
	}
	var document map[string]any
	if e = json.Unmarshal(raw, &document); e != nil {
		return e
	}
	// ONLY test fixture: drop the Cloudflare tunnel inbound and its routes (no provider enrollment).
	keep := []any{}
	for _, in := range document["inbounds"].([]any) {
		if in.(map[string]any)["tag"] != "cf-private" {
			keep = append(keep, in)
		}
	}
	document["inbounds"] = keep
	route := document["route"].(map[string]any)
	rules := []any{}
	for _, r := range route["rules"].([]any) {
		if in, ok := r.(map[string]any)["inbound"].([]any); ok && len(in) == 1 && in[0] == "cf-private" {
			continue
		}
		rules = append(rules, r)
	}
	route["rules"] = rules
	raw, e = json.Marshal(document)
	if e != nil {
		return e
	}
	path := filepath.Join(*dir, "engine.json")
	if e = secrets.AtomicWrite(path, raw); e != nil {
		return e
	}
	check := exec.Command(*binary, "check", "-c", path)
	check.Stdout = io.Discard
	check.Stderr = io.Discard
	if e = check.Run(); e != nil {
		return errors.New("local fixture engine check failed")
	}
	child := exec.Command(*binary, "run", "-c", path)
	child.Stdout = io.Discard
	child.Stderr = io.Discard
	if e = child.Start(); e != nil {
		return errors.New("engine execution failed")
	}
	cleaned := false
	stop := func() {
		if cleaned {
			return
		}
		_ = child.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { child.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			child.Process.Kill()
			<-done
		}
		cleaned = true
	}
	defer stop()
	ready := false
	for i := 0; i < 100; i++ {
		if st, e := os.Lstat(filepath.Join(*dir, "stats.sock")); e == nil && st.Mode()&os.ModeSocket != 0 {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		return errors.New("local fixture did not start")
	}
	pool, e := x509.SystemCertPool()
	if e != nil {
		return errors.New("system TLS roots unavailable")
	}
	if !pool.AppendCertsFromPEM([]byte(ca)) {
		return errors.New("fixture public CA could not be loaded")
	}
	makeClient := func(scheme, port, user, pass string, roots *x509.CertPool) *http.Client {
		u := &url.URL{Scheme: scheme, Host: net.JoinHostPort("127.0.0.1", port), User: url.UserPassword(user, pass)}
		return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	}
	httpProxy := makeClient("http", "48080", "fixture", password, pool)
	httpsProxy := makeClient("https", "48443", "fixture", password, pool)
	defer httpProxy.CloseIdleConnections()
	defer httpsProxy.CloseIdleConnections()
	checks := map[string]bool{}
	ip, e := egress(httpProxy)
	checks["connect_https_egress_matches"] = e == nil && ip == baseline
	ip, e = egress(httpsProxy)
	checks["verified_tls_to_proxy_egress_matches"] = e == nil && ip == baseline
	req, e := http.NewRequest("GET", "http://1.1.1.1/cdn-cgi/trace", nil)
	if e != nil {
		return e
	}
	response, e := httpProxy.Do(req)
	if e == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 16384))
		response.Body.Close()
		checks["http_forward_response"] = response.StatusCode >= 200 && response.StatusCode < 400
	}
	dialer, e := proxy.SOCKS5("tcp", "127.0.0.1:41080", &proxy.Auth{User: "fixture", Password: password}, &net.Dialer{Timeout: 5 * time.Second})
	if e != nil {
		return errors.New("SOCKS client could not be constructed")
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return errors.New("bounded SOCKS dialer unavailable")
	}
	socksClient := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DialContext: contextDialer.DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}}
	defer socksClient.CloseIdleConnections()
	ip, e = egress(socksClient)
	checks["socks_tcp_egress_matches"] = e == nil && ip == baseline
	// A positive FQDN request exercises the engine's production DoH resolver.
	// The ordinary CGO-free direct client has no Android system DNS adapter.
	checks["phone_side_doh_hostname"] = false
	domainResponse, domainErr := httpProxy.Get("https://api.ipify.org?format=json")
	if domainErr == nil {
		var v struct {
			IP string `json:"ip"`
		}
		decodeErr := json.NewDecoder(io.LimitReader(domainResponse.Body, 2048)).Decode(&v)
		domainResponse.Body.Close()
		checks["phone_side_doh_hostname"] = domainResponse.StatusCode == 200 && decodeErr == nil && net.ParseIP(v.IP) != nil
	}
	wrong := makeClient("http", "48080", "fixture", "fixture-wrong-password", pool)
	checks["wrong_proxy_auth_denied"] = denied(wrong, reflector)
	wrong.CloseIdleConnections()
	wrongRoots := makeClient("https", "48443", "fixture", password, x509.NewCertPool())
	_, e = egress(wrongRoots)
	checks["wrong_proxy_ca_denied"] = e != nil
	wrongRoots.CloseIdleConnections()
	baitListener, baitErr := net.Listen("tcp4", "127.0.0.1:48081")
	if baitErr != nil {
		return errors.New("negative-test loopback port occupied")
	}
	var baitHits atomic.Int64
	bait := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		baitHits.Add(1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("test-only"))
	}), ReadHeaderTimeout: 2 * time.Second}
	go bait.Serve(baitListener)
	defer bait.Close()
	for name, target := range map[string]string{"loopback_denied": "http://127.0.0.1:48081/", "private_denied": "http://192.168.1.1/", "mapped_loopback_denied": "http://[::ffff:127.0.0.1]:48081/"} {
		checks[name] = denied(httpProxy, target)
	}
	checks["loopback_bait_never_reached"] = baitHits.Load() == 0
	counters := map[string]map[string]string{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	traffic, e := engine.ReadTraffic(ctx, filepath.Join(*dir, "stats.sock"), []string{"http", "https", "socks"})
	cancel()
	checks["real_cumulative_query"] = e == nil
	if e == nil {
		for id, counter := range traffic {
			checks["nonzero_counter_"+id] = counter.Upload > 0 && counter.Download > 0
			counters[id] = map[string]string{"upload_bytes": fmt.Sprint(counter.Upload), "download_bytes": fmt.Sprint(counter.Download)}
		}
	}
	h := sha256.Sum256([]byte(baseline))
	failed := false
	for _, ok := range checks {
		if !ok {
			failed = true
		}
	}
	stop()
	result := "PASSED"
	if failed {
		result = "BLOCKED"
	}
	if e = json.NewEncoder(os.Stdout).Encode(map[string]any{"status": result, "scope": "LOCAL production-inner-policy fixture on runas_app UID; no provider endpoint", "uid": os.Getuid(), "checks": checks, "cumulative_counters": counters, "reflector": reflector, "egress_ip_digest": hex.EncodeToString(h[:]), "address_family": "IPv4", "owned_child_cleaned": cleaned, "remote_provider_qualification": "NOT_STARTED", "ordinary_termux_unrooted_qualification": "NOT_STARTED"}); e != nil {
		return e
	}
	if failed {
		return errors.New("one or more local fixture checks failed; no broader capability claimed")
	}
	return nil
}
func egress(client *http.Client) (string, error) {
	response, e := client.Get(reflector)
	if e != nil {
		var authority x509.UnknownAuthorityError
		if errors.As(e, &authority) {
			return "", errors.New("system TLS authority unavailable")
		}
		var name x509.HostnameError
		if errors.As(e, &name) {
			return "", errors.New("TLS hostname verification failed")
		}
		var dns *net.DNSError
		if errors.As(e, &dns) {
			return "", errors.New("system name resolution unavailable")
		}
		return "", errors.New("verified HTTPS reflector request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return "", errors.New("reflector status unavailable")
	}
	body, e := io.ReadAll(io.LimitReader(response.Body, 2048))
	if e != nil {
		return "", errors.New("reflector response unavailable")
	}
	value := ""
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(line, "ip=") {
			value = strings.TrimPrefix(line, "ip=")
			break
		}
	}
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil || ip.To4() == nil {
		return "", errors.New("expected IPv4 reflector address")
	}
	return ip.String(), nil
}
func denied(client *http.Client, target string) bool {
	response, e := client.Get(target)
	if e != nil {
		return true
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 2048))
	return response.StatusCode >= 400
}
func certificates() (string, string, string, error) {
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", "", e
	}
	serial := func() *big.Int { v, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128)); return v }
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "cloudy isolated test CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if e != nil {
		return "", "", "", e
	}
	serverKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", "", "", e
	}
	server := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "cloudy.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"cloudy.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	serverDER, e := x509.CreateCertificate(rand.Reader, server, ca, serverKey.Public(), caKey)
	if e != nil {
		return "", "", "", e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(serverKey)
	if e != nil {
		return "", "", "", e
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), nil
}
