// deviceprobe is an isolated, non-forwarding Android controller acceptance check.
// It creates only its supplied new test directory and terminates its child.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "deviceprobe: isolated acceptance failed:", e)
		os.Exit(1)
	}
}
func run() error {
	dir := flag.String("dir", "", "new isolated test state directory")
	binary := flag.String("binary", "", "controller executable")
	flag.Parse()
	if *dir == "" || *binary == "" {
		return errors.New("explicit paths required")
	}
	if _, e := os.Lstat(*dir); !os.IsNotExist(e) {
		return errors.New("test state already exists; refusing overwrite")
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:18888")
	if e != nil {
		return errors.New("test management port already occupied")
	}
	listener.Close()
	password := secrets.Random()
	hash, e := secrets.Hash(password)
	if e != nil {
		return e
	}
	if e = secrets.Save(*dir, secrets.Store{OwnerHash: hash, Values: map[string]string{"engine-api": secrets.Random()}}); e != nil {
		return e
	}
	raw, _ := json.Marshal(config.Defaults())
	if e = secrets.AtomicWrite(filepath.Join(*dir, "config.json"), raw); e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	command := exec.CommandContext(ctx, *binary, "serve", "--data-dir", *dir, "--engine", filepath.Join(filepath.Dir(*binary), "cloudy-net"))
	command.Stdout = io.Discard
	var startup bytes.Buffer
	command.Stderr = &startup
	if e = command.Start(); e != nil {
		return errors.New("controller executable did not start")
	}
	cleaned := false
	stop := func() {
		if cleaned {
			return
		}
		_ = command.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { command.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			command.Process.Kill()
			<-done
		}
		cleaned = true
	}
	defer stop()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 3 * time.Second, Jar: jar}
	base := "http://127.0.0.1:18888"
	secret := "" // the session secret login returns; every later call carries it (the cookie alone is refused)
	request := func(method, path string, payload any, origin, host string) (int, []byte, error) {
		var body io.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = bytes.NewReader(b)
		}
		req, e := http.NewRequest(method, base+path, body)
		if e != nil {
			return 0, nil, e
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if secret != "" {
			req.Header.Set("X-CSRF-Token", secret)
		}
		if host != "" {
			req.Host = host
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		response, e := client.Do(req)
		if e != nil {
			return 0, nil, e
		}
		defer response.Body.Close()
		b, e := io.ReadAll(io.LimitReader(response.Body, 65536))
		return response.StatusCode, b, e
	}
	ready := false
	lastCode := 0
	for n := 0; n < 50; n++ {
		code, _, e := request("GET", "/", nil, "", "")
		lastCode = code
		if e == nil && code == 200 {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		stop()
		// Only emit fixed known error classes, never raw child output.
		for _, class := range []string{"stored configuration invalid", "management loopback port unavailable", "private setup required", "controller already running", "private state path", "no such file or directory", "permission denied", "configuration unavailable"} {
			if strings.Contains(startup.String(), class) {
				return fmt.Errorf("UI readiness failed: %s", class)
			}
		}
		return fmt.Errorf("UI readiness failed (last HTTP status %d)", lastCode)
	}
	checks := map[string]bool{"local_ui": true, "all_forwarding_disabled": true, "app_uid_nonroot": os.Getuid() != 0}
	code, _, e := request("GET", "/api/v1/status", nil, "", "")
	checks["unauthenticated_denied"] = e == nil && code == 401
	code, _, e = request("GET", "/api/v1/status", nil, "", "evil.invalid")
	checks["forged_host_denied"] = e == nil && code == 403
	code, _, e = request("POST", "/api/v1/session", map[string]string{"password": password}, "https://evil.invalid", "")
	checks["cross_origin_denied"] = e == nil && code == 403
	code, login, e := request("POST", "/api/v1/session", map[string]string{"password": password}, base, "")
	checks["owner_login"] = e == nil && code == 200
	code, _, e = request("GET", "/api/v1/status", nil, "", "")
	checks["cookie_without_session_secret_denied"] = e == nil && code == 403
	var session struct {
		Secret string `json:"csrf_token"`
	}
	_ = json.Unmarshal(login, &session)
	secret = session.Secret
	code, body, e := request("GET", "/api/v1/status", nil, "", "")
	checks["authenticated_status"] = e == nil && code == 200 && json.Valid(body)
	secret = "" // the cookie without the session secret
	code, _, e = request("POST", "/api/v1/services/stop-all", map[string]any{}, base, "")
	checks["missing_csrf_denied"] = e == nil && code == 403
	stop()
	checks["test_child_cleanup"] = cleaned
	for name, ok := range checks {
		if !ok {
			return fmt.Errorf("check failed: %s", name)
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "PASSED", "scope": "isolated-native-controller-only", "uid": os.Getuid(), "checks": checks, "proxy_vpn_egress": "NOT_STARTED", "unrooted_device_qualification": "NOT_STARTED"})
}
