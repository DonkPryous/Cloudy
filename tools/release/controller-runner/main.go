// controller-runner holds one ACT controller child for a bounded remote proof.
// Owner authentication arrives only on stdin and is never printed or stored.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var serviceID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,23}$`)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "controller-runner:", e)
		os.Exit(1)
	}
}
func run() error {
	dir := flag.String("dir", "", "existing private provisioned state")
	binary := flag.String("binary", "", "controller executable")
	hold := flag.Duration("hold", 8*time.Minute, "bounded remote proof window")
	services := flag.String("services", "https", "comma-separated configured service IDs to start for this bounded window")
	flag.Parse()
	var ids []string
	seen := map[string]bool{}
	for _, id := range strings.Split(*services, ",") {
		if !serviceID.MatchString(id) {
			return errors.New("invalid service ID list")
		}
		if seen[id] {
			continue // dedupe: each service is started once
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 || len(ids) > 8 {
		return errors.New("one to eight service IDs required")
	}
	if !filepath.IsAbs(*dir) || *binary == "" || *hold < time.Second || *hold > 10*time.Minute {
		return errors.New("explicit private state and bounded window required")
	}
	var auth struct {
		Password string `json:"password"`
	}
	if e := json.NewDecoder(io.LimitReader(os.Stdin, 4096)).Decode(&auth); e != nil || auth.Password == "" {
		return errors.New("protected owner input required")
	}
	// A stale stop marker would end the proof window immediately and hide a failed run.
	stopMarker := filepath.Join(*dir, "runner.stop")
	if _, e := os.Lstat(stopMarker); e == nil {
		return errors.New("stale runner.stop present; remove it deliberately before starting")
	} else if !errors.Is(e, os.ErrNotExist) {
		return errors.New("cannot inspect runner.stop")
	}
	// The owner password is only ever sent to a controller this process started, so the
	// management port must be free first: another listener there would receive it.
	probe, e := net.Listen("tcp", "127.0.0.1:18888")
	if e != nil {
		return errors.New("management port 127.0.0.1:18888 is not free; refusing to start")
	}
	_ = probe.Close()
	child := exec.Command(*binary, "serve", "--data-dir", *dir)
	child.Stdout = io.Discard
	child.Stderr = io.Discard
	if e := child.Start(); e != nil {
		return errors.New("owned controller did not start")
	}
	done := make(chan struct{})
	go func() { child.Wait(); close(done) }()
	defer func() {
		_ = child.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			child.Process.Kill()
			<-done
		}
	}()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 30 * time.Second, Jar: jar}
	base := "http://127.0.0.1:18888"
	request := func(path string, payload any, csrf string) (int, []byte, error) {
		b, _ := json.Marshal(payload)
		r, _ := http.NewRequest("POST", base+path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", base)
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
			r.Header.Set("Idempotency-Key", secrets.Random())
		}
		response, e := client.Do(r)
		if e != nil {
			return 0, nil, e
		}
		defer response.Body.Close()
		data, e := io.ReadAll(io.LimitReader(response.Body, 65536))
		return response.StatusCode, data, e
	}
	ready := false
	for n := 0; n < 100; n++ {
		response, e := client.Get(base + "/")
		if e == nil {
			response.Body.Close()
			if response.StatusCode == 200 {
				ready = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		return errors.New("owned management UI unavailable")
	}
	// Readiness must come from our child, not from a listener that appeared after the
	// port probe. If the child already exited, whatever answered is foreign: send nothing.
	select {
	case <-done:
		return errors.New("owned controller exited before readiness; password not sent")
	default:
	}
	code, body, e := request("/api/v1/session", map[string]string{"password": auth.Password}, "")
	if e != nil || code != 200 {
		return errors.New("protected owner login failed")
	}
	auth.Password = ""
	var session struct {
		CSRF string `json:"csrf_token"`
	}
	if e = json.Unmarshal(body, &session); e != nil || session.CSRF == "" {
		return errors.New("owner session unavailable")
	}
	defer func() { _, _, _ = request("/api/v1/services/stop-all", map[string]any{}, session.CSRF) }()
	for _, id := range ids {
		code, _, e = request("/api/v1/services/"+id+"/start", map[string]any{}, session.CSRF)
		if e != nil || code != 200 {
			return fmt.Errorf("owned service start failed: %s (HTTP %d)", id, code)
		}
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"phase": "ready-for-remote-proof", "uid": os.Getuid(), "controller_pid": child.Process.Pid, "services": ids, "owner_api_start_completed": true, "provider_connectivity": "UNVERIFIED", "window_seconds": int(hold.Seconds())})
	ctx, cancel := context.WithTimeout(context.Background(), *hold)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-done:
			return errors.New("owned controller exited during the proof window")
		case <-ticker.C:
			if _, e = os.Stat(stopMarker); e == nil {
				return nil
			}
		}
	}
}
