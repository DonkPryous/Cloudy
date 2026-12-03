// engineprobe qualifies a non-forwarding engine instance and private IPC only.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/engine"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "engineprobe:", e)
		os.Exit(1)
	}
}
func run() error {
	dir := flag.String("dir", "", "new short absolute private test directory")
	binary := flag.String("binary", "", "pinned engine executable")
	negative := flag.String("negative-socket", "", "attempt private socket as another UID")
	hold := flag.Duration("hold", 0, "bounded pause for independent UID denial check")
	diagnose := flag.Bool("diagnose", false, "error-only startup diagnostics for this non-forwarding fixture")
	flag.Parse()
	if *negative != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, e := (&net.Dialer{}).DialContext(ctx, "unix", *negative)
		if conn != nil {
			conn.Close()
		}
		denied := errors.Is(e, os.ErrPermission)
		if !denied {
			return errors.New("cross-UID socket lookup was not permission-denied")
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "PASSED", "uid": os.Getuid(), "cross_uid_socket_permission_denied": true})
	}
	if !filepath.IsAbs(*dir) || *binary == "" || len(filepath.Join(*dir, "stats.sock")) > 100 || *hold > 30*time.Second {
		return errors.New("explicit short private paths and bounded hold required")
	}
	if _, e := os.Lstat(*dir); !os.IsNotExist(e) {
		return errors.New("test directory exists; refusing overwrite")
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:18890")
	if e != nil {
		return errors.New("API test port occupied")
	}
	listener.Close()
	if e = os.MkdirAll(*dir, 0700); e != nil {
		return e
	}
	secret := secrets.Random()
	raw, e := engine.Render(config.Defaults(), map[string]string{}, engine.Options{StateDir: *dir, APISecret: secret})
	if e != nil {
		return errors.New("disabled engine configuration could not be prepared")
	}
	if *diagnose {
		var fixture map[string]any
		if e = json.Unmarshal(raw, &fixture); e != nil {
			return e
		}
		fixture["log"] = map[string]any{"disabled": false, "level": "error"}
		raw, e = json.Marshal(fixture)
		if e != nil {
			return e
		}
	}
	path := filepath.Join(*dir, "engine.json")
	if e = secrets.AtomicWrite(path, raw); e != nil {
		return e
	}
	check := exec.Command(*binary, "check", "-c", path)
	check.Stdout = io.Discard
	check.Stderr = io.Discard
	if e = check.Run(); e != nil {
		return errors.New("engine check rejected disabled configuration")
	}
	child := exec.Command(*binary, "run", "-c", path)
	child.Stdout = io.Discard
	var diagnostic bytes.Buffer
	if *diagnose {
		child.Stdout = &diagnostic
		child.Stderr = &diagnostic
	} else {
		child.Stderr = io.Discard
	}
	if e = child.Start(); e != nil {
		return errors.New("engine did not execute")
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
	socket := filepath.Join(*dir, "stats.sock")
	ready := false
	for n := 0; n < 80; n++ {
		st, e := os.Lstat(socket)
		if e == nil && st.Mode()&os.ModeSocket != 0 && st.Mode().Perm() == 0600 {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		stop()
		if *diagnose {
			lower := strings.ToLower(diagnostic.String())
			for _, class := range []string{"socket directory must not contain symlinks", "socket directory must have mode 0700", "socket path already exists", "permission denied", "operation not permitted", "network monitor", "interface", "deprecated", "legacy", "invalid argument"} {
				if strings.Contains(lower, class) {
					return fmt.Errorf("non-forwarding startup class: %s", class)
				}
			}
			// This fixture contains no owner/provider/client material. Its only
			// temporary credential is known in-process and removed exactly before
			// bounded diagnostic output. Production engine output stays discarded.
			line := strings.ReplaceAll(diagnostic.String(), secret, "[REDACTED]")
			line = regexp.MustCompile(`\x1b\[[0-9;]*m`).ReplaceAllString(line, "")
			line = regexp.MustCompile(`(?i)(bearer|token|password|secret)[=: ]+[^\s,;]+`).ReplaceAllString(line, "$1=[REDACTED]")
			if strings.Contains(line, "PRIVATE KEY") {
				line = "[private material suppressed]"
			}
			line = strings.TrimSpace(line)
			if len(line) > 200 {
				line = line[:200]
			}
			if line != "" {
				return fmt.Errorf("non-forwarding redacted startup: %s", line)
			}
			return fmt.Errorf("engine startup unclassified; exit=%d; diagnostic_bytes=%d; socket_path_bytes=%d", child.ProcessState.ExitCode(), len(diagnostic.Bytes()), len(socket))
		}
		return errors.New("engine private statistics IPC did not become ready")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	counter, e := engine.ReadTraffic(ctx, socket, []string{})
	if e != nil || len(counter) != 0 {
		return errors.New("healthy empty cumulative counter query failed")
	}
	connection, e := grpc.NewClient("127.0.0.1:18890", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if e != nil {
		return e
	}
	defer connection.Close()
	health := grpc_health_v1.NewHealthClient(connection)
	_, e = health.Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	if status.Code(e) != codes.Unauthenticated {
		return errors.New("unauthenticated administration was not denied")
	}
	wrong := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer test-wrong-token")
	_, e = health.Check(wrong, &grpc_health_v1.HealthCheckRequest{})
	if status.Code(e) != codes.Unauthenticated {
		return errors.New("wrong administration bearer was not denied")
	}
	valid := metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+secret)
	result, e := health.Check(valid, &grpc_health_v1.HealthCheckRequest{})
	if e != nil || result.Status != grpc_health_v1.HealthCheckResponse_SERVING {
		return errors.New("authenticated engine administration did not respond")
	}
	if *hold > 0 {
		time.Sleep(*hold)
	}
	stop()
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "PASSED", "scope": "Android non-forwarding engine only", "uid": os.Getuid(), "configuration_check": true, "private_stats_socket_mode": "0600", "healthy_empty_counter_query": true, "unauthenticated_admin_denied": true, "wrong_admin_bearer_denied": true, "authenticated_admin_healthy": true, "owned_child_cleaned": cleaned, "proxy_vpn_egress": "NOT_STARTED"})
}
