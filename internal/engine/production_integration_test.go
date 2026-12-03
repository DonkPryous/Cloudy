package engine

import (
	"bytes"
	"context"
	"github.com/DonkPryous/Cloudy/internal/config"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPinnedProductionStartup(t *testing.T) {
	binary := pinnedBinary(t)
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	raw, e := Render(config.Defaults(), nil, Options{StateDir: dir, APISecret: strings.Repeat("A", 32)})
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(dir, "production.json")
	os.WriteFile(p, raw, 0600)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", "-c", p)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var apiErr error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		select {
		case e := <-done:
			t.Fatalf("all-disabled fixture exited: %v %s", e, output.String())
		default:
		}
		qctx, qcancel := context.WithTimeout(ctx, 100*time.Millisecond)
		_, e = ReadTraffic(qctx, filepath.Join(dir, "stats.sock"), nil)
		qcancel()
		if e == nil {
			// The stats socket can become ready before the API listener; keep
			// polling the API until the deadline instead of failing on the first try.
			client := http.Client{Timeout: time.Second}
			response, err := client.Get("http://127.0.0.1:18890/")
			if err != nil {
				apiErr = err
				time.Sleep(20 * time.Millisecond)
				continue
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			cancel()
			<-done
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if apiErr != nil {
		t.Fatalf("engine API not reachable: %v", apiErr)
	}
	t.Fatal("production listeners did not start")
}
