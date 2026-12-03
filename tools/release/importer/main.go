// importer receives private JSON through an opaque stdin channel, never argv.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"io"
	"net"
	"os"
	"path/filepath"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "cloudy-importer:", e)
		os.Exit(1)
	}
}
func run() error {
	dir := flag.String("dir", "", "absolute private state directory")
	name := flag.String("name", "", "config.json, secrets.json, state.json or transfer-check.json")
	ports := flag.Bool("ports", false, "check only fixed Cloudy listener candidates, without touching existing listeners")
	flag.Parse()
	if *ports {
		report := map[string]bool{}
		for _, port := range []string{"18081", "48081", "18888", "18890", "48443"} {
			listener, e := net.Listen("tcp4", "127.0.0.1:"+port)
			report[port] = e == nil
			if listener != nil {
				listener.Close()
			}
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"uid": os.Getuid(), "bind_available": report})
	}
	if !filepath.IsAbs(*dir) {
		return errors.New("absolute private directory required")
	}
	switch *name {
	case "config.json", "secrets.json", "state.json", "transfer-check.json":
	default:
		return errors.New("unsupported import target")
	}
	if e := os.MkdirAll(*dir, 0700); e != nil {
		return errors.New("private directory unavailable")
	}
	st, e := os.Lstat(*dir)
	if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0700 {
		return errors.New("private directory must be real and mode0700")
	}
	unlock, e := lockFile(filepath.Join(*dir, "controller.lock"))
	if e != nil {
		return errors.New("controller is running; import refused")
	}
	defer unlock()
	path := filepath.Join(*dir, *name)
	if _, e = os.Lstat(path); !os.IsNotExist(e) {
		return errors.New("target exists; refusing overwrite")
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, 1<<20+1))
	if e != nil || len(b) > 1<<20 || !json.Valid(b) {
		return errors.New("bounded complete JSON payload required")
	}
	switch *name {
	case "config.json":
		if _, e = config.Decode(b); e != nil {
			return errors.New("invalid typed configuration")
		}
	case "secrets.json":
		var s secrets.Store
		if e = json.Unmarshal(b, &s); e != nil || s.OwnerHash == "" || s.Values["engine-api"] == "" {
			return errors.New("incomplete private secret store")
		}
	case "state.json":
		var state supervisor.State
		if e = json.Unmarshal(b, &state); e != nil {
			return errors.New("invalid canonical state")
		}
		if _, e = config.Decode(state.Config); e != nil {
			return errors.New("invalid canonical configuration")
		}
	}
	if e = secrets.AtomicWrite(path, b); e != nil {
		return errors.New("private atomic import failed")
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"imported": true, "name": *name, "uid": os.Getuid(), "bytes": len(b)})
}
