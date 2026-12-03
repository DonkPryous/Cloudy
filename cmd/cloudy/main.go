// cloudy is the local owner controller. Forwarding is delegated to the pinned cloudy-net engine.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/DonkPryous/Cloudy/internal/clients"
	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/engine"
	"github.com/DonkPryous/Cloudy/internal/hostbridge"
	"github.com/DonkPryous/Cloudy/internal/localapi"
	"github.com/DonkPryous/Cloudy/internal/metrics"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
	"github.com/DonkPryous/Cloudy/web"
	"golang.org/x/term"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "cloudy:", e)
		os.Exit(1)
	}
}
func password(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	raw, e := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if e != nil {
		return "", errors.New("protected terminal input required")
	}
	return string(raw), nil
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cloudy setup|configure|serve|hostbridge|bridge-init|secret|service|client|direct|panel|podroid|doctor [--data-dir PATH]")
	}
	// Owner-facing commands (configure, service, client, podroid) live in cli*.go.
	if handled, e := dispatchCLI(args); handled {
		return e
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	// The default needs $HOME, but an explicit --data-dir must not: containers
	// started for a UID without a passwd entry may have no HOME (seen in Podroid).
	dir := flags.String("data-dir", "", "private data directory (default $HOME/.local/share/cloudy)")
	executable := flags.String("engine", "", "absolute pinned cloudy-net executable")
	gost := flags.String("gost", "", "absolute pinned GOST carrier executable")
	reverse := flags.String("reverse-address", "", "fixed Podroid outbound management endpoint")
	panelListen := flags.String("panel-listen", "", "serve the owner panel over TLS on this address as well (Podroid LAN panel; needs cloudy panel enable)")
	debug := flags.Bool("debug-panel", false, "owner panel presentation only: show raw JSON and diagnostics; changes no security behaviour")
	export := flags.String("export-dir", "", "private guest bridge bundle directory")
	name := flags.String("name", "", "secret reference name")
	file := flags.String("file", "", "read secret material from a private file")
	startTimeout := flags.Duration("engine-start-timeout", supervisor.DefaultReadyTimeout, "engine readiness limit (10s-300s); raise only on slow hosts such as Podroid UML")
	e := flags.Parse(args[1:])
	if e != nil {
		return e
	}
	if *dir == "" {
		home, e := os.UserHomeDir()
		if e != nil {
			return errors.New("--data-dir required when $HOME is not defined")
		}
		*dir = filepath.Join(home, ".local", "share", "cloudy")
	}
	*dir, e = filepath.Abs(*dir)
	if e != nil {
		return e
	}
	switch args[0] {
	case "setup":
		if _, e = os.Stat(filepath.Join(*dir, "secrets.json")); !os.IsNotExist(e) {
			return errors.New("secret store already exists or cannot be inspected")
		}
		pw, e := password("New owner password (at least 16 characters): ")
		if e != nil {
			return e
		}
		confirm, e := password("Repeat owner password: ")
		if e != nil {
			return e
		}
		if pw != confirm {
			return errors.New("passwords do not match")
		}
		hash, e := secrets.Hash(pw)
		if e != nil {
			return e
		}
		s := secrets.Store{OwnerHash: hash, Values: map[string]string{"engine-api": secrets.Random()}}
		if e = secrets.Save(*dir, s); e != nil {
			return e
		}
		raw, _ := json.MarshalIndent(config.Defaults(), "", "  ")
		if e = secrets.AtomicWrite(filepath.Join(*dir, "config.json"), raw); e != nil {
			return e
		}
		fmt.Println("Private configuration created. Forwarding remains disabled.")
		return nil
	case "secret":
		if !config.IDPattern.MatchString(*name) {
			return errors.New("valid --name required")
		}
		if strings.HasPrefix(*name, "revoked-client-") {
			return errors.New("revocation fences cannot be edited as secrets")
		}
		unlock, lockErr := lockController(filepath.Join(*dir, "controller.lock"))
		if lockErr != nil {
			return errors.New("stop controller before changing secret material")
		}
		defer unlock()
		s, e := secrets.Load(*dir)
		if e != nil {
			return e
		}
		var value string
		if *file != "" {
			b, e := os.ReadFile(*file)
			if e != nil {
				return errors.New("cannot read secret material file")
			}
			if len(b) > 1024*1024 {
				return errors.New("secret material exceeds limit")
			}
			value = string(b)
		} else {
			value, e = password("Secret value: ")
			if e != nil {
				return e
			}
		}
		if value == "" {
			return errors.New("empty secret refused")
		}
		s.Values[*name] = value
		return secrets.Save(*dir, s)
	case "bridge-init":
		if *export == "" {
			return errors.New("--export-dir required")
		}
		return hostbridge.Pair(filepath.Join(*dir, "hostbridge"), *export)
	case "hostbridge":
		// Hold the controller lock like serve does, so release install,
		// rollback and uninstall refuse while the bridge is live.
		unlock, lockErr := lockController(filepath.Join(*dir, "controller.lock"))
		if lockErr != nil {
			return errors.New("controller or bridge already running")
		}
		defer unlock()
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		h := &hostbridge.Host{}
		go func() {
			if e := h.Serve(ctx, filepath.Join(*dir, "hostbridge")); e != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "cloudy: bridge listener unavailable")
				cancel()
			}
		}()
		return serveHTTP(ctx, h.Handler(), supervisor.MaxReadyTimeout+30*time.Second)
	case "doctor":
		s, e := secrets.Load(*dir)
		ready := e == nil && s.Values["engine-api"] != ""
		fmt.Printf("{\"secret_store_ready\":%t,\"android_root_required\":false,\"management\":\"127.0.0.1:18888\"}\n", ready)
		if !ready {
			return errors.New("run setup before serve")
		}
		return nil
	case "serve":
		if *startTimeout < supervisor.MinReadyTimeout || *startTimeout > supervisor.MaxReadyTimeout {
			return errors.New("engine-start-timeout must be between 10s and 300s")
		}
		return serve(*dir, *executable, *gost, *reverse, *panelListen, *startTimeout, *debug)
	default:
		return errors.New("unknown command")
	}
}
func serve(dir, executable, gost, reverse, panelListen string, startTimeout time.Duration, debug bool) error {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	// Termux HOME commonly contains Android's /data/data compatibility symlink.
	// Resolve it before creating private Unix sockets and ownership journals.
	var canonicalErr error
	dir, canonicalErr = filepath.EvalSymlinks(dir)
	if canonicalErr != nil {
		return errors.New("private state path cannot be resolved")
	}
	unlock, e := lockController(filepath.Join(dir, "controller.lock"))
	if e != nil {
		return errors.New("controller already running or lock unavailable")
	}
	defer unlock()
	store, e := secrets.Load(dir)
	if e != nil {
		return errors.New("private setup required")
	}
	raw, e := os.ReadFile(filepath.Join(dir, "config.json"))
	if e != nil {
		return e
	}
	if executable == "" {
		self, e := os.Executable()
		if e != nil {
			return e
		}
		executable = filepath.Join(filepath.Dir(self), "cloudy-net")
		if strings.HasSuffix(self, ".exe") {
			executable += ".exe"
		}
	}
	executable, e = filepath.Abs(executable)
	if e != nil {
		return e
	}
	if gost == "" {
		gost = filepath.Join(filepath.Dir(executable), "cloudy-gost")
		if strings.HasSuffix(executable, ".exe") {
			gost += ".exe"
		}
	}
	gost, e = filepath.Abs(gost)
	if e != nil {
		return e
	}
	prepare := func(raw json.RawMessage) ([]byte, error) {
		cfg, e := config.Decode(raw)
		if e != nil {
			return nil, e
		}
		current, e := secrets.Load(dir)
		if e != nil {
			return nil, errors.New("private secrets unavailable")
		}
		cfg = clients.ApplyRevocations(cfg, current)
		main, e := engine.Render(cfg, current.Values, engine.Options{StateDir: dir, APISecret: current.Values["engine-api"]})
		if e != nil {
			return nil, e
		}
		var carrier json.RawMessage
		if cfg.Transports.PublicWSS.Enabled {
			carrier, e = engine.RenderCarrier(cfg)
			if e != nil {
				return nil, e
			}
		}
		return json.Marshal(supervisor.Bundle{Engine: main, Carrier: carrier})
	}
	controller, e := supervisor.New(dir, raw, supervisor.BundleBackend{Engine: supervisor.ExecBackend{Executable: executable, Dir: dir, ReadyTimeout: startTimeout}, GOSTExecutable: gost}, prepare)
	if e != nil {
		return e
	}
	if issue := controller.Snapshot().ConfigError; issue != nil {
		// Fail closed without losing the owner panel: forwarding stays stopped until the
		// owner applies a valid configuration (PUT /api/v1/config). Code only, no values.
		fmt.Fprintln(os.Stderr, "cloudy: stored configuration invalid ("+issue.Code+"); panel available, forwarding stopped")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = controller.Shutdown(shutdown)
	}()
	// One background attempt covers check, start and readiness.
	controller.AttemptTimeout = startTimeout + 20*time.Second
	go controller.Run(ctx)
	go controller.WatchHostAddresses(ctx)
	// Measurements: one sampler. The 1 s tick keeps rates continuous; a panel read
	// observes again when the cached sample is older than measurementMaxAge, so a
	// counter read after a transfer completes is never a stale mid-transfer value.
	const measurementMaxAge = 500 * time.Millisecond
	connections := &engine.EpochConnections{Address: engine.APIAddress, Context: ctx, EnginePID: controller.EnginePID, Verify: engine.SystemListenerVerifier, Secret: func() (string, error) {
		current, e := secrets.Load(dir)
		if e != nil {
			return "", errors.New("private secrets unavailable")
		}
		return current.Values["engine-api"], nil
	}}
	defer connections.Release()
	// On-device history: bounded, secret-free, written every few minutes and on shutdown.
	archive, e := metrics.OpenArchive(filepath.Join(dir, "metrics-history.json"))
	if e != nil {
		fmt.Fprintln(os.Stderr, "cloudy: metrics history unusable ("+e.Error()+"); continuing with a new one")
	}
	defer func() { _ = archive.Flush(time.Now()) }()
	sampler := metrics.NewSampler(metrics.Source{
		Runtime: func() metrics.Runtime {
			snapshot := controller.Snapshot()
			rt := metrics.Runtime{Running: snapshot.Observed == "running", Epoch: snapshot.EngineEpoch}
			if snapshot.ConfigError != nil {
				rt.ConfigErrorCode = snapshot.ConfigError.Code
			}
			return rt
		},
		EnabledServices: func() ([]string, error) {
			raw, _ := controller.Config()
			cfg, e := config.Decode(raw)
			if e != nil {
				return nil, e
			}
			ids := []string{}
			for _, service := range cfg.Services {
				if service.Enabled {
					ids = append(ids, service.ID)
				}
			}
			return ids, nil
		},
		Traffic: func(ctx context.Context, ids []string) (map[string]metrics.Counter, error) {
			totals, e := engine.ReadTraffic(ctx, filepath.Join(dir, "stats.sock"), ids)
			if e != nil {
				return nil, e
			}
			out := make(map[string]metrics.Counter, len(totals))
			for id, t := range totals {
				out[id] = metrics.Counter{Upload: t.Upload, Download: t.Download}
			}
			return out, nil
		},
		Record:            archive.Record,
		Connections:       connections.Counts,
		ConnectionsReason: connections.Reason,
		Idle:              connections.Release,
	}, metrics.New())
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sampler.Sample(ctx)
			}
		}
	}()
	version := releaseVersion()
	newAPI := func(host string) *localapi.Server {
		api := localapi.New(controller, store.OwnerHash, host, web.Handler())
		api.MutateTimeout = startTimeout + 20*time.Second
		api.PrivateDir = dir
		api.Archive = archive
		api.Info = localapi.PanelInfo{Version: version, Debug: debug}
		api.MeasurementsFor = func(request context.Context) any {
			return map[string]any{"samples": sampler.Fresh(request, measurementMaxAge)}
		}
		return api
	}
	api := newAPI("127.0.0.1:18888")
	api.RestoreSessions()
	if panelListen != "" {
		raw, tlsConfig, hosts, e := panelListener(dir, panelListen, store)
		if e != nil {
			return e
		}
		remote := newAPI(hosts[0])
		remote.Remote(hosts)
		if remote.Info.ServerCertSHA256, e = certFingerprint(store.Values["panel-cert"]); e == nil {
			remote.Info.CASHA256, e = certFingerprint(store.Values["panel-ca"])
		}
		if e != nil {
			return e
		}
		remote.RestoreSessions()
		listener := remote.TLSListener(raw, tlsConfig)
		go func() {
			if e := serveOn(ctx, listener, remote, startTimeout+30*time.Second); e != nil {
				fmt.Fprintln(os.Stderr, "cloudy: panel listener failed")
				cancel()
			}
		}()
	}
	if reverse != "" {
		return hostbridge.Connect(ctx, filepath.Join(dir, "reverse"), reverse, api)
	}
	return serveHTTP(ctx, api, startTimeout+30*time.Second)
}
func serveHTTP(ctx context.Context, handler http.Handler, write time.Duration) error {
	listener, e := net.Listen("tcp4", "127.0.0.1:18888")
	if e != nil {
		return errors.New("management loopback port unavailable")
	}
	return serveOn(ctx, listener, handler, write)
}
func serveOn(ctx context.Context, listener net.Listener, handler http.Handler, write time.Duration) error {
	if write < 30*time.Second {
		write = 30 * time.Second
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: write, IdleTimeout: time.Minute, MaxHeaderBytes: 16384}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	e := server.Serve(listener)
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}

// checkSecretFile accepts only a regular file (never a symlink) that belongs to
// the current user and is not readable by anyone else (mode 0600 or stricter).
func checkSecretFile(path string) error {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 1024*1024 {
		return errors.New("secret file must be a regular file of at most 1 MiB")
	}
	if os.PathSeparator == '/' && st.Mode().Perm()&0o077 != 0 {
		return errors.New("secret file must be private (chmod 600): other users could read it")
	}
	if !ownedByCurrentUser(st) {
		return errors.New("secret file must be owned by you")
	}
	return nil
}

// releaseVersion is the installed release's name (the directory the binary runs from,
// <root>/releases/VERSION), or "unversioned" for any other layout such as a container image.
func releaseVersion() string {
	self, e := os.Executable()
	if e != nil {
		return "unversioned"
	}
	dir := filepath.Dir(self)
	if filepath.Base(filepath.Dir(dir)) != "releases" {
		return "unversioned"
	}
	return filepath.Base(dir)
}
