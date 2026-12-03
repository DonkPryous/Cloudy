package main

// Owner-facing command line helpers: guided configuration, service switches,
// client management, the Podroid LAN panel and Podroid pairing. The commands that
// change stored state (configure, service, client add/revoke, panel enable/disable,
// podroid pair) take controller.lock and
// refuse while a controller runs; client list/export only read. Secret values are
// never printed by these commands and are not accepted as arguments: they come
// from hidden prompts or private files that must be owner-only. They are written
// to the private data directory, which is as protected as the phone account.

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
	"github.com/DonkPryous/Cloudy/internal/hostaddr"
	"github.com/DonkPryous/Cloudy/internal/secrets"
	"github.com/DonkPryous/Cloudy/internal/supervisor"
)

// cli carries injectable I/O so the interactive logic can be tested without a TTY.
type cli struct {
	in     *bufio.Reader
	out    io.Writer
	secret func(prompt string) (string, error)
	random func() string
	now    func() time.Time
	lock   func(path string) (func(), error)
	// addresses lists the phone's assigned addresses (to suggest the LAN listen address).
	addresses func() ([]netip.Addr, error)
}

func newCLI() *cli {
	return &cli{in: bufio.NewReader(os.Stdin), out: os.Stdout, secret: password, random: secrets.Random, now: time.Now, lock: lockController, addresses: hostaddr.Addresses}
}

func (c *cli) say(format string, a ...any) { fmt.Fprintf(c.out, format+"\n", a...) }

// ask prints a prompt with an optional default and returns the trimmed answer.
func (c *cli) ask(prompt, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(c.out, "%s [%s]: ", prompt, def)
	} else {
		fmt.Fprintf(c.out, "%s: ", prompt)
	}
	line, e := c.in.ReadString('\n')
	if e != nil && line == "" {
		return "", errors.New("input closed before the question was answered")
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return def, nil
	}
	return line, nil
}

func (c *cli) askChoice(prompt, def string, options ...string) (string, error) {
	for i := 0; i < 5; i++ {
		answer, e := c.ask(prompt+" ("+strings.Join(options, "/")+")", def)
		if e != nil {
			return "", e
		}
		answer = strings.ToLower(answer)
		for _, o := range options {
			if answer == o {
				return o, nil
			}
		}
		c.say("Please answer one of: %s", strings.Join(options, ", "))
	}
	return "", errors.New("no valid answer given")
}

func (c *cli) askYes(prompt string, def bool) (bool, error) {
	d := "n"
	if def {
		d = "y"
	}
	for i := 0; i < 5; i++ {
		answer, e := c.ask(prompt+" (y/n)", d)
		if e != nil {
			return false, e
		}
		switch strings.ToLower(answer) {
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		c.say("Please answer y or n.")
	}
	return false, errors.New("no valid answer given")
}

// confirmYes demands the literal word "yes" for exposure/policy acknowledgements.
func (c *cli) confirmYes(prompt string) (bool, error) {
	for attempt := 0; ; attempt++ {
		answer, e := c.ask(prompt+" Type yes to confirm", "no")
		if e != nil {
			return false, e
		}
		switch strings.ToLower(answer) {
		case "yes":
			return true, nil
		case "y", "ye", "t", "tak":
			if attempt < 2 {
				c.say("Please type the full word yes (or no).")
				continue
			}
		}
		return false, nil
	}
}

func resolveDir(dir string) (string, error) {
	if dir == "" {
		home, e := os.UserHomeDir()
		if e != nil {
			return "", errors.New("--data-dir required when $HOME is not defined")
		}
		dir = filepath.Join(home, ".local", "share", "cloudy")
	}
	return filepath.Abs(dir)
}

// parseMixed parses flags that may appear before or after positional words.
func parseMixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if e := fs.Parse(args); e != nil {
			return nil, e
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// dispatchCLI handles the owner-facing commands. It reports false for commands
// that belong to the original dispatcher.
func dispatchCLI(args []string) (bool, error) {
	switch args[0] {
	case "configure", "service", "client", "podroid", "direct", "panel":
	default:
		return false, nil
	}
	c := newCLI()
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dataDir := fs.String("data-dir", "", "private data directory (default $HOME/.local/share/cloudy)")
	tokenFile := fs.String("token-file", "", "read the connector token from a private file instead of prompting")
	svc := fs.String("service", "", "service id for client add")
	endpoint := fs.String("endpoint", "", "endpoint (hostname or IP) written into a new client's profile")
	out := fs.String("out", "", "new private file for exported client material")
	transport := fs.String("transport", "", "client export: private, public-wss or direct (default: the only transport that offers the client's service)")
	format := fs.String("format", "", "client export: warp-native for a native private WARP profile")
	archive := fs.String("archive", "", "copy of the release's OCI archive (must be byte-identical to the signed manifest entry; default: the release's own)")
	guestDir := fs.String("guest-files", "", "directory holding copies of cloudy-podroid and run.sh (must be byte-identical to the signed manifest entries; default: the release's own)")
	xfer := fs.String("guestxfer", "", "copy of cloudy-guestxfer (must be byte-identical to the signed manifest entry; default: the release's own)")
	tokenSecret := fs.String("token-secret", "", "stored secret to copy into the transfer as the guest's connector token")
	port := fs.Int("port", 0, "loopback port for the one-time guest transfer (0 = random)")
	upgrade := fs.Bool("upgrade", false, "print the guest command for an image upgrade instead of a first install")
	reset := fs.Bool("reset-identity", false, "discard the existing bridge identity and create a new one")
	resetConfig := fs.Bool("reset", false, "configure: discard an unreadable or legacy stored configuration and start from the defaults (secrets are kept)")
	pos, e := parseMixed(fs, args[1:])
	if e != nil {
		return true, e
	}
	dir, e := resolveDir(*dataDir)
	if e != nil {
		return true, e
	}
	switch args[0] {
	case "configure":
		if len(pos) != 0 {
			return true, errors.New("usage: cloudy configure [--reset] [--data-dir PATH] [--token-file FILE]")
		}
		quick, e := c.askQuick()
		if e != nil {
			return true, e
		}
		return true, c.configureWith(dir, *tokenFile, *resetConfig, quick)
	case "service":
		if len(pos) != 2 || (pos[0] != "enable" && pos[0] != "disable") {
			return true, errors.New("usage: cloudy service enable|disable ID")
		}
		return true, c.serviceToggle(dir, pos[1], pos[0] == "enable")
	case "client":
		if len(pos) < 1 {
			return true, errors.New("usage: cloudy client add|export|revoke|list [ID] ...")
		}
		switch pos[0] {
		case "list":
			return true, c.clientList(dir)
		case "add", "export", "revoke":
			if len(pos) != 2 {
				return true, errors.New("usage: cloudy client " + pos[0] + " ID")
			}
			switch pos[0] {
			case "add":
				return true, c.clientAdd(dir, pos[1], *svc, *endpoint)
			case "export":
				return true, c.clientExportFormat(dir, pos[1], *out, *transport, *format)
			}
			return true, c.clientRevoke(dir, pos[1])
		}
		return true, errors.New("usage: cloudy client add|export|revoke|list [ID] ...")
	case "direct":
		if len(pos) != 1 || pos[0] != "snippet" {
			return true, errors.New("usage: cloudy direct snippet")
		}
		return true, c.directSnippet(dir)
	case "panel":
		if len(pos) != 1 {
			return true, errors.New("usage: cloudy panel enable|disable|status|ca")
		}
		switch pos[0] {
		case "enable":
			return true, c.panelEnable(dir)
		case "disable":
			return true, c.panelDisable(dir)
		case "status":
			return true, c.panelStatus(dir)
		case "ca":
			return true, c.panelCA(dir)
		}
		return true, errors.New("usage: cloudy panel enable|disable|status|ca")
	default: // podroid
		if len(pos) != 1 || pos[0] != "pair" {
			return true, errors.New("usage: cloudy podroid pair [--upgrade] [--token-file FILE | --token-secret NAME]")
		}
		return true, c.podroidPair(podroidOpts{dir: dir, archive: *archive, guestFiles: *guestDir, guestxfer: *xfer, tokenFile: *tokenFile, tokenSecret: *tokenSecret, port: *port, reset: *reset, upgrade: *upgrade})
	}
}

// stopLock takes controller.lock or explains how to release it.
func (c *cli) stopLock(dir string) (func(), error) {
	if st, e := os.Stat(dir); e != nil || !st.IsDir() {
		return nil, errors.New("data directory not found; run cloudy setup first")
	}
	unlock, e := c.lock(filepath.Join(dir, "controller.lock"))
	if e != nil {
		return nil, errors.New("the controller is running; stop it first (cloudy stop)")
	}
	return unlock, nil
}

// readStored returns the stored configuration (structure only) and the
// canonical state when one exists, like cloudy-provision does.
func readStored(dir string) (config.Config, *supervisor.State, error) {
	cfg, state, _, e := readStoredRaw(dir)
	return cfg, state, e
}

// readStoredWritable is readStored for commands that will write the configuration
// back. It refuses to do so silently when the stored JSON still ENABLES the
// retired Tailscale transport or service: Parse drops those elements, so writing
// would remove an enabled element without the owner deciding it.
func readStoredWritable(dir string) (config.Config, *supervisor.State, error) {
	cfg, state, raw, e := readStoredRaw(dir)
	if e != nil {
		return cfg, state, e
	}
	if config.LegacyEnabled(raw) {
		return cfg, state, errors.New("the stored configuration still enables the removed Tailscale transport or tailscale-exit service; this command would silently drop it, so it refuses. " +
			"Decide it yourself: remove it under Advanced configuration in the panel, or run `cloudy configure --reset` to start again from the defaults (secrets are kept)")
	}
	return cfg, state, nil
}

// readStoredRaw also returns the stored configuration text. When the text does
// not even parse the error explains how to repair it; the canonical state (if
// any) is still returned so `configure --reset` can replace the text.
func readStoredRaw(dir string) (config.Config, *supervisor.State, []byte, error) {
	var cfg config.Config
	var state *supervisor.State
	raw, e := os.ReadFile(filepath.Join(dir, "state.json"))
	if e == nil {
		state = &supervisor.State{}
		if json.Unmarshal(raw, state) != nil {
			return cfg, nil, nil, errors.New("canonical state invalid")
		}
		raw = state.Config
	} else if os.IsNotExist(e) {
		raw, e = os.ReadFile(filepath.Join(dir, "config.json"))
		if e != nil {
			return cfg, nil, nil, errors.New("configuration not found; run cloudy setup first")
		}
	} else {
		return cfg, nil, nil, errors.New("canonical state unavailable")
	}
	cfg, e = config.Parse(raw)
	if e != nil {
		code := config.ErrorCode(e)
		return cfg, state, raw, errors.New("the stored configuration cannot be parsed (" + code + ": " + e.Error() + "). " +
			"Repair it in the panel (Advanced configuration shows the raw text) or run `cloudy configure --reset` to start again from the defaults while keeping all secrets")
	}
	return cfg, state, raw, nil
}

// writeStored persists a configuration the way cloudy-provision does.
func writeStored(dir string, cfg config.Config, state *supervisor.State) error {
	raw, e := json.MarshalIndent(cfg, "", "  ")
	if e != nil {
		return e
	}
	if state != nil {
		state.Config = raw
		state.Revision++
		state.Generation++
		canonical, e := json.Marshal(state)
		if e != nil {
			return e
		}
		if e = secrets.AtomicWrite(filepath.Join(dir, "state.json"), canonical); e != nil {
			return e
		}
	}
	return secrets.AtomicWrite(filepath.Join(dir, "config.json"), raw)
}

// describeValidation turns a validation failure into owner-readable text.
func describeValidation(e error) string {
	if code := config.SpecificCode(e); code != "" {
		return config.Explain(code)
	}
	return e.Error()
}
