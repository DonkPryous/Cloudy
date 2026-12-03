// supplychain implements the Cloudy dependency security framework:
// inventory + lock of every external artifact (sha256 / go h1), VirusTotal
// checks before use, the one-week cooldown, major-version pinning and the
// release gate. See docs/SECURITY.md.
//
//	supplychain inventory [-sections modules,images,toolchain,web,installed,private,apt] [-profiles a,b]
//	supplychain vtscan    [-budget 480] [-profiles a,b] [-dry-run]
//	supplychain verify    [-profiles ...] [-sbom sbom.json]
//	supplychain fetch     [-profiles ...] [-modcache DIR] [-webcache DIR]
//	supplychain status
//	supplychain check-key
//
// The VirusTotal API key is read in-process from Windows Credential Manager
// (target Transproxy:VirusTotal) and only ever sent as the x-apikey header.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	credTarget = "Transproxy:VirusTotal"
	credUser   = "api-key"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var err error
	switch os.Args[1] {
	case "inventory":
		err = cmdInventory(ctx, os.Args[2:])
	case "vtscan":
		err = cmdVTScan(ctx, os.Args[2:])
	case "verify":
		err = cmdVerify(ctx, os.Args[2:])
	case "fetch":
		err = cmdFetch(ctx, os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "forbid":
		err = cmdForbid(os.Args[2:])
	case "check-key":
		err = cmdCheckKey()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "supplychain:", err)
		if err == errGateFailed {
			os.Exit(1)
		}
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: supplychain inventory|vtscan|verify|fetch|status|check-key [flags]")
}

var errGateFailed = fmt.Errorf("supply-chain gate failed")

func logf(format string, a ...any) {
	fmt.Printf("%s %s\n", time.Now().UTC().Format("15:04:05"), fmt.Sprintf(format, a...))
}

func findRepo() string {
	dir, _ := os.Getwd()
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "tools", "engine", "toolchain.env")); err == nil {
			return d
		}
		if filepath.Dir(d) == d {
			return dir
		}
	}
}

type common struct {
	repo, lock, exc string
	fs              *flag.FlagSet
}

func newCommon(name string) *common {
	c := &common{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	c.fs.StringVar(&c.repo, "repo", findRepo(), "Cloudy checkout")
	c.fs.StringVar(&c.lock, "lock", "", "lock file (default <repo>/supply-chain/artifacts.lock.json)")
	c.fs.StringVar(&c.exc, "exceptions", "", "exceptions file (default <repo>/supply-chain/exceptions.json)")
	return c
}

func (c *common) parse(args []string) error {
	if err := c.fs.Parse(args); err != nil {
		return err
	}
	c.repo, _ = filepath.Abs(c.repo)
	if c.lock == "" {
		c.lock = filepath.Join(c.repo, "supply-chain", "artifacts.lock.json")
	}
	if c.exc == "" {
		c.exc = filepath.Join(c.repo, "supply-chain", "exceptions.json")
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmdInventory(ctx context.Context, args []string) error {
	c := newCommon("inventory")
	sections := c.fs.String("sections", strings.Join(allSections, ","), "comma separated: "+strings.Join(allSections, ","))
	reuse := c.fs.Bool("reuse-lists", false, "reuse module lists from a previous container run")
	only := c.fs.String("profiles", "", "only refresh these profiles (default all)")
	if err := c.parse(args); err != nil {
		return err
	}
	o := invOpts{Repo: c.repo, LockPath: c.lock, ExcPath: c.exc, Sections: map[string]bool{}, Now: time.Now(), Logf: logf, SkipList: *reuse, Profiles: splitList(*only)}
	for _, s := range splitList(*sections) {
		if !contains(allSections, s) {
			return fmt.Errorf("unknown section %q", s)
		}
		o.Sections[s] = true
	}
	return runInventory(ctx, o)
}

func loadKey() ([]byte, error) {
	key, err := readCredential(credTarget, credUser)
	if err != nil {
		return nil, err
	}
	if len(key) < 32 || len(key) > 256 || strings.ContainsAny(string(key), " \t\r\n\x00") {
		for i := range key {
			key[i] = 0
		}
		return nil, fmt.Errorf("credential has an unexpected format")
	}
	return key, nil
}

func cmdCheckKey() error {
	key, err := loadKey()
	if err != nil {
		return err
	}
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	hex := isHexString(string(key))
	fmt.Printf("virustotal credential present: %d characters, hexadecimal=%v (value not shown)\n", len(key), hex)
	return nil
}

func isHexString(s string) bool {
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return s != ""
}

func cmdVTScan(ctx context.Context, args []string) error {
	c := newCommon("vtscan")
	budget := c.fs.Int("budget", vtDefaultBudget, "maximum VirusTotal requests per UTC day")
	profiles := c.fs.String("profiles", "", "only artifacts of these profiles (default all)")
	dry := c.fs.Bool("dry-run", false, "show the queue; send nothing")
	pollWait := c.fs.Duration("poll-wait", 90*time.Second, "wait after an upload before polling its analysis")
	maxPolls := c.fs.Int("max-polls", 40, "polls per analysis before leaving it pending")
	if err := c.parse(args); err != nil {
		return err
	}
	lock, err := loadLock(c.lock)
	if err != nil {
		return err
	}
	exc, err := loadExceptions(c.exc)
	if err != nil {
		return err
	}
	tc, err := parseToolchain(c.repo)
	if err != nil {
		return err
	}
	d := newDirs(c.repo)
	state, err := loadVTState(filepath.Join(d.root, "vt-state.json"))
	if err != nil {
		return err
	}
	var client *vtClient
	if !*dry {
		key, err := loadKey()
		if err != nil {
			return err
		}
		defer func() {
			for i := range key {
				key[i] = 0
			}
		}()
		client = newVTClient(key, state, *budget)
		client.logf = logf
	}
	s := &scanner{lock: lock, lockPath: c.lock, exc: exc, vt: client, state: state, logf: logf, now: time.Now,
		pollWait: *pollWait, maxPolls: *maxPolls, dryRun: *dry,
		stager: newDockerStager(d, alpineDigestRef(tc["ALPINE_BASE"]), logf)}
	if *profiles != "" {
		s.only = map[string]bool{}
		for _, p := range splitList(*profiles) {
			s.only[p] = true
		}
	}
	sum, err := s.run(ctx)
	fmt.Printf("vtscan: lookups=%d uploads=%d polls=%d decided=%d failed=%d still-pending=%d stopped=%q\n",
		sum.Lookups, sum.Uploads, sum.Polls, sum.Done, sum.Failed, sum.StillPending, sum.Stopped)
	if err != nil {
		return err
	}
	if sum.Stopped != "" && sum.Stopped != "dry-run" {
		fmt.Println("vtscan: not finished; run it again to resume (state is saved)")
	}
	return nil
}

func cmdVerify(ctx context.Context, args []string) error {
	c := newCommon("verify")
	profiles := c.fs.String("profiles", "", "profiles to gate (default: all release profiles)")
	sbom := c.fs.String("sbom", "", "generated sbom.json to check against the lock")
	skipSrc := c.fs.Bool("skip-sources", false, "do not inspect the upstream source clones")
	nowS := c.fs.String("now", "", "evaluation time (RFC3339; default now)")
	if err := c.parse(args); err != nil {
		return err
	}
	lock, err := loadLock(c.lock)
	if err != nil {
		return err
	}
	exc, err := loadExceptions(c.exc)
	if err != nil {
		return err
	}
	now := time.Now()
	if *nowS != "" {
		if now, err = time.Parse(time.RFC3339, *nowS); err != nil {
			return err
		}
	}
	r := verifyGate(ctx, verifyOpts{Repo: c.repo, Lock: lock, Exc: exc, Profiles: splitList(*profiles), SBOM: *sbom, Now: now, SkipSources: *skipSrc})
	printReport(r)
	if !r.ok() {
		return errGateFailed
	}
	return nil
}

func printReport(r *Report) {
	for _, w := range r.Warnings {
		fmt.Println("WARN  ", w)
	}
	for _, f := range r.Failures {
		fmt.Println("FAIL  ", f)
	}
	var keys []string
	for k := range r.Counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, r.Counts[k]))
	}
	fmt.Printf("gate: %d artifacts checked [%s]; %d failure(s), %d warning(s)\n", r.Checked, strings.Join(parts, " "), len(r.Failures), len(r.Warnings))
}

func cmdFetch(ctx context.Context, args []string) error {
	c := newCommon("fetch")
	profiles := c.fs.String("profiles", "controller,engine,gost,govulncheck", "profiles to materialize")
	cache := c.fs.String("modcache", "", "target module cache (default <repo>/.cache/gomod-locked)")
	web := c.fs.String("webcache", "", "target directory of the locked web tool files (default <repo>/.cache/web-tools)")
	if err := c.parse(args); err != nil {
		return err
	}
	if *cache == "" {
		*cache = filepath.Join(c.repo, ".cache", "gomod-locked")
	}
	lock, err := loadLock(c.lock)
	if err != nil {
		return err
	}
	exc, err := loadExceptions(c.exc)
	if err != nil {
		return err
	}
	ps := splitList(*profiles)
	r := verifyGate(ctx, verifyOpts{Repo: c.repo, Lock: lock, Exc: exc, Profiles: ps, Now: time.Now(), SkipSources: true})
	printReport(r)
	if !r.ok() {
		return errGateFailed
	}
	if err := fetchSources(ctx, c.repo, lock, ps, logf); err != nil {
		return err
	}
	if *web == "" {
		*web = filepath.Join(c.repo, ".cache", "web-tools")
	}
	if err := os.MkdirAll(*web, 0o755); err != nil {
		return err
	}
	if err := fetchWebTools(ctx, lock, ps, *web, logf); err != nil {
		return err
	}
	return fetchModules(ctx, lock, ps, *cache, logf)
}

func cmdStatus(args []string) error {
	c := newCommon("status")
	if err := c.parse(args); err != nil {
		return err
	}
	lock, err := loadLock(c.lock)
	if err != nil {
		return err
	}
	d := newDirs(c.repo)
	state, _ := loadVTState(filepath.Join(d.root, "vt-state.json"))
	byKind := map[string]map[string]int{}
	for _, a := range lock.Artifacts {
		if byKind[a.Kind] == nil {
			byKind[a.Kind] = map[string]int{}
		}
		byKind[a.Kind][a.VT.Status]++
	}
	var kinds []string
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	total := map[string]int{}
	for _, k := range kinds {
		var parts []string
		var st []string
		for s := range byKind[k] {
			st = append(st, s)
		}
		sort.Strings(st)
		for _, s := range st {
			parts = append(parts, fmt.Sprintf("%s=%d", s, byKind[k][s]))
			total[s] += byKind[k][s]
		}
		fmt.Printf("%-18s %s\n", k, strings.Join(parts, " "))
	}
	var parts []string
	var st []string
	for s := range total {
		st = append(st, s)
	}
	sort.Strings(st)
	for _, s := range st {
		parts = append(parts, fmt.Sprintf("%s=%d", s, total[s]))
	}
	fmt.Printf("%-18s %s (artifacts=%d, distinct profiles=%d)\n", "TOTAL", strings.Join(parts, " "), len(lock.Artifacts), len(lock.Profiles))
	if state != nil {
		fmt.Printf("scanner state: day=%s requests_today=%d in-flight-analyses=%d\n", state.Day, state.Count, len(state.Pending))
	}
	return nil
}

// alpineDigestRef turns name:tag@sha256:x into name@sha256:x (digest only).
func alpineDigestRef(ref string) string {
	name, digest, ok := strings.Cut(ref, "@")
	if !ok {
		return ref
	}
	name, _, _ = strings.Cut(name, ":")
	return name + "@" + digest
}
