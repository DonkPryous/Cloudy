package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// stager makes the bytes of an artifact available in quarantine, verifies them
// and checks them in the network-less sandbox. Replaceable in tests.
type stager interface {
	stage(ctx context.Context, a *Artifact) (path string, err error)
	sandbox(ctx context.Context, path, sha string) error
}

type scanner struct {
	lock     *Lock
	lockPath string
	exc      *Exceptions
	vt       *vtClient
	state    *vtState
	stager   stager
	logf     func(string, ...any)
	now      func() time.Time
	pollWait time.Duration
	maxPolls int
	dryRun   bool
	only     map[string]bool // restrict to artifacts of these profiles
}

type scanSummary struct {
	Lookups, Uploads, Polls, Done, StillPending, Failed int
	Stopped                                             string
}

// bySHA groups artifacts needing a verdict by content hash.
func (s *scanner) todo() map[string][]*Artifact {
	m := map[string][]*Artifact{}
	for i := range s.lock.Artifacts {
		a := &s.lock.Artifacts[i]
		if a.SHA256 == "" {
			continue
		}
		if s.only != nil && !anyIn(a.Profiles, s.only) {
			continue
		}
		switch a.VT.Status {
		case VTUnscanned, VTPending:
			m[a.SHA256] = append(m[a.SHA256], a)
		}
	}
	return m
}

func (s *scanner) apply(sha string, v VT) {
	for i := range s.lock.Artifacts {
		a := &s.lock.Artifacts[i]
		if a.SHA256 == sha {
			a.VT = v
		}
	}
}

func submitPolicy(group []*Artifact) string {
	// Upload only if every artifact with these bytes is a public third-party
	// artifact. One lookup-only owner makes the bytes lookup-only.
	for _, a := range group {
		if a.Submit != SubmitPublic {
			return SubmitLookupOnly
		}
	}
	return SubmitPublic
}

func notSubmittedStatus(group []*Artifact) string {
	for _, a := range group {
		if a.Kind == KindPrivate {
			return VTNotSubmittedPrivate
		}
	}
	return VTNotSubmittedInstall
}

func (s *scanner) save() error {
	if err := s.lock.save(s.lockPath); err != nil {
		return err
	}
	return s.state.save()
}

// run processes every artifact without a final verdict. It is resumable: the
// lock holds verdicts, the state holds in-flight analyses and the day counter.
func (s *scanner) run(ctx context.Context) (scanSummary, error) {
	var sum scanSummary
	todo := s.todo()
	var shas []string
	for k := range todo {
		shas = append(shas, k)
	}
	sort.Strings(shas)
	s.logf("scan: %d distinct hashes need a verdict (%d requests used today)", len(shas), s.state.Count)

	lookups := []string{}
	var uploads []string
	for _, sha := range shas {
		if _, pend := s.state.Pending[sha]; pend {
			continue
		}
		lookups = append(lookups, sha)
	}
	if s.dryRun {
		sum.Stopped = "dry-run"
		s.logf("dry-run: %d lookups, %d pending analyses", len(lookups), len(s.state.Pending))
		return sum, nil
	}

	for {
		// 1. poll analyses that have had time to finish
		if sha, ok := s.readyPoll(); ok {
			if err := s.poll(ctx, sha, todo, &sum); err != nil {
				return s.stop(sum, err)
			}
			continue
		}
		// 2. lookups
		if len(lookups) > 0 {
			sha := lookups[0]
			lookups = lookups[1:]
			grp := todo[sha]
			v, found, err := s.vt.lookup(ctx, sha)
			if err != nil {
				return s.stop(sum, err)
			}
			sum.Lookups++
			switch {
			case found && v.Status != VTPending:
				s.apply(sha, v)
				sum.Done++
				s.logf("lookup %s: %s (malicious=%d suspicious=%d)", shortSHA(sha), v.Status, v.Stats.Malicious, v.Stats.Suspicious)
			case submitPolicy(grp) == SubmitLookupOnly:
				if found {
					s.apply(sha, v)
					s.logf("lookup %s: known but no completed analysis (lookup-only)", shortSHA(sha))
				} else {
					s.apply(sha, VT{Status: notSubmittedStatus(grp), Checked: today(s.now()), Permalink: "https://www.virustotal.com/gui/file/" + sha, Via: "lookup-only"})
					sum.Done++
					s.logf("lookup %s: unknown to VirusTotal, not submitted (%s)", shortSHA(sha), notSubmittedStatus(grp))
				}
			default:
				uploads = append(uploads, sha)
				s.logf("lookup %s: unknown or unanalysed; queued for sandbox + upload", shortSHA(sha))
			}
			if err := s.save(); err != nil {
				return sum, err
			}
			continue
		}
		// 3. uploads
		if len(uploads) > 0 {
			sha := uploads[0]
			uploads = uploads[1:]
			if err := s.upload(ctx, sha, todo[sha], &sum); err != nil {
				if errors.Is(err, errQuotaDay) || errors.Is(err, context.Canceled) || errors.Is(err, errUnauthorized) {
					return s.stop(sum, err)
				}
				sum.Failed++
				s.logf("upload %s failed: %v", shortSHA(sha), err)
				for _, a := range todo[sha] {
					a.Notes = strings.TrimSpace(a.Notes + " [scan error: " + shortErr(err) + "]")
				}
			}
			if err := s.save(); err != nil {
				return sum, err
			}
			continue
		}
		// 4. wait for in-flight analyses
		if len(s.state.Pending) > 0 {
			if allExhausted(s.state, s.maxPolls) {
				break
			}
			if err := sleepCtx(ctx, s.pollWait/2); err != nil {
				return s.stop(sum, err)
			}
			continue
		}
		break
	}
	sum.StillPending = len(s.state.Pending)
	return sum, s.save()
}

func allExhausted(st *vtState, max int) bool {
	for _, p := range st.Pending {
		if p.Polls < max {
			return false
		}
	}
	return true
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

func (s *scanner) stop(sum scanSummary, err error) (scanSummary, error) {
	sum.StillPending = len(s.state.Pending)
	switch {
	case errors.Is(err, errQuotaDay):
		sum.Stopped = "daily request budget reached"
	case errors.Is(err, context.Canceled):
		sum.Stopped = "interrupted"
	default:
		sum.Stopped = "error"
	}
	_ = s.save()
	if errors.Is(err, errQuotaDay) || errors.Is(err, context.Canceled) {
		return sum, nil
	}
	return sum, err
}

func (s *scanner) readyPoll() (string, bool) {
	var best string
	var bestT time.Time
	for sha, p := range s.state.Pending {
		if p.Polls >= s.maxPolls {
			continue
		}
		t, err := time.Parse(time.RFC3339, p.UploadedAt)
		if err != nil {
			t = time.Time{}
		}
		last := t
		if lp, err := time.Parse(time.RFC3339, p.LastPoll); err == nil {
			last = lp
		}
		// Linear backoff per analysis (90 s, 180 s, ... capped at 8 min) so a slow
		// analysis of a large file does not burn the daily request budget.
		wait := s.pollWait * time.Duration(1+p.Polls)
		if wait > 8*time.Minute {
			wait = 8 * time.Minute
		}
		if p.Polls == 0 {
			wait = s.pollWait
		}
		if s.now().Sub(last) < wait {
			continue
		}
		if best == "" || t.Before(bestT) {
			best, bestT = sha, t
		}
	}
	return best, best != ""
}

func (s *scanner) poll(ctx context.Context, sha string, todo map[string][]*Artifact, sum *scanSummary) error {
	p := s.state.Pending[sha]
	v, done, err := s.vt.analysis(ctx, p.AnalysisID, sha)
	if err != nil {
		return err
	}
	sum.Polls++
	p.Polls++
	p.LastPoll = s.now().UTC().Format(time.RFC3339)
	if !done {
		s.state.Pending[sha] = p
		s.logf("analysis %s: not finished (poll %d)", shortSHA(sha), p.Polls)
		return s.save()
	}
	delete(s.state.Pending, sha)
	if v.Status == VTPending {
		// Completed without any engine result: treat as not yet usable.
		s.apply(sha, VT{Status: VTPending, Checked: today(s.now()), Permalink: v.Permalink})
		s.logf("analysis %s: completed without engine results", shortSHA(sha))
	} else {
		s.apply(sha, v)
		sum.Done++
		s.logf("analysis %s: %s (malicious=%d suspicious=%d undetected=%d)", shortSHA(sha), v.Status, v.Stats.Malicious, v.Stats.Suspicious, v.Stats.Undetected)
	}
	return s.save()
}

func (s *scanner) upload(ctx context.Context, sha string, grp []*Artifact, sum *scanSummary) error {
	if submitPolicy(grp) != SubmitPublic {
		return fmt.Errorf("refusing to upload non-public artifact")
	}
	a := grp[0]
	path, err := s.stager.stage(ctx, a)
	if err != nil {
		return fmt.Errorf("stage: %w", err)
	}
	if err := s.stager.sandbox(ctx, path, sha); err != nil {
		return fmt.Errorf("sandbox: %w", err)
	}
	name := uploadName(a)
	s.logf("upload %s (%s, %d bytes) after sandbox check", shortSHA(sha), a.ID, a.Size)
	id, err := s.vt.upload(ctx, path, name)
	if err != nil {
		return err
	}
	sum.Uploads++
	s.state.Pending[sha] = pendingUpload{AnalysisID: id, UploadedAt: s.now().UTC().Format(time.RFC3339)}
	s.apply(sha, VT{Status: VTPending, Checked: today(s.now()), Permalink: "https://www.virustotal.com/gui/file/" + sha, Via: "uploaded-after-sandbox"})
	return nil
}

func uploadName(a *Artifact) string {
	switch a.Kind {
	case KindGoModule:
		return sanitizeFilename(strings.ReplaceAll(a.Name, "/", "_") + "@" + a.Version + ".zip")
	case KindSource:
		return sanitizeFilename(strings.ReplaceAll(a.Name, "/", "_") + "-" + a.Version + ".tar")
	case KindToolchain:
		return sanitizeFilename(a.Version + ".linux-amd64.tar.gz")
	case KindNPMTarball, KindReleaseBinary:
		return sanitizeFilename(path.Base(a.Source))
	}
	return "blob-" + shortSHA(a.SHA256) + ".tar.gz"
}

// ---- real stager: quarantine directory plus network-less container

type dockerStager struct {
	d      dirs
	image  string // pinned alpine reference
	logf   func(string, ...any)
	client map[string]*registry
}

func newDockerStager(d dirs, alpine string, logf func(string, ...any)) *dockerStager {
	return &dockerStager{d: d, image: alpine, logf: logf, client: map[string]*registry{}}
}

func (g *dockerStager) stage(ctx context.Context, a *Artifact) (string, error) {
	dir := filepath.Join(g.d.quarantine, a.SHA256)
	dest := filepath.Join(dir, "blob")
	if sha, _, err := sha256File(dest); err == nil && sha == a.SHA256 {
		return dest, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	switch a.Kind {
	case KindGoModule:
		src := g.d.zipPath(a.Name, a.Version)
		if _, err := os.Stat(src); err != nil {
			if err := downloadVerified(ctx, proxyFile(a.Name, a.Version, "zip"), a.SHA256, dest, nil); err != nil {
				return "", err
			}
		} else if err := copyFile(src, dest); err != nil {
			return "", err
		}
		h1, err := zipH1(dest)
		if err != nil {
			return "", err
		}
		if h1 != a.H1 {
			os.Remove(dest)
			return "", fmt.Errorf("module zip h1 %s does not match the lock %s", h1, a.H1)
		}
	case KindSource:
		clone := filepath.Join(g.d.repo, ".cache", "engine-src", "sing-box")
		if strings.Contains(a.Name, "go-gost") {
			clone = filepath.Join(g.d.repo, ".cache", "engine-src", "gost")
		}
		if err := gitArchiveTo(ctx, clone, a.Commit, dest); err != nil {
			return "", err
		}
	case KindOCIBlob:
		repo := repoOfBlob(a)
		reg := g.client[repo]
		if reg == nil {
			reg = &registry{repo: repo}
			g.client[repo] = reg
		}
		if err := reg.downloadBlob(ctx, "sha256:"+a.SHA256, dest); err != nil {
			return "", err
		}
	case KindToolchain, KindNPMTarball, KindReleaseBinary:
		if err := downloadVerified(ctx, a.Source, a.SHA256, dest, nil); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("kind %s is not uploadable", a.Kind)
	}
	sha, _, err := sha256File(dest)
	if err != nil {
		return "", err
	}
	if sha != a.SHA256 {
		os.Remove(dest)
		return "", fmt.Errorf("staged bytes hash to %s, lock says %s", sha, a.SHA256)
	}
	return dest, nil
}

// repoOfBlob extracts "library/golang" from an oci-blob artifact name
// ("library/golang:1.27.4-bookworm@sha256:...").
func repoOfBlob(a *Artifact) string {
	n := a.Name
	if i := strings.Index(n, ":"); i > 0 {
		n = n[:i]
	}
	return n
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".part"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func gitArchiveTo(ctx context.Context, clone, commit, dest string) error {
	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "git", "-c", "core.autocrlf=false", "-C", clone, "archive", "--format=tar", commit)
	cmd.Stdout = f
	runErr := cmd.Run()
	if cerr := f.Close(); runErr == nil {
		runErr = cerr
	}
	if runErr != nil {
		return fmt.Errorf("git archive: %w", runErr)
	}
	return os.Rename(tmp, dest)
}

// sandbox re-hashes the staged bytes inside a container with no network, no
// capabilities, a read-only root and a read-only mount of the one staged file.
// Nothing from the artifact is executed or unpacked; the host process only
// reads the bytes afterwards to upload them.
func (g *dockerStager) sandbox(ctx context.Context, path, sha string) error {
	dir := filepath.Dir(path)
	args := []string{"run", "--rm", "--pull=never", "--network", "none", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--pids-limit", "32", "--memory", "256m", "--user", "65532:65532",
		"-v", dir + ":/q:ro", g.image, "sh", "-c", "sha256sum /q/blob; stat -c %s /q/blob"}
	out, err := runCmd(ctx, "", "docker", args...)
	if err != nil {
		return err
	}
	lines := strings.Fields(string(out))
	if len(lines) < 3 || lines[0] != sha || lines[1] != "/q/blob" {
		return fmt.Errorf("sandbox hash %q differs from %s", firstOr(lines), shortSHA(sha))
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if lines[2] != fmt.Sprint(fi.Size()) {
		return fmt.Errorf("sandbox size %s differs from %d", lines[2], fi.Size())
	}
	return nil
}

func firstOr(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func anyIn(list []string, set map[string]bool) bool {
	for _, x := range list {
		if set[x] {
			return true
		}
	}
	return false
}
