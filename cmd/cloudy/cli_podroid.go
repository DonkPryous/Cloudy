package main

import (
	"archive/tar"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/DonkPryous/Cloudy/internal/hostbridge"
	"github.com/DonkPryous/Cloudy/internal/secrets"
)

type podroidOpts struct {
	dir, archive, guestFiles, guestxfer, tokenFile, tokenSecret string
	port                                                        int
	reset, upgrade                                              bool
	// release yields the installed, signature-verified release the transfer is
	// built from; nil means the release this executable belongs to.
	release func() (*signedRelease, error)
	// xfer is injectable for tests; it must call onURL with the guest URL and
	// return when the one-time transfer is over.
	xfer func(stage string, port int, onURL func(string)) error
}

var guestURLPattern = regexp.MustCompile(`^http://10\.0\.2\.2:[0-9]{1,5}/[a-z2-7]{16}$`)
var imageDigestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// podroidPair prepares the one-shot private transfer to the Podroid guest and
// prints a single guest command. Everything staged is private (0700/0600) and
// removed when the transfer ends.
func (c *cli) podroidPair(o podroidOpts) error {
	unlock, e := c.stopLock(o.dir)
	if e != nil {
		return e
	}
	defer unlock()
	// Everything that reaches the guest comes from the installed, signature-verified
	// release: the OCI archive, cloudy-podroid and run.sh must equal the signed
	// manifest entries byte for byte. --archive / --guest-files may name another
	// copy, but only an identical one is accepted.
	load := o.release
	if load == nil {
		load = func() (*signedRelease, error) { return loadSignedRelease(o.exeDir()) }
	}
	rel, e := load()
	if e != nil {
		return errors.New("Podroid transfer refused: " + e.Error())
	}
	archiveName, e := rel.ociArchiveName()
	if e != nil {
		return e
	}
	var archive, guestScript, runSh string
	if archive, e = rel.path(archiveName, o.archive); e != nil {
		return e
	}
	guestAlt := func(name string) string {
		if o.guestFiles == "" {
			return ""
		}
		return filepath.Join(o.guestFiles, name)
	}
	if guestScript, e = rel.path("cloudy-podroid", guestAlt("cloudy-podroid")); e != nil {
		return e
	}
	if runSh, e = rel.path("run.sh", guestAlt("run.sh")); e != nil {
		return e
	}
	configDigest, e := ociConfigDigest(archive)
	if e != nil {
		return errors.New("not a usable single-image OCI archive: " + e.Error())
	}
	// Bridge identity: host side stays in hostbridge/, the guest client identity
	// is kept privately so a later upgrade transfer can reuse it (the CA key is
	// never stored, so it cannot be recreated).
	hostDir, identity := filepath.Join(o.dir, "hostbridge"), filepath.Join(o.dir, "podroid-identity")
	if o.reset {
		for _, p := range []string{hostDir, identity} {
			if e = removePrivateTree(p); e != nil {
				return e
			}
		}
	}
	_, hostErr := os.Stat(filepath.Join(hostDir, "ca.pem"))
	_, guestErr := os.Stat(filepath.Join(identity, "client-key.pem"))
	switch {
	case hostErr != nil && guestErr != nil:
		if e = hostbridge.Pair(hostDir, identity); e != nil {
			return errors.New("bridge initialisation failed: " + e.Error())
		}
		c.say("Created a new host/guest bridge identity.")
	case hostErr != nil || guestErr != nil:
		return errors.New("bridge identity is incomplete; rerun with --reset-identity (this replaces the old guest identity)")
	default:
		c.say("Reusing the existing bridge identity.")
	}
	stage := filepath.Join(o.dir, "podroid-stage")
	if e = removePrivateTree(stage); e != nil {
		return e
	}
	if e = os.MkdirAll(stage, 0o700); e != nil {
		return e
	}
	defer os.RemoveAll(stage)
	staged := map[string]string{archiveName: archive, "cloudy-podroid": guestScript, "run.sh": runSh}
	for _, n := range []string{"ca.pem", "client.pem", "client-key.pem"} {
		staged["reverse/"+n] = filepath.Join(identity, n)
	}
	switch {
	case o.tokenFile != "" && o.tokenSecret != "":
		return errors.New("use either --token-file or --token-secret")
	case o.tokenFile != "":
		if e = checkPrivateFile(o.tokenFile); e != nil {
			return e
		}
		staged["token"] = o.tokenFile
	case o.tokenSecret != "":
		store, e := secrets.Load(o.dir)
		if e != nil || store.Values[o.tokenSecret] == "" {
			return errors.New("secret " + o.tokenSecret + " is not stored")
		}
		if e = secrets.AtomicWrite(filepath.Join(stage, "token"), []byte(store.Values[o.tokenSecret])); e != nil {
			return e
		}
	}
	names := make([]string, 0, len(staged))
	for n := range staged {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if e = copyPrivate(staged[n], filepath.Join(stage, filepath.FromSlash(n))); e != nil {
			return errors.New("cannot stage " + n + ": " + e.Error())
		}
	}
	// Verify the bytes actually staged (not only the source files), then describe the
	// image and cover IMAGE, like every other file, by SHA256SUMS.
	for _, n := range []string{archiveName, "cloudy-podroid", "run.sh"} {
		if e = rel.verifyFile(n, filepath.Join(stage, n)); e != nil {
			return errors.New("staged " + e.Error())
		}
	}
	meta := fmt.Sprintf("archive=%s\nconfig=%s\n", archiveName, configDigest)
	if e = secrets.AtomicWrite(filepath.Join(stage, "IMAGE"), []byte(meta)); e != nil {
		return e
	}
	sums, archiveSum, e := checksumFile(stage, archiveName)
	if e != nil {
		return e
	}
	if e = secrets.AtomicWrite(filepath.Join(stage, "SHA256SUMS"), []byte(sums)); e != nil {
		return e
	}
	c.say("Image config digest: %s", configDigest)
	c.say("Archive sha256:      %s", archiveSum)
	xfer := o.xfer
	if xfer == nil {
		// The helper is executed, so it too must be the signed release's own binary.
		tool, e := rel.path("cloudy-guestxfer", o.guestxfer)
		if e != nil {
			return errors.New("cloudy-guestxfer: " + e.Error())
		}
		xfer = func(stage string, port int, onURL func(string)) error { return runGuestxfer(tool, stage, port, onURL) }
	}
	verb := "install"
	if o.upgrade {
		verb = "upgrade"
	}
	c.say("\nRun this ONE command in the Podroid guest terminal within 10 minutes:\n")
	printed := false
	e = xfer(stage, o.port, func(url string) {
		if !guestURLPattern.MatchString(url) {
			return
		}
		printed = true
		c.say("  %s\n", guestCommand(url, verb))
		c.say("Waiting for the guest to fetch it once (the link then stops working)...")
	})
	if e != nil {
		return errors.New("guest transfer did not complete: " + e.Error())
	}
	if !printed {
		return errors.New("guestxfer did not report a guest URL")
	}
	c.say("Transfer finished and the staging directory was removed.")
	c.say("Next on the phone: cloudy mode podroid && cloudy start   (runs the host bridge; the panel then talks to the container)")
	return nil
}

// guestStaging is the dedicated directory the guest command may delete and recreate.
const guestStaging = "/root/cloudy-podroid.new"

// guestCommand is the single line pasted into the Podroid guest. It starts from an
// empty staging directory (only that dedicated directory and its .tar are ever
// removed), downloads to a file first so a failed download stops the chain (busybox
// sh has no pipefail), unpacks, deletes the archive and runs the installer from
// the staging directory. The URL is one-time and already validated.
func guestCommand(url, verb string) string {
	return "d=" + guestStaging + "; rm -rf \"$d\" \"$d.tar\" && mkdir -p \"$d\" && wget -qO \"$d.tar\" " + url + " && tar x -C \"$d\" -f \"$d.tar\" && rm -f \"$d.tar\" && sh \"$d/cloudy-podroid\" " + verb
}

func (o podroidOpts) exeDir() string {
	self, e := os.Executable()
	if e != nil {
		return "."
	}
	return filepath.Dir(self)
}

func checkPrivateFile(p string) error {
	st, e := os.Lstat(p)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 8192 {
		return errors.New("token file must be a small regular file")
	}
	if os.PathSeparator == '/' && st.Mode().Perm()&0o077 != 0 {
		return errors.New("token file must be private (mode 0600)")
	}
	if !ownedByCurrentUser(st) {
		return errors.New("token file must be owned by you")
	}
	return nil
}

func removePrivateTree(p string) error {
	st, e := os.Lstat(p)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to remove " + filepath.Base(p) + ": not a plain directory")
	}
	return os.RemoveAll(p)
}

// copyPrivate copies a regular file (never a symlink) into dst with mode 0600.
func copyPrivate(src, dst string) error {
	st, e := os.Lstat(src)
	if e != nil || !st.Mode().IsRegular() {
		return errors.New("source must be a regular file")
	}
	in, e := os.Open(src)
	if e != nil {
		return e
	}
	defer in.Close()
	if e = os.MkdirAll(filepath.Dir(dst), 0o700); e != nil {
		return e
	}
	out, e := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if e != nil {
		return e
	}
	if _, e = io.Copy(out, in); e != nil {
		out.Close()
		return e
	}
	return out.Close()
}

// checksumFile lists every regular file under root in sha256sum format and
// returns the archive's digest as well.
func checksumFile(root, archiveName string) (list, archiveSum string, err error) {
	var sb strings.Builder
	var rels []string
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.Type().IsRegular() {
			rel, _ := filepath.Rel(root, p)
			rels = append(rels, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(rels)
	for _, rel := range rels {
		f, e := os.Open(filepath.Join(root, filepath.FromSlash(rel)))
		if e != nil {
			return "", "", e
		}
		h := sha256.New()
		_, e = io.Copy(h, f)
		f.Close()
		if e != nil {
			return "", "", e
		}
		sum := hex.EncodeToString(h.Sum(nil))
		if rel == archiveName {
			archiveSum = sum
		}
		sb.WriteString(sum + "  " + rel + "\n")
	}
	return sb.String(), archiveSum, err
}

// ociConfigDigest returns the image config digest of a single-image OCI
// archive; podman uses it as the image ID after `podman load`.
func ociConfigDigest(path string) (string, error) {
	readEntry := func(name string, limit int64) ([]byte, error) {
		f, e := os.Open(path)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		t := tar.NewReader(f)
		for {
			h, e := t.Next()
			if e == io.EOF {
				return nil, errors.New(name + " missing")
			}
			if e != nil {
				return nil, e
			}
			if strings.TrimPrefix(h.Name, "./") == name {
				if h.Size > limit {
					return nil, errors.New(name + " too large")
				}
				return io.ReadAll(io.LimitReader(t, limit))
			}
		}
	}
	rawIndex, e := readEntry("index.json", 1<<20)
	if e != nil {
		return "", e
	}
	var index struct {
		Manifests []struct {
			MediaType   string            `json:"mediaType"`
			Digest      string            `json:"digest"`
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if json.Unmarshal(rawIndex, &index) != nil || len(index.Manifests) != 1 || !imageDigestPattern.MatchString(index.Manifests[0].Digest) {
		return "", errors.New("expected exactly one image manifest")
	}
	// A name annotation makes `podman load` tag the image, which could repoint a name
	// another tool uses. The image is only ever addressed by its ID, so refuse it.
	for key := range index.Manifests[0].Annotations {
		if key == "org.opencontainers.image.ref.name" || key == "io.containerd.image.name" {
			return "", errors.New("the archive carries an image name annotation (" + key + "); it must be unnamed")
		}
	}
	rawManifest, e := readEntry("blobs/sha256/"+strings.TrimPrefix(index.Manifests[0].Digest, "sha256:"), 1<<20)
	if e != nil {
		return "", e
	}
	var manifest struct {
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
	}
	if json.Unmarshal(rawManifest, &manifest) != nil || !imageDigestPattern.MatchString(manifest.Config.Digest) {
		return "", errors.New("image manifest has no config digest")
	}
	return manifest.Config.Digest, nil
}

// runGuestxfer starts the one-shot transfer helper and reports its guest URL.
func runGuestxfer(tool, stage string, port int, onURL func(string)) error {
	args := []string{"--dir", stage}
	if port != 0 {
		args = append(args, "--port", strconv.Itoa(port))
	}
	cmd := exec.Command(tool, args...)
	cmd.Stderr = os.Stderr
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	if e = cmd.Start(); e != nil {
		return e
	}
	scanner := bufio.NewScanner(pipe)
	for scanner.Scan() {
		if line := scanner.Text(); strings.HasPrefix(line, "guest URL: ") {
			onURL(strings.TrimPrefix(line, "guest URL: "))
		}
	}
	return cmd.Wait()
}
