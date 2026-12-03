// guestxfer streams one private directory as a tar archive to the Podroid guest
// exactly once. It binds numeric Android loopback only (the QEMU user-network
// alias 10.0.2.2 reaches it from the guest), requires a random one-time path,
// stops after the first complete transfer, after 20 wrong requests or after ten
// minutes. It never binds a wildcard address and never changes the VM.
package main

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "guestxfer:", e)
		os.Exit(1)
	}
}

func run() error {
	dir := flag.String("dir", "", "private directory to stream (regular files only, no subdirectories beyond one level)")
	port := flag.Int("port", 0, "loopback port (0 = random)")
	flag.Parse()
	if !filepath.IsAbs(*dir) {
		return errors.New("absolute --dir required")
	}
	info, e := os.Lstat(*dir)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return errors.New("--dir must be a private (0700) real directory")
	}
	files, e := collect(*dir)
	if e != nil {
		return e
	}
	raw := make([]byte, 10)
	if _, e = rand.Read(raw); e != nil {
		return e
	}
	token := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw))
	listener, e := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if e != nil {
		return errors.New("loopback port unavailable")
	}
	actual := listener.Addr().(*net.TCPAddr).Port
	fmt.Printf("guest URL: http://10.0.2.2:%d/%s\n", actual, token)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var mu sync.Mutex
	served, bad := false, 0
	result := "timeout"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if served || r.Method != http.MethodGet || r.URL.Path != "/"+token {
			bad++
			if bad >= 20 {
				result = "too-many-wrong-requests"
				cancel()
			}
			mu.Unlock()
			http.NotFound(w, r)
			return
		}
		served = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-tar")
		w.Header().Set("Cache-Control", "no-store")
		outcome := "transferred-once (sender side; verify checksums in the guest)"
		if e := writeTar(w, *dir, files); e != nil {
			outcome = "transfer-failed"
		}
		mu.Lock()
		result = outcome
		mu.Unlock()
		cancel()
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	stopped := make(chan struct{})
	go func() {
		<-ctx.Done()
		// Shutdown stops new requests but lets an in-progress transfer finish.
		grace, done := context.WithTimeout(context.Background(), 5*time.Minute)
		defer done()
		_ = server.Shutdown(grace)
		close(stopped)
	}()
	_ = server.Serve(listener)
	<-stopped
	mu.Lock()
	final := result
	fmt.Printf("result: %s wrong_requests=%d\n", final, bad)
	mu.Unlock()
	if !strings.HasPrefix(final, "transferred-once") {
		return errors.New(final)
	}
	return nil
}

func collect(root string) ([]string, error) {
	out := []string{}
	e := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("symlinks refused")
		}
		rel, _ := filepath.Rel(root, path)
		if strings.Count(rel, string(filepath.Separator)) > 1 {
			return errors.New("nesting too deep")
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return errors.New("only regular files and directories")
		}
		out = append(out, rel)
		return nil
	})
	sort.Strings(out)
	return out, e
}

func writeTar(w io.Writer, root string, files []string) error {
	tw := tar.NewWriter(w)
	for _, rel := range files {
		path := filepath.Join(root, rel)
		info, e := os.Lstat(path)
		if e != nil {
			return e
		}
		h := &tar.Header{Name: filepath.ToSlash(rel), ModTime: info.ModTime(), Uid: 0, Gid: 0}
		if info.IsDir() {
			h.Typeflag, h.Mode, h.Name = tar.TypeDir, 0o700, h.Name+"/"
			if e = tw.WriteHeader(h); e != nil {
				return e
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return errors.New("only regular files")
		}
		h.Typeflag, h.Mode, h.Size = tar.TypeReg, 0o600, info.Size()
		if e = tw.WriteHeader(h); e != nil {
			return e
		}
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		_, e = io.Copy(tw, f)
		f.Close()
		if e != nil {
			return e
		}
	}
	return tw.Close()
}
