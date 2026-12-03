// Package secrets stores owner credentials separately from ordinary configuration.
package secrets

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const iterations = 600000

type Store struct {
	OwnerHash string            `json:"owner_hash"`
	Values    map[string]string `json:"values"`
}

func Random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func derive(password string, salt []byte, n int) []byte {
	key, err := pbkdf2.Key(sha256.New, password, salt, n, 32)
	if err != nil {
		panic(err)
	}
	return key
}

func Hash(password string) (string, error) {
	if len(password) < 16 || len(password) > 1024 {
		return "", errors.New("owner password must contain 16 to 1024 bytes")
	}
	salt := make([]byte, 24)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$600000$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(derive(password, salt, iterations))), nil
}
func Verify(encoded, password string) bool {
	p := strings.Split(encoded, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" || p[1] != "600000" || len(password) > 1024 {
		return false
	}
	salt, e := base64.RawStdEncoding.DecodeString(p[2])
	if e != nil || len(salt) != 24 {
		return false
	}
	expected, e := base64.RawStdEncoding.DecodeString(p[3])
	if e != nil || len(expected) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(derive(password, salt, iterations), expected) == 1
}
func Load(dir string) (Store, error) {
	var s Store
	b, e := os.ReadFile(filepath.Join(dir, "secrets.json"))
	if e != nil {
		return s, e
	}
	e = json.Unmarshal(b, &s)
	if e == nil && (s.OwnerHash == "" || s.Values == nil) {
		e = errors.New("incomplete secret store")
	}
	return s, e
}
func Save(dir string, s Store) error {
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	return AtomicWrite(filepath.Join(dir, "secrets.json"), b)
}

var lock sync.Mutex

// Lock serialises every load-modify-save of the store inside the controller process: the loopback and the
// remote panel are two servers over one store, so each one's own mutex cannot. Load inside the lock, never
// before it, and release it only after the last Save (defer Lock()()).
func Lock() (unlock func()) {
	lock.Lock()
	return lock.Unlock
}

// Revert undoes one edit (before to after) of the stored secrets without disturbing anything else: a key goes
// back to its old value only while it still holds the value the edit gave it, so whatever was written meanwhile,
// a revocation marker above all, is never undone. Call it with Lock held.
func Revert(dir string, before, after Store) error {
	current, e := Load(dir)
	if e != nil {
		return e
	}
	keys := map[string]bool{}
	for _, values := range []map[string]string{before.Values, after.Values} {
		for k := range values {
			keys[k] = true
		}
	}
	for k := range keys {
		old, hadOld := before.Values[k]
		edited, hadEdited := after.Values[k]
		if hadOld == hadEdited && old == edited {
			continue
		}
		if now, has := current.Values[k]; has != hadEdited || now != edited {
			continue
		}
		if hadOld {
			current.Values[k] = old
		} else {
			delete(current.Values, k)
		}
	}
	return Save(dir, current)
}
func AtomicWrite(path string, b []byte) error {
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if e := os.Chmod(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".cloudy-write-*")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		return e
	}
	if e = os.Rename(tmp, path); e != nil {
		return e
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(dir)
		if e != nil {
			return e
		}
		defer d.Close()
		return d.Sync()
	}
	return nil
}
