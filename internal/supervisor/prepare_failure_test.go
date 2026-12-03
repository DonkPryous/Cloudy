package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DonkPryous/Cloudy/internal/config"
)

// Only a verdict on the configuration itself is "stored-config-invalid". A prepare
// failure that may pass (secret store I/O, host address lookup) keeps the desired
// state and goes through the normal start backoff.
func TestTransientPrepareFailureIsNotAnInvalidConfiguration(t *testing.T) {
	dir, before := invalidStored(t, idleConfig)
	var failing atomic.Bool
	failing.Store(true)
	b := &fakeBackend{}
	prepare := func(raw json.RawMessage) ([]byte, error) {
		if _, e := config.Decode(raw); e != nil {
			return nil, e
		}
		if failing.Load() {
			return nil, errors.New("private secrets unavailable")
		}
		return raw, nil
	}
	c, e := New(dir, nil, b, prepare)
	if e != nil {
		t.Fatal(e)
	}
	s := c.Snapshot()
	if s.ConfigError != nil || !s.Desired || s.LastError != "" {
		t.Fatalf("a transient failure was labelled as an invalid configuration: %+v", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	c.Run(ctx)
	cancel()
	s = c.Snapshot()
	if s.Observed != "backoff" || s.LastError != "engine-start-failed" || s.ConfigError != nil || b.starts != 0 {
		t.Fatalf("expected the normal backoff path: %+v starts=%d", s, b.starts)
	}
	// The failure clears: the retry starts forwarding without any owner action.
	failing.Store(false)
	ctx, cancel = context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	go c.Run(ctx)
	deadline := time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(deadline) && c.Snapshot().Observed != "running" {
		time.Sleep(50 * time.Millisecond)
	}
	if c.Snapshot().Observed != "running" || b.starts != 1 {
		t.Fatalf("did not recover through backoff: %+v starts=%d", c.Snapshot(), b.starts)
	}
	_ = c.Shutdown(context.Background())
	if after, _ := os.ReadFile(filepath.Join(dir, "state.json")); string(after) != string(before) {
		// Start()/Update() are the only writers; recovery through Run must not rewrite state.
		t.Fatal("the stored state was rewritten by the retry path")
	}
}

func TestOnlyConfigurationVerdictsAreRejections(t *testing.T) {
	for name, tc := range map[string]struct {
		err      error
		rejected bool
	}{
		"decode failure":     {func() error { _, e := config.Decode([]byte(`{"nope":1}`)); return e }(), true},
		"validation failure": {func() error { _, e := config.Decode([]byte(`{"version":3}`)); return e }(), true},
		"secret missing":     {config.ErrSecretUnavailable, true},
		"marked rejection":   {config.Reject(errors.New("reserved username")), true},
		"secret store I/O":   {errors.New("private secrets unavailable"), false},
		"host addresses":     {errors.New("host addresses unavailable"), false},
	} {
		if config.Rejected(tc.err) != tc.rejected {
			t.Errorf("%s: Rejected=%v", name, !tc.rejected)
		}
	}
	// A rejected secret keeps its machine code through the wrapper.
	if config.ErrorCode(config.Reject(config.ErrSecretUnavailable)) != "required-secret-unavailable" {
		t.Fatal("code lost")
	}
	// Structural failures carry the dedicated JSON code.
	_, e := config.Decode([]byte(`{"nope":1}`))
	if config.ErrorCode(e) != "invalid-configuration-json" {
		t.Fatalf("code %q", config.ErrorCode(e))
	}
}

func TestMissingRequiredSecretStillStartsStoppedWithItsCode(t *testing.T) {
	dir, _ := invalidStored(t, idleConfig)
	c, e := New(dir, nil, &fakeBackend{}, func(json.RawMessage) ([]byte, error) { return nil, config.ErrSecretUnavailable })
	if e != nil {
		t.Fatal(e)
	}
	if s := c.Snapshot(); s.ConfigError == nil || s.ConfigError.Code != "required-secret-unavailable" || s.Desired {
		t.Fatalf("%+v", s)
	}
}
