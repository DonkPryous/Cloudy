package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/DonkPryous/Cloudy/internal/hostaddr"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// WatchHostAddresses checks the actual running engine policy, not a memory
// baseline sampled after startup. It never logs or returns private engine input.
func (c *Controller) WatchHostAddresses(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if c.Snapshot().Observed != "running" {
				continue
			}
			current, e := hostaddr.Addresses()
			if ctx.Err() != nil {
				return
			}
			covered := false
			if e == nil {
				var raw []byte
				raw, e = readHostPolicy(filepath.Join(c.dir, "engine-main.json"))
				if e == nil {
					covered, e = policyCoversAddresses(raw, current)
				}
			}
			if ctx.Err() != nil {
				return
			}
			operation, cancel := context.WithTimeout(ctx, 20*time.Second)
			if e != nil {
				stopError := c.Stop(operation)
				c.mu.Lock()
				c.lastError = "host-address-policy-inspection-failed"
				if stopError != nil {
					c.lastError = "host-address-guard-stop-failed"
					c.eventLocked("host-address-guard-stop-failed")
				} else {
					c.eventLocked("host-address-guard-stopped")
				}
				c.mu.Unlock()
			} else if !covered {
				restartError := c.Restart(operation)
				c.mu.Lock()
				if restartError != nil {
					c.eventLocked("host-address-policy-refresh-failed")
				} else {
					c.eventLocked("host-address-policy-refreshed")
				}
				c.mu.Unlock()
			}
			cancel()
		}
	}
}

func readHostPolicy(path string) ([]byte, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, errors.New("host policy unavailable")
	}
	if !info.Mode().IsRegular() || info.Size() > 4*1024*1024 || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
		return nil, errors.New("host policy file unsafe")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errors.New("host policy unreadable")
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 4*1024*1024+1))
	if e != nil || len(raw) > 4*1024*1024 {
		return nil, errors.New("host policy exceeds limit")
	}
	return raw, nil
}

func policyCoversAddresses(raw []byte, addresses []netip.Addr) (bool, error) {
	if len(addresses) == 0 {
		return false, errors.New("empty host snapshot")
	}
	var doc struct {
		Route struct {
			Rules []map[string]json.RawMessage `json:"rules"`
		} `json:"route"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if decoder.Decode(&doc) != nil {
		return false, errors.New("invalid host policy")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return false, errors.New("invalid host policy framing")
	}
	if len(doc.Route.Rules) == 0 {
		return false, errors.New("host rejection rules unavailable")
	}
	var prefixes []netip.Prefix
	for _, rule := range doc.Route.Rules {
		var action string
		if json.Unmarshal(rule["action"], &action) != nil {
			return false, errors.New("invalid policy action")
		}
		if action != "reject" {
			continue
		}
		cidrs, exists := rule["ip_cidr"]
		if !exists {
			continue
		}
		if len(rule) != 2 {
			continue
		}
		var values []string
		if json.Unmarshal(cidrs, &values) != nil {
			return false, errors.New("invalid rejection prefixes")
		}
		for _, value := range values {
			prefix, e := netip.ParsePrefix(value)
			if e != nil {
				return false, errors.New("invalid rejection prefix")
			}
			prefixes = append(prefixes, prefix)
		}
	}
	for _, address := range addresses {
		if !address.IsValid() {
			return false, errors.New("invalid host snapshot address")
		}
		found := false
		for _, prefix := range prefixes {
			if prefix.Contains(address.Unmap()) {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	return true, nil
}
