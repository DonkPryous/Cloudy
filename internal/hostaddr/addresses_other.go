//go:build !linux && !android

package hostaddr

import (
	"errors"
	"net"
	"net/netip"
	"sort"
)

func Addresses() ([]netip.Addr, error) {
	addresses, e := net.InterfaceAddrs()
	if e != nil {
		return nil, e
	}
	seen := map[netip.Addr]bool{}
	for _, a := range addresses {
		prefix, e := netip.ParsePrefix(a.String())
		if e != nil {
			return nil, e
		}
		seen[prefix.Addr().Unmap()] = true
	}
	if len(seen) == 0 {
		return nil, errors.New("empty address snapshot")
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}
