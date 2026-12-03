// addressprobe is a read-only feasibility probe. It never prints address values.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/DonkPryous/Cloudy/internal/hostaddr"
	"net"
	"os"
)

func main() {
	ips, e := hostaddr.Addresses()
	v4, v6 := 0, 0
	hash := sha256.New()
	for _, ip := range ips {
		if ip.Is4() {
			v4++
		} else {
			v6++
		}
		_, _ = hash.Write([]byte(ip.String() + "\n"))
	}
	_, standardErr := net.InterfaceAddrs()
	result := map[string]any{"method": "RTM_GETADDR-only", "uid": os.Getuid(), "complete": e == nil, "ipv4_count": v4, "ipv6_count": v6, "standard_interface_addrs_ok": standardErr == nil}
	if e == nil {
		result["address_set_digest"] = hex.EncodeToString(hash.Sum(nil))
	} else {
		result["error_class"] = "address-query-unavailable"
		result["error_stage"] = e.Error()
	}
	_ = json.NewEncoder(os.Stdout).Encode(result)
	if e != nil {
		os.Exit(2)
	}
}
