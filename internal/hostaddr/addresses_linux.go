//go:build linux || android

// Package hostaddr enumerates assigned local IPs without requesting link/MAC metadata.
package hostaddr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"syscall"
)

// Addresses issues only RTM_GETADDR using the ordinary Android Bionic pattern:
// socket + send (implicit local-port assignment), with no explicit bind or
// GETLINK request. See AOSP libc/bionic/{ifaddrs,bionic_netlink}.cpp.
// This method must itself be qualified under the application's UID/domain.
// Interrupted, truncated, timed-out or incomplete snapshots fail closed.
func Addresses() ([]netip.Addr, error) {
	fd, e := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if e != nil {
		return nil, fmt.Errorf("create-address-socket: %w", e)
	}
	defer syscall.Close(fd)
	if e = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 2}); e != nil {
		return nil, fmt.Errorf("address-socket-timeout: %w", e)
	}
	request := make([]byte, syscall.NLMSG_HDRLEN+syscall.SizeofIfAddrmsg)
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], syscall.RTM_GETADDR)
	binary.NativeEndian.PutUint16(request[6:8], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(request[8:12], 1)
	request[syscall.NLMSG_HDRLEN] = syscall.AF_UNSPEC
	if e = syscall.Sendto(fd, request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); e != nil {
		return nil, fmt.Errorf("send-address-query: %w", e)
	}
	local, e := syscall.Getsockname(fd)
	if e != nil {
		return nil, fmt.Errorf("address-local-port: %w", e)
	}
	address, ok := local.(*syscall.SockaddrNetlink)
	if !ok || address.Pid == 0 {
		return nil, errors.New("unexpected address socket")
	}
	buffer := make([]byte, 65536)
	seen := map[netip.Addr]bool{}
	total := 0
	for {
		n, _, flags, from, e := syscall.Recvmsg(fd, buffer, nil, 0)
		if e != nil {
			return nil, fmt.Errorf("receive-address-query: %w", e)
		}
		total += n
		if total > 1024*1024 || flags&syscall.MSG_TRUNC != 0 {
			return nil, errors.New("address snapshot truncated")
		}
		sender, ok := from.(*syscall.SockaddrNetlink)
		if !ok || sender.Pid != 0 {
			return nil, errors.New("address snapshot sender invalid")
		}
		messages, e := syscall.ParseNetlinkMessage(buffer[:n])
		if e != nil {
			return nil, e
		}
		for _, message := range messages {
			if message.Header.Seq != 1 || message.Header.Pid != address.Pid || message.Header.Flags&0x10 != 0 {
				return nil, errors.New("address snapshot interrupted")
			}
			switch message.Header.Type {
			case syscall.NLMSG_DONE:
				if len(message.Data) >= 4 && binary.NativeEndian.Uint32(message.Data[:4]) != 0 {
					return nil, errors.New("address snapshot failed")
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
			case syscall.NLMSG_ERROR:
				if len(message.Data) >= 4 {
					code := int32(binary.NativeEndian.Uint32(message.Data[:4]))
					if code < 0 {
						return nil, fmt.Errorf("address-query-response: %w", syscall.Errno(-code))
					}
				}
				return nil, errors.New("address-query-response: invalid kernel error")
			case syscall.RTM_NEWADDR:
				ips, e := parseAddress(message)
				if e != nil {
					return nil, e
				}
				for _, ip := range ips {
					seen[ip.Unmap()] = true
				}
			default:
				return nil, errors.New("unexpected address response")
			}
		}
	}
}
func parseAddress(message syscall.NetlinkMessage) ([]netip.Addr, error) {
	if len(message.Data) < syscall.SizeofIfAddrmsg {
		return nil, errors.New("short address message")
	}
	family := message.Data[0]
	if family != syscall.AF_INET && family != syscall.AF_INET6 {
		return nil, nil
	}
	// The standard parser assumes aligned kernel attributes. Validate the full
	// framing first so even a malformed response becomes an error, not a panic.
	for remaining := message.Data[syscall.SizeofIfAddrmsg:]; len(remaining) > 0; {
		if len(remaining) < syscall.SizeofRtAttr {
			return nil, errors.New("truncated address attribute")
		}
		n := int(binary.NativeEndian.Uint16(remaining[:2]))
		aligned := (n + 3) &^ 3
		if n < syscall.SizeofRtAttr || n > len(remaining) || aligned > len(remaining) {
			return nil, errors.New("invalid address attribute framing")
		}
		remaining = remaining[aligned:]
	}
	attrs, e := syscall.ParseNetlinkRouteAttr(&message)
	if e != nil {
		return nil, e
	}
	var out []netip.Addr
	for _, attr := range attrs {
		if attr.Attr.Type != syscall.IFA_ADDRESS && attr.Attr.Type != syscall.IFA_LOCAL {
			continue
		}
		size := 4
		if family == syscall.AF_INET6 {
			size = 16
		}
		if len(attr.Value) != size {
			return nil, errors.New("invalid address size")
		}
		ip, ok := netip.AddrFromSlice(attr.Value)
		if !ok {
			return nil, errors.New("invalid local address")
		}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, errors.New("assigned address missing")
	}
	return out, nil
}
