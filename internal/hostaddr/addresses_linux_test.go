//go:build linux || android

package hostaddr

import (
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"
	"testing"
)

func TestCompleteGetAddrSnapshotMatchesStandardEnumeration(t *testing.T) {
	got, e := Addresses()
	if e != nil {
		t.Fatal(e)
	}
	ordinary, e := net.InterfaceAddrs()
	if e != nil {
		t.Skip("standard interface discovery unavailable on this platform; use app-UID probe")
	}
	want := map[netip.Addr]bool{}
	for _, a := range ordinary {
		p, e := netip.ParsePrefix(a.String())
		if e != nil {
			t.Fatal(e)
		}
		want[p.Addr().Unmap()] = true
	}
	if len(got) != len(want) {
		t.Fatal("address snapshot differs from complete ordinary enumeration")
	}
	for _, ip := range got {
		if !want[ip] {
			t.Fatal("unexpected address")
		}
	}
}
func TestAddressParserRejectsTruncationAndHandlesLocalAndPeer(t *testing.T) {
	short := syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWADDR}, Data: []byte{syscall.AF_INET}}
	if _, e := parseAddress(short); e == nil {
		t.Fatal("short address accepted")
	}
	data := make([]byte, syscall.SizeofIfAddrmsg+16)
	data[0] = syscall.AF_INET
	offset := syscall.SizeofIfAddrmsg
	for i, typ := range []uint16{syscall.IFA_LOCAL, syscall.IFA_ADDRESS} {
		at := offset + i*8
		binary.NativeEndian.PutUint16(data[at:], 8)
		binary.NativeEndian.PutUint16(data[at+2:], typ)
		copy(data[at+4:], []byte{192, 0, 2, byte(i + 1)})
	}
	got, e := parseAddress(syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWADDR}, Data: data})
	if e != nil || len(got) != 2 {
		t.Fatal("local or peer address missing")
	}
	data[len(data)-8] = 7
	if _, e = parseAddress(syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWADDR}, Data: data}); e == nil {
		t.Fatal("malformed address length accepted")
	}
}

func TestAddressParserNeverPanicsOnMisalignedAttribute(t *testing.T) {
	data := make([]byte, syscall.SizeofIfAddrmsg+5)
	data[0] = syscall.AF_INET
	binary.NativeEndian.PutUint16(data[syscall.SizeofIfAddrmsg:], 5)
	binary.NativeEndian.PutUint16(data[syscall.SizeofIfAddrmsg+2:], syscall.IFA_LOCAL)
	if _, e := parseAddress(syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: syscall.RTM_NEWADDR}, Data: data}); e == nil {
		t.Fatal("misaligned attribute accepted")
	}
}
