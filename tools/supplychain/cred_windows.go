//go:build windows

package main

import (
	"errors"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// credential mirrors the Win32 CREDENTIALW structure.
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

var (
	advapi32   = syscall.NewLazyDLL("Advapi32.dll")
	procCredRd = advapi32.NewProc("CredReadW")
	procCredFr = advapi32.NewProc("CredFree")
)

// readCredential returns the secret of a generic credential (type 1) whose
// user name matches wantUser. The returned slice is owned by the caller, who
// should zero it after use. Errors never contain the secret.
func readCredential(target, wantUser string) ([]byte, error) {
	t, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return nil, err
	}
	var p *credential
	r, _, _ := procCredRd.Call(uintptr(unsafe.Pointer(t)), 1, 0, uintptr(unsafe.Pointer(&p)))
	if r == 0 || p == nil {
		return nil, errors.New("credential not found in Windows Credential Manager")
	}
	defer procCredFr.Call(uintptr(unsafe.Pointer(p)))
	if p.Type != 1 || p.UserName == nil || p.CredentialBlob == nil || p.CredentialBlobSize < 8 || p.CredentialBlobSize > 4096 {
		return nil, errors.New("credential metadata invalid")
	}
	user := ptrToString(p.UserName, 256)
	if user != wantUser {
		return nil, errors.New("credential user name mismatch")
	}
	raw := make([]byte, p.CredentialBlobSize)
	copy(raw, unsafe.Slice(p.CredentialBlob, p.CredentialBlobSize))
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	// Credential Manager UI stores UTF-16; other writers store UTF-8.
	zeroes := 0
	for i := 1; i < len(raw); i += 2 {
		if raw[i] == 0 {
			zeroes++
		}
	}
	var out []byte
	if len(raw)%2 == 0 && zeroes >= len(raw)/4 {
		u := make([]uint16, len(raw)/2)
		for i := range u {
			u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
		}
		out = []byte(string(utf16.Decode(u)))
		for i := range u {
			u[i] = 0
		}
	} else {
		out = append([]byte(nil), raw...)
	}
	return out, nil
}

// ptrToString reads a NUL-terminated UTF-16 string of at most max units.
func ptrToString(p *uint16, max int) string {
	var u []uint16
	for i := 0; i < max; i++ {
		c := *(*uint16)(unsafe.Add(unsafe.Pointer(p), i*2))
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}
