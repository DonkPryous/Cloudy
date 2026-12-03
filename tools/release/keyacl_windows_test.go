package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func setDACL(t *testing.T, path string, sids ...*windows.SID) {
	t.Helper()
	var entries []windows.EXPLICIT_ACCESS
	for _, sid := range sids {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateKeyACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.key")
	if err := os.WriteFile(path, make([]byte, 64), 0600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	everyone, _ := windows.CreateWellKnownSid(windows.WinWorldSid)
	users, _ := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)

	setDACL(t, path, user.User.Sid, system, admins)
	if err := checkPrivateKeyACL(path); err != nil {
		t.Fatalf("owner/SYSTEM/Administrators must be accepted: %v", err)
	}
	if _, err := readKey(path, 64, true); err != nil {
		t.Fatalf("readKey must accept a protected key: %v", err)
	}
	for name, extra := range map[string]*windows.SID{"Everyone": everyone, "Users": users} {
		setDACL(t, path, user.User.Sid, extra)
		if err := checkPrivateKeyACL(path); err == nil {
			t.Fatalf("a key readable by %s must be refused", name)
		}
		if _, err := readKey(path, 64, true); err == nil {
			t.Fatalf("readKey must refuse a key readable by %s", name)
		}
		// Public keys are not secret and are not ACL checked.
		if _, err := readKey(path, 64, false); err != nil {
			t.Fatalf("public key read must not be ACL checked: %v", err)
		}
	}
}

// protectTestKey restricts a fixture key to the current user, SYSTEM and
// Administrators with a protected (non-inheriting) DACL, as an operator's
// release-signing directory must be.
func protectTestKey(t *testing.T, path string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	setDACL(t, path, user.User.Sid, system, admins)
}
