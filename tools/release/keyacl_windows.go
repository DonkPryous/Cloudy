package main

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// checkPrivateKeyACL refuses a signing key whose owner or DACL involves anyone
// other than the current user, SYSTEM and the local Administrators group. It
// reads only security metadata, never the key bytes. A missing DACL (everyone
// has full access) and any ACE of an unrecognized kind are refused.
func checkPrivateKeyACL(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return errors.New("cannot read private key ACL")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return errors.New("cannot determine current user")
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	allowed := func(sid *windows.SID) bool {
		return sid != nil && (sid.Equals(user.User.Sid) || sid.Equals(system) || sid.Equals(admins))
	}
	owner, _, err := sd.Owner()
	if err != nil || !allowed(owner) {
		return errors.New("private signing key must be owned by the current user, SYSTEM or Administrators")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("private signing key has no DACL (accessible to everyone)")
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err = windows.GetAce(dacl, i, &ace); err != nil {
			return errors.New("cannot read private key ACL entry")
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if !allowed((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
				return errors.New("private signing key ACL grants access beyond the current user, SYSTEM and Administrators")
			}
		case windows.ACCESS_DENIED_ACE_TYPE:
			// A deny entry grants nothing.
		default:
			return errors.New("private signing key ACL contains an unsupported entry type")
		}
	}
	return nil
}
