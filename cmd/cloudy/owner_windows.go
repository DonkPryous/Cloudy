package main

import "os"

// ownedByCurrentUser: Windows has no owner/mode bits in os.FileInfo; the data
// directory ACLs protect the secrets there, so the check is not enforced.
func ownedByCurrentUser(os.FileInfo) bool { return true }
