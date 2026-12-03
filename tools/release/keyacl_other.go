//go:build !windows

package main

// checkPrivateKeyACL is Windows-only; other platforms enforce mode 0600 in readKey.
func checkPrivateKeyACL(string) error { return nil }
