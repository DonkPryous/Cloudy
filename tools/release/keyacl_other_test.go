//go:build !windows

package main

import "testing"

// protectTestKey: on Unix the 0600 mode set by the fixture is the protection.
func protectTestKey(*testing.T, string) {}
