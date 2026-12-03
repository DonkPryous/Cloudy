//go:build !windows

package main

import "errors"

func readCredential(target, wantUser string) ([]byte, error) {
	return nil, errors.New("Windows Credential Manager is only available on Windows")
}
