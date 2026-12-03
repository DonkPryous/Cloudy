//go:build !windows

package main

import "errors"

func protect(_ []byte) ([]byte, error) {
	return nil, errors.New("this owner provisioning command requires Windows CurrentUser DPAPI")
}
