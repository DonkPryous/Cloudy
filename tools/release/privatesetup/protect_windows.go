package main

import (
	"errors"
	"golang.org/x/sys/windows"
	"unsafe"
)

func protect(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return nil, errors.New("empty protected payload")
	}
	in := windows.DataBlob{Size: uint32(len(input)), Data: &input[0]}
	var out windows.DataBlob
	if e := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); e != nil {
		return nil, errors.New("CurrentUser DPAPI protection failed")
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(out.Data))))
	return append([]byte(nil), unsafe.Slice(out.Data, int(out.Size))...), nil
}
