//go:build linux

package tool

import "unsafe"

// uintptrOf returns the address of the first byte of b for a syscall argument.
// The slice stays referenced for the duration of the call.
func uintptrOf(b []byte) uintptr {
	if len(b) == 0 {
		return 0
	}
	return uintptr(unsafe.Pointer(&b[0]))
}
