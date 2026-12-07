//go:build linux

// Package sockmark sets SO_MARK so the gate's own dials skip the nftables
// redirect. SO_MARK exists only on Linux; the gate only runs on Linux.
package sockmark

import "syscall"

// Set applies SO_MARK to fd.
func Set(fd uintptr, mark int) error {
	return syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
}
