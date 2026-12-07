//go:build !linux

package sockmark

import "errors"

// Set is unsupported off Linux. The gate needs nftables and SO_MARK, so it
// runs in the Linux container; this stub lets the parsers and tests build on
// macOS.
func Set(fd uintptr, mark int) error {
	return errors.New("SO_MARK is only available on Linux")
}
