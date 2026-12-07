//go:build !linux

package proxy

import (
	"errors"
	"net"
)

// originalTCPDest needs SO_ORIGINAL_DST from a Linux nftables redirect. The
// transparent gate runs in the Linux container; off Linux only the explicit
// CONNECT path can find a destination.
func originalTCPDest(c net.Conn) (*net.TCPAddr, error) {
	return nil, errors.New("transparent redirect needs Linux (SO_ORIGINAL_DST)")
}
