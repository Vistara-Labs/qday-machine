package watch

import (
	"context"
	"time"
)

// collectDirect counts TCP connections (and UDP/443 flows) opened by pgid
// that did not go to the local proxy. Addresses are not returned.
// ok is false when this system cannot see another process's sockets.
func collectDirect(ctx context.Context, pgid, proxyPort int) (tcp, quic int, ok bool) {
	if pgid <= 0 || !directAvailable() {
		return 0, 0, false
	}
	seenTCP := map[string]struct{}{}
	seenUDP := map[string]struct{}{}
	sample := func() {
		t, u := directKeys(pgid, proxyPort)
		for _, k := range t {
			seenTCP[k] = struct{}{}
		}
		for _, k := range u {
			seenUDP[k] = struct{}{}
		}
	}
	sample()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			sample()
			return len(seenTCP), len(seenUDP), true
		case <-tick.C:
			sample()
		}
	}
}
