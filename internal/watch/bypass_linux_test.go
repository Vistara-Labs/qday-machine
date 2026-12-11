//go:build linux

package watch

import (
	"net"
	"testing"
)

func TestParseProcAddr(t *testing.T) {
	ip, port, ok := parseProcAddr("0100007F:1F90")
	if !ok || port != 8080 || !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("loopback %v %d %v", ip, port, ok)
	}
	ip, port, ok = parseProcAddr("01010101:01BB")
	if !ok || port != 443 || !ip.Equal(net.ParseIP("1.1.1.1")) {
		t.Fatalf("v4 %v %d %v", ip, port, ok)
	}
	if _, _, ok := parseProcAddr("zz"); ok {
		t.Fatal("accepted garbage")
	}
}
