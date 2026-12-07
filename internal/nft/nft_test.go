package nft

import "strings"
import "testing"

func TestRules(t *testing.T) {
	r := Rules(18443, 18444, false)
	for _, want := range []string{
		"meta mark 0x00000071 return",
		"tcp dport { 22, 443 } redirect to :18443",
		"udp dport 443 reject",
		"ip daddr 127.0.0.0/8 return",
	} {
		if !strings.Contains(r, want) {
			t.Fatalf("missing %s\n%s", want, r)
		}
	}
	all := Rules(18443, 18444, true)
	if !strings.Contains(all, "tcp dport != 53") || !strings.Contains(all, "tcp dport != 18443") {
		t.Fatalf("%s", all)
	}
}
