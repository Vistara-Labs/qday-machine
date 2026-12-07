package nft

import (
	"fmt"
	"os/exec"
	"strings"
)

// Rules is the inet nftables ruleset for the gate.
// TCP 22 and 443 are redirected by default. allTCP redirects every other
// TCP port except DNS and the gate's own ports. UDP 443 is rejected so
// QUIC falls back to TCP. Packets with SO_MARK and loopback destinations
// are not redirected, which is how the tunnel exit reaches the origin.
func Rules(listenPort, exitPort int, allTCP bool) string {
	var match string
	if allTCP {
		match = fmt.Sprintf("tcp dport != 53 tcp dport != %d tcp dport != %d redirect to :%d", listenPort, exitPort, listenPort)
	} else {
		match = fmt.Sprintf("tcp dport { 22, 443 } redirect to :%d", listenPort)
	}
	return fmt.Sprintf(`table inet qday {
  chain outnat {
    type nat hook output priority -100; policy accept;
    meta mark 0x00000071 return
    ip daddr 127.0.0.0/8 return
    ip6 daddr ::1 return
    %s
  }
  chain outfilter {
    type filter hook output priority 0; policy accept;
    udp dport 443 reject with icmpx port-unreachable
  }
}
`, match)
}

// Apply installs the ruleset, replacing any previous qday table.
func Apply(rules string) error {
	_ = exec.Command("nft", "delete", "table", "inet", "qday").Run()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Clear removes the qday table. Missing tables are not an error.
func Clear() error {
	cmd := exec.Command("nft", "delete", "table", "inet", "qday")
	out, err := cmd.CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such file") && !strings.Contains(string(out), "does not exist") {
		return fmt.Errorf("nft delete: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
