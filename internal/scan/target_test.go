package scan

import (
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]string{
		"github.com":                          "tls github.com:443",
		"API.Stripe.com.":                     "tls api.stripe.com:443",
		"example.com:8443":                    "tls example.com:8443",
		"https://user:tok@gitlab.com/a/b.git": "tls gitlab.com:443",
		"https://example.com:9443/x?y":        "tls example.com:9443",
		"ssh://git@github.com/owner/repo":     "ssh github.com:22",
		"ssh://git@example.com:2222/r":        "ssh example.com:2222",
		"git@github.com:owner/repo.git":       "ssh github.com:22",
	} {
		got, err := ParseTarget(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if s := got.Protocol + " " + got.addr(); s != want {
			t.Errorf("%s: got %s, want %s", in, s, want)
		}
	}
	for _, bad := range []string{"", "ftp://x", "a b", "host:0", "host:99999"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestShareIsCountsOnly(t *testing.T) {
	rs := []Result{
		{Target: Target{Host: "a.example", Port: 443, Protocol: "tls", Sources: []string{"package.json"}}, Version: "TLS1.3", Group: "X25519MLKEM768", PQ: true},
		{Target: Target{Host: "api.stripe.com", Port: 443, Protocol: "tls"}, Version: "TLS1.2", Group: "X25519"},
		{Target: Target{Host: "acme-tenant.internal.example", Port: 443, Protocol: "tls", Sources: []string{"secret-project/config.yaml"}}, Version: "TLS1.3", Group: "X25519"},
		{Target: Target{Host: "github.com", Port: 22, Protocol: "ssh"}, Group: "ecdh-sha2-nistp256", ServerOffersPQ: true},
		{Target: Target{Host: "c.example", Port: 443, Protocol: "tls"}, Failed: true, Detail: "unreachable"},
	}
	s := Share(rs, "endpoints", time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	for _, want := range []string{"1 of 4 endpoints negotiated ML-KEM", "TLS: 1 of 3. SSH, with my ssh config: 0 of 1.", "1 not reachable (not counted)", "No curve is publicly broken"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q:\n%s", want, s)
		}
	}
	for _, bad := range []string{"stripe", "acme", "tenant", "secret-project", "config.yaml", "package.json", "github.com:", "example"} {
		if strings.Contains(s, bad) {
			t.Fatalf("share leaked %q:\n%s", bad, s)
		}
	}
}

func TestSSHUsesLocalClientChoice(t *testing.T) {
	server := []string{"mlkem768x25519-sha256", "curve25519-sha256", "ecdh-sha2-nistp256"}
	defer func(f func(string, int) []string) { localSSHKex = f }(localSSHKex)
	base := Result{Target: Target{Host: "github.com", Port: 22, Protocol: "ssh"}}

	// Stock macOS: ecdh-sha2-nistp256 first.
	localSSHKex = func(string, int) []string { return []string{"ecdh-sha2-nistp256", "mlkem768x25519-sha256"} }
	r := decideSSH(base, server)
	if r.PQ || r.Group != "ecdh-sha2-nistp256" || !r.ServerOffersPQ {
		t.Fatalf("stock macOS counted as PQ: %+v", r)
	}
	// After the fix.
	localSSHKex = func(string, int) []string { return []string{"mlkem768x25519-sha256", "ecdh-sha2-nistp256"} }
	if r := decideSSH(base, server); !r.PQ || r.Group != "mlkem768x25519-sha256" {
		t.Fatalf("fixed client not PQ: %+v", r)
	}
	// No ssh installed: never claimed.
	localSSHKex = func(string, int) []string { return nil }
	if r := decideSSH(base, server); r.PQ {
		t.Fatalf("claimed PQ without a client: %+v", r)
	}
	// Offer mode is explicitly about the server.
	SSHMode = SSHOffer
	defer func() { SSHMode = SSHLocal }()
	if r := decideSSH(base, server); !r.PQ || r.Detail != "server offers post-quantum" {
		t.Fatalf("offer mode: %+v", r)
	}
}
