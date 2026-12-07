package scan

import (
	"strings"
	"testing"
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

func TestShareNeverClaimsMoreThanCounted(t *testing.T) {
	rs := []Result{
		{Target: Target{Host: "a.example", Port: 443, Protocol: "tls"}, Version: "TLS1.3", Group: "X25519MLKEM768", PQ: true},
		{Target: Target{Host: "b.example", Port: 443, Protocol: "tls"}, Version: "TLS1.2", Group: "X25519"},
		{Target: Target{Host: "c.example", Port: 443, Protocol: "tls"}, Failed: true, Detail: "unreachable"},
	}
	s := Share(rs, "x")
	if !strings.Contains(s, "1 of 2 negotiate ML-KEM") || !strings.Contains(s, "b.example (TLS 1.2)") || strings.Contains(s, "c.example") {
		t.Fatal(s)
	}
	if !strings.Contains(s, "no curve is publicly broken") {
		t.Fatal("share text dropped the caveat")
	}
}
