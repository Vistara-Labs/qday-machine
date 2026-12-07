package pqup

import (
	"strings"
	"testing"

	"github.com/Vistara-Labs/qday-machine/internal/logline"
)

func TestParseSSHDebug(t *testing.T) {
	const sample = "debug1: kex: algorithm: mlkem768x25519-sha256\ndebug1: kex: host key algorithm: ssh-ed25519\n"
	alg, ok := ParseSSHDebug(sample)
	if !ok || alg != "mlkem768x25519-sha256" {
		t.Fatalf("%q %v", alg, ok)
	}
}

func TestParseOpenSSL(t *testing.T) {
	hybrid := "Negotiated TLS1.3 group: X25519MLKEM768\nProtocol: TLSv1.3\n"
	ver, group := ParseOpenSSLText(hybrid)
	if ver != "TLSv1.3" || group != "X25519MLKEM768" || !ProbePQ(ver, group) {
		t.Fatalf("%s %s", ver, group)
	}
	classical := "Peer Temp Key: X25519, 253 bits\nProtocol: TLSv1.3\n"
	ver, group = ParseOpenSSLText(classical)
	if group != "X25519" || ProbePQ(ver, group) {
		t.Fatalf("classical %s %s pq=%v", ver, group, ProbePQ(ver, group))
	}
	old := "Peer Temp Key: X25519, 253 bits\nProtocol: TLSv1.2\n"
	ver, group = ParseOpenSSLText(old)
	if ProbePQ(ver, group) {
		t.Fatal("tls 1.2 must not count as PQ")
	}
}

func TestPlan(t *testing.T) {
	in := Input{
		OpenSSLCanPQ: true,
		NodeCanPQ:    false,
		SSHSupported: []string{"curve25519-sha256", "mlkem768x25519-sha256", "sntrup761x25519-sha512"},
		SSH:          map[string]string{"github.com": "mlkem768x25519-sha256", "gitlab.com": "mlkem768x25519-sha256"},
		SSHAuth:      map[string]bool{"github.com": true, "gitlab.com": true},
		Killed: []logline.Line{
			{SNI: "github.com", Protocol: "tls", Verdict: "kill", Group: "x25519"},
			{SNI: "api.stripe.com", Protocol: "tls", Verdict: "kill", Group: "x25519"},
			{SNI: "registry.npmjs.org", Protocol: "tls", Verdict: "kill", Group: "TLS1.2"},
			{SNI: "api.anthropic.com", Protocol: "tls", Verdict: "kill", Group: "x25519"},
		},
		TLS: map[string]Probe{
			"github.com":         {Version: "TLSv1.3", Group: "X25519", PQ: false},
			"api.stripe.com":     {Version: "TLSv1.3", Group: "X25519", PQ: false},
			"registry.npmjs.org": {Version: "TLSv1.2", Group: "X25519", PQ: false},
			"api.anthropic.com":  {Version: "TLSv1.3", Group: "X25519MLKEM768", PQ: true},
		},
	}
	actions, tunnel, kex := Plan(in)
	if !strings.HasPrefix(kex, "^mlkem768x25519-sha256,sntrup761x25519-sha512") {
		t.Fatalf("kex %s", kex)
	}
	if strings.Contains(kex, "sha1") || strings.Contains(kex, "ecdh-sha2") {
		t.Fatalf("kex line re-lists classical or disabled algorithms: %s", kex)
	}
	var rewrote, blocked, offered, tunneled bool
	for _, a := range actions {
		if a.Kind == "ssh-rewrite" && a.Dest == "github.com" && a.Detail == "mlkem768x25519-sha256" {
			rewrote = true
		}
		if a.Kind == "blocked" && a.Dest == "api.stripe.com" {
			blocked = true
		}
		if a.Kind == "tunnel" {
			tunneled = true
		}
		if a.Kind == "offer-group" && a.Dest == "api.anthropic.com" {
			offered = true
		}
	}
	if !rewrote || !blocked || !offered || tunneled || len(tunnel) != 0 {
		t.Fatalf("actions %+v tunnel %v", actions, tunnel)
	}

	in.SSHAuth = map[string]bool{}
	actions, _, _ = Plan(in)
	var needs bool
	for _, a := range actions {
		if a.Kind == "ssh-needs-key" && strings.Contains(a.Detail, "ssh -T git@github.com") && strings.Contains(a.Detail, "ssh-keygen -t ed25519") {
			needs = true
		}
		if a.Kind == "ssh-rewrite" {
			t.Fatal("rewrote without a key")
		}
	}
	if !needs {
		t.Fatalf("missing key instructions: %+v", actions)
	}

	in.ShieldLocal = true
	in.SSHAuth = map[string]bool{"github.com": true, "gitlab.com": true}
	_, tunnel, _ = Plan(in)
	if !strings.Contains(strings.Join(tunnel, ","), "api.stripe.com") {
		t.Fatalf("shield list %v", tunnel)
	}
}
