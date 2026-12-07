package summary

import (
	"strings"
	"testing"

	"github.com/Vistara-Labs/qday-machine/internal/logline"
)

func TestCountsComeFromLines(t *testing.T) {
	lines := []logline.Line{
		{SNI: "github.com", Protocol: "tls", Group: "x25519", Verdict: "kill", Reason: "classical-only key exchange x25519"},
		{SNI: "api.anthropic.com", Protocol: "tls", Group: "X25519MLKEM768", Verdict: "allow", Reason: "post-quantum or hybrid key exchange"},
		{SNI: "registry.npmjs.org", Protocol: "tunnel", Group: "X25519MLKEM768", Verdict: "tunnel", Reason: "local PQ tunnel hop; last hop is logged separately"},
		{SNI: "registry.npmjs.org", Protocol: "tunnel-last-hop", Group: "TLS1.2", Verdict: "labeled-classical", Reason: "last hop classical, labeled"},
		{SNI: "pypi.org", Protocol: "tls", Group: "X25519MLKEM768", Verdict: "allow", Reason: "post-quantum or hybrid key exchange"},
	}
	spans := []Span{
		{Tool: "git clone", Phase: "recover", From: 0, To: 1},
		{Tool: "curl anthropic", Phase: "recover", From: 1, To: 2},
		{Tool: "npm install", Phase: "recover", From: 2, To: 4},
		{Tool: "pip install", Phase: "recover", From: 4, To: 5},
	}
	r := Build("recover", lines, spans)
	if r.Counts.Client != 4 || r.Counts.PostQuantum != 2 || r.Counts.Tunnel != 1 || r.Counts.Killed != 1 || r.Counts.LabeledClassical != 1 {
		t.Fatalf("%+v", r.Counts)
	}
	if r.Counts.Tools != 4 || r.Counts.ToolsDead != 1 || r.Counts.ToolsPQ != 2 || r.Counts.ToolsTunnel != 1 {
		t.Fatalf("tools %+v", r.Counts)
	}
	// The banner must not claim every connection is post-quantum while a
	// tunnel last hop is classical.
	if strings.Contains(r.Text, "4 of 4 connections post-quantum") || strings.Contains(r.Text, "post-quantum end to end; 0 blocked") {
		t.Fatalf("inflated banner:\n%s", r.Text)
	}
	if !strings.Contains(r.Text, "2 of 3 connections post-quantum end to end; 1 blocked by GitHub") {
		t.Fatalf("ledger:\n%s", r.Text)
	}
	if !strings.Contains(r.Text, "1 shielded on the local hop only, not end to end") {
		t.Fatalf("tunnel counted wrong:\n%s", r.Text)
	}
	if !strings.Contains(r.Text, "github.com: negotiated x25519, classical-only, killed") {
		t.Fatalf("missing kill line:\n%s", r.Text)
	}
	if !strings.Contains(r.Text, "last hop negotiated TLS1.2, classical, labeled") {
		t.Fatalf("missing label:\n%s", r.Text)
	}
}

func TestAllNativePQBanner(t *testing.T) {
	lines := []logline.Line{
		{SNI: "a.example", Protocol: "ssh", Group: "mlkem768x25519-sha256", Verdict: "allow"},
		{SNI: "b.example", Protocol: "tls", Group: "X25519MLKEM768", Verdict: "allow"},
	}
	r := Build("recover", lines, []Span{{Tool: "git", Phase: "recover", From: 0, To: 2}})
	if !strings.Contains(r.Text, "2 of 2 connections post-quantum end to end") {
		t.Fatalf("%s", r.Text)
	}
	if r.Counts.ToolsDead != 0 || r.Counts.ToolsPQ != 1 {
		t.Fatalf("%+v", r.Counts)
	}
}

func TestObserveDoesNotClaimBlocked(t *testing.T) {
	lines := []logline.Line{
		{SNI: "api.stripe.com", Protocol: "tls", Group: "x25519", Verdict: "classical", Reason: "classical-only key exchange x25519; logged, not killed"},
		{SNI: "pypi.org", Protocol: "tls", Group: "X25519MLKEM768", Verdict: "allow"},
	}
	r := Build("observe", lines, []Span{
		{Tool: "curl stripe", Phase: "observe", From: 0, To: 1},
		{Tool: "pip", Phase: "observe", From: 1, To: 2},
	})
	if !strings.Contains(r.Text, "1 of 2 connections post-quantum end to end; 1 classical, would be blocked by Stripe") {
		t.Fatalf("%s", r.Text)
	}
	if strings.Contains(r.Text, "[dead]") || r.Counts.ToolsDead != 0 {
		t.Fatalf("observe mode marked a working tool dead:\n%s", r.Text)
	}
}
