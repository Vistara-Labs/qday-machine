package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Vistara-Labs/qday-machine/internal/logline"
	"github.com/Vistara-Labs/qday-machine/internal/summary"
)

func TestCardHasNoPaths(t *testing.T) {
	lines := []logline.Line{
		{SNI: "github.com", Protocol: "tls", Group: "secp256r1", Verdict: "kill", Reason: "classical-only key exchange secp256r1"},
		{SNI: "api.anthropic.com", Protocol: "tls", Group: "X25519MLKEM768", Verdict: "allow"},
		{SNI: "pypi.org", Protocol: "tls", Group: "X25519MLKEM768", Verdict: "allow"},
		{Protocol: "tunnel", SNI: "api.stripe.com", Group: "X25519MLKEM768", Verdict: "tunnel"},
	}
	c := FromLines(lines, time.Date(2026, 12, 7, 9, 52, 0, 0, time.UTC))
	text := c.Text()
	if strings.Contains(text, "/var") || strings.Contains(text, "/home") || strings.Contains(text, "/tmp") || strings.Contains(text, "Bearer") {
		t.Fatalf("card leaked a path or secret:\n%s", text)
	}
	if !strings.Contains(text, "2 of 3 connections post-quantum end to end; 1 blocked by GitHub") {
		t.Fatalf("sentence:\n%s", text)
	}
	png, err := c.PNG()
	if err != nil || len(png) < 100 {
		t.Fatal(err, len(png))
	}
}

func TestCardMatchesLedgerAndHidesAddresses(t *testing.T) {
	lines := []logline.Line{
		// enforce phase
		{SNI: "github.com", Dest: "140.82.112.3:443", Protocol: "tls", Group: "secp256r1", Verdict: "kill", Reason: "classical-only key exchange secp256r1"},
		{SNI: "pypi.org", Dest: "151.101.0.223:443", Protocol: "tls", Group: "X25519MLKEM768", Verdict: "allow"},
		// pqup ssh probe, outside any span
		{Dest: "140.82.112.3:22", Protocol: "ssh", Group: "mlkem768x25519-sha256", Verdict: "allow"},
		// recover phase
		{Dest: "140.82.112.3:22", Protocol: "ssh", Group: "mlkem768x25519-sha256", Verdict: "allow"},
		{SNI: "pypi.org", Dest: "151.101.0.223:443", Protocol: "tls", Group: "X25519MLKEM768", Verdict: "allow"},
	}
	spans := []summary.Span{
		{Tool: "git clone", Phase: "enforce", From: 0, To: 1},
		{Tool: "pip install", Phase: "enforce", From: 1, To: 2},
		{Tool: "git clone", Phase: "recover", From: 3, To: 4},
		{Tool: "pip install", Phase: "recover", From: 4, To: 5},
	}
	text := FromRun(lines, spans, time.Date(2026, 12, 7, 9, 52, 0, 0, time.UTC)).Text()
	if !strings.Contains(text, "2 of 2 connections post-quantum end to end") {
		t.Fatalf("card does not match the recover ledger:\n%s", text)
	}
	if strings.Contains(text, "140.82") || strings.Contains(text, "151.101") {
		t.Fatalf("card printed an address:\n%s", text)
	}
	if !strings.Contains(text, "ssh server (name not on the wire)") {
		t.Fatalf("ssh row:\n%s", text)
	}
}
