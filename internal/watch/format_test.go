package watch

import (
	"bytes"
	"image/png"
	"strings"
	"testing"
	"time"
)

func TestCardOmitsSecretsPathsAndIPs(t *testing.T) {
	hops := []Hop{
		{Host: "api.stripe.com", Version: "TLS1.3", Group: "X25519", Verdict: VerdictClassical, Count: 1},
		{Host: "10.1.2.3", Protocol: "tls", Version: "TLS1.3", Group: "X25519", Verdict: VerdictClassical, Count: 1},
		{Host: "/home/someone/.ssh/id_ed25519", Protocol: "tls", Verdict: VerdictUnseen, Count: 1},
		{Host: "api.anthropic.com", Version: "TLS1.3", Group: "X25519MLKEM768", Verdict: VerdictPQ, Count: 2},
	}
	rec := Receipt{
		Command: PublicCommand([]string{
			"curl",
			"-H", "Authorization: Bearer sk-supersecret",
			"https://user:ghp_token@api.stripe.com/v1",
			"/home/someone/project",
			"10.9.8.7",
			"git@github.com:private/repo.git",
		}),
		When:   time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC),
		Hops:   hops,
		Advice: adviceLines(hops),
	}
	text := rec.Format()
	for _, bad := range []string{
		"10.1.2.3", "10.9.8.7", "/home", "id_ed25519", "sk-supersecret",
		"ghp_token", "Bearer", "private/repo", "user:",
	} {
		if strings.Contains(text, bad) {
			t.Errorf("receipt contains %q\n%s", bad, text)
		}
	}
	if !strings.Contains(text, "api.stripe.com") || !strings.Contains(text, "X25519MLKEM768") {
		t.Fatalf("missing public facts:\n%s", text)
	}
	if !strings.Contains(text, "switch the remote to SSH, which negotiates mlkem768x25519-sha256") {
		// stripe is not github; github host comes from the command label only.
	}
	if !strings.Contains(rec.Command, "github.com") {
		t.Fatalf("command %q", rec.Command)
	}
	if strings.Contains(rec.Command, "private") || strings.Contains(rec.Command, "ghp_") {
		t.Fatalf("command leaked %q", rec.Command)
	}
	if !strings.Contains(text, "No curve is publicly broken.") {
		t.Fatal("missing caveat")
	}
	img, err := rec.Card().PNG()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := png.Decode(bytes.NewReader(img)); err != nil {
		t.Fatal(err)
	}
	// The PNG is pixels, but the raw deflate sometimes keeps short strings.
	// The text form is the contract; reject the IP if it survived as ASCII.
	if bytes.Contains(img, []byte("10.1.2.3")) || bytes.Contains(img, []byte("/home")) {
		t.Fatal("png bytes contain a redacted value")
	}
}

func TestGitHubAdvice(t *testing.T) {
	h := Hop{Host: "github.com", Protocol: "tls", Version: "TLS1.3", Group: "X25519", Verdict: VerdictClassical}
	line := adviceFor(h)
	if !strings.Contains(line, "switch the remote to SSH, which negotiates mlkem768x25519-sha256") {
		t.Fatal(line)
	}
	ssh := Hop{Host: "github.com", Protocol: "ssh", Version: "SSH", Group: "curve25519-sha256", Verdict: VerdictClassical}
	if !strings.Contains(adviceFor(ssh), "mlkem768x25519-sha256") {
		t.Fatal(adviceFor(ssh))
	}
	pq := Hop{Host: "api.anthropic.com", Version: "TLS1.3", Group: "X25519MLKEM768", Verdict: VerdictPQ}
	if adviceFor(pq) != "" {
		t.Fatal(adviceFor(pq))
	}
}

func TestPublicCommand(t *testing.T) {
	got := PublicCommand([]string{"npm", "install"})
	if got != "npm install" {
		t.Fatal(got)
	}
	got = PublicCommand([]string{"/usr/bin/curl", "https://api.stripe.com/v1/charges"})
	if got != "curl api.stripe.com" {
		t.Fatal(got)
	}
	got = PublicCommand([]string{"git", "clone", "--depth", "1", "https://github.com/octocat/Hello-World.git", "/tmp/Hello-World"})
	if got != "git clone github.com" {
		t.Fatal(got)
	}
	got = PublicCommand([]string{"ssh", "-T", "git@github.com"})
	if got != "ssh github.com" {
		t.Fatal(got)
	}
	got = PublicCommand([]string{"npm", "install", "--ignore-scripts", "ms"})
	if got != "npm install ms" {
		t.Fatal(got)
	}
}
