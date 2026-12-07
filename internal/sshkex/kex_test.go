package sshkex

import "testing"

func TestNegotiateAndVerdict(t *testing.T) {
	server := []string{
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256",
		"ecdh-sha2-nistp256",
		"kex-strict-s-v00@openssh.com",
	}
	openssh10 := []string{
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256",
		"ecdh-sha2-nistp256",
		"ext-info-c",
		"kex-strict-c-v00@openssh.com",
	}
	alg, ok := Negotiate(openssh10, server)
	if !ok || alg != "mlkem768x25519-sha256" {
		t.Fatalf("got %q %v", alg, ok)
	}
	if d := DecideKex(alg, ok); d.Verdict != "allow" {
		t.Fatalf("%+v", d)
	}

	classical := []string{"curve25519-sha256", "ecdh-sha2-nistp256", "ext-info-c", "kex-strict-c-v00@openssh.com"}
	alg, ok = Negotiate(classical, server)
	if !ok || alg != "curve25519-sha256" {
		t.Fatalf("classical got %q", alg)
	}
	if d := DecideKex(alg, ok); d.Verdict != "kill" || d.Group != "curve25519-sha256" {
		t.Fatalf("%+v", d)
	}

	sntrupOnly := []string{"sntrup761x25519-sha512", "curve25519-sha256"}
	alg, ok = Negotiate(sntrupOnly, server)
	if alg != "sntrup761x25519-sha512" || DecideKex(alg, ok).Verdict != "allow" {
		t.Fatalf("%s", alg)
	}
	legacy := []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"}
	alg, ok = Negotiate(legacy, server)
	if alg != "sntrup761x25519-sha512@openssh.com" || DecideKex(alg, ok).Verdict != "allow" {
		t.Fatalf("legacy %s", alg)
	}

	// Markers listed first on both sides must not be chosen as the kex.
	marked := []string{"ext-info-c", "kex-strict-c-v00@openssh.com", "mlkem768x25519-sha256"}
	markedServer := []string{"ext-info-s", "kex-strict-s-v00@openssh.com", "mlkem768x25519-sha256"}
	// client markers are not on the server list; server has its own marker names.
	alg, ok = Negotiate(marked, markedServer)
	if alg != "mlkem768x25519-sha256" {
		t.Fatalf("marker skip got %q", alg)
	}
}

func TestPacketRoundTrip(t *testing.T) {
	algs := []string{"mlkem768x25519-sha256", "curve25519-sha256", "ext-info-c", "kex-strict-c-v00@openssh.com"}
	wire := BuildKEXINIT(algs)
	payload, raw, need, err := ParsePacket(wire)
	if err != nil || need {
		t.Fatal(err, need)
	}
	if len(raw) != len(wire) {
		t.Fatalf("raw %d wire %d", len(raw), len(wire))
	}
	k, err := ParseKEXINIT(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(k.KexAlgs) != len(algs) {
		t.Fatalf("%v", k.KexAlgs)
	}
	for i := range algs {
		if k.KexAlgs[i] != algs[i] {
			t.Fatalf("alg %d %s != %s", i, k.KexAlgs[i], algs[i])
		}
	}
	for n := 0; n < len(wire); n++ {
		_, _, need, err := ParsePacket(wire[:n])
		if err != nil {
			t.Fatalf("prefix %d: %v", n, err)
		}
		if !need {
			t.Fatalf("prefix %d parsed", n)
		}
	}
}

func TestIdentPreamble(t *testing.T) {
	buf := []byte("hello\r\nSSH-2.0-OpenSSH_10.0\r\nrest")
	line, raw, need, err := ParseIdent(buf)
	if err != nil || need {
		t.Fatal(err, need)
	}
	if line != "SSH-2.0-OpenSSH_10.0" {
		t.Fatalf("%q", line)
	}
	if string(raw) != "hello\r\nSSH-2.0-OpenSSH_10.0\r\n" {
		t.Fatalf("%q", raw)
	}
}
