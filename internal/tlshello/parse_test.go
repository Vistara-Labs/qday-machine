package tlshello

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestIANACodepoints(t *testing.T) {
	// Registry tls-parameters-8, retrieved 2026-12-07.
	checks := []struct {
		id   uint16
		hex  uint16
		name string
		pq   bool
	}{
		{GroupSecp256r1, 0x0017, "secp256r1", false},
		{GroupX25519, 0x001D, "x25519", false},
		{GroupMLKEM1024, 0x0202, "MLKEM1024", true},
		{GroupSecP256r1MLKEM768, 0x11EB, "SecP256r1MLKEM768", true},
		{GroupX25519MLKEM768, 0x11EC, "X25519MLKEM768", true},
		{GroupSecP384r1MLKEM1024, 0x11ED, "SecP384r1MLKEM1024", true},
	}
	for _, c := range checks {
		if c.id != c.hex {
			t.Fatalf("%s: constant %d != hex %#x", c.name, c.id, c.hex)
		}
		if GroupName(c.id) != c.name {
			t.Fatalf("name %s: got %s", c.name, GroupName(c.id))
		}
		if IsPQ(c.id) != c.pq {
			t.Fatalf("pq %s: got %v", c.name, IsPQ(c.id))
		}
	}
	// Obsolete Kyber drafts are not an allow.
	if IsPQ(25497) || IsPQ(25498) {
		t.Fatal("obsolete Kyber draft codepoints must not pass")
	}
}

func TestSyntheticGroups(t *testing.T) {
	cases := []struct {
		name    string
		version uint16 // 0 means omit supported_versions
		group   uint16
		hasKS   bool
		verdict string
	}{
		{"x25519", tls13, GroupX25519, true, "kill"},
		{"p-256", tls13, GroupSecp256r1, true, "kill"},
		{"tls12", 0, 0, false, "kill"},
		{"mlkem1024", tls13, GroupMLKEM1024, true, "allow"},
		{"secp256r1mlkem768", tls13, GroupSecP256r1MLKEM768, true, "allow"},
		{"x25519mlkem768", tls13, GroupX25519MLKEM768, true, "allow"},
		{"secp384r1mlkem1024", tls13, GroupSecP384r1MLKEM1024, true, "allow"},
		{"mlkem512", tls13, GroupMLKEM512, true, "allow"},
		{"unknown", tls13, 0x9999, true, "kill"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire := syntheticServerHello(tc.version, tc.group, tc.hasKS)
			for n := 0; n < len(wire); n++ {
				_, _, need, err := ParseServerFlight(wire[:n])
				if err != nil {
					t.Fatalf("prefix %d: %v", n, err)
				}
				if !need {
					t.Fatalf("prefix %d: parsed a short buffer", n)
				}
			}
			sh, consumed, need, err := ParseServerFlight(wire)
			if err != nil || need {
				t.Fatalf("parse: need=%v err=%v", need, err)
			}
			if consumed != len(wire) {
				t.Fatalf("consumed %d want %d", consumed, len(wire))
			}
			dec := DecideTLS(sh)
			if dec.Verdict != tc.verdict {
				t.Fatalf("verdict %s want %s (%s)", dec.Verdict, tc.verdict, dec.Reason)
			}
			if tc.verdict == "allow" && dec.Group != GroupName(tc.group) {
				t.Fatalf("group %s want %s", dec.Group, GroupName(tc.group))
			}
			if tc.name == "x25519" && dec.Reason != "classical-only key exchange x25519" {
				t.Fatalf("reason %q", dec.Reason)
			}
			if tc.name == "p-256" && dec.Group != "secp256r1" {
				t.Fatalf("group %s", dec.Group)
			}
			if tc.name == "tls12" && dec.Group != "TLS1.2" {
				t.Fatalf("tls12 group %s reason %s", dec.Group, dec.Reason)
			}
		})
	}
}

func TestHelloRetryThenServerHello(t *testing.T) {
	hrr := syntheticServerHelloRandom(hrrRandom, tls13, GroupX25519MLKEM768, true)
	real := syntheticServerHello(tls13, GroupX25519MLKEM768, true)
	wire := append(append([]byte{}, hrr...), real...)
	sh, consumed, need, err := ParseServerFlight(wire)
	if err != nil || need {
		t.Fatalf("need=%v err=%v", need, err)
	}
	if consumed != len(wire) {
		t.Fatalf("consumed %d want %d", consumed, len(wire))
	}
	dec := DecideTLS(sh)
	if dec.Verdict != "allow" || dec.Group != "X25519MLKEM768" {
		t.Fatalf("%+v", dec)
	}
}

func TestLocalStackAgrees(t *testing.T) {
	cases := []struct {
		name    string
		curve   tls.CurveID
		max     uint16
		verdict string
	}{
		{"X25519", tls.X25519, tls.VersionTLS13, "kill"},
		{"P-256", tls.CurveP256, tls.VersionTLS13, "kill"},
		{"TLS1.2", tls.X25519, tls.VersionTLS12, "kill"},
		{"X25519MLKEM768", tls.X25519MLKEM768, tls.VersionTLS13, "allow"},
		{"SecP256r1MLKEM768", tls.SecP256r1MLKEM768, tls.VersionTLS13, "allow"},
		{"SecP384r1MLKEM1024", tls.SecP384r1MLKEM1024, tls.VersionTLS13, "allow"},
		{"MLKEM1024", tls.MLKEM1024, tls.VersionTLS13, "allow"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flight, gotCurve, gotVer := captureLocal(t, tc.curve, tc.max)
			sh, _, need, err := ParseServerFlight(flight)
			if err != nil || need {
				t.Fatalf("parse captured flight: need=%v err=%v bytes=%d", need, err, len(flight))
			}
			dec := DecideTLS(sh)
			if dec.Verdict != tc.verdict {
				t.Fatalf("verdict %s (%s) want %s; go curve %s ver 0x%04x", dec.Verdict, dec.Reason, tc.verdict, gotCurve, gotVer)
			}
			if tc.max >= tls.VersionTLS13 && tc.verdict != "" {
				if uint16(gotCurve) != sh.Group && tc.name != "TLS1.2" {
					t.Fatalf("parser group %d (%s) != crypto/tls %s", sh.Group, dec.Group, gotCurve)
				}
			}
		})
	}
}

func TestClientHelloSNI(t *testing.T) {
	raw := captureClientHello(t, "registry.npmjs.org")
	sni, consumed, need, err := ParseClientHelloSNI(raw)
	if err != nil || need {
		t.Fatalf("need=%v err=%v", need, err)
	}
	if sni != "registry.npmjs.org" {
		t.Fatalf("sni %q consumed %d", sni, consumed)
	}
	if consumed == 0 || consumed > len(raw) {
		t.Fatalf("consumed %d of %d", consumed, len(raw))
	}
}

func syntheticServerHello(version, group uint16, keyShare bool) []byte {
	var random [32]byte
	for i := range random {
		random[i] = byte(i + 1)
	}
	return syntheticServerHelloRandom(random, version, group, keyShare)
}

func syntheticServerHelloRandom(random [32]byte, version, group uint16, keyShare bool) []byte {
	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0x03) // legacy version
	body = append(body, random[:]...)
	body = append(body, 0) // session id length
	body = append(body, 0x13, 0x01)
	body = append(body, 0) // compression
	var exts []byte
	if version != 0 {
		exts = append(exts, 0x00, 0x2b, 0x00, 0x02)
		var vb [2]byte
		binary.BigEndian.PutUint16(vb[:], version)
		exts = append(exts, vb[:]...)
	}
	if keyShare {
		key := bytes.Repeat([]byte{0x11}, 32)
		ks := make([]byte, 2+2+len(key))
		binary.BigEndian.PutUint16(ks[0:2], group)
		binary.BigEndian.PutUint16(ks[2:4], uint16(len(key)))
		copy(ks[4:], key)
		exts = append(exts, 0x00, 0x33)
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(ks)))
		exts = append(exts, lb[:]...)
		exts = append(exts, ks...)
	}
	var el [2]byte
	binary.BigEndian.PutUint16(el[:], uint16(len(exts)))
	body = append(body, el[:]...)
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = handshakeServerHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = recordHandshake
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func captureLocal(t *testing.T, curve tls.CurveID, max uint16) (flight []byte, curveID tls.CurveID, ver uint16) {
	t.Helper()
	cert := testCert(t, "example.com")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       max,
		CurvePreferences: []tls.CurveID{curve},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	errc := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer c.Close()
		errc <- nil
		buf := make([]byte, 1)
		_, _ = c.Read(buf)
	}()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tap := &tapConn{Conn: raw}
	min := uint16(tls.VersionTLS13)
	if max < min {
		min = max
	}
	cl := tls.Client(tap, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "example.com",
		MinVersion:         min,
		MaxVersion:         max,
		CurvePreferences:   []tls.CurveID{curve},
	})
	if err := cl.Handshake(); err != nil {
		t.Fatal(err)
	}
	st := cl.ConnectionState()
	_ = cl.Close()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if len(tap.read) == 0 {
		t.Fatal("no server bytes")
	}
	return append([]byte(nil), tap.read...), st.CurveID, st.Version
}

func captureClientHello(t *testing.T, sni string) []byte {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 64*1024)
		n, _ := c.Read(buf)
		got <- append([]byte(nil), buf[:n]...)
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	cl := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: sni, MinVersion: tls.VersionTLS13})
	_ = cl.Handshake()
	select {
	case b := <-got:
		if len(b) == 0 {
			t.Fatal("no client hello")
		}
		return b
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for client hello")
		return nil
	}
}

type tapConn struct {
	net.Conn
	read  []byte
	write []byte
}

func (t *tapConn) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.read = append(t.read, p[:n]...)
	}
	return n, err
}

func (t *tapConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if n > 0 {
		t.write = append(t.write, p[:n]...)
	}
	return n, err
}

func testCert(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{name},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
