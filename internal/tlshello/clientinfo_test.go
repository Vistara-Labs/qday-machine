package tlshello

import (
	"encoding/binary"
	"testing"
)

func TestParseClientHelloGroups(t *testing.T) {
	raw := captureClientHello(t, "registry.npmjs.org")
	for n := 0; n < 5 && n < len(raw); n++ {
		_, _, need, err := ParseClientHello(raw[:n])
		if err != nil {
			t.Fatalf("prefix %d: %v", n, err)
		}
		if !need {
			t.Fatalf("prefix %d parsed", n)
		}
	}
	ch, consumed, need, err := ParseClientHello(raw)
	if err != nil || need {
		t.Fatalf("need=%v err=%v", need, err)
	}
	if consumed == 0 || consumed > len(raw) {
		t.Fatalf("consumed %d of %d", consumed, len(raw))
	}
	if ch.SNI != "registry.npmjs.org" {
		t.Fatalf("sni %q", ch.SNI)
	}
	known, pq := ch.OfferedPQ()
	if !known || !pq {
		t.Fatalf("default Go client should offer an ML-KEM group, groups=%v shares=%v", ch.Groups, ch.KeyShares)
	}
	sni, _, _, err := ParseClientHelloSNI(raw)
	if err != nil || sni != ch.SNI {
		t.Fatalf("sni helper %q err=%v", sni, err)
	}
}

func TestScanTLS12Synthetic(t *testing.T) {
	sh := syntheticServerHello(0, 0, false)
	body := []byte{3, 0x00, 0x17, 1, 0} // named_curve secp256r1
	hs := make([]byte, 4+len(body))
	hs[0] = 12
	binary.BigEndian.PutUint16(hs[1:3], 0)
	hs[3] = byte(len(body))
	// length is 24-bit; the helper above only set the low byte. Fix it.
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
	flight := append(append([]byte{}, sh...), rec...)

	if _, _, need, err := ScanTLS12NamedGroup(flight[:4]); err != nil || !need {
		t.Fatalf("short buffer need=%v err=%v", need, err)
	}
	g, found, need, err := ScanTLS12NamedGroup(flight)
	if err != nil || need || !found || g != GroupSecp256r1 {
		t.Fatalf("group=%d found=%v need=%v err=%v", g, found, need, err)
	}
}

func TestScanTLS12FromGo(t *testing.T) {
	flight, curve, ver := captureLocal(t, 23, 0x0303) // CurveP256, TLS 1.2
	if ver != 0x0303 {
		t.Fatalf("version 0x%04x", ver)
	}
	g, found, need, err := ScanTLS12NamedGroup(flight)
	if err != nil || need || !found {
		t.Fatalf("found=%v need=%v err=%v bytes=%d", found, need, err, len(flight))
	}
	if g != uint16(curve) {
		t.Fatalf("group %d, crypto/tls %d", g, curve)
	}
}
