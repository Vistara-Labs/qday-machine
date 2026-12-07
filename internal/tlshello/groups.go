package tlshello

import "fmt"

// Named groups from the IANA TLS Supported Groups registry
// (https://www.iana.org/assignments/tls-parameters/tls-parameters.xml,
// registry id tls-parameters-8), retrieved 2026-12-07.
//
// Decimal codepoints, confirmed against that registry:
//
//	secp256r1            23    0x0017
//	x25519               29    0x001D
//	MLKEM512             512   0x0200
//	MLKEM768             513   0x0201
//	MLKEM1024            514   0x0202
//	SecP256r1MLKEM768    4587  0x11EB
//	X25519MLKEM768       4588  0x11EC
//	SecP384r1MLKEM1024   4589  0x11ED
const (
	GroupSecp256r1          uint16 = 23
	GroupSecp384r1          uint16 = 24
	GroupSecp521r1          uint16 = 25
	GroupX25519             uint16 = 29
	GroupX448               uint16 = 30
	GroupMLKEM512           uint16 = 512
	GroupMLKEM768           uint16 = 513
	GroupMLKEM1024          uint16 = 514
	GroupSecP256r1MLKEM512  uint16 = 4585
	GroupMLKEM512X25519     uint16 = 4586
	GroupSecP256r1MLKEM768  uint16 = 4587
	GroupX25519MLKEM768     uint16 = 4588
	GroupSecP384r1MLKEM1024 uint16 = 4589
	GroupCurveSM2MLKEM768   uint16 = 4590
	GroupMLKEM1024X448      uint16 = 4591
)

// pqGroups is every non-obsolete ML-KEM group in the IANA registry on
// 2026-12-07. The demo's required set is X25519MLKEM768 (0x11EC),
// SecP256r1MLKEM768 (0x11EB), SecP384r1MLKEM1024 (0x11ED) and MLKEM1024
// (0x0202). The other current ML-KEM codepoints are also post-quantum, so
// a classical-only policy must not kill them. Obsolete Kyber draft
// codepoints (25497, 25498) are intentionally absent.
var pqGroups = map[uint16]string{
	GroupMLKEM512:           "MLKEM512",
	GroupMLKEM768:           "MLKEM768",
	GroupMLKEM1024:          "MLKEM1024",
	GroupSecP256r1MLKEM512:  "SecP256r1MLKEM512",
	GroupMLKEM512X25519:     "MLKEM512X25519",
	GroupSecP256r1MLKEM768:  "SecP256r1MLKEM768",
	GroupX25519MLKEM768:     "X25519MLKEM768",
	GroupSecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	GroupCurveSM2MLKEM768:   "curveSM2MLKEM768",
	GroupMLKEM1024X448:      "MLKEM1024X448",
}

// classicalGroups are IANA groups whose security is not post-quantum.
// Names are the registry's description strings.
var classicalGroups = map[uint16]string{
	GroupSecp256r1: "secp256r1",
	GroupSecp384r1: "secp384r1",
	GroupSecp521r1: "secp521r1",
	GroupX25519:    "x25519",
	GroupX448:      "x448",
	256:            "ffdhe2048",
	257:            "ffdhe3072",
	258:            "ffdhe4096",
	259:            "ffdhe6144",
	260:            "ffdhe8192",
	0x0011:         "secp256k1",
}

// GroupName returns the IANA description, or a 0xNNNN codepoint.
func GroupName(id uint16) string {
	if n, ok := pqGroups[id]; ok {
		return n
	}
	if n, ok := classicalGroups[id]; ok {
		return n
	}
	return fmt.Sprintf("0x%04X", id)
}

// IsPQ reports whether id is a current IANA ML-KEM or hybrid ML-KEM group.
func IsPQ(id uint16) bool {
	_, ok := pqGroups[id]
	return ok
}

// GroupIDHex formats a codepoint the way the log records it.
func GroupIDHex(id uint16) string {
	return fmt.Sprintf("0x%04X", id)
}
