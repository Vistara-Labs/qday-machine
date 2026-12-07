package tlshello

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	recordHandshake        = 0x16
	recordAlert            = 0x15
	recordChangeCipherSpec = 0x14
	recordApplicationData  = 0x17

	handshakeClientHello = 0x01
	handshakeServerHello = 0x02

	extServerName        = 0
	extSupportedVersions = 0x002b
	extKeyShare          = 0x0033

	tls13 = 0x0304
)

// hrrRandom is the ServerHello.random value that means HelloRetryRequest.
// RFC 8446 section 4.1.3.
var hrrRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

var (
	errRecord     = errors.New("malformed TLS record")
	errHandshake  = errors.New("malformed TLS handshake")
	ErrAlert      = errors.New("TLS alert")
	errUnexpected = errors.New("unexpected TLS record")
)

// ServerHello is the cleartext TLS ServerHello, or the real ServerHello
// that follows a HelloRetryRequest.
type ServerHello struct {
	LegacyVersion    uint16
	Random           [32]byte
	CipherSuite      uint16
	SupportedVersion uint16
	Group            uint16
	HasGroup         bool
	HelloRetry       bool
}

// Decision is the gate's allow/kill result for one handshake.
type Decision struct {
	Protocol string
	Group    string
	GroupID  uint16
	HasGroup bool
	Verdict  string
	Reason   string
}

// ParseClientHelloSNI returns the SNI from a TLS ClientHello flight.
// consumed is the number of leading bytes that form the records holding
// the ClientHello. needMore is set when buf does not yet contain a full
// ClientHello.
func ParseClientHelloSNI(buf []byte) (sni string, consumed int, needMore bool, err error) {
	body, consumed, needMore, err := firstHandshake(buf, handshakeClientHello, false)
	if needMore || err != nil {
		return "", consumed, needMore, err
	}
	sni, err = clientHelloSNI(body)
	if err != nil {
		return "", consumed, false, err
	}
	return sni, consumed, false, nil
}

// ParseServerFlight parses a TLS server flight up through the ServerHello
// that selects the key-exchange group. A HelloRetryRequest is skipped.
// Trailing encrypted records are not consumed.
func ParseServerFlight(buf []byte) (sh ServerHello, consumed int, needMore bool, err error) {
	body, consumed, needMore, err := firstHandshake(buf, handshakeServerHello, true)
	if needMore || err != nil {
		return ServerHello{}, consumed, needMore, err
	}
	sh, err = parseServerHelloBody(body)
	if err != nil {
		return ServerHello{}, consumed, false, err
	}
	if sh.HelloRetry {
		return ServerHello{}, 0, true, nil
	}
	return sh, consumed, false, nil
}

// DecideTLS classifies a parsed ServerHello.
// TLS 1.2 and anything that is not a current ML-KEM group are killed.
func DecideTLS(sh ServerHello) Decision {
	if sh.SupportedVersion != tls13 {
		group := "TLS1.2"
		reason := "TLS 1.2 or earlier; killed"
		if sh.SupportedVersion != 0 {
			group = GroupIDHex(sh.SupportedVersion)
			reason = "unsupported TLS version; killed"
		} else if sh.LegacyVersion != 0 && sh.LegacyVersion < 0x0303 {
			group = GroupIDHex(sh.LegacyVersion)
			reason = "TLS version below 1.3; killed"
		}
		return Decision{Protocol: "tls", Group: group, Verdict: "kill", Reason: reason}
	}
	if !sh.HasGroup {
		return Decision{
			Protocol: "tls",
			Verdict:  "kill",
			Reason:   "unparseable TLS; ServerHello has no key_share",
		}
	}
	name := GroupName(sh.Group)
	if IsPQ(sh.Group) {
		return Decision{
			Protocol: "tls",
			Group:    name,
			GroupID:  sh.Group,
			HasGroup: true,
			Verdict:  "allow",
			Reason:   "post-quantum or hybrid key exchange",
		}
	}
	if _, classical := classicalGroups[sh.Group]; classical {
		return Decision{
			Protocol: "tls",
			Group:    name,
			GroupID:  sh.Group,
			HasGroup: true,
			Verdict:  "kill",
			Reason:   "classical-only key exchange " + name,
		}
	}
	return Decision{
		Protocol: "tls",
		Group:    name,
		GroupID:  sh.Group,
		HasGroup: true,
		Verdict:  "kill",
		Reason:   "group " + name + " is not in the post-quantum allowlist",
	}
}

func firstHandshake(buf []byte, want byte, skipHRR bool) (body []byte, consumed int, needMore bool, err error) {
	if len(buf) > 1<<20 {
		return nil, 0, false, fmt.Errorf("%w: flight too large", errHandshake)
	}
	var hs []byte
	parsed := 0
	offset := 0
	for {
		typ, payload, recLen, more, recErr := oneRecord(buf[offset:])
		if more {
			return nil, 0, true, nil
		}
		if recErr != nil {
			return nil, 0, false, recErr
		}
		offset += recLen
		switch typ {
		case recordAlert:
			return nil, offset, false, ErrAlert
		case recordChangeCipherSpec:
			continue
		case recordApplicationData:
			return nil, offset, false, fmt.Errorf("%w: encrypted records before handshake", errUnexpected)
		case recordHandshake:
			hs = append(hs, payload...)
		default:
			return nil, offset, false, fmt.Errorf("%w: record type 0x%02x", errUnexpected, typ)
		}
		for parsed+4 <= len(hs) {
			msgType := hs[parsed]
			n := int(hs[parsed+1])<<16 | int(hs[parsed+2])<<8 | int(hs[parsed+3])
			if n < 0 || parsed+4+n > len(hs) {
				break
			}
			msg := hs[parsed+4 : parsed+4+n]
			parsed += 4 + n
			if msgType != want {
				continue
			}
			if skipHRR && want == handshakeServerHello {
				sh, perr := parseServerHelloBody(msg)
				if perr != nil {
					return nil, offset, false, perr
				}
				if sh.HelloRetry {
					continue
				}
			}
			return msg, offset, false, nil
		}
		if offset >= len(buf) {
			return nil, 0, true, nil
		}
	}
}

func oneRecord(buf []byte) (typ byte, payload []byte, recLen int, needMore bool, err error) {
	if len(buf) < 5 {
		return 0, nil, 0, true, nil
	}
	n := int(binary.BigEndian.Uint16(buf[3:5]))
	if n > 18432 {
		return 0, nil, 0, false, fmt.Errorf("%w: length %d", errRecord, n)
	}
	if len(buf) < 5+n {
		return 0, nil, 0, true, nil
	}
	return buf[0], buf[5 : 5+n], 5 + n, false, nil
}

func parseServerHelloBody(b []byte) (ServerHello, error) {
	var sh ServerHello
	if len(b) < 35 {
		return sh, fmt.Errorf("%w: server hello short", errHandshake)
	}
	sh.LegacyVersion = binary.BigEndian.Uint16(b[:2])
	copy(sh.Random[:], b[2:34])
	sh.HelloRetry = sh.Random == hrrRandom
	sidLen := int(b[34])
	if len(b) < 35+sidLen+3 {
		return sh, fmt.Errorf("%w: session id", errHandshake)
	}
	off := 35 + sidLen
	sh.CipherSuite = binary.BigEndian.Uint16(b[off:])
	off += 3 // cipher suite + compression method
	if off > len(b) {
		return sh, fmt.Errorf("%w: compression", errHandshake)
	}
	if off == len(b) {
		return sh, nil
	}
	if off+2 > len(b) {
		return sh, fmt.Errorf("%w: extensions length", errHandshake)
	}
	extLen := int(binary.BigEndian.Uint16(b[off:]))
	off += 2
	if off+extLen > len(b) {
		return sh, fmt.Errorf("%w: extensions truncated", errHandshake)
	}
	exts, err := parseExtensions(b[off : off+extLen])
	if err != nil {
		return sh, err
	}
	if sv, ok := exts[extSupportedVersions]; ok && len(sv) >= 2 {
		sh.SupportedVersion = binary.BigEndian.Uint16(sv[:2])
	}
	if ks, ok := exts[extKeyShare]; ok && len(ks) >= 2 {
		sh.Group = binary.BigEndian.Uint16(ks[:2])
		sh.HasGroup = true
		if !sh.HelloRetry && len(ks) >= 4 {
			kl := int(binary.BigEndian.Uint16(ks[2:4]))
			if 4+kl > len(ks) {
				return sh, fmt.Errorf("%w: key_share truncated", errHandshake)
			}
		}
	}
	return sh, nil
}

func clientHelloSNI(body []byte) (string, error) {
	if len(body) < 35 {
		return "", fmt.Errorf("%w: client hello short", errHandshake)
	}
	off := 34
	sidLen := int(body[off])
	off++
	if off+sidLen+2 > len(body) {
		return "", fmt.Errorf("%w: client session id", errHandshake)
	}
	off += sidLen
	csLen := int(binary.BigEndian.Uint16(body[off:]))
	off += 2
	if off+csLen+1 > len(body) {
		return "", fmt.Errorf("%w: cipher suites", errHandshake)
	}
	off += csLen
	compLen := int(body[off])
	off++
	if off+compLen > len(body) {
		return "", fmt.Errorf("%w: compression", errHandshake)
	}
	off += compLen
	if off == len(body) {
		return "", nil
	}
	if off+2 > len(body) {
		return "", fmt.Errorf("%w: client extensions", errHandshake)
	}
	extLen := int(binary.BigEndian.Uint16(body[off:]))
	off += 2
	if off+extLen > len(body) {
		return "", fmt.Errorf("%w: client extensions truncated", errHandshake)
	}
	exts, err := parseExtensions(body[off : off+extLen])
	if err != nil {
		return "", err
	}
	raw, ok := exts[extServerName]
	if !ok || len(raw) < 5 {
		return "", nil
	}
	// server_name list: uint16 length, then name_type, uint16 name_len, name.
	listLen := int(binary.BigEndian.Uint16(raw[:2]))
	if 2+listLen > len(raw) || listLen < 3 {
		return "", fmt.Errorf("%w: sni", errHandshake)
	}
	if raw[2] != 0 {
		return "", nil
	}
	nLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if 5+nLen > len(raw) {
		return "", fmt.Errorf("%w: sni name", errHandshake)
	}
	return string(raw[5 : 5+nLen]), nil
}

func parseExtensions(b []byte) (map[uint16][]byte, error) {
	out := map[uint16][]byte{}
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, fmt.Errorf("%w: extension header", errHandshake)
		}
		typ := binary.BigEndian.Uint16(b[:2])
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if len(b) < 4+n {
			return nil, fmt.Errorf("%w: extension body", errHandshake)
		}
		out[typ] = append([]byte(nil), b[4:4+n]...)
		b = b[4+n:]
	}
	return out, nil
}
