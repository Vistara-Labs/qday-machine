package tlshello

import (
	"encoding/binary"
	"fmt"
)

const extSupportedGroups = 0x000a

// ClientHello is the cleartext TLS ClientHello. Groups are the
// supported_groups extension; KeyShares are the groups in key_share.
// Either slice is nil when that extension is absent.
type ClientHello struct {
	SNI       string
	Versions  []uint16
	Groups    []uint16
	KeyShares []uint16
}

// OfferedPQ reports whether the ClientHello offered an ML-KEM group.
// known is false when neither supported_groups nor key_share was present,
// so the caller must not treat the client as classical.
func (c ClientHello) OfferedPQ() (known, pq bool) {
	if c.Groups == nil && c.KeyShares == nil {
		return false, false
	}
	for _, g := range c.Groups {
		if IsPQ(g) {
			return true, true
		}
	}
	for _, g := range c.KeyShares {
		if IsPQ(g) {
			return true, true
		}
	}
	return true, false
}

// ParseClientHello parses one ClientHello flight.
func ParseClientHello(buf []byte) (ch ClientHello, consumed int, needMore bool, err error) {
	body, consumed, needMore, err := firstHandshake(buf, handshakeClientHello, false)
	if needMore || err != nil {
		return ClientHello{}, consumed, needMore, err
	}
	ch, err = parseClientHelloBody(body)
	if err != nil {
		return ClientHello{}, consumed, false, err
	}
	return ch, consumed, false, nil
}

func parseClientHelloBody(body []byte) (ClientHello, error) {
	var ch ClientHello
	if len(body) < 35 {
		return ch, fmt.Errorf("%w: client hello short", errHandshake)
	}
	off := 34
	sidLen := int(body[off])
	off++
	if off+sidLen+2 > len(body) {
		return ch, fmt.Errorf("%w: client session id", errHandshake)
	}
	off += sidLen
	csLen := int(binary.BigEndian.Uint16(body[off:]))
	off += 2
	if off+csLen+1 > len(body) {
		return ch, fmt.Errorf("%w: cipher suites", errHandshake)
	}
	off += csLen
	compLen := int(body[off])
	off++
	if off+compLen > len(body) {
		return ch, fmt.Errorf("%w: compression", errHandshake)
	}
	off += compLen
	if off == len(body) {
		return ch, nil
	}
	if off+2 > len(body) {
		return ch, fmt.Errorf("%w: client extensions", errHandshake)
	}
	extLen := int(binary.BigEndian.Uint16(body[off:]))
	off += 2
	if off+extLen > len(body) {
		return ch, fmt.Errorf("%w: client extensions truncated", errHandshake)
	}
	exts, err := parseExtensions(body[off : off+extLen])
	if err != nil {
		return ch, err
	}
	if raw, ok := exts[extServerName]; ok {
		sni, err := sniFromExtension(raw)
		if err != nil {
			return ch, err
		}
		ch.SNI = sni
	}
	if raw, ok := exts[extSupportedVersions]; ok && len(raw) >= 1 {
		n := int(raw[0])
		if 1+n <= len(raw) && n%2 == 0 {
			for i := 1; i < 1+n; i += 2 {
				ch.Versions = append(ch.Versions, binary.BigEndian.Uint16(raw[i:i+2]))
			}
		}
	}
	if raw, ok := exts[extSupportedGroups]; ok {
		ch.Groups = uint16List(raw)
	}
	if raw, ok := exts[extKeyShare]; ok {
		ch.KeyShares = keyShareGroups(raw)
	}
	return ch, nil
}

func sniFromExtension(raw []byte) (string, error) {
	if len(raw) < 5 {
		return "", nil
	}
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

func uint16List(raw []byte) []uint16 {
	if len(raw) < 2 {
		return []uint16{}
	}
	n := int(binary.BigEndian.Uint16(raw[:2]))
	raw = raw[2:]
	if n > len(raw) {
		n = len(raw)
	}
	raw = raw[:n]
	var out []uint16
	for len(raw) >= 2 {
		out = append(out, binary.BigEndian.Uint16(raw[:2]))
		raw = raw[2:]
	}
	if out == nil {
		out = []uint16{}
	}
	return out
}

func keyShareGroups(raw []byte) []uint16 {
	if len(raw) < 2 {
		return []uint16{}
	}
	n := int(binary.BigEndian.Uint16(raw[:2]))
	raw = raw[2:]
	if n > len(raw) {
		n = len(raw)
	}
	raw = raw[:n]
	var out []uint16
	for len(raw) >= 4 {
		g := binary.BigEndian.Uint16(raw[:2])
		kl := int(binary.BigEndian.Uint16(raw[2:4]))
		if 4+kl > len(raw) {
			break
		}
		out = append(out, g)
		raw = raw[4+kl:]
	}
	if out == nil {
		out = []uint16{}
	}
	return out
}

// ScanTLS12NamedGroup walks cleartext handshake records for an ECDHE
// ServerKeyExchange (RFC 8422) and returns its named curve. found is false
// when a ChangeCipherSpec or application-data record ends the cleartext
// flight without one. needMore means buf does not yet contain that end.
func ScanTLS12NamedGroup(buf []byte) (group uint16, found, needMore bool, err error) {
	var hs []byte
	parsed := 0
	offset := 0
	for {
		if offset >= len(buf) {
			return 0, false, true, nil
		}
		typ, payload, recLen, more, recErr := oneRecord(buf[offset:])
		if more {
			return 0, false, true, nil
		}
		if recErr != nil {
			return 0, false, false, recErr
		}
		offset += recLen
		switch typ {
		case recordChangeCipherSpec, recordApplicationData:
			return 0, false, false, nil
		case recordAlert:
			return 0, false, false, ErrAlert
		case recordHandshake:
			hs = append(hs, payload...)
		default:
			return 0, false, false, nil
		}
		for parsed+4 <= len(hs) {
			msgType := hs[parsed]
			n := int(hs[parsed+1])<<16 | int(hs[parsed+2])<<8 | int(hs[parsed+3])
			if n < 0 || parsed+4+n > len(hs) {
				break
			}
			body := hs[parsed+4 : parsed+4+n]
			parsed += 4 + n
			// handshake type 12 is server_key_exchange.
			// ECDHE: curve_type (3 = named_curve), then the uint16 group.
			if msgType == 12 && len(body) >= 3 && body[0] == 3 {
				return binary.BigEndian.Uint16(body[1:3]), true, false, nil
			}
			// server_hello_done. The server will not send more cleartext
			// until the client answers, so waiting longer would stall the tunnel.
			if msgType == 14 {
				return 0, false, false, nil
			}
		}
	}
}
