package sshkex

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Post-quantum SSH key-exchange names. mlkem768x25519-sha256 and
// sntrup761x25519-sha512 are the two algorithms OpenSSH documents as the
// ones being standardised (https://www.openssh.org/pq.html, retrieved
// 2026-12-07). The @openssh.com form is the legacy wire name of the same
// sntrup hybrid; OpenSSH 10 still offers it.
var PQKex = map[string]bool{
	"mlkem768x25519-sha256":              true,
	"sntrup761x25519-sha512":             true,
	"sntrup761x25519-sha512@openssh.com": true,
}

// pseudoKex names ride in the KexAlgorithms list but are not key exchanges.
// OpenSSH appends them (kex.c kex_proposal_populate_entries). Negotiation
// skips them, matching the algorithm that actually runs.
var pseudoKex = map[string]bool{
	"ext-info-c":                   true,
	"ext-info-s":                   true,
	"kex-strict-c-v00@openssh.com": true,
	"kex-strict-s-v00@openssh.com": true,
}

var errPacket = errors.New("malformed SSH packet")

// Decision is the gate's allow/kill result for an SSH key exchange.
type Decision struct {
	Protocol string
	Group    string
	Verdict  string
	Reason   string
}

// KEXInit is a parsed SSH_MSG_KEXINIT.
type KEXInit struct {
	Cookie  []byte
	KexAlgs []string
}

// ParseIdent reads an SSH identification string, including any preamble
// lines a server is allowed to send before it (RFC 4253 section 4.2).
// raw is everything that must be forwarded, through the SSH- line.
func ParseIdent(buf []byte) (line string, raw []byte, needMore bool, err error) {
	rest := buf
	for {
		i := indexByte(rest, '\n')
		if i < 0 {
			if len(buf) > 8192 {
				return "", nil, false, fmt.Errorf("%w: identification too long", errPacket)
			}
			return "", nil, true, nil
		}
		raw = buf[:len(buf)-len(rest)+i+1]
		line = strings.TrimRight(string(rest[:i+1]), "\r\n")
		rest = rest[i+1:]
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				return line, raw, false, fmt.Errorf("%w: unsupported version %q", errPacket, line)
			}
			return line, raw, false, nil
		}
		if len(raw) > 8192 {
			return "", nil, false, fmt.Errorf("%w: identification too long", errPacket)
		}
	}
}

// ParsePacket parses one unencrypted SSH binary packet (no MAC yet).
func ParsePacket(buf []byte) (payload, raw []byte, needMore bool, err error) {
	if len(buf) < 5 {
		return nil, nil, true, nil
	}
	pktLen := binary.BigEndian.Uint32(buf[:4])
	if pktLen < 1 || pktLen > 1<<20 {
		return nil, nil, false, fmt.Errorf("%w: length %d", errPacket, pktLen)
	}
	total := 4 + int(pktLen)
	if len(buf) < total {
		return nil, nil, true, nil
	}
	pad := int(buf[4])
	if pad < 4 || 1+pad > int(pktLen) {
		return nil, nil, false, fmt.Errorf("%w: padding %d", errPacket, pad)
	}
	payload = append([]byte(nil), buf[5:total-pad]...)
	raw = append([]byte(nil), buf[:total]...)
	return payload, raw, false, nil
}

// ParseKEXINIT parses an SSH_MSG_KEXINIT payload.
func ParseKEXINIT(payload []byte) (KEXInit, error) {
	var k KEXInit
	if len(payload) < 17 || payload[0] != 20 {
		return k, fmt.Errorf("%w: not KEXINIT", errPacket)
	}
	k.Cookie = append([]byte(nil), payload[1:17]...)
	b := payload[17:]
	for i := 0; i < 10; i++ {
		names, rest, err := nameList(b)
		if err != nil {
			return k, err
		}
		if i == 0 {
			k.KexAlgs = names
		}
		b = rest
	}
	return k, nil
}

// Negotiate returns the first client algorithm that the server also has,
// skipping OpenSSH pseudo-algorithms. This is RFC 4253 section 7.1 with
// those markers removed, which is the choice OpenSSH 10 actually runs
// when it appends the markers at the end of the list.
func Negotiate(client, server []string) (string, bool) {
	have := make(map[string]bool, len(server))
	for _, s := range server {
		have[s] = true
	}
	for _, c := range client {
		if pseudoKex[c] {
			continue
		}
		if have[c] {
			return c, true
		}
	}
	return "", false
}

// DecideKex classifies the negotiated algorithm name.
func DecideKex(alg string, ok bool) Decision {
	if !ok || alg == "" {
		return Decision{Protocol: "ssh", Verdict: "kill", Reason: "no common key-exchange algorithm; killed"}
	}
	if PQKex[alg] {
		return Decision{
			Protocol: "ssh",
			Group:    alg,
			Verdict:  "allow",
			Reason:   "post-quantum or hybrid key exchange",
		}
	}
	return Decision{
		Protocol: "ssh",
		Group:    alg,
		Verdict:  "kill",
		Reason:   "classical-only key exchange " + alg,
	}
}

// BuildKEXINIT builds a wire packet whose first name-list is kexAlgs.
// The other lists are placeholders; only the kex list is negotiated here.
func BuildKEXINIT(kexAlgs []string) []byte {
	payload := []byte{20}
	cookie := make([]byte, 16)
	_, _ = rand.Read(cookie)
	payload = append(payload, cookie...)
	lists := [][]string{
		kexAlgs,
		{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"},
		{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"},
		{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"},
		{"hmac-sha2-256"},
		{"hmac-sha2-256"},
		{"none"},
		{"none"},
		{},
		{},
	}
	for _, list := range lists {
		payload = append(payload, encodeNameList(list)...)
	}
	payload = append(payload, 0, 0, 0, 0, 0) // first_kex_packet_follows + reserved
	return packet(payload)
}

func packet(payload []byte) []byte {
	padLen := 8 - ((1 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := 1 + len(payload) + padLen
	out := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(out[:4], uint32(pktLen))
	out[4] = byte(padLen)
	copy(out[5:], payload)
	return out
}

func encodeNameList(names []string) []byte {
	s := strings.Join(names, ",")
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b[:4], uint32(len(s)))
	copy(b[4:], s)
	return b
}

func nameList(b []byte) ([]string, []byte, error) {
	if len(b) < 4 {
		return nil, nil, fmt.Errorf("%w: name-list", errPacket)
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint32(len(b)) < 4+n {
		return nil, nil, fmt.Errorf("%w: name-list truncated", errPacket)
	}
	s := string(b[4 : 4+n])
	var names []string
	if s != "" {
		names = strings.Split(s, ",")
	}
	return names, b[4+n:], nil
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}
