package watch

import (
	"net"
	"strings"

	"github.com/Vistara-Labs/qday-machine/internal/sshkex"
	"github.com/Vistara-Labs/qday-machine/internal/tlshello"
)

const (
	// VerdictPQ is a negotiated ML-KEM (or SSH hybrid) group.
	VerdictPQ = "post-quantum"
	// VerdictClassical is a negotiated classical group, or TLS 1.2.
	VerdictClassical = "classical"
	// VerdictUnseen means the handshake was not observed. It is never a pass.
	VerdictUnseen = "not-seen"
)

// Hop is one observed handshake. Host is empty when the only name on the
// wire was an IP address or a path; those are never printed.
type Hop struct {
	Host              string
	Port              int
	Protocol          string
	Version           string
	Group             string
	Verdict           string
	ClientOfferedPQ   bool
	ClientGroupsKnown bool
	// Probed is set when this row came from `ssh -vv`, not from the command's
	// own tunnel. OpenSSH does not use HTTPS_PROXY.
	Probed bool
	Note   string
	Count  int
}

// PublicHost is the name safe to print. It is never an IP address or a path.
func (h Hop) PublicHost() string {
	if h.Host != "" && net.ParseIP(h.Host) == nil && !strings.ContainsAny(h.Host, " /\\") {
		return h.Host
	}
	if h.Protocol == "ssh" {
		return "ssh server"
	}
	return "tls server (no SNI)"
}

func nameHost(sni, connectHost string) string {
	if h := cleanHost(sni); h != "" {
		return h
	}
	return cleanHost(connectHost)
}

func cleanHost(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimSuffix(h, ".")
	h = strings.Trim(h, "[]")
	if h == "" || net.ParseIP(h) != nil {
		return ""
	}
	if strings.ContainsAny(h, " /\\@") {
		return ""
	}
	return strings.ToLower(h)
}

func displayGroup(name string) string {
	switch name {
	case "x25519":
		return "X25519"
	case "x448":
		return "X448"
	case "":
		return ""
	default:
		return name
	}
}

func versionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS1.3"
	case 0x0303:
		return "TLS1.2"
	case 0x0302:
		return "TLS1.1"
	case 0x0301:
		return "TLS1.0"
	default:
		if v == 0 {
			return ""
		}
		return tlshello.GroupIDHex(v)
	}
}

func classifyTLS(sh tlshello.ServerHello, g12 uint16, has12 bool, ch tlshello.ClientHello, sni, connectHost string, port int) Hop {
	h := Hop{
		Host:     nameHost(sni, connectHost),
		Port:     port,
		Protocol: "tls",
		Count:    1,
	}
	known, pq := ch.OfferedPQ()
	h.ClientGroupsKnown = known
	h.ClientOfferedPQ = pq
	ver := sh.SupportedVersion
	if ver == 0 {
		ver = sh.LegacyVersion
	}
	h.Version = versionName(ver)
	if ver >= 0x0304 {
		if !sh.HasGroup {
			h.Verdict = VerdictUnseen
			h.Note = "ServerHello has no key_share"
			return h
		}
		h.Group = displayGroup(tlshello.GroupName(sh.Group))
		if tlshello.IsPQ(sh.Group) {
			h.Verdict = VerdictPQ
		} else {
			h.Verdict = VerdictClassical
		}
		return h
	}
	// TLS 1.2 and earlier have no post-quantum key exchange.
	h.Verdict = VerdictClassical
	if h.Version == "" {
		h.Version = "TLS1.2"
	}
	if has12 {
		h.Group = displayGroup(tlshello.GroupName(g12))
		return h
	}
	h.Group = "TLS1.2"
	return h
}

func classifySSH(alg string, ok bool, connectHost string, port int) Hop {
	h := Hop{
		Host:     nameHost("", connectHost),
		Port:     port,
		Protocol: "ssh",
		Version:  "SSH",
		Count:    1,
	}
	if !ok || alg == "" {
		h.Verdict = VerdictUnseen
		h.Note = "SSH key exchange did not parse"
		return h
	}
	h.Group = alg
	if sshkex.PQKex[alg] {
		h.Verdict = VerdictPQ
	} else {
		h.Verdict = VerdictClassical
	}
	return h
}

func unseen(connectHost string, port int, proto, note string) Hop {
	return Hop{
		Host:     nameHost("", connectHost),
		Port:     port,
		Protocol: proto,
		Verdict:  VerdictUnseen,
		Note:     note,
		Count:    1,
	}
}
