package pqup

import (
	"bufio"
	"sort"
	"strings"

	"github.com/Vistara-Labs/qday-machine/internal/logline"
	"github.com/Vistara-Labs/qday-machine/internal/sshkex"
)

// Probe is what the local OpenSSL reported for one server, after the
// client was configured to offer a post-quantum group when it can.
type Probe struct {
	Version string
	Group   string
	PQ      bool
}

// Action is one fix pqup will apply or report.
type Action struct {
	Kind   string `json:"kind"`
	Dest   string `json:"dest,omitempty"`
	Detail string `json:"detail"`
}

// Input is everything Plan needs. Tests build it without touching the network.
type Input struct {
	Killed       []logline.Line
	SSH          map[string]string // host -> algorithm from `ssh -vv` "kex: algorithm:"
	SSHAuth      map[string]bool   // host -> ssh actually authenticated (GitHub rejects anonymous clones)
	TLS          map[string]Probe
	OpenSSLCanPQ bool
	NodeCanPQ    bool
	SSHSupported []string
	// ShieldLocal is the optional loopback tunnel. Off unless the user asks.
	// It is not an end-to-end post-quantum fix.
	ShieldLocal bool
}

// GroupList is the OpenSSL Groups value pqup installs, hybrids first.
const GroupList = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM1024:x25519:secp256r1:secp384r1"

// Plan decides the fixes. It does not run them.
func Plan(in Input) (actions []Action, tunnel []string, kex string) {
	kex = kexLine(in.SSHSupported)
	actions = append(actions, Action{Kind: "kexalgorithms", Detail: kex})
	if in.OpenSSLCanPQ {
		actions = append(actions, Action{Kind: "openssl-groups", Detail: GroupList})
	} else {
		actions = append(actions, Action{Kind: "unsupported", Dest: "openssl", Detail: "this OpenSSL cannot offer X25519MLKEM768"})
	}
	if !in.NodeCanPQ {
		actions = append(actions, Action{Kind: "unsupported", Dest: "node", Detail: "Node's bundled TLS cannot offer X25519MLKEM768. That does not make a classical registry post-quantum."})
	}
	for _, host := range []string{"github.com", "gitlab.com"} {
		alg := in.SSH[host]
		if alg == "" || !sshkex.PQKex[alg] {
			continue
		}
		if in.SSHAuth[host] {
			actions = append(actions, Action{Kind: "ssh-rewrite", Dest: host, Detail: alg})
			continue
		}
		actions = append(actions, Action{
			Kind: hostKeyKind(host),
			Dest: host,
			Detail: alg + ". SSH would be end-to-end post-quantum, but this machine has no accepted key.\n" +
				"  check:  ssh -T git@" + host + "\n" +
				"  create: ssh-keygen -t ed25519\n" +
				"  add:    https://" + host + "/settings/keys\n" +
				"  then rerun pqup. https://" + host + "/ remotes switch to SSH.",
		})
	}
	seen := map[string]bool{}
	for _, l := range in.Killed {
		if (l.Verdict != "kill" && l.Verdict != "classical") || (l.Protocol != "tls" && l.Protocol != "tcp") {
			continue
		}
		sni := l.SNI
		if sni == "" {
			continue
		}
		if seen[sni] {
			continue
		}
		seen[sni] = true
		if pr, ok := in.TLS[sni]; ok && pr.PQ {
			actions = append(actions, Action{
				Kind:   "offer-group",
				Dest:   sni,
				Detail: "server negotiated " + pr.Group + " once the local library offered a post-quantum group",
			})
			continue
		}
		why := "server did not negotiate a post-quantum group"
		if pr, ok := in.TLS[sni]; ok && (pr.Version != "" || pr.Group != "") {
			why = strings.TrimSpace(pr.Version + " " + pr.Group)
		}
		if in.ShieldLocal {
			tunnel = append(tunnel, sni)
			actions = append(actions, Action{
				Kind:   "tunnel",
				Dest:   sni,
				Detail: why + "; shield local hop only, last hop classical, not end to end",
			})
			continue
		}
		actions = append(actions, Action{
			Kind:   "blocked",
			Dest:   sni,
			Detail: why + "; the vendor holds this back. No end-to-end fix from this machine.",
		})
	}
	sort.Strings(tunnel)
	return actions, tunnel, kex
}

// kexLine moves the post-quantum hybrids this ssh supports to the head of
// OpenSSH's default list ("^" prefix, OpenSSH 8.x+; every build with sntrup or
// ML-KEM has it). It does not list the rest of `ssh -Q kex`: that output
// includes SHA-1 Diffie-Hellman groups OpenSSH disables by default, and
// listing them would turn them back on. Empty when ssh has no PQ algorithm.
func kexLine(supported []string) string {
	have := map[string]bool{}
	for _, s := range supported {
		have[s] = true
	}
	var out []string
	for _, name := range []string{
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com",
	} {
		if have[name] {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return "^" + strings.Join(out, ",")
}

func hostKeyKind(host string) string {
	if host == "gitlab.com" {
		return "ssh-needs-key-gitlab"
	}
	return "ssh-needs-key"
}

// ParseSSHDebug extracts the negotiated algorithm from ssh -vv stderr.
// OpenSSH prints "debug1: kex: algorithm: mlkem768x25519-sha256".
func ParseSSHDebug(s string) (string, bool) {
	const key = "kex: algorithm:"
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, key); i >= 0 {
			return strings.TrimSpace(line[i+len(key):]), true
		}
	}
	return "", false
}

// ParseOpenSSLText reads s_client output. OpenSSL 3.5 prints
// "Negotiated TLS1.3 group: X25519MLKEM768" for a hybrid and
// "Peer Temp Key: X25519, 253 bits" for a classical TLS 1.3 group.
func ParseOpenSSLText(s string) (version, group string) {
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if rest, ok := strings.CutPrefix(line, "Negotiated TLS1.3 group:"); ok {
			group = strings.TrimSpace(rest)
			if version == "" {
				version = "TLSv1.3"
			}
			continue
		}
		if strings.HasPrefix(line, "Protocol:") || strings.HasPrefix(line, "Protocol  :") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				version = fields[len(fields)-1]
			}
			continue
		}
		if group == "" {
			if rest, ok := strings.CutPrefix(line, "Peer Temp Key:"); ok {
				rest = strings.TrimSpace(rest)
				group = strings.TrimSpace(strings.Split(rest, ",")[0])
			}
		}
	}
	return version, group
}

// ProbePQ is true when the server selected a TLS 1.3 ML-KEM group.
func ProbePQ(version, group string) bool {
	v := strings.ToLower(version)
	if strings.Contains(v, "tlsv1.2") || strings.Contains(v, "tlsv1.1") || strings.Contains(v, "tlsv1.0") {
		return false
	}
	g := strings.ToLower(group)
	return strings.Contains(g, "mlkem") || strings.Contains(g, "ml-kem")
}
