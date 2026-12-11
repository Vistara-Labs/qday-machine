package watch

import "strings"

// adviceFor is one line telling the user what they can do about a classical
// host. A server's choice of group cannot be changed from the laptop. GitHub's
// SSH endpoint is the exception this repo has already measured: with OpenSSH
// 9.9 or later it negotiates mlkem768x25519-sha256.
func adviceFor(h Hop) string {
	if h.Verdict != VerdictClassical {
		return ""
	}
	host := h.PublicHost()
	if gitHubRemote(host) {
		if h.Protocol == "ssh" {
			g := h.Group
			if g == "" {
				g = "a classical algorithm"
			}
			return host + ": SSH negotiated " + g + ". Offer mlkem768x25519-sha256 first (OpenSSH 9.9+: `KexAlgorithms ^mlkem768x25519-sha256` under Host github.com)."
		}
		return host + ": switch the remote to SSH, which negotiates mlkem768x25519-sha256 (OpenSSH 9.9+: `KexAlgorithms ^mlkem768x25519-sha256` under Host github.com)."
	}
	if h.Version == "TLS1.2" && (h.Group == "" || h.Group == "TLS1.2") {
		return host + ": the server spoke TLS 1.2, which has no post-quantum key exchange. No laptop setting changes that."
	}
	if h.ClientGroupsKnown && !h.ClientOfferedPQ {
		return host + ": this client did not offer a post-quantum group. A newer TLS stack might; the server still chooses."
	}
	g := h.Group
	if g == "" {
		g = "a classical group"
	}
	return host + ": the server chose " + g + ". No laptop setting changes a server's choice."
}

func adviceLines(hops []Hop) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hops {
		if h.Verdict != VerdictClassical {
			continue
		}
		host := h.PublicHost()
		if seen[host] {
			continue
		}
		seen[host] = true
		if line := adviceFor(h); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func gitHubRemote(host string) bool {
	h := strings.ToLower(host)
	switch h {
	case "github.com", "ssh.github.com", "codeload.github.com", "gist.github.com":
		return true
	}
	return strings.HasSuffix(h, ".githubusercontent.com")
}
