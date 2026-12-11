package watch

import (
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var ipv4Pattern = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)

// Receipt is the text qday watch prints: the per-host table, one line of
// advice per classical host, blind spots, then the one-screen card.
type Receipt struct {
	Command string
	When    time.Time
	Hops    []Hop
	Advice  []string
	Blinds  []string
	Color   bool
}

// Format renders the receipt and, after it, the shareable card.
func (r Receipt) Format() string {
	var b strings.Builder
	cmd := r.Command
	if cmd == "" {
		cmd = "command"
	}
	fmt.Fprintf(&b, "qday watch - %s\n", cmd)
	rows := aggregate(r.Hops)
	if len(rows) == 0 {
		b.WriteString("  no handshake observed\n")
	}
	for _, h := range rows {
		verdict := h.Verdict
		if verdict == "" {
			verdict = VerdictUnseen
		}
		if r.Color {
			verdict = colorVerdict(verdict)
		}
		line := fmt.Sprintf("  %-13s  %-6s  %-22s  %s", verdict, orDash(h.Version), orDash(h.Group), h.PublicHost())
		if h.Count > 1 {
			line += fmt.Sprintf("  x%d", h.Count)
		}
		if h.Note != "" {
			line += "  (" + scrub(h.Note) + ")"
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString("\n")
	if len(r.Advice) == 0 {
		b.WriteString("classical hosts: none\n")
	} else {
		for _, line := range r.Advice {
			b.WriteString(scrub(line))
			b.WriteByte('\n')
		}
	}
	b.WriteString("\nblind spots\n")
	if len(r.Blinds) == 0 {
		b.WriteString("  none observed\n")
	} else {
		for _, line := range r.Blinds {
			b.WriteString("  " + scrub(line) + "\n")
		}
	}
	b.WriteString("\n")
	b.WriteString(r.Card().Text())
	return b.String()
}

// Card is the one-screen summary. It has no addresses, paths, or secrets.
func (r Receipt) Card() Card {
	c := Card{
		Command: r.Command,
		When:    r.When,
		Advice:  r.Advice,
		Blinds:  r.Blinds,
	}
	if c.Command == "" {
		c.Command = "command"
	}
	if c.When.IsZero() {
		c.When = time.Now()
	}
	for _, h := range r.Hops {
		n := h.Count
		if n == 0 {
			n = 1
		}
		c.Connections += n
		switch h.Verdict {
		case VerdictPQ:
			c.PQ += n
		case VerdictClassical:
			c.Classical += n
		default:
			c.NotSeen += n
		}
	}
	seen := map[string]bool{}
	for _, h := range aggregate(r.Hops) {
		if h.Verdict != VerdictClassical {
			continue
		}
		if seen[h.PublicHost()] {
			continue
		}
		seen[h.PublicHost()] = true
		c.ClassicalHosts = append(c.ClassicalHosts, h)
	}
	return c
}

// Card is the shareable summary.
type Card struct {
	Command        string
	When           time.Time
	Connections    int
	PQ             int
	Classical      int
	NotSeen        int
	ClassicalHosts []Hop
	Advice         []string
	Blinds         []string
}

// Text is the card in plain text. The PNG draws these same lines.
func (c Card) Text() string {
	var b strings.Builder
	b.WriteString("qday watch\n")
	b.WriteString(c.Command + "\n")
	b.WriteString(c.When.UTC().Format("2006-01-02") + "\n\n")
	fmt.Fprintf(&b, "%s | %d post-quantum | %d classical", connPhrase(c.Connections), c.PQ, c.Classical)
	if c.NotSeen > 0 {
		fmt.Fprintf(&b, " | %d not seen", c.NotSeen)
	}
	b.WriteString("\n\n")
	if len(c.ClassicalHosts) == 0 {
		b.WriteString("classical hosts: none\n")
	} else {
		b.WriteString("classical\n")
		limit := c.ClassicalHosts
		extra := 0
		if len(limit) > 5 {
			extra = len(limit) - 5
			limit = limit[:5]
		}
		for _, h := range limit {
			fmt.Fprintf(&b, "  %s\n", h.PublicHost())
			fmt.Fprintf(&b, "  %s  %s\n", orDash(h.Version), orDash(h.Group))
		}
		if extra > 0 {
			fmt.Fprintf(&b, "  +%d more\n", extra)
		}
	}
	b.WriteByte('\n')
	adv := c.Advice
	if len(adv) > 4 {
		adv = adv[:4]
	}
	for _, line := range adv {
		for _, w := range wrapLine(scrub(line), 72) {
			b.WriteString(w)
			b.WriteByte('\n')
		}
	}
	if len(c.Advice) == 0 {
		b.WriteString("No classical host in this run.\n")
	}
	b.WriteString("\nblind spots\n")
	if len(c.Blinds) == 0 {
		b.WriteString("  none observed\n")
	} else {
		shown := c.Blinds
		if len(shown) > 3 {
			shown = shown[:3]
		}
		for _, line := range shown {
			for _, w := range wrapLine(scrub(line), 72) {
				b.WriteString("  " + w + "\n")
			}
		}
	}
	b.WriteString("\nNo curve is publicly broken.\n")
	b.WriteString("Observation only. Decrypts nothing.\n")
	return b.String()
}

func aggregate(hops []Hop) []Hop {
	type key struct {
		host, ver, group, verdict, note string
		probed                          bool
	}
	var order []key
	counts := map[key]int{}
	proto := map[key]string{}
	for _, h := range hops {
		n := h.Count
		if n == 0 {
			n = 1
		}
		k := key{h.PublicHost(), h.Version, h.Group, h.Verdict, h.Note, h.Probed}
		if _, ok := counts[k]; !ok {
			order = append(order, k)
			proto[k] = h.Protocol
		}
		counts[k] += n
	}
	var out []Hop
	for _, k := range order {
		out = append(out, Hop{
			Host:     k.host,
			Protocol: proto[k],
			Version:  k.ver,
			Group:    k.group,
			Verdict:  k.verdict,
			Note:     k.note,
			Probed:   k.probed,
			Count:    counts[k],
		})
	}
	return out
}

func colorVerdict(v string) string {
	switch v {
	case VerdictPQ:
		return "\033[32m" + v + "\033[0m"
	case VerdictClassical:
		return "\033[31m" + v + "\033[0m"
	default:
		return "\033[33m" + v + "\033[0m"
	}
}

func scrub(s string) string {
	return ipv4Pattern.ReplaceAllString(s, "…")
}

func connPhrase(n int) string {
	if n == 1 {
		return "1 connection"
	}
	return fmt.Sprintf("%d connections", n)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func wrapLine(s string, n int) []string {
	if n < 16 {
		n = 16
	}
	var out []string
	for len(s) > n {
		cut := strings.LastIndex(s[:n], " ")
		if cut < n/3 {
			cut = n
		}
		out = append(out, strings.TrimSpace(s[:cut]))
		s = strings.TrimSpace(s[cut:])
	}
	if s != "" {
		out = append(out, s)
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// PublicCommand is the command line safe to put on a shareable card.
// Flags, filesystem paths, IP addresses and anything that looks like a
// credential are dropped. A URL keeps only its hostname.
func PublicCommand(args []string) string {
	if len(args) == 0 {
		return "command"
	}
	parts := []string{filepath.Base(args[0])}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "" || strings.HasPrefix(a, "-") || digitsOnly(a) {
			continue
		}
		if h, ok := hostOnly(a); ok {
			if h != "" {
				parts = append(parts, h)
			}
			continue
		}
		if ipish(a) || strings.ContainsAny(a, "/\\=@") || looksSecret(a) || len(a) > 40 {
			continue
		}
		parts = append(parts, a)
	}
	s := strings.Join(parts, " ")
	if len(s) > 64 {
		s = s[:61] + "..."
	}
	return s
}

func digitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func hostOnly(a string) (string, bool) {
	// git@github.com and git@github.com:owner/repo. The repo path is dropped.
	// user:password@host drops the userinfo.
	if at := strings.LastIndex(a, "@"); at >= 0 && !strings.Contains(a, "://") {
		host := a[at+1:]
		if h, _, ok := strings.Cut(host, ":"); ok {
			host = h
		}
		return cleanHost(host), true
	}
	if strings.Contains(a, "://") {
		u, err := url.Parse(a)
		if err != nil || u.Host == "" {
			return "", true
		}
		return cleanHost(u.Hostname()), true
	}
	return "", false
}

func ipish(s string) bool {
	if net.ParseIP(strings.Trim(s, "[]")) != nil {
		return true
	}
	host, _, err := net.SplitHostPort(s)
	return err == nil && net.ParseIP(host) != nil
}

func looksSecret(s string) bool {
	l := strings.ToLower(s)
	for _, p := range []string{
		"key", "token", "secret", "password", "passwd", "authorization",
		"ghp_", "gho_", "github_pat_", "sk-", "xox", "bearer", "begin ",
	} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}
