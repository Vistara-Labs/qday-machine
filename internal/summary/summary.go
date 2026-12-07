package summary

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Vistara-Labs/qday-machine/internal/logline"
)

// Span selects the log lines recorded while one tool ran.
// From/To are line indexes into the full log (0-based, end exclusive).
type Span struct {
	Tool  string `json:"tool"`
	Phase string `json:"phase"`
	From  int    `json:"from"`
	To    int    `json:"to"`
}

// Compact is the part of a log line the verdict diff keeps.
type Compact struct {
	SNI      string `json:"sni"`
	Dest     string `json:"dest"`
	Protocol string `json:"protocol"`
	Group    string `json:"group"`
	Verdict  string `json:"verdict"`
	Reason   string `json:"reason"`
}

// ToolResult is one pane in one phase.
type ToolResult struct {
	Tool   string    `json:"tool"`
	Phase  string    `json:"phase"`
	Status string    `json:"status"`
	Lines  []Compact `json:"lines"`
}

// Counts are derived only by walking log lines. The show prints these
// and nothing else that looks like a tally.
type Counts struct {
	Client           int      `json:"client"`
	PostQuantum      int      `json:"post_quantum"`
	Tunnel           int      `json:"tunnel"`
	Killed           int      `json:"killed"`
	Classical        int      `json:"classical"`
	Errors           int      `json:"errors"`
	LabeledClassical int      `json:"labeled_classical"`
	LastHopPQ        int      `json:"last_hop_pq"`
	EndToEnd         int      `json:"end_to_end"`
	Blocked          int      `json:"blocked"`
	BlockedBy        []string `json:"blocked_by"`
	Tools            int      `json:"tools"`
	ToolsDead        int      `json:"tools_dead"`
	ToolsPQ          int      `json:"tools_pq"`
	ToolsTunnel      int      `json:"tools_tunnel"`
}

// Report is the on-screen summary and the file compared across runs.
type Report struct {
	Phase  string       `json:"phase"`
	Tools  []ToolResult `json:"tools"`
	Counts Counts       `json:"counts"`
	Text   string       `json:"text"`
}

// Build summarises one phase. lines is the whole log; spans select it.
func Build(phase string, lines []logline.Line, spans []Span) Report {
	var tools []ToolResult
	seen := map[int]bool{}
	for _, sp := range spans {
		if sp.Phase != phase {
			continue
		}
		var slice []logline.Line
		for i := sp.From; i < sp.To && i < len(lines); i++ {
			if i < 0 {
				continue
			}
			slice = append(slice, lines[i])
			seen[i] = true
		}
		tr := ToolResult{Tool: sp.Tool, Phase: phase, Status: toolStatus(slice)}
		for _, l := range slice {
			tr.Lines = append(tr.Lines, compact(l))
		}
		tools = append(tools, tr)
	}
	var counted []logline.Line
	if len(spans) == 0 {
		counted = lines
	} else {
		for i, l := range lines {
			if seen[i] {
				counted = append(counted, l)
			}
		}
	}
	c := count(counted)
	for _, t := range tools {
		c.Tools++
		switch t.Status {
		case "dead":
			c.ToolsDead++
		case "pq":
			c.ToolsPQ++
		case "tunnel":
			c.ToolsTunnel++
		}
	}
	r := Report{Phase: phase, Tools: tools, Counts: c}
	r.Text = render(r)
	return r
}

// Canonical returns a copy whose slices are sorted so two runs with the
// same multiset of verdicts compare equal.
func Canonical(r Report) Report {
	out := r
	out.Tools = append([]ToolResult(nil), r.Tools...)
	sort.Slice(out.Tools, func(i, j int) bool {
		if out.Tools[i].Tool != out.Tools[j].Tool {
			return out.Tools[i].Tool < out.Tools[j].Tool
		}
		return out.Tools[i].Phase < out.Tools[j].Phase
	})
	for i := range out.Tools {
		ls := append([]Compact(nil), out.Tools[i].Lines...)
		sort.Slice(ls, func(a, b int) bool {
			return compactKey(ls[a]) < compactKey(ls[b])
		})
		out.Tools[i].Lines = ls
	}
	out.Text = ""
	return out
}

func ReadSpans(path string) ([]Span, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var spans []Span
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var s Span
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			return nil, err
		}
		spans = append(spans, s)
	}
	return spans, nil
}

func count(lines []logline.Line) Counts {
	var c Counts
	for _, l := range lines {
		switch l.Protocol {
		case "tunnel-last-hop":
			if l.Verdict == "labeled-classical" {
				c.LabeledClassical++
			} else if l.Verdict == "allow" {
				c.LastHopPQ++
			}
		case "tls", "ssh", "tunnel":
			c.Client++
			switch l.Verdict {
			case "allow":
				if l.Protocol == "tunnel" {
					c.Tunnel++
				} else {
					c.PostQuantum++
					c.EndToEnd++
				}
			case "tunnel":
				c.Tunnel++
			case "kill":
				c.Killed++
				c.Blocked++
				c.noteBlocked(l)
			case "classical":
				c.Classical++
				c.Blocked++
				c.noteBlocked(l)
			case "error":
				c.Errors++
			}
		}
	}
	return c
}

func (c *Counts) noteBlocked(l logline.Line) {
	name := Vendor(l.SNI)
	if name == "" {
		name = Vendor(l.Dest)
	}
	for _, have := range c.BlockedBy {
		if have == name {
			return
		}
	}
	c.BlockedBy = append(c.BlockedBy, name)
}

// Vendor is the company name a shareable card can print. It is derived from
// the public server name, never from a path or a credential.
func Vendor(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h, " ") {
		// host:port, not an IPv6 address with many colons
		if strings.Count(h, ":") == 1 {
			h = h[:i]
		}
	}
	switch {
	case h == "":
		return ""
	case strings.HasSuffix(h, "github.com") || strings.Contains(h, "githubcopilot"):
		return "GitHub"
	case strings.Contains(h, "npmjs") || strings.Contains(h, "yarnpkg"):
		return "npm"
	case strings.Contains(h, "stripe.com"):
		return "Stripe"
	case strings.Contains(h, "docker"):
		return "Docker"
	case strings.Contains(h, "anthropic"):
		return "Anthropic"
	case strings.Contains(h, "pypi") || strings.Contains(h, "pythonhosted"):
		return "PyPI"
	case strings.Contains(h, "openai"):
		return "OpenAI"
	default:
		return h
	}
}

func toolStatus(lines []logline.Line) string {
	var kill, allow, tunnel, errn, client int
	for _, l := range lines {
		if l.Protocol == "tunnel-last-hop" {
			continue
		}
		client++
		switch l.Verdict {
		case "kill":
			kill++
		case "allow":
			allow++
		case "tunnel":
			tunnel++
		case "error":
			errn++
		}
	}
	switch {
	case client == 0:
		return "no-log"
	case kill > 0 && allow == 0 && tunnel == 0:
		return "dead"
	case countClassical(lines) > 0 && allow == 0 && tunnel == 0:
		// Observe mode: the tool worked, the gate only logged it.
		return "classical"
	case tunnel > 0 && kill == 0:
		return "tunnel"
	case allow > 0 && kill == 0 && tunnel == 0:
		return "pq"
	case errn > 0 && allow == 0 && tunnel == 0 && kill == 0:
		return "error"
	default:
		return "mixed"
	}
}

func compact(l logline.Line) Compact {
	return Compact{SNI: l.SNI, Dest: l.Dest, Protocol: l.Protocol, Group: l.Group, Verdict: l.Verdict, Reason: l.Reason}
}

func compactKey(c Compact) string {
	return c.SNI + "|" + c.Protocol + "|" + c.Group + "|" + c.Verdict + "|" + c.Reason + "|" + c.Dest
}

func countClassical(lines []logline.Line) int {
	n := 0
	for _, l := range lines {
		if l.Verdict == "classical" && l.Protocol != "tunnel-last-hop" {
			n++
		}
	}
	return n
}

func render(r Report) string {
	var b strings.Builder
	c := r.Counts
	y := c.EndToEnd + c.Blocked
	if y == 0 {
		b.WriteString("0 of 0 connections post-quantum end to end\n")
	} else if c.Blocked == 0 {
		fmt.Fprintf(&b, "%d of %d connections post-quantum end to end\n", c.EndToEnd, y)
	} else if c.Killed == 0 {
		// Observe mode: nothing was reset, so nothing was blocked.
		fmt.Fprintf(&b, "%d of %d connections post-quantum end to end; %d classical, would be blocked by %s\n",
			c.EndToEnd, y, c.Blocked, strings.Join(c.BlockedBy, ", "))
	} else {
		fmt.Fprintf(&b, "%d of %d connections post-quantum end to end; %d blocked by %s\n",
			c.EndToEnd, y, c.Blocked, strings.Join(c.BlockedBy, ", "))
	}
	if c.Tunnel > 0 {
		fmt.Fprintf(&b, "%d shielded on the local hop only, not end to end\n", c.Tunnel)
	}
	for _, t := range r.Tools {
		fmt.Fprintf(&b, "%s [%s]\n", t.Tool, t.Status)
		if len(t.Lines) == 0 {
			b.WriteString("  no gate log line\n")
			continue
		}
		for _, line := range t.Lines {
			fmt.Fprintf(&b, "  %s\n", logline.FormatLine(logline.Line{
				SNI: line.SNI, Dest: line.Dest, Protocol: line.Protocol,
				Group: line.Group, Verdict: line.Verdict, Reason: line.Reason,
			}))
		}
	}
	return b.String()
}
