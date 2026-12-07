package scan

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Counts tallies results.
type Counts struct {
	Classical   int `json:"classical"`
	PQ          int `json:"post_quantum"`
	Unreachable int `json:"unreachable"`
}

// Count tallies results.
func Count(results []Result) Counts {
	var c Counts
	for _, r := range results {
		switch {
		case r.Failed:
			c.Unreachable++
		case r.PQ:
			c.PQ++
		default:
			c.Classical++
		}
	}
	return c
}

// Tally is the summary line every output format ends with.
func (c Counts) Tally() string {
	return fmt.Sprintf("%d classical, %d post-quantum end to end, %d unreachable", c.Classical, c.PQ, c.Unreachable)
}

func kind(r Result) string {
	switch {
	case r.Failed:
		return "unreachable"
	case r.PQ:
		return "post-quantum"
	default:
		return "classical"
	}
}

func ordered(results []Result, full bool) []Result {
	rank := map[string]int{"classical": 0, "post-quantum": 1, "unreachable": 2}
	var rows []Result
	for _, r := range results {
		if full || kind(r) == "classical" {
			rows = append(rows, r)
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		ki, kj := rank[kind(rows[i])], rank[kind(rows[j])]
		if ki != kj {
			return ki < kj
		}
		return rows[i].Label() < rows[j].Label()
	})
	return rows
}

// Format prints classical targets and a tally. Post-quantum and unreachable
// targets are counted, not listed, unless full is set. sources adds where
// each target was found.
func Format(results []Result, full, sources bool) string {
	var b strings.Builder
	for _, r := range ordered(results, full) {
		line := fmt.Sprintf("%-13s %-40s %-7s %s", kind(r), r.Label(), r.Version, r.Group)
		if sources && len(r.Sources) > 0 {
			line = fmt.Sprintf("%-80s  <- %s", strings.TrimRight(line, " "), strings.Join(r.Sources, ", "))
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
	b.WriteString(Count(results).Tally() + "\n")
	return b.String()
}

// JSON is the machine-readable result.
func JSON(results []Result) ([]byte, error) {
	type doc struct {
		ScannedAt string   `json:"scanned_at"`
		Counts    Counts   `json:"counts"`
		Results   []Result `json:"results"`
	}
	return json.MarshalIndent(doc{
		ScannedAt: time.Now().UTC().Format(time.RFC3339),
		Counts:    Count(results),
		Results:   ordered(results, true),
	}, "", "  ")
}

// Markdown is a table for a CI step summary or an issue.
func Markdown(results []Result) string {
	var b strings.Builder
	b.WriteString("| | Endpoint | Protocol | Key exchange | Found in |\n|---|---|---|---|---|\n")
	icon := map[string]string{"classical": "❌", "post-quantum": "✅", "unreachable": "⚪"}
	for _, r := range ordered(results, true) {
		group := r.Group
		if r.Version == "TLS1.2" {
			group = "TLS 1.2 (" + r.Group + ")"
		}
		if r.Failed {
			group = r.Detail
		}
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n", icon[kind(r)], r.Label(), r.Protocol, group, strings.Join(r.Sources, ", "))
	}
	fmt.Fprintf(&b, "\n**%s**\n", Count(results).Tally())
	return b.String()
}

// Share is a short, postable summary. what names the scanned set, e.g. "the
// services my project depends on".
func Share(results []Result, what string) string {
	c := Count(results)
	reached := c.PQ + c.Classical
	var b strings.Builder
	fmt.Fprintf(&b, "I checked %s for post-quantum key exchange: %d of %d negotiate ML-KEM today.\n", what, c.PQ, reached)
	var still []string
	for _, r := range ordered(results, false) {
		g := r.Group
		if r.Version == "TLS1.2" {
			g = "TLS 1.2"
		}
		still = append(still, fmt.Sprintf("%s (%s)", r.Label(), g))
	}
	if len(still) > 0 {
		fmt.Fprintf(&b, "Still classical: %s.\n", strings.Join(still, ", "))
	}
	b.WriteString("Key exchange only; no curve is publicly broken. Checked with qday: https://github.com/Vistara-Labs/qday-machine\n")
	return b.String()
}
