package report

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"net"
	"strings"
	"time"

	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/math/fixed"

	"github.com/Vistara-Labs/qday-machine/internal/logline"
	"github.com/Vistara-Labs/qday-machine/internal/summary"
)

// Card is a shareable result. It names vendors and groups. It has no paths,
// no addresses, and no credentials.
type Card struct {
	When     string
	PQ       []Row
	Blocked  []Row
	Sentence string
}

// Row is one public hostname.
type Row struct {
	Name  string
	Group string
}

// FromLines builds the card from every gate log line.
func FromLines(lines []logline.Line, when time.Time) Card {
	return build(lines, summary.Build("", lines, nil), when)
}

// FromRun builds the card from the last phase in the span file, so the card
// counts the same connections as the drill ledger (and not the enforce phase,
// the recover phase, and pqup's SSH probes added together). With no spans it
// falls back to every line.
func FromRun(lines []logline.Line, spans []summary.Span, when time.Time) Card {
	if len(spans) == 0 {
		return FromLines(lines, when)
	}
	phase := spans[len(spans)-1].Phase
	var sel []logline.Line
	for _, sp := range spans {
		if sp.Phase != phase {
			continue
		}
		for i := sp.From; i < sp.To && i < len(lines); i++ {
			if i >= 0 {
				sel = append(sel, lines[i])
			}
		}
	}
	return build(sel, summary.Build(phase, lines, spans), when)
}

// publicName is the name a card may print. The gate sees no hostname for SSH
// and none for TLS without SNI; an address is never printed in its place.
func publicName(l logline.Line) string {
	name := l.SNI
	if name == "" {
		name = summary.Vendor(l.Dest)
	}
	if name == "" || strings.Contains(name, "/") {
		return ""
	}
	if net.ParseIP(strings.Trim(name, "[]")) != nil {
		if l.Protocol == "ssh" {
			return "ssh server (name not on the wire)"
		}
		return "tls server (no SNI)"
	}
	return name
}

func build(lines []logline.Line, rep summary.Report, when time.Time) Card {
	seenPQ := map[string]string{}
	seenBad := map[string]string{}
	var orderPQ, orderBad []string
	for _, l := range lines {
		if l.Protocol != "tls" && l.Protocol != "ssh" {
			continue
		}
		name := publicName(l)
		if name == "" {
			continue
		}
		switch l.Verdict {
		case "allow":
			if _, ok := seenPQ[name]; !ok {
				seenPQ[name] = l.Group
				orderPQ = append(orderPQ, name)
			}
		case "kill", "classical":
			if _, ok := seenBad[name]; !ok {
				seenBad[name] = l.Group
				orderBad = append(orderBad, name)
			}
		}
	}
	c := Card{When: when.UTC().Format("2006-01-02 15:04 UTC")}
	for _, n := range orderPQ {
		c.PQ = append(c.PQ, Row{Name: n, Group: seenPQ[n]})
	}
	for _, n := range orderBad {
		c.Blocked = append(c.Blocked, Row{Name: n, Group: seenBad[n]})
	}
	// The first line of the summary is the truthful ledger.
	c.Sentence = strings.TrimSpace(strings.Split(rep.Text, "\n")[0])
	return c
}

// Text is the plain card.
func (c Card) Text() string {
	var b strings.Builder
	b.WriteString("Q-DAY  who is holding you back\n")
	b.WriteString(c.When + "\n\n")
	b.WriteString("post-quantum end to end\n")
	if len(c.PQ) == 0 {
		b.WriteString("  none\n")
	}
	for _, r := range c.PQ {
		b.WriteString("  " + r.Name + "  " + r.Group + "\n")
	}
	b.WriteString("\nblocked by the vendor\n")
	if len(c.Blocked) == 0 {
		b.WriteString("  none\n")
	}
	for _, r := range c.Blocked {
		b.WriteString("  " + r.Name + "  " + r.Group + "\n")
	}
	b.WriteString("\n" + c.Sentence + "\n")
	b.WriteString("\nSimulation. No curve is publicly confirmed broken.\n")
	return b.String()
}

// PNG renders the card. The image contains the same words as Text.
func (c Card) PNG() ([]byte, error) {
	const width = 920
	lines := strings.Split(strings.TrimRight(c.Text(), "\n"), "\n")
	height := 36 + len(lines)*18
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	bg := color.RGBA{12, 14, 18, 255}
	fg := color.RGBA{230, 232, 236, 255}
	green := color.RGBA{80, 200, 120, 255}
	red := color.RGBA{230, 90, 80, 255}
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, bg)
		}
	}
	face := basicfont.Face7x13
	col := fg
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "post-quantum"):
			col = green
		case strings.HasPrefix(line, "blocked"):
			col = red
		case strings.HasPrefix(line, "Q-DAY"):
			col = fg
		case line == "" || strings.HasPrefix(line, "Simulation") || strings.Contains(line, "end to end;"):
			col = fg
		}
		drawText(img, 28, 28+i*18, line, face, col)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func drawText(img *image.RGBA, x, y int, s string, face font.Face, col color.Color) {
	d := font.Drawer{Dst: img, Src: image.NewUniform(col), Face: face, Dot: fixed.P(x, y)}
	d.DrawString(s)
}
