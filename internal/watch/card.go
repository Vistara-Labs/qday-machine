package watch

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"strings"

	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/math/fixed"
)

// PNG renders the card. The image contains the same words as Text, and
// nothing else: no addresses, paths, or secrets.
func (c Card) PNG() ([]byte, error) {
	lines := strings.Split(strings.TrimRight(c.Text(), "\n"), "\n")
	width := 640
	for _, line := range lines {
		if w := 36 + 7*len(line); w > width {
			width = w
		}
	}
	if width > 1100 {
		width = 1100
	}
	height := 40 + len(lines)*18
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	bg := color.RGBA{12, 14, 18, 255}
	draw.Draw(img, img.Bounds(), image.NewUniform(bg), image.Point{}, draw.Src)
	fg := color.RGBA{230, 232, 236, 255}
	green := color.RGBA{80, 200, 120, 255}
	red := color.RGBA{230, 90, 80, 255}
	dim := color.RGBA{160, 164, 172, 255}
	face := basicfont.Face7x13
	inClassical := false
	for i, line := range lines {
		col := fg
		switch {
		case strings.Contains(line, "post-quantum") && strings.Contains(line, "classical") && !strings.HasPrefix(line, "classical"):
			col = green
		case strings.HasPrefix(line, "No curve") || strings.HasPrefix(line, "Observation") || strings.HasPrefix(line, "blind"):
			col = dim
			inClassical = false
		case strings.HasPrefix(line, "classical hosts: none") || strings.HasPrefix(line, "No classical"):
			col = fg
			inClassical = false
		case line == "classical":
			col = red
			inClassical = true
		case inClassical && line != "":
			col = red
		case line == "":
			inClassical = false
		}
		drawText(img, 24, 28+i*18, line, face, col)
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
