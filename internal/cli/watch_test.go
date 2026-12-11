package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWatchTrue(t *testing.T) {
	dir := t.TempDir()
	png := filepath.Join(dir, "card.png")
	// Main writes the receipt to the real stdout. Capture it.
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	code := Main([]string{"watch", "--png", png, "--", "true"})
	_ = w.Close()
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	os.Stdout = old
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, buf.String())
	}
	if !strings.Contains(buf.String(), "may ignore HTTPS_PROXY") {
		t.Fatal(buf.String())
	}
	if !strings.Contains(buf.String(), "No curve is publicly broken.") {
		t.Fatal(buf.String())
	}
	if _, err := os.Stat(png); err != nil {
		t.Fatal(err)
	}
}

func TestWatchUsage(t *testing.T) {
	code := Main([]string{"watch"})
	if code != 2 {
		t.Fatal(code)
	}
}
