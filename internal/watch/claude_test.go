package watch

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClaudeSettingsAreABlindSpot(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A proxy URL in settings replaces the environment. The receipt must say
	// so without quoting the file or the URL.
	body := []byte("{\"env\":{\"HTTPS_PROXY\":\"http://user:secret@proxy.example:8080\"}}\n")
	if err := os.WriteFile(filepath.Join(dir, ".claude", "settings.json"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "claude")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	res, err := Run(context.Background(), Options{
		Command: []string{script},
		Dir:     dir,
		Stdout:  &out,
		Stderr:  &bytes.Buffer{},
		PNG:     "-",
		Env:     os.Environ(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Fatal(res.ExitCode)
	}
	text := out.String()
	if !strings.Contains(text, "Claude Code settings replace HTTPS_PROXY") {
		t.Fatalf("missing settings blind spot:\n%s", text)
	}
	for _, bad := range []string{dir, "proxy.example", "secret", "settings.json"} {
		if strings.Contains(text, bad) {
			t.Errorf("receipt contains %q", bad)
		}
	}
}
