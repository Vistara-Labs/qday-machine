package discover

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestProject(t *testing.T) {
	root := t.TempDir()
	write(t, root, "package.json", `{"dependencies":{"stripe":"1","@sentry/node":"1"}}`)
	write(t, root, "svc/requirements.txt", "anthropic==1\n--index-url https://pkgs.acme.io/simple\n")
	write(t, root, "Dockerfile", "FROM node:20\nFROM ghcr.io/acme/img:1 AS x\nFROM $BASE\n")
	write(t, root, ".git/config", "[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n")
	write(t, root, ".env", "API=https://leak.acme.io/\n")
	write(t, root, "node_modules/x/package.json", `{"dependencies":{"openai":"1"}}`)
	write(t, root, "go.mod", "module x\nrequire github.com/stripe/stripe-go/v82 v82.0.0\n")
	ts, err := Project(root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tg := range ts {
		got = append(got, tg.Label())
	}
	all := strings.Join(got, " ")
	for _, want := range []string{"api.stripe.com", "sentry.io", "registry.npmjs.org", "api.anthropic.com",
		"pypi.org", "pkgs.acme.io", "registry-1.docker.io", "ghcr.io", "ssh://github.com", "proxy.golang.org"} {
		if !strings.Contains(" "+all+" ", " "+want+" ") {
			t.Errorf("missing %s in %s", want, all)
		}
	}
	for _, bad := range []string{"leak.acme.io", "api.openai.com"} {
		if strings.Contains(all, bad) {
			t.Errorf("%s should not be found (secrets file or node_modules): %s", bad, all)
		}
	}
}
