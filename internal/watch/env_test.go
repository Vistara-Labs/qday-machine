package watch

import (
	"strings"
	"testing"
)

func TestProxyEnvAppendsGitConfig(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"HTTPS_PROXY=http://old.example:8080",
		"NO_PROXY=github.com",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=user.email",
		"GIT_CONFIG_VALUE_0=dev@example.com",
		"GIT_SSH_COMMAND=ssh -i /tmp/key",
	}
	env := withProxyEnv(base, "http://127.0.0.1:9", "")
	got := map[string]string{}
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		got[k] = v
	}
	if got["HTTPS_PROXY"] != "http://127.0.0.1:9" || got["https_proxy"] != "http://127.0.0.1:9" {
		t.Fatalf("proxy env %+v", got)
	}
	if _, ok := got["NO_PROXY"]; ok {
		t.Fatal("NO_PROXY should be cleared for the child")
	}
	if got["GIT_CONFIG_COUNT"] != "3" {
		t.Fatalf("count %s", got["GIT_CONFIG_COUNT"])
	}
	if got["GIT_CONFIG_KEY_0"] != "user.email" || got["GIT_CONFIG_VALUE_0"] != "dev@example.com" {
		t.Fatal("existing git config was dropped")
	}
	if got["GIT_CONFIG_KEY_1"] != "http.proxy" || got["GIT_CONFIG_VALUE_1"] != "http://127.0.0.1:9" {
		t.Fatalf("http.proxy not appended: %v", got)
	}
	if got["GIT_CONFIG_KEY_2"] != "https.proxy" {
		t.Fatal(got["GIT_CONFIG_KEY_2"])
	}
	if got["NODE_USE_ENV_PROXY"] != "1" {
		t.Fatal("NODE_USE_ENV_PROXY")
	}
	if got["GIT_SSH_COMMAND"] != "ssh -i /tmp/key" {
		t.Fatalf("ssh command changed: %s", got["GIT_SSH_COMMAND"])
	}
	if !strings.Contains(got["PATH"], "/usr/bin") {
		t.Fatal(got["PATH"])
	}
}

func TestGitSSHCommandQuotes(t *testing.T) {
	s := gitSSHCommand("/usr/local/bin/qday", "127.0.0.1:9")
	if !strings.Contains(s, "connect-stdio") || !strings.Contains(s, "%h") || !strings.Contains(s, "%p") {
		t.Fatal(s)
	}
	if strings.Contains(s, "\n") {
		t.Fatal(s)
	}
	q := shellQuote("a'b")
	if q != `'a'\''b'` {
		t.Fatal(q)
	}
}

func TestInjectGitProxy(t *testing.T) {
	out := injectGitProxy([]string{"git", "push"}, "http://127.0.0.1:9")
	if len(out) < 5 || out[1] != "-c" || !strings.HasPrefix(out[2], "http.proxy=") {
		t.Fatal(out)
	}
	if out[len(out)-1] != "push" {
		t.Fatal(out)
	}
	same := injectGitProxy([]string{"curl", "https://example.com"}, "http://127.0.0.1:9")
	if len(same) != 2 {
		t.Fatal(same)
	}
}
