package watch

import (
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
)

// withProxyEnv sets the proxy variables for one child process. It does not
// touch the parent environment. NO_PROXY is removed so a bypass list cannot
// hide a host. GIT_CONFIG_* http.proxy is appended, which overrides earlier
// values for this process only.
func withProxyEnv(base []string, proxyURL, gitSSH string) []string {
	drop := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true,
		"NO_PROXY": true, "no_proxy": true,
		"npm_config_proxy": true, "npm_config_https_proxy": true,
		"NPM_CONFIG_PROXY": true, "NPM_CONFIG_HTTPS_PROXY": true,
		"NODE_USE_ENV_PROXY": true,
		"GIT_CONFIG_COUNT":   true,
	}
	var kept []string
	gitN := 0
	gitKV := map[string]string{}
	for _, e := range base {
		k, v, ok := strings.Cut(e, "=")
		if !ok {
			continue
		}
		if drop[k] || strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_") {
			if k == "GIT_CONFIG_COUNT" {
				gitN, _ = strconv.Atoi(strings.TrimSpace(v))
			} else if strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_") {
				gitKV[k] = v
			}
			continue
		}
		if k == "GIT_SSH_COMMAND" && gitSSH != "" {
			continue
		}
		kept = append(kept, k+"="+v)
	}
	kept = append(kept,
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"ALL_PROXY="+proxyURL,
		"http_proxy="+proxyURL,
		"https_proxy="+proxyURL,
		"all_proxy="+proxyURL,
		"npm_config_proxy="+proxyURL,
		"npm_config_https_proxy="+proxyURL,
		// Node ignores HTTPS_PROXY unless this is set (22.21+ / 24.5+).
		// Older Node versions ignore the variable.
		"NODE_USE_ENV_PROXY=1",
	)
	if gitN < 0 {
		gitN = 0
	}
	if gitN > 64 {
		gitN = 64
	}
	type pair struct{ k, v string }
	var keys []pair
	for i := 0; i < gitN; i++ {
		keys = append(keys, pair{
			gitKV[fmt.Sprintf("GIT_CONFIG_KEY_%d", i)],
			gitKV[fmt.Sprintf("GIT_CONFIG_VALUE_%d", i)],
		})
	}
	keys = append(keys,
		pair{"http.proxy", proxyURL},
		pair{"https.proxy", proxyURL},
	)
	kept = append(kept, "GIT_CONFIG_COUNT="+strconv.Itoa(len(keys)))
	for i, kv := range keys {
		kept = append(kept,
			fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, kv.k),
			fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, kv.v),
		)
	}
	if gitSSH != "" {
		kept = append(kept, "GIT_SSH_COMMAND="+gitSSH)
	}
	return kept
}

// injectGitProxy puts http.proxy on this git invocation only, ahead of the
// user's own -c flags so an explicit later -c still wins.
func injectGitProxy(argv []string, proxyURL string) []string {
	if len(argv) == 0 || filepath.Base(argv[0]) != "git" {
		return argv
	}
	out := make([]string, 0, len(argv)+4)
	out = append(out, argv[0], "-c", "http.proxy="+proxyURL, "-c", "https.proxy="+proxyURL)
	out = append(out, argv[1:]...)
	return out
}

// gitSSHCommand routes git's ssh through the local CONNECT proxy.
// ssh substitutes %h and %p before the user's shell runs the command.
func gitSSHCommand(exe, proxyAddr string) string {
	inner := shellQuote(exe) + " connect-stdio " + proxyAddr + " %h %p"
	return "ssh -o " + shellQuote("ProxyCommand="+inner)
}

// wrapSSHArgv observes a top-level `ssh` invocation. A ProxyCommand the user
// already passed is left alone.
func wrapSSHArgv(argv []string, exe, proxyAddr string) ([]string, bool) {
	if len(argv) == 0 || filepath.Base(argv[0]) != "ssh" {
		return argv, false
	}
	for _, a := range argv {
		if strings.Contains(a, "ProxyCommand") {
			return argv, false
		}
	}
	inner := shellQuote(exe) + " connect-stdio " + proxyAddr + " %h %p"
	out := make([]string, 0, len(argv)+2)
	out = append(out, argv[0], "-o", "ProxyCommand="+inner)
	out = append(out, argv[1:]...)
	return out, true
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// loopbackProxy reports whether addr is a host:port on the local machine.
func loopbackProxy(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
