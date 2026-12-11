package watch

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var kexAlgorithm = regexp.MustCompile(`kex: algorithm: ([A-Za-z0-9@._+-]+)`)

// sshTargets finds SSH hosts the command will talk to. HTTPS remotes are not
// included; those show up on the proxy by themselves.
func sshTargets(cmd []string, dir string) []string {
	if len(cmd) == 0 {
		return nil
	}
	var hosts []string
	for _, a := range cmd {
		hosts = append(hosts, hostFromRemote(a)...)
	}
	switch filepath.Base(cmd[0]) {
	case "ssh":
		hosts = append(hosts, hostFromSSHArgs(cmd)...)
	case "git":
		switch gitSubcommand(cmd) {
		case "push", "pull", "fetch", "ls-remote":
			hosts = append(hosts, gitRemoteHosts(dir)...)
		}
	}
	return dedupeHosts(hosts)
}

func hostFromRemote(a string) []string {
	if strings.HasPrefix(a, "git@") {
		rest := strings.TrimPrefix(a, "git@")
		host, _, ok := strings.Cut(rest, ":")
		if ok {
			if h := cleanHost(host); h != "" {
				return []string{h}
			}
		}
	}
	if strings.Contains(a, "://") {
		if h, ok := hostOnly(a); ok && h != "" {
			if strings.HasPrefix(a, "ssh://") || strings.HasPrefix(a, "git+ssh://") {
				return []string{h}
			}
		}
	}
	return nil
}

func hostFromSSHArgs(cmd []string) []string {
	takes := map[string]bool{
		"-o": true, "-i": true, "-p": true, "-F": true, "-l": true,
		"-b": true, "-c": true, "-D": true, "-E": true, "-I": true,
		"-J": true, "-L": true, "-R": true, "-S": true, "-W": true,
		"-w": true, "-m": true,
	}
	var pos []string
	for i := 1; i < len(cmd); i++ {
		a := cmd[i]
		if takes[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) == 0 {
		return nil
	}
	target := pos[0]
	if _, host, ok := strings.Cut(target, "@"); ok {
		target = host
	}
	if h := cleanHost(target); h != "" {
		return []string{h}
	}
	return nil
}

func gitSubcommand(cmd []string) string {
	takes := map[string]bool{
		"-C": true, "-c": true, "--git-dir": true, "--work-tree": true,
		"--namespace": true, "--exec-path": true, "--config-env": true,
	}
	for i := 1; i < len(cmd); i++ {
		a := cmd[i]
		if takes[a] {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

func gitRemoteHosts(dir string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	args := []string{"remote", "-v"}
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	out, err := exec.CommandContext(ctx, "git", args...).Output()
	if err != nil {
		return nil
	}
	var hosts []string
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 {
			hosts = append(hosts, hostFromRemote(f[1])...)
		}
	}
	return hosts
}

func dedupeHosts(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range in {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

// sshConfigHasProxy reports whether the user's ssh would already send this
// host through a ProxyCommand. Overriding that would drop a jump host.
func sshConfigHasProxy(host string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ssh", "-G", host).Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "proxycommand ") {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(line, "proxycommand "))
		return v != "" && !strings.EqualFold(v, "none")
	}
	return false
}

// probeSSH reads the negotiated algorithm from `ssh -vv` without printing
// the transcript. The transcript can contain addresses, so only the
// algorithm name is kept, and only when it matches a token.
func probeSSH(ctx context.Context, host string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh",
		"-vv",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=8",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "PreferredAuthentications=publickey",
		"git@"+host,
	)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	_ = cmd.Run()
	m := kexAlgorithm.FindSubmatch(buf.Bytes())
	if m == nil {
		return "", errNoKex
	}
	return string(m[1]), nil
}

var errNoKex = errString("no kex line")

type errString string

func (e errString) Error() string { return string(e) }
