package watch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Options controls one `qday watch` run.
type Options struct {
	Command   []string
	Dir       string
	Env       []string
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	PNG       string
	Bridge    bool
	BridgeBin string
	Signals   bool
	Now       time.Time
	Color     bool
}

// Result is everything the receipt was built from. ExitCode is the child's.
type Result struct {
	Hops       []Hop
	Advice     []string
	Blinds     []string
	Command    string
	When       time.Time
	ExitCode   int
	BypassTCP  int
	BypassQUIC int
}

// Run starts the local proxy, runs the child, and prints the receipt.
// A non-zero child status is Result.ExitCode, not an error. An error means
// the watch itself could not run.
func Run(ctx context.Context, opt Options) (Result, error) {
	if len(opt.Command) == 0 || opt.Command[0] == "" {
		return Result{}, errors.New("qday watch: missing command (usage: qday watch -- <command>)")
	}
	if opt.Stdout == nil {
		opt.Stdout = os.Stdout
	}
	if opt.Stderr == nil {
		opt.Stderr = os.Stderr
	}
	if opt.Env == nil {
		opt.Env = os.Environ()
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	p, err := Listen(ctx)
	if err != nil {
		return Result{}, err
	}
	defer p.Close()

	base := filepath.Base(opt.Command[0])
	hosts := sshTargets(opt.Command, opt.Dir)
	blocked := false
	for _, h := range hosts {
		if sshConfigHasProxy(h) {
			blocked = true
			break
		}
	}
	useBridge := opt.Bridge && opt.BridgeBin != "" && !blocked
	argv := append([]string{}, opt.Command...)
	if base == "git" {
		argv = injectGitProxy(argv, p.URL())
	}
	gitSSH := ""
	if useBridge {
		if base == "ssh" {
			argv, _ = wrapSSHArgv(argv, opt.BridgeBin, p.Addr())
		} else {
			gitSSH = gitSSHCommand(opt.BridgeBin, p.Addr())
		}
	}
	env := withProxyEnv(opt.Env, p.URL(), gitSSH)

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = opt.Dir
	cmd.Env = env
	cmd.Stdin = opt.Stdin
	cmd.Stdout = opt.Stdout
	cmd.Stderr = opt.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 3 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if err := cmd.Start(); err != nil {
		return Result{}, err
	}
	if opt.Signals {
		forwardSignals(cmd)
	}

	bctx, bcancel := context.WithCancel(ctx)
	bch := make(chan bypassCounts, 1)
	go func() {
		tcp, quic, ok := collectDirect(bctx, cmd.Process.Pid, p.Port())
		bch <- bypassCounts{tcp: tcp, quic: quic, ok: ok}
	}()

	doProbe := !useBridge && len(hosts) > 0
	probeCh := make(chan []Hop, 1)
	go func() {
		if !doProbe {
			probeCh <- nil
			return
		}
		var got []Hop
		for _, host := range hosts {
			alg, perr := probeSSH(ctx, host)
			if perr != nil {
				got = append(got, Hop{
					Host:     host,
					Port:     22,
					Protocol: "ssh",
					Version:  "SSH",
					Verdict:  VerdictUnseen,
					Probed:   true,
					Note:     "ssh -vv did not report a key exchange; OpenSSH does not use HTTPS_PROXY",
					Count:    1,
				})
				continue
			}
			h := classifySSH(alg, true, host, 22)
			h.Probed = true
			h.Note = "probed with ssh -vv; OpenSSH does not use HTTPS_PROXY"
			got = append(got, h)
		}
		probeCh <- got
	}()

	waitErr := cmd.Wait()
	bcancel()
	p.WaitIdle(1500 * time.Millisecond)
	bypass := <-bch
	probes := <-probeCh

	hops := mergeProbes(p.Hops(), probes)
	claude := (base == "claude") && claudeReplacesProxy(opt.Dir)
	blinds := blindLines(hops, bypass, base, claude, blocked && !useBridge)
	when := opt.Now
	cmdLabel := PublicCommand(opt.Command)
	rec := Receipt{
		Command: cmdLabel,
		When:    when,
		Hops:    hops,
		Advice:  adviceLines(hops),
		Blinds:  blinds,
		Color:   opt.Color,
	}
	fmt.Fprint(opt.Stdout, rec.Format())
	res := Result{
		Hops:       hops,
		Advice:     rec.Advice,
		Blinds:     blinds,
		Command:    cmdLabel,
		When:       when,
		ExitCode:   exitCode(waitErr),
		BypassTCP:  bypass.tcp,
		BypassQUIC: bypass.quic,
	}
	if opt.PNG != "" && opt.PNG != "-" {
		png, err := rec.Card().PNG()
		if err != nil {
			return res, err
		}
		if err := os.WriteFile(opt.PNG, png, 0o644); err != nil {
			return res, err
		}
		fmt.Fprintf(opt.Stderr, "wrote %s\n", pngLabel(opt.PNG))
	}
	return res, nil
}

func mergeProbes(seen, probes []Hop) []Hop {
	have := map[string]bool{}
	for _, h := range seen {
		if h.Protocol == "ssh" && h.Verdict != VerdictUnseen {
			have[h.PublicHost()] = true
		}
	}
	out := append([]Hop{}, seen...)
	for _, h := range probes {
		if have[h.PublicHost()] {
			continue
		}
		h.Probed = true
		out = append(out, h)
	}
	return out
}

type bypassCounts struct {
	tcp, quic int
	ok        bool
}

func blindLines(hops []Hop, b bypassCounts, base string, claudeOverride, sshBlocked bool) []string {
	proxyHops := 0
	for _, h := range hops {
		if h.Probed {
			continue
		}
		proxyHops++
	}
	var out []string
	if b.tcp > 0 {
		out = append(out, fmt.Sprintf("%d direct TCP connection(s) bypassed the proxy (addresses omitted). This tool may ignore HTTPS_PROXY.", b.tcp))
	}
	if b.quic > 0 {
		out = append(out, fmt.Sprintf("%d UDP flow(s) to port 443 bypassed the proxy. QUIC does not use HTTP CONNECT. This tool may ignore HTTPS_PROXY.", b.quic))
	}
	if !b.ok {
		out = append(out, "Bypass detection is unavailable on this system. A tool may ignore HTTPS_PROXY without it showing up here.")
	}
	if proxyHops == 0 && b.tcp == 0 && b.quic == 0 {
		out = append(out, "No connection reached the proxy. This tool may ignore HTTPS_PROXY, or it made no network connection.")
	}
	if (base == "node" || base == "nodejs") && proxyHops == 0 {
		out = append(out, "Node's built-in HTTP client ignores HTTPS_PROXY unless NODE_USE_ENV_PROXY=1 (Node 22.21+ and 24.5+). qday watch sets that variable; a custom agent still bypasses it.")
	}
	if base == "claude" && claudeOverride {
		out = append(out, "Claude Code settings replace HTTPS_PROXY, so this proxy can be bypassed. Documented at code.claude.com/docs/en/network-config. WebSocket connections to localhost are not proxied.")
	}
	if sshBlocked {
		out = append(out, "ssh already has a ProxyCommand, so this run did not route SSH through the local proxy. This tool may ignore HTTPS_PROXY.")
	}
	return out
}

func claudeReplacesProxy(dir string) bool {
	var paths []string
	if home, err := os.UserHomeDir(); err == nil {
		paths = append(paths, filepath.Join(home, ".claude", "settings.json"))
	}
	if dir == "" {
		if wd, err := os.Getwd(); err == nil {
			dir = wd
		}
	}
	if dir != "" {
		paths = append(paths,
			filepath.Join(dir, ".claude", "settings.json"),
			filepath.Join(dir, ".claude", "settings.local.json"),
		)
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if bytes.Contains(b, []byte(`"HTTPS_PROXY"`)) || bytes.Contains(b, []byte(`"https_proxy"`)) ||
			bytes.Contains(b, []byte(`"HTTP_PROXY"`)) || bytes.Contains(b, []byte(`"http_proxy"`)) {
			return true
		}
	}
	return false
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}

func pngLabel(path string) string {
	if !filepath.IsAbs(path) {
		return path
	}
	if rel, err := filepath.Rel(".", path); err == nil && rel != "" && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return filepath.Base(path)
}

func forwardSignals(cmd *exec.Cmd) {
	// Tests leave Signals off so a test process does not steal SIGINT.
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		defer signal.Stop(ch)
		for s := range ch {
			if cmd.Process == nil {
				continue
			}
			sig, ok := s.(syscall.Signal)
			if !ok {
				continue
			}
			_ = syscall.Kill(-cmd.Process.Pid, sig)
		}
	}()
}
