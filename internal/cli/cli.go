package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Vistara-Labs/qday-machine/internal/discover"
	"github.com/Vistara-Labs/qday-machine/internal/logline"
	"github.com/Vistara-Labs/qday-machine/internal/nft"
	"github.com/Vistara-Labs/qday-machine/internal/pqup"
	"github.com/Vistara-Labs/qday-machine/internal/proxy"
	"github.com/Vistara-Labs/qday-machine/internal/report"
	"github.com/Vistara-Labs/qday-machine/internal/scan"
	"github.com/Vistara-Labs/qday-machine/internal/summary"
	"github.com/Vistara-Labs/qday-machine/internal/tunnel"
	"github.com/Vistara-Labs/qday-machine/internal/watch"
)

// Main is the qday command.
func Main(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "watch":
		return cmdWatch(args[1:])
	case "connect-stdio":
		return watch.ConnectStdio(args[1:])
	case "on":
		return cmdOn(args[1:])
	case "off":
		return cmdOff(args[1:])
	case "gate":
		return Gate(args[1:])
	case "pqup":
		return Pqup(args[1:])
	case "summary":
		return cmdSummary(args[1:])
	case "explain":
		return cmdExplain(args[1:])
	case "follow":
		return cmdFollow(args[1:])
	case "reset":
		return cmdReset(args[1:])
	case "show":
		return cmdShow(args[1:])
	case "report":
		return cmdReport(args[1:])
	case "scan":
		return cmdScan(args[1:])
	case "-h", "--help", "help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", args[0])
		usage()
		return 2
	}
}

// Gate runs the proxy in the foreground.
func Gate(args []string) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	cfg := addCommon(fs)
	observe := fs.Bool("observe", false, "log classical handshakes and let them finish")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := cfg.resolve()
	cert, pool, err := tunnel.EnsureCert(c.state)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	p, err := proxy.New(proxy.Config{
		Listen:        c.listen,
		LogPath:       c.logPath,
		Mark:          c.mark,
		TunnelAddr:    c.exit,
		ExitListen:    c.exit,
		TunnelSNIPath: filepath.Join(c.state, "tunnel-snis"),
		Roots:         pool,
		Cert:          cert,
		Observe:       *observe,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer p.Close()
	fmt.Fprintf(os.Stderr, "pq-gate listening on %s, log %s\n", c.listen, c.logPath)
	if err := p.Serve(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// Pqup reads the gate log and applies fixes.
func Pqup(args []string) int {
	fs := flag.NewFlagSet("pqup", flag.ContinueOnError)
	cfg := addCommon(fs)
	lib := fs.String("libmark", os.Getenv("QDAY_LIBMARK"), "path to libqdaymark.so")
	shield := fs.Bool("shield-local", false, "optional loopback tunnel; shields only the local hop, not counted as post-quantum")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := cfg.resolve()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := pqup.Apply(ctx, pqup.Options{
		StateDir:    c.state,
		LogPath:     c.logPath,
		LibMark:     *lib,
		Stdout:      os.Stdout,
		ShieldLocal: *shield,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func cmdOn(args []string) int {
	fs := flag.NewFlagSet("on", flag.ContinueOnError)
	cfg := addCommon(fs)
	allTCP := fs.Bool("all-tcp", false, "redirect every outbound TCP port except DNS")
	explicit := fs.Bool("explicit", false, "do not install nftables; clients use the HTTP CONNECT proxy")
	enforce := fs.Bool("enforce", false, "reset connections that are not post-quantum end to end")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := cfg.resolve()
	if os.Getpid() == 1 && !*explicit {
		// Container entrypoint (`docker run ... qday-machine on`). Starting the
		// gate in the background and returning would end PID 1 and the gate with
		// it, so nothing would ever be observed. Run the six tools through the
		// gate in the foreground instead: observe mode logs and lets classical
		// handshakes finish; --enforce is the full drill.
		mode := "observe"
		if *enforce {
			mode = "enforce"
		}
		os.Setenv("QDAY_MODE", mode)
		if c.state != "" {
			os.Setenv("QDAY_STATE", c.state)
		}
		return cmdShow(nil)
	}
	if _, _, err := tunnel.EnsureCert(c.state); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	gateArgs := []string{"gate", "--state", c.state, "--listen", c.listen, "--exit", c.exit, "--log", c.logPath, "--mark", strconv.Itoa(c.mark)}
	modeWord := "observe (log only)"
	if *enforce {
		modeWord = "enforce"
	} else {
		gateArgs = append(gateArgs, "--observe")
	}
	cmd := exec.Command(exe, gateArgs...)
	errf, err := os.Create(filepath.Join(c.state, "gate.err"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	cmd.Stdout = errf
	cmd.Stderr = errf
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_ = os.WriteFile(filepath.Join(c.state, "gate.pid"), []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o644)
	go func() { _ = cmd.Wait() }()
	time.Sleep(200 * time.Millisecond)
	if *explicit {
		proxyURL := "http://" + c.listen
		body := fmt.Sprintf("export https_proxy=%s\nexport http_proxy=%s\nexport all_proxy=%s\nexport HTTPS_PROXY=%s\nexport HTTP_PROXY=%s\nexport ALL_PROXY=%s\n",
			proxyURL, proxyURL, proxyURL, proxyURL, proxyURL, proxyURL)
		if err := os.WriteFile(filepath.Join(c.state, "explicit.env"), []byte(body), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println("qday on: explicit proxy", proxyURL)
		return 0
	}
	_, port, err := net.SplitHostPort(c.listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	lp, _ := strconv.Atoi(port)
	_, eport, _ := net.SplitHostPort(c.exit)
	ep, _ := strconv.Atoi(eport)
	if err := nft.Apply(nft.Rules(lp, ep, *allTCP)); err != nil {
		fmt.Fprintf(os.Stderr, "nftables redirect failed (%v).\nRun `qday on --explicit` to use an HTTP CONNECT proxy instead.\n", err)
		_ = cmd.Process.Kill()
		return 1
	}
	fmt.Printf("qday on (%s): redirected TCP", modeWord)
	if *allTCP {
		fmt.Print(" (all ports except DNS)")
	} else {
		fmt.Print(" 22 and 443")
	}
	fmt.Println("; UDP 443 rejected; log", c.logPath)
	return 0
}

func cmdOff(args []string) int {
	fs := flag.NewFlagSet("off", flag.ContinueOnError)
	cfg := addCommon(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := cfg.resolve()
	_ = nft.Clear()
	_ = os.Remove(filepath.Join(c.state, "explicit.env"))
	killPID(filepath.Join(c.state, "gate.pid"))
	fmt.Println("qday off")
	return 0
}

func cmdReset(args []string) int {
	fs := flag.NewFlagSet("reset", flag.ContinueOnError)
	cfg := addCommon(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := cfg.resolve()
	_ = nft.Clear()
	killPID(filepath.Join(c.state, "gate.pid"))
	pqup.Reset(c.state)
	fmt.Println("qday reset")
	return 0
}

func cmdSummary(args []string) int {
	fs := flag.NewFlagSet("summary", flag.ContinueOnError)
	cfg := addCommon(fs)
	phase := fs.String("phase", "recover", "phase name in the span file")
	spans := fs.String("spans", "", "span jsonl (default: $state/spans.jsonl)")
	jsonOut := fs.String("json", "", "write the report JSON here")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := cfg.resolve()
	if *spans == "" {
		*spans = filepath.Join(c.state, "spans.jsonl")
	}
	lines, err := logline.ReadAll(c.logPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var sp []summary.Span
	if st, err := os.Stat(*spans); err == nil && !st.IsDir() {
		sp, err = summary.ReadSpans(*spans)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	r := summary.Build(*phase, lines, sp)
	fmt.Print(r.Text)
	if *jsonOut != "" {
		can := summary.Canonical(r)
		b, err := json.MarshalIndent(can, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := os.WriteFile(*jsonOut, append(b, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	return 0
}

func cmdExplain(args []string) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	cfg := addCommon(fs)
	from := fs.Int("from", 0, "first log line index")
	to := fs.Int("to", -1, "end log line index, exclusive")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := cfg.resolve()
	lines, err := logline.ReadAll(c.logPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	end := *to
	if end < 0 || end > len(lines) {
		end = len(lines)
	}
	start := *from
	if start < 0 {
		start = 0
	}
	if start >= end {
		fmt.Println("no gate log line")
		return 0
	}
	for _, l := range lines[start:end] {
		color := "37"
		switch l.Verdict {
		case "kill":
			color = "31"
		case "allow":
			color = "32"
		case "tunnel", "labeled-classical":
			color = "33"
		}
		fmt.Printf("\033[%sm%s\033[0m\n", color, logline.FormatLine(l))
	}
	return 0
}

func cmdFollow(args []string) int {
	fs := flag.NewFlagSet("follow", flag.ContinueOnError)
	cfg := addCommon(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := cfg.resolve()
	seen := 0
	pqupSeen := 0
	sumSeen := map[string]int{}
	for {
		lines, _ := logline.ReadAll(c.logPath)
		for seen < len(lines) {
			fmt.Println(logline.FormatLine(lines[seen]))
			seen++
		}
		pqupSeen = dumpNew(filepath.Join(c.state, "pqup.out"), pqupSeen)
		for _, name := range []string{"summary-observe.txt", "summary-enforce.txt", "summary-recover.txt"} {
			sumSeen[name] = dumpNew(filepath.Join(c.state, name), sumSeen[name])
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func cmdShow(args []string) int {
	drive := os.Getenv("QDAY_DRIVE")
	if drive == "" {
		candidates := []string{
			"show/drive.sh",
			"/opt/qday/show/drive.sh",
		}
		if exe, err := os.Executable(); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), "show", "drive.sh"))
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), "..", "show", "drive.sh"))
		}
		for _, c := range candidates {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				drive = c
				break
			}
		}
	}
	if drive == "" {
		fmt.Fprintln(os.Stderr, "cannot find show/drive.sh")
		return 1
	}
	cmd := exec.Command("bash", append([]string{drive}, args...)...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	cmd.Env = os.Environ()
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

type common struct {
	state  string
	listen string
	exit   string
	log    string
	mark   int
}

func addCommon(fs *flag.FlagSet) *common {
	c := &common{}
	fs.StringVar(&c.state, "state", "", "state directory (default /var/lib/qday as root, else ~/.qday)")
	fs.StringVar(&c.listen, "listen", "127.0.0.1:18443", "gate listen address")
	fs.StringVar(&c.exit, "exit", "127.0.0.1:18444", "local PQ tunnel exit")
	fs.StringVar(&c.log, "log", "", "JSON log path")
	fs.IntVar(&c.mark, "mark", 0x71, "SO_MARK value that bypasses redirection")
	return c
}

func (c *common) resolve() resolved {
	state := c.state
	if state == "" {
		if os.Geteuid() == 0 {
			state = "/var/lib/qday"
		} else {
			home, _ := os.UserHomeDir()
			state = filepath.Join(home, ".qday")
		}
	}
	_ = os.MkdirAll(state, 0o755)
	logPath := c.log
	if logPath == "" {
		logPath = filepath.Join(state, "gate.jsonl")
	}
	return resolved{state: state, listen: c.listen, exit: c.exit, logPath: logPath, mark: c.mark}
}

type resolved struct {
	state, listen, exit, logPath string
	mark                         int
}

func killPID(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		return
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	_ = proc.Signal(syscall.SIGTERM)
	time.Sleep(200 * time.Millisecond)
	_ = proc.Kill()
	_ = os.Remove(path)
}

func dumpNew(path string, seen int) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return seen
	}
	if len(b) <= seen {
		return seen
	}
	chunk := b[seen:]
	os.Stdout.Write(chunk)
	if len(chunk) == 0 || chunk[len(chunk)-1] != '\n' {
		fmt.Println()
	}
	return len(b)
}

func cmdReport(args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	cfg := addCommon(fs)
	out := fs.String("png", "qday-report.png", "PNG filename in the current directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	c := cfg.resolve()
	lines, err := logline.ReadAll(c.logPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var spans []summary.Span
	if sp, err := summary.ReadSpans(filepath.Join(c.state, "spans.jsonl")); err == nil {
		spans = sp
	}
	card := report.FromRun(lines, spans, time.Now())
	fmt.Print(card.Text())
	png, err := card.PNG()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.WriteFile(*out, png, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", *out)
	return 0
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.Usage = func() {
		io.WriteString(os.Stderr, `usage: qday scan [flags] [target | directory ...]

  qday scan                          the built-in list of common developer endpoints
  qday scan .                        the endpoints this project depends on
  qday scan api.stripe.com example.com:8443 ssh://github.com git@gitlab.com:x/y.git
  qday scan --hosts hosts.txt        one target per line ("-" reads stdin)
  qday scan --git                    the default list plus git hosts over SSH

Only handshakes are sent: TLS stops after the handshake, SSH after the
server's key-exchange list. No data, no login.

`)
		fs.PrintDefaults()
	}
	n := fs.Int("concurrency", scan.MaxConcurrency, "handshake workers, capped at 32")
	full := fs.Bool("full", false, "also list post-quantum and unreachable endpoints")
	hostsFile := fs.String("hosts", "", "file with one target per line; - for stdin")
	asJSON := fs.Bool("json", false, "print JSON")
	asMD := fs.Bool("markdown", false, "print a Markdown table (CI step summary, issues)")
	share := fs.Bool("share", false, "print a short summary you can post")
	git := fs.Bool("git", false, "also scan git hosting SSH endpoints (GitHub, GitLab, Bitbucket, ...)")
	sshOffer := fs.Bool("ssh-offer", false, "SSH: report whether the server offers ML-KEM, instead of what your ssh would negotiate")
	outJSON := fs.String("out-json", "", "also write JSON to this file")
	failOn := fs.Bool("fail-on-classical", false, "exit 3 if any reachable endpoint is classical")
	// Accept flags after positional arguments too: qday scan . --full
	var flagArgs, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if (a == "--hosts" || a == "-hosts" || a == "--concurrency" || a == "-concurrency" || a == "--out-json" || a == "-out-json") && i+1 < len(args) {
				flagArgs = append(flagArgs, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if *sshOffer {
		scan.SSHMode = scan.SSHOffer
	}
	var targets []scan.Target
	what := "common developer endpoints"
	project := false
	for _, a := range pos {
		if st, err := os.Stat(a); err == nil && st.IsDir() {
			ts, err := discover.Project(a)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			if len(ts) == 0 {
				fmt.Fprintf(os.Stderr, "qday scan: found no endpoints in %s (manifests, lockfiles, Dockerfiles, git remotes)\n", a)
			}
			targets = append(targets, ts...)
			project = true
			continue
		}
		t, err := scan.ParseTarget(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, "qday scan:", err)
			return 2
		}
		targets = append(targets, t)
	}
	if *hostsFile != "" {
		ts, err := readTargets(*hostsFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "qday scan:", err)
			return 2
		}
		targets = append(targets, ts...)
	}
	if *git {
		targets = append(targets, scan.GitSSHEndpoints...)
		if len(pos) == 0 && *hostsFile == "" {
			targets = append(scan.TLSTargets(scan.DevEndpoints), targets...)
		}
	}
	switch {
	case project:
		what = "endpoints this project depends on"
	case len(targets) > 0:
		what = "endpoints checked"
	default:
		targets = scan.TLSTargets(scan.DevEndpoints)
	}
	if len(targets) == 0 {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	results := scan.Probe(ctx, dedupe(targets), *n)
	if *outJSON != "" {
		b, err := scan.JSON(results)
		if err == nil {
			err = os.WriteFile(*outJSON, append(b, '\n'), 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	switch {
	case *asJSON:
		b, err := scan.JSON(results)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println(string(b))
	case *asMD:
		fmt.Print(scan.Markdown(results))
	case *share:
		fmt.Print(scan.Share(results, what, time.Now()))
	default:
		fmt.Print(scan.Format(results, *full || project, project))
	}
	if *failOn && scan.Count(results).Classical > 0 {
		return 3
	}
	return 0
}

func readTargets(path string) ([]scan.Target, error) {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(os.Stdin)
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	var out []scan.Target
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if c := strings.IndexByte(line, '#'); c >= 0 {
			line = strings.TrimSpace(line[:c])
		}
		if line == "" {
			continue
		}
		t, err := scan.ParseTarget(line)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %v", path, i+1, err)
		}
		out = append(out, t)
	}
	return out, nil
}

func dedupe(ts []scan.Target) []scan.Target {
	seen := map[string]int{}
	var out []scan.Target
	for _, t := range ts {
		k := t.Protocol + "|" + t.Label()
		if i, ok := seen[k]; ok {
			out[i].Sources = append(out[i].Sources, t.Sources...)
			continue
		}
		seen[k] = len(out)
		out = append(out, t)
	}
	return out
}

func usage() {
	io.WriteString(os.Stderr, `qday — which connections use post-quantum key exchange

  qday watch -- <command>       receipt for that command's handshakes
  qday scan [. | host ...]       which endpoints negotiate post-quantum (no Docker needed)
  qday on                        log only. Nothing is killed.
  qday on --enforce              drill: reset classical handshakes
  qday off
  qday pqup                      end-to-end fixes only (SSH key and client groups)
  qday pqup --shield-local       optional local-hop tunnel, not counted as post-quantum
  qday show                      the drill
  qday report                    text and PNG card
  qday summary --phase enforce
  qday reset

qday watch relays bytes and decrypts nothing.
No curve is publicly broken.
`)
}
