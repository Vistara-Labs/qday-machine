package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Vistara-Labs/qday-machine/internal/watch"
)

// BridgeSupported is set by the qday main package. When it is false, watch
// does not put this executable in GIT_SSH_COMMAND.
var BridgeSupported bool

func cmdWatch(args []string) int {
	flagArgs, cmd := splitWatchArgs(args)
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	png := fs.String("png", "qday-receipt.png", "PNG card path; - skips the file")
	noBridge := fs.Bool("no-bridge", false, "do not route git's ssh through the local proxy")
	fs.Usage = func() {
		io.WriteString(os.Stderr, `usage: qday watch [flags] -- <command> [args]

Runs the command with a local HTTP CONNECT proxy (HTTPS_PROXY, HTTP_PROXY,
ALL_PROXY, and git http.proxy for that process only). The proxy relays bytes
and reads the cleartext TLS ClientHello and ServerHello. It decrypts nothing.

The receipt names each host, the TLS version, the negotiated key-exchange
group, and whether that group is post-quantum or classical. A tool that
ignores the proxy is a blind spot, not a pass.

`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(cmd) == 0 {
		fs.Usage()
		return 2
	}
	bin := ""
	if BridgeSupported && !*noBridge {
		if exe, err := os.Executable(); err == nil {
			bin = exe
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	res, err := watch.Run(ctx, watch.Options{
		Command:   cmd,
		PNG:       *png,
		Bridge:    !*noBridge,
		BridgeBin: bin,
		Color:     isTerm(os.Stdout),
		Stdin:     os.Stdin,
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "qday watch:", err)
		if res.ExitCode != 0 {
			return res.ExitCode
		}
		return 1
	}
	return res.ExitCode
}

// splitWatchArgs accepts `qday watch [flags] -- cmd args` and, if there is
// no `--`, treats the first non-flag as the start of the command.
func splitWatchArgs(args []string) (flags, cmd []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--png" || a == "--no-bridge" {
			if a == "--png" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i += 2
				continue
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "--png=") || strings.HasPrefix(a, "--no-bridge=") {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			i++
			continue
		}
		break
	}
	return args[:i], args[i:]
}

func isTerm(f *os.File) bool {
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}
