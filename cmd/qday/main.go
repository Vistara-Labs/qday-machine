package main

import (
	"os"

	"github.com/Vistara-Labs/qday-machine/internal/cli"
)

func main() {
	// The real binary can re-exec itself as an SSH ProxyCommand. Tests that
	// call cli.Main must not, because their executable is the test harness.
	cli.BridgeSupported = true
	os.Exit(cli.Main(os.Args[1:]))
}
