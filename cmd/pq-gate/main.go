package main

import (
	"os"

	"github.com/Vistara-Labs/qday-machine/internal/cli"
)

func main() {
	os.Exit(cli.Gate(os.Args[1:]))
}
