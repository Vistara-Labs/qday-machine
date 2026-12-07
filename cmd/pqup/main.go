package main

import (
	"os"

	"github.com/Vistara-Labs/qday-machine/internal/cli"
)

func main() {
	os.Exit(cli.Pqup(os.Args[1:]))
}
