package main

import (
	"os"

	"caddyevolved/internal/cli"
)

func main() {
	os.Exit(cli.RunLocalized(os.Args[1:], os.Stdout, os.Stderr))
}
