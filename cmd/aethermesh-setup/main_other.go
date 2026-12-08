//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "aethermesh-setup is the Windows installer and only runs on Windows")
	os.Exit(1)
}
