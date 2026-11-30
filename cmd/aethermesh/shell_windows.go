//go:build windows

package main

func watchTerminalResize(_ int, _ func(cols, rows int)) func() {
	return func() {}
}
