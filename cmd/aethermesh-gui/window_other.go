//go:build !darwin && !windows

package main

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

func runNativeWindow(_, url string) error {
	_ = exec.Command("xdg-open", url).Start()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	return nil
}

func replayDockAnimation() bool {
	return false
}
