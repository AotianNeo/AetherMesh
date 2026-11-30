//go:build windows

package main

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	webview2 "github.com/jchv/go-webview2"
)

func runNativeWindow(title, url string) error {
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  title,
			Width:  1140,
			Height: 740,
			Center: true,
		},
	})
	if w == nil {
		// Fallback to default browser if WebView2 runtime is missing on legacy Windows.
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		<-ch
		return nil
	}
	defer w.Destroy()
	w.SetSize(1140, 740, webview2.HintNone)
	w.Navigate(url)
	w.Run()
	return nil
}

func replayDockAnimation() bool {
	return false
}
