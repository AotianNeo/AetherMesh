package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"aethermesh/internal/executor"
	"aethermesh/internal/mobileengine"
)

var mobileBuildTag = "dev"

func runMobilePTYDaemon(args []string) {
	fs := flag.NewFlagSet("pty-daemon", flag.ContinueOnError)
	id := fs.String("id", "", "pty id")
	shell := fs.String("shell", "", "shell")
	cwd := fs.String("cwd", "", "cwd")
	cols := fs.Int("cols", 100, "cols")
	rows := fs.Int("rows", 30, "rows")
	meta := fs.String("meta", "", "meta path")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	if err := executor.RunPTYDaemon(*id, *shell, *cwd, *cols, *rows, *meta); err != nil {
		log.Printf("[mobile] pty-daemon exited: %v", err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "pty-daemon" {
		runMobilePTYDaemon(os.Args[2:])
		return
	}

	listenAddr := flag.String("listen", "127.0.0.1:18089", "loopback HTTP listen address for mobile WebView")
	dataDir := flag.String("data-dir", "", "persistent directory for Session account and contacts")
	dnsServers := flag.String("dns", "", "comma-separated DNS servers for Android pure-Go resolver")
	token := flag.String("token", "", "optional session auth token")
	flag.Parse()

	mobileengine.InstallDNSFallback(*dnsServers)
	eng := mobileengine.NewEngine(*dataDir, *token)
	defer eng.Close()
	eng.StartMeshIfAccountPresent()

	bound, err := eng.StartHTTP(*listenAddr)
	if err != nil {
		log.Fatalf("[mobile] listen %s failed: %v", *listenAddr, err)
	}
	log.Printf("[mobile] AetherMesh mobile engine (%s) listening on http://%s (data=%s)", mobileBuildTag, bound, eng.DataDir())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}
