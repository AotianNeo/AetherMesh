package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	"aethermesh/internal/executor"
	"aethermesh/internal/mobileengine"
)

var mobileBuildTag = "dev"

type mobileMainFlags struct {
	ListenAddr string
	DataDir    string
	DNSServers string
	Token      string
}

func parseMobileMainFlags(args []string) (mobileMainFlags, error) {
	fs := flag.NewFlagSet("aethermesh-mobile", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listenAddr := fs.String("listen", "127.0.0.1:18089", "loopback HTTP listen address for mobile WebView")
	dataDir := fs.String("data-dir", "", "persistent directory for Session account and contacts")
	dnsServers := fs.String("dns", "", "comma-separated DNS servers for Android pure-Go resolver")
	token := fs.String("token", "", "optional session auth token")
	if err := fs.Parse(args); err != nil {
		return mobileMainFlags{}, err
	}
	if fs.NArg() > 0 {
		return mobileMainFlags{}, fmt.Errorf("unexpected positional argument: %s", fs.Arg(0))
	}
	if err := mobileengine.ValidateLoopbackListenAddr(*listenAddr); err != nil {
		return mobileMainFlags{}, err
	}
	return mobileMainFlags{
		ListenAddr: *listenAddr,
		DataDir:    *dataDir,
		DNSServers: *dnsServers,
		Token:      *token,
	}, nil
}

func runMobilePTYDaemonErr(args []string) error {
	fs := flag.NewFlagSet("pty-daemon", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	id := fs.String("id", "", "pty id")
	shell := fs.String("shell", "", "shell")
	cwd := fs.String("cwd", "", "cwd")
	cols := fs.Int("cols", 100, "cols")
	rows := fs.Int("rows", 30, "rows")
	meta := fs.String("meta", "", "meta path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cols <= 0 || *rows <= 0 {
		return fmt.Errorf("invalid terminal dimensions: cols=%d rows=%d", *cols, *rows)
	}
	return executor.RunPTYDaemon(*id, *shell, *cwd, *cols, *rows, *meta)
}

func runMobilePTYDaemon(args []string) {
	if err := runMobilePTYDaemonErr(args); err != nil {
		log.Printf("[mobile] pty-daemon exited: %v", err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "pty-daemon" {
		runMobilePTYDaemon(os.Args[2:])
		return
	}

	flags, err := parseMobileMainFlags(os.Args[1:])
	if err != nil {
		log.Fatalf("[mobile] invalid flags: %v", err)
	}

	mobileengine.InstallDNSFallback(flags.DNSServers)
	eng := mobileengine.NewEngine(flags.DataDir, flags.Token)
	defer eng.Close()
	eng.StartMeshIfAccountPresent()

	bound, err := eng.StartHTTP(flags.ListenAddr)
	if err != nil {
		log.Fatalf("[mobile] listen %s failed: %v", flags.ListenAddr, err)
	}
	log.Printf("[mobile] AetherMesh mobile engine (%s) listening on http://%s (data=%s)", mobileBuildTag, bound, eng.DataDir())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}
