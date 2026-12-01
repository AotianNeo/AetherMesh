package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"aethermesh/internal/mobileengine"
)

func main() {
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
	log.Printf("[mobile] AetherMesh mobile engine listening on http://%s (data=%s)", bound, eng.DataDir())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}
