package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"aethermesh/internal/config"
	"aethermesh/internal/executor"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "mesh":
		err = cmdMesh(args)
	case "pty-daemon":
		err = cmdPTYDaemon(args)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n\n", sub)
		printUsage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`aethermesh-router - AetherMesh 路由器极简守护端

用法:
  aethermesh-router mesh join [选项]   加入去中心化 Mesh 网络
  aethermesh-router pty-daemon [选项]  独立持久化终端守护进程
`)
}

func cmdPTYDaemon(args []string) error {
	fs := flag.NewFlagSet("pty-daemon", flag.ContinueOnError)
	id := fs.String("id", "", "pty session id")
	shell := fs.String("shell", "auto", "shell to launch")
	cwd := fs.String("cwd", "", "working directory")
	cols := fs.Int("cols", 100, "columns")
	rows := fs.Int("rows", 30, "rows")
	meta := fs.String("meta", "", "metadata json path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return executor.RunPTYDaemon(*id, *shell, *cwd, *cols, *rows, *meta)
}

func cmdMesh(args []string) error {
	if len(args) == 0 || args[0] != "join" {
		return fmt.Errorf("usage: aethermesh-router mesh join [flags]")
	}
	fs := flag.NewFlagSet("mesh join", flag.ContinueOnError)
	name := fs.String("name", "", "Mesh NodeID (defaults to hostname)")
	key := fs.String("key", os.Getenv("AETHER_KEY"), "UserKey for E2E isolation")
	code := fs.String("code", "", "optional dedicated Mesh room code")
	signalRaw := fs.String("signal", os.Getenv("AETHERMESH_SIGNALS"), "comma-separated signaling URLs")
	relayOnly := fs.Bool("relay-only", false, "only relay traffic, disable local command execution")
	noBT := fs.Bool("no-bt", config.EnvNoBT(), "disable BitTorrent DHT/WebTorrent signaling")
	relayMaxStreams := fs.Int("relay-max-streams", 0, "max concurrent foreign relayed flows")
	relayMaxKBps := fs.Int("relay-max-kbps", 0, "max KB/s per foreign relayed flow")
	relayTotalKBps := fs.Int("relay-total-kbps", 0, "max total KB/s across foreign relayed flows")
	sharedBackbone := fs.Bool("shared-backbone", false, "opt into the public shared relay room")
	transportFlag := fs.String("transport", envOrDefault("AETHER_TRANSPORT", "auto"), "direct transport mode: auto|visiontcp|tcp|webrtc")
	directListen := fs.String("direct-listen", envOrDefault("AETHER_DIRECT_LISTEN", ":0"), "direct VisionTCP/TCP listen address")
	directAddr := fs.String("direct-addr", os.Getenv("AETHER_DIRECT_ADDR"), "comma-separated public/LAN direct host:port addresses to advertise")
	hideRelay := fs.Bool("hide-relay", false, "stealth relay mode: zero inbound ports, zero IP/fingerprint advertisement, invisible in peer lists")
	stealthLink := fs.Bool("stealth-link", false, "enforce zero-plaintext HMAC+SHA256 authenticated transport handshakes")
	guardPeers := fs.String("guard-peers", os.Getenv("AETHER_GUARD_PEERS"), "comma-separated guard RouteID list for multi-hop entry locking")
	edgeRelay := fs.String("edge-relay", os.Getenv("AETHER_EDGE_RELAY"), "comma-separated Cloudflare/WSS edge relay URLs (e.g. wss://.../mesh?edge_ip=...)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	trimmedKey := strings.TrimSpace(*key)
	trimmedCode := strings.TrimSpace(*code)
	if trimmedCode == "" && len(trimmedKey) < 16 {
		return fmt.Errorf("refusing to start unauthenticated router: provide --key (min 16 chars) or --code")
	}

	urls := config.ParseSignalList(*signalRaw)
	if len(urls) == 0 {
		urls = append([]string(nil), config.DefaultSignalURLs...)
	}
	urls = config.FilterSignalURLs(urls, *noBT)

	room := config.DefaultGlobalMeshRoom
	token := config.DefaultGlobalMeshToken
	if strings.TrimSpace(*code) != "" {
		pc, err := config.ParsePairCode(*code)
		if err != nil {
			return err
		}
		room = pc.Room
		token = pc.Token
	}

	ice := p2p.ICEOptions{
		TURNServer: os.Getenv("AETHERMESH_TURN"),
		TURNUser:   os.Getenv("AETHERMESH_TURN_USER"),
		TURNPass:   os.Getenv("AETHERMESH_TURN_PASS"),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	node := mesh.NewNode(mesh.Config{
		NodeID:           strings.TrimSpace(*name),
		UserKey:          strings.TrimSpace(*key),
		PrivateOnly:      !*sharedBackbone,
		Room:             room,
		Token:            token,
		SignalURLs:       urls,
		RelayOnly:        *relayOnly,
		HideRelay:        *hideRelay,
		StealthLink:      *stealthLink,
		GuardPeers:       config.ParseSignalList(*guardPeers),
		EdgeRelayURLs:    config.ParseSignalList(*edgeRelay),
		RelayMaxStreams:  *relayMaxStreams,
		RelayMaxKBps:     *relayMaxKBps,
		RelayTotalKBps:   *relayTotalKBps,
		TransportMode:    strings.TrimSpace(*transportFlag),
		DirectListenAddr: strings.TrimSpace(*directListen),
		DirectAddrs:      config.ParseSignalList(*directAddr),
	}, ice)

	if err := node.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = node.Close() }()

	log.Printf("[router] joined Mesh as %q (route=%s)", node.NodeID(), node.RouteID())
	<-ctx.Done()
	return nil
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
