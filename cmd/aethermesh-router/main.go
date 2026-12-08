package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"

	"aethermesh/internal/config"
	"aethermesh/internal/executor"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
)

const (
	defaultRouterMemLimitBytes int64 = 16 << 20
	defaultRouterGCPercent     int   = 20
	defaultRouterMaxProcs      int   = 2
)

func init() {
	applyRouterRuntimeGuards()
}

// applyRouterRuntimeGuards hard-guards 256MB-class OpenWrt routers against Go GC heap spikes
// even if init scripts omit GOMEMLIMIT / GOGC / GOMAXPROCS environment variables.
func applyRouterRuntimeGuards() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(defaultRouterMemLimitBytes)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(defaultRouterGCPercent)
	}
	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(defaultRouterMaxProcs)
	}
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		writeUsage(stdout)
		return 1
	}
	sub := args[0]
	rest := args[1:]

	var err error
	switch sub {
	case "mesh":
		err = cmdMesh(rest)
	case "pty-daemon":
		err = cmdPTYDaemon(rest)
	case "-h", "--help", "help":
		writeUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "unknown subcommand: %s\n\n", sub)
		writeUsage(stderr)
		return 1
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage() {
	writeUsage(os.Stdout)
}

func writeUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `aethermesh-router - AetherMesh 路由器极简守护端

用法:
  aethermesh-router mesh join [选项]   加入去中心化 Mesh 网络
  aethermesh-router pty-daemon [选项]  独立持久化终端守护进程
`)
}

func cmdPTYDaemon(args []string) error {
	fs := flag.NewFlagSet("pty-daemon", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	id := fs.String("id", "", "pty session id")
	shell := fs.String("shell", "auto", "shell to launch")
	cwd := fs.String("cwd", "", "working directory")
	cols := fs.Int("cols", 100, "columns")
	rows := fs.Int("rows", 30, "rows")
	meta := fs.String("meta", "", "metadata json path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cols <= 0 || *rows <= 0 {
		return fmt.Errorf("invalid terminal dimensions: cols=%d rows=%d", *cols, *rows)
	}
	return executor.RunPTYDaemon(*id, *shell, *cwd, *cols, *rows, *meta)
}

func validateRouterHostPortList(flagName string, addrs []string) error {
	for _, raw := range addrs {
		addr := strings.TrimSpace(raw)
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return fmt.Errorf("invalid %s address %q: %w", flagName, addr, err)
		}
		if strings.TrimSpace(host) == "" {
			return fmt.Errorf("invalid %s address %q: host cannot be empty", flagName, addr)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return fmt.Errorf("invalid %s port in %q", flagName, addr)
		}
	}
	return nil
}

func validateRouterDirectListen(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" || strings.EqualFold(trimmed, "off") || strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, "disabled") {
		return nil
	}
	_, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("invalid --direct-listen address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid --direct-listen port in %q", addr)
	}
	return nil
}

func validateRouterTransportMode(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = "auto"
	}
	switch m {
	case "auto", "visiontcp", "tcp", "webrtc":
		return m, nil
	default:
		return "", fmt.Errorf("invalid --transport %q (expected auto|visiontcp|tcp|webrtc)", mode)
	}
}

func buildRouterMeshConfig(args []string) (mesh.Config, p2p.ICEOptions, error) {
	if len(args) == 0 || args[0] != "join" {
		return mesh.Config{}, p2p.ICEOptions{}, fmt.Errorf("usage: aethermesh-router mesh join [flags]")
	}
	fs := flag.NewFlagSet("mesh join", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("name", "", "Mesh NodeID (defaults to hostname)")
	key := fs.String("key", os.Getenv("AETHER_KEY"), "UserKey for E2E isolation")
	code := fs.String("code", "", "optional dedicated Mesh room code")
	signalRaw := fs.String("signal", os.Getenv("AETHERMESH_SIGNALS"), "comma-separated signaling URLs")
	relayOnly := fs.Bool("relay-only", false, "only relay traffic, disable local command execution")
	noBT := fs.Bool("no-bt", config.EnvNoBT(), "disable BitTorrent DHT signaling")
	relayMaxStreams := fs.Int("relay-max-streams", 0, "max concurrent foreign relayed flows")
	relayMaxKBps := fs.Int("relay-max-kbps", 0, "max KB/s per foreign relayed flow")
	relayTotalKBps := fs.Int("relay-total-kbps", 0, "max total KB/s across foreign relayed flows")
	sharedBackbone := fs.Bool("shared-backbone", false, "opt into the public shared relay room")
	transportFlag := fs.String("transport", envOrDefault("AETHER_TRANSPORT", "auto"), "direct transport mode: auto|visiontcp|tcp|webrtc")
	directListen := fs.String("direct-listen", envOrDefault("AETHER_DIRECT_LISTEN", ":0"), "direct VisionTCP/TCP listen address")
	directAddr := fs.String("direct-addr", os.Getenv("AETHER_DIRECT_ADDR"), "comma-separated public/LAN direct host:port addresses to advertise")
	bootstrapFlag := fs.String("bootstrap", os.Getenv("AETHER_BOOTSTRAP"), "comma-separated direct host:port bootstrap seed addresses")
	hideRelay := fs.Bool("hide-relay", false, "stealth relay mode: zero inbound ports, zero IP/fingerprint advertisement, invisible in peer lists")
	guardPeers := fs.String("guard-peers", os.Getenv("AETHER_GUARD_PEERS"), "comma-separated guard RouteID list for multi-hop entry locking")
	if err := fs.Parse(args[1:]); err != nil {
		return mesh.Config{}, p2p.ICEOptions{}, err
	}
	if fs.NArg() > 0 {
		return mesh.Config{}, p2p.ICEOptions{}, fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}

	trimmedKey := strings.TrimSpace(*key)
	trimmedCode := strings.TrimSpace(*code)
	if trimmedCode == "" && len(trimmedKey) < config.MinNetworkKeyLength {
		return mesh.Config{}, p2p.ICEOptions{}, fmt.Errorf("refusing to start unauthenticated router: provide --key (min %d chars) or --code", config.MinNetworkKeyLength)
	}
	if trimmedKey != "" && len(trimmedKey) < config.MinNetworkKeyLength {
		return mesh.Config{}, p2p.ICEOptions{}, fmt.Errorf("--key must be at least %d characters", config.MinNetworkKeyLength)
	}
	if *relayMaxStreams < 0 || *relayMaxKBps < 0 || *relayTotalKBps < 0 {
		return mesh.Config{}, p2p.ICEOptions{}, fmt.Errorf("relay quota flags cannot be negative")
	}

	transportMode, err := validateRouterTransportMode(*transportFlag)
	if err != nil {
		return mesh.Config{}, p2p.ICEOptions{}, err
	}
	if err := validateRouterDirectListen(*directListen); err != nil {
		return mesh.Config{}, p2p.ICEOptions{}, err
	}

	directAddrs := config.ParseSignalList(*directAddr)
	if err := validateRouterHostPortList("--direct-addr", directAddrs); err != nil {
		return mesh.Config{}, p2p.ICEOptions{}, err
	}
	bootstrapAddrs := config.ParseSignalList(*bootstrapFlag)
	if err := validateRouterHostPortList("--bootstrap", bootstrapAddrs); err != nil {
		return mesh.Config{}, p2p.ICEOptions{}, err
	}

	urls := config.ParseSignalList(*signalRaw)
	if len(urls) == 0 {
		urls = append([]string(nil), config.DefaultSignalURLs...)
	}
	urls = config.FilterSignalURLs(urls, *noBT)

	room := config.DefaultGlobalMeshRoom
	token := config.DefaultGlobalMeshToken
	if trimmedCode != "" {
		pc, err := config.ParsePairCode(trimmedCode)
		if err != nil {
			return mesh.Config{}, p2p.ICEOptions{}, err
		}
		room = pc.Room
		token = pc.Token
	}

	ice := p2p.ICEOptions{DisableSTUN: os.Getenv("AETHER_DISABLE_STUN") == "1"}
	cfg := mesh.Config{
		NodeID:           strings.TrimSpace(*name),
		UserKey:          trimmedKey,
		PrivateOnly:      !*sharedBackbone,
		Room:             room,
		Token:            token,
		SignalURLs:       urls,
		CanRelay:         true,
		RelayOnly:        *relayOnly,
		HideRelay:        *hideRelay,
		GuardPeers:       config.ParseSignalList(*guardPeers),
		RelayMaxStreams:  *relayMaxStreams,
		RelayMaxKBps:     *relayMaxKBps,
		RelayTotalKBps:   *relayTotalKBps,
		TransportMode:    transportMode,
		DirectListenAddr: strings.TrimSpace(*directListen),
		DirectAddrs:      directAddrs,
		BootstrapAddrs:   bootstrapAddrs,
	}
	return cfg, ice, nil
}

func cmdMesh(args []string) error {
	cfg, ice, err := buildRouterMeshConfig(args)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	node := mesh.NewNode(cfg, ice)
	if err := node.Start(ctx); err != nil {
		return err
	}
	defer func() { _ = node.Close() }()

	// Immediately return startup Argon2id (3x32MiB) temporary spans back to the Linux kernel.
	runtime.GC()
	debug.FreeOSMemory()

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
