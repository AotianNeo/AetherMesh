package main

import (
	"bytes"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"aethermesh/internal/config"
)

func TestApplyRouterRuntimeGuards(t *testing.T) {
	origMem := debug.SetMemoryLimit(-1)
	origGC := debug.SetGCPercent(100)
	origProcs := runtime.GOMAXPROCS(0)
	t.Cleanup(func() {
		debug.SetMemoryLimit(origMem)
		debug.SetGCPercent(origGC)
		runtime.GOMAXPROCS(origProcs)
	})

	t.Setenv("GOMEMLIMIT", "")
	t.Setenv("GOGC", "")
	t.Setenv("GOMAXPROCS", "")
	applyRouterRuntimeGuards()

	if got := debug.SetMemoryLimit(-1); got != defaultRouterMemLimitBytes {
		t.Fatalf("expected GOMEMLIMIT=%d, got %d", defaultRouterMemLimitBytes, got)
	}
	if got := debug.SetGCPercent(defaultRouterGCPercent); got != defaultRouterGCPercent {
		t.Fatalf("expected GOGC=%d, got %d", defaultRouterGCPercent, got)
	}
	if got := runtime.GOMAXPROCS(0); got != defaultRouterMaxProcs {
		t.Fatalf("expected GOMAXPROCS=%d, got %d", defaultRouterMaxProcs, got)
	}

	// Explicit env vars must be respected without overriding caller values.
	debug.SetMemoryLimit(64 << 20)
	debug.SetGCPercent(55)
	runtime.GOMAXPROCS(4)
	t.Setenv("GOMEMLIMIT", "64MiB")
	t.Setenv("GOGC", "55")
	t.Setenv("GOMAXPROCS", "4")
	applyRouterRuntimeGuards()

	if got := debug.SetMemoryLimit(-1); got != 64<<20 {
		t.Fatalf("expected explicit GOMEMLIMIT to remain 64MiB, got %d", got)
	}
	if got := debug.SetGCPercent(55); got != 55 {
		t.Fatalf("expected explicit GOGC to remain 55, got %d", got)
	}
	if got := runtime.GOMAXPROCS(0); got != 4 {
		t.Fatalf("expected explicit GOMAXPROCS to remain 4, got %d", got)
	}
}

func TestBuildRouterMeshConfigValidationAndFlags(t *testing.T) {
	t.Setenv("AETHER_KEY", "")
	t.Setenv("AETHERMESH_SIGNALS", "")
	t.Setenv("AETHER_BOOTSTRAP", "")
	t.Setenv("AETHER_DIRECT_ADDR", "")
	t.Setenv("AETHER_GUARD_PEERS", "")
	t.Setenv("AETHER_DISABLE_STUN", "1")

	pairCode, err := config.GeneratePairCode()
	if err != nil {
		t.Fatalf("GeneratePairCode: %v", err)
	}

	errCases := []struct {
		name string
		args []string
	}{
		{"missing join", nil},
		{"wrong sub", []string{"status"}},
		{"unauthenticated", []string{"join"}},
		{"short key", []string{"join", "--key", "short-key-123"}},
		{"short key with code", []string{"join", "--code", pairCode.String(), "--key", "too-short"}},
		{"bad pair code", []string{"join", "--code", "invalid-pair-code"}},
		{"negative relay streams", []string{"join", "--key", "router-valid-key-12345", "--relay-max-streams", "-1"}},
		{"negative relay kbps", []string{"join", "--key", "router-valid-key-12345", "--relay-max-kbps", "-10"}},
		{"negative relay total kbps", []string{"join", "--key", "router-valid-key-12345", "--relay-total-kbps", "-5"}},
		{"bad transport", []string{"join", "--key", "router-valid-key-12345", "--transport", "bogus"}},
		{"bad direct listen", []string{"join", "--key", "router-valid-key-12345", "--direct-listen", "not-a-hostport"}},
		{"bad direct listen port", []string{"join", "--key", "router-valid-key-12345", "--direct-listen", ":70000"}},
		{"bootstrap missing port", []string{"join", "--key", "router-valid-key-12345", "--bootstrap", "198.51.100.10"}},
		{"bootstrap empty host", []string{"join", "--key", "router-valid-key-12345", "--bootstrap", ":443"}},
		{"bootstrap bad port", []string{"join", "--key", "router-valid-key-12345", "--bootstrap", "198.51.100.10:99999"}},
		{"direct-addr bad port", []string{"join", "--key", "router-valid-key-12345", "--direct-addr", "203.0.113.7:0"}},
		{"unexpected positional", []string{"join", "--key", "router-valid-key-12345", "extra-arg"}},
		{"unknown flag", []string{"join", "--no-such-flag"}},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := buildRouterMeshConfig(tc.args); err == nil {
				t.Fatalf("expected error for args %v, got nil", tc.args)
			}
		})
	}

	cfg, ice, err := buildRouterMeshConfig([]string{
		"join",
		"--name", "openwrt-gw",
		"--key", "router-secret-userkey-2026",
		"--relay-only",
		"--hide-relay",
		"--shared-backbone",
		"--no-bt",
		"--relay-max-streams", "32",
		"--relay-max-kbps", "512",
		"--relay-total-kbps", "2048",
		"--transport", "VisionTCP",
		"--direct-listen", "0.0.0.0:8443",
		"--direct-addr", "203.0.113.10:8443",
		"--bootstrap", "198.51.100.1:443,[2001:db8::1]:8443",
		"--guard-peers", "guard-a,guard-b",
	})
	if err != nil {
		t.Fatalf("buildRouterMeshConfig unexpected error: %v", err)
	}
	if !cfg.CanRelay || !cfg.RelayOnly || !cfg.HideRelay {
		t.Fatalf("expected CanRelay/RelayOnly/HideRelay all true, got %+v", cfg)
	}
	if cfg.PrivateOnly {
		t.Fatalf("expected --shared-backbone to set PrivateOnly=false")
	}
	if cfg.TransportMode != "visiontcp" {
		t.Fatalf("expected normalized transport visiontcp, got %q", cfg.TransportMode)
	}
	if len(cfg.BootstrapAddrs) != 2 || cfg.BootstrapAddrs[0] != "198.51.100.1:443" {
		t.Fatalf("unexpected BootstrapAddrs: %v", cfg.BootstrapAddrs)
	}
	if len(cfg.DirectAddrs) != 1 || cfg.DirectAddrs[0] != "203.0.113.10:8443" {
		t.Fatalf("unexpected DirectAddrs: %v", cfg.DirectAddrs)
	}
	if len(cfg.GuardPeers) != 2 {
		t.Fatalf("unexpected GuardPeers: %v", cfg.GuardPeers)
	}
	for _, u := range cfg.SignalURLs {
		if strings.HasPrefix(u, "dht://") || strings.HasPrefix(u, "wt://") {
			t.Fatalf("expected --no-bt to strip BitTorrent signaling URL %q", u)
		}
	}
	if !ice.DisableSTUN {
		t.Fatalf("expected AETHER_DISABLE_STUN=1 to set DisableSTUN=true")
	}

	// Pair-code-only mode sets dedicated room/token with CanRelay=true and PrivateOnly=true by default.
	codeCfg, _, err := buildRouterMeshConfig([]string{"join", "--code", pairCode.String(), "--direct-listen", "off"})
	if err != nil {
		t.Fatalf("pair-code router config failed: %v", err)
	}
	if codeCfg.Room != pairCode.Room || codeCfg.Token != pairCode.Token || !codeCfg.CanRelay || !codeCfg.PrivateOnly {
		t.Fatalf("unexpected pair-code router config: %+v", codeCfg)
	}
}

func TestRunCLISubcommands(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := runCLI(nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), "aethermesh-router") {
		t.Fatalf("expected exit 1 + usage on empty args, got code=%d out=%q", code, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"--help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "mesh join") {
		t.Fatalf("expected exit 0 on --help, got code=%d out=%q", code, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"bogus"}, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "unknown subcommand") {
		t.Fatalf("expected exit 1 on unknown subcommand, got code=%d err=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"pty-daemon", "--cols", "0"}, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "invalid terminal dimensions") {
		t.Fatalf("expected exit 1 on invalid pty-daemon cols, got code=%d err=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"mesh"}, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "usage: aethermesh-router mesh join") {
		t.Fatalf("expected exit 1 on bare mesh subcommand, got code=%d err=%q", code, errBuf.String())
	}

	if got := envOrDefault("AETHER_NONEXISTENT_ENV_TEST", "fallback"); got != "fallback" {
		t.Fatalf("expected fallback, got %q", got)
	}
	t.Setenv("AETHER_NONEXISTENT_ENV_TEST", "  custom-val  ")
	if got := envOrDefault("AETHER_NONEXISTENT_ENV_TEST", "fallback"); got != "custom-val" {
		t.Fatalf("expected trimmed custom-val, got %q", got)
	}
}
