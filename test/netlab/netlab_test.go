//go:build netlab

package netlab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type meshPeerStatus struct {
	NodeID    string   `json:"node_id"`
	Direct    bool     `json:"direct"`
	Hops      int      `json:"hops"`
	Route     []string `json:"route"`
	Transport string   `json:"transport"`
	VirtualIP string   `json:"virtual_ip"`
	RTTMS     int      `json:"rtt_ms"`
	CanRelay  bool     `json:"can_relay"`
}

type meshPeersOutput struct {
	Self  string           `json:"self"`
	Peers []meshPeerStatus `json:"peers"`
}

type netlabEnv struct {
	dir           string
	repoRoot      string
	dockerContext string
	composeFile   string
}

func newNetlabEnv(t *testing.T) *netlabEnv {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to locate netlab_test.go path")
	}
	dir := filepath.Dir(thisFile)
	repoRoot := filepath.Clean(filepath.Join(dir, "..", ".."))
	env := &netlabEnv{
		dir:         dir,
		repoRoot:    repoRoot,
		composeFile: filepath.Join(dir, "docker-compose.yml"),
	}
	env.detectDockerContext(t)
	env.ensureLinuxBinaries(t)
	return env
}

func (e *netlabEnv) dockerCmd(ctx context.Context, args ...string) *exec.Cmd {
	fullArgs := make([]string, 0, len(args)+2)
	if e.dockerContext != "" {
		fullArgs = append(fullArgs, "--context", e.dockerContext)
	}
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "docker", fullArgs...)
	cmd.Dir = e.dir
	// Strip DOCKER_HOST when using an explicit Docker context (e.g. orbstack) so a stale
	// colima/default socket in the shell environment does not override --context.
	if e.dockerContext != "" {
		filtered := make([]string, 0, len(os.Environ()))
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "DOCKER_HOST=") {
				continue
			}
			filtered = append(filtered, kv)
		}
		cmd.Env = filtered
	}
	return cmd
}

func (e *netlabEnv) runDocker(ctx context.Context, args ...string) (string, error) {
	cmd := e.dockerCmd(ctx, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (e *netlabEnv) detectDockerContext(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if forced := strings.TrimSpace(os.Getenv("NETLAB_DOCKER_CONTEXT")); forced != "" {
		e.dockerContext = forced
		if out, err := e.runDocker(ctx, "info", "--format", "{{.ServerVersion}}/{{.Architecture}}"); err != nil {
			t.Fatalf("docker --context %s unavailable: %v (%s)", forced, err, out)
		} else {
			t.Logf("[netlab] using Docker context=%s (%s)", forced, out)
		}
		return
	}

	if out, err := e.runDocker(ctx, "info", "--format", "{{.ServerVersion}}/{{.Architecture}}"); err == nil {
		t.Logf("[netlab] using default Docker context (%s)", out)
		return
	}

	// Fallback to OrbStack context on macOS when default DOCKER_HOST/colima is stopped.
	e.dockerContext = "orbstack"
	if out, err := e.runDocker(ctx, "info", "--format", "{{.ServerVersion}}/{{.Architecture}}"); err == nil {
		t.Logf("[netlab] auto-selected Docker context=orbstack (%s)", out)
		return
	} else {
		t.Fatalf("no working Docker daemon found (default and orbstack both failed): %v (%s)", err, out)
	}
}

func (e *netlabEnv) ensureLinuxBinaries(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	archRaw, err := e.runDocker(ctx, "info", "--format", "{{.Architecture}}")
	if err != nil {
		t.Fatalf("query docker arch: %v (%s)", err, archRaw)
	}
	var goArch string
	switch strings.TrimSpace(archRaw) {
	case "aarch64", "arm64":
		goArch = "arm64"
	case "x86_64", "amd64":
		goArch = "amd64"
	default:
		t.Fatalf("unsupported Docker engine architecture: %q", archRaw)
	}

	binDir := filepath.Join(e.dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin dir: %v", err)
	}

	// Always rebuild fresh Linux binaries so tests exercise the current working tree,
	// parallelizing aethermesh and aethermesh-router compilation.
	type buildTarget struct {
		out  string
		pkg  string
		tags string
	}
	targets := []buildTarget{
		{out: filepath.Join(binDir, "aethermesh"), pkg: "./cmd/aethermesh"},
		{out: filepath.Join(binDir, "aethermesh-router"), pkg: "./cmd/aethermesh-router", tags: "router"},
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(targets))
	for _, tgt := range targets {
		wg.Add(1)
		go func(bt buildTarget) {
			defer wg.Done()
			args := []string{"build", "-trimpath", "-ldflags=-s -w"}
			if bt.tags != "" {
				args = append(args, "-tags", bt.tags)
			}
			args = append(args, "-o", bt.out, bt.pkg)
			cmd := exec.CommandContext(ctx, "go", args...)
			cmd.Dir = e.repoRoot
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goArch)
			if out, berr := cmd.CombinedOutput(); berr != nil {
				errCh <- fmt.Errorf("go build %s failed: %v\n%s", bt.pkg, berr, string(out))
			}
		}(tgt)
	}
	wg.Wait()
	close(errCh)
	for berr := range errCh {
		t.Fatal(berr)
	}
	t.Logf("[netlab] built static linux/%s binaries: aethermesh & aethermesh-router (-tags router)", goArch)
}

func (e *netlabEnv) composeUp(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	// Ensure a completely fresh topology with no stale containers or networks.
	_, _ = e.runDocker(ctx, "compose", "-f", e.composeFile, "down", "-v", "--remove-orphans")

	out, err := e.runDocker(ctx, "compose", "-f", e.composeFile, "up", "-d", "--build", "--force-recreate")
	if err != nil {
		t.Fatalf("docker compose up failed: %v\n%s", err, out)
	}
	t.Logf("[netlab] topology started (6 containers across 3 isolated internal networks)")
}

func (e *netlabEnv) composeDown(t *testing.T) {
	t.Helper()
	if os.Getenv("NETLAB_KEEP") == "1" {
		t.Logf("[netlab] NETLAB_KEEP=1 set; skipping docker compose down")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if out, err := e.runDocker(ctx, "compose", "-f", e.composeFile, "down", "-v", "--remove-orphans"); err != nil {
		t.Logf("[netlab] warning: docker compose down failed: %v\n%s", err, out)
	}
}

func (e *netlabEnv) dumpDiagnostics(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	containers := []string{
		"netlab-a-vps-us",
		"netlab-z-router-tiny",
		"netlab-nat-home",
		"netlab-nat-office",
		"netlab-client-home",
		"netlab-client-office",
	}
	for _, c := range containers {
		out, _ := e.runDocker(ctx, "logs", "--tail", "40", c)
		t.Logf("===== logs: %s =====\n%s", c, out)
	}
}

func (e *netlabEnv) execIn(ctx context.Context, container string, cmd ...string) (string, error) {
	args := append([]string{"exec", container}, cmd...)
	return e.runDocker(ctx, args...)
}

func (e *netlabEnv) meshPeers(ctx context.Context, container string) (meshPeersOutput, error) {
	raw, err := e.execIn(ctx, container, "aethermesh", "mesh", "peers", "--json", "--socket", "/tmp/aether.sock")
	if err != nil {
		return meshPeersOutput{}, fmt.Errorf("mesh peers in %s: %w (%s)", container, err, raw)
	}
	var out meshPeersOutput
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return meshPeersOutput{}, fmt.Errorf("decode mesh peers JSON (%s): %w (raw=%q)", container, err, raw)
	}
	return out, nil
}

func findPeer(peers []meshPeerStatus, nodeID string) (meshPeerStatus, bool) {
	for _, p := range peers {
		if p.NodeID == nodeID {
			return p, true
		}
	}
	return meshPeerStatus{}, false
}

func (e *netlabEnv) setNetem(t *testing.T, container string, netemSpec string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	script := fmt.Sprintf(
		`IF="$(ip -o -4 addr show | awk '$4 !~ /^127\./ {print $2; exit}')"; tc qdisc replace dev "$IF" root netem %s && tc qdisc show dev "$IF"`,
		netemSpec,
	)
	out, err := e.execIn(ctx, container, "bash", "-lc", script)
	if err != nil {
		t.Fatalf("setNetem(%s, %q) failed: %v\n%s", container, netemSpec, err, out)
	}
	t.Logf("[netlab] tc netem updated on %s -> %s", container, strings.ReplaceAll(out, "\n", " | "))
}

func (e *netlabEnv) waitPeerCondition(
	t *testing.T,
	container string,
	timeout time.Duration,
	desc string,
	check func(meshPeersOutput) (bool, string),
) meshPeersOutput {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastSummary string
	var lastOut meshPeersOutput
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := e.meshPeers(ctx, container)
		cancel()
		if err == nil {
			lastOut = out
			ok, summary := check(out)
			lastSummary = summary
			if ok {
				t.Logf("[netlab] %s satisfied: %s", desc, summary)
				return out
			}
		} else {
			lastSummary = err.Error()
		}
		time.Sleep(1500 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s (last=%s, peers=%+v)", timeout, desc, lastSummary, lastOut.Peers)
	return meshPeersOutput{}
}

var memSizeRE = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)\s*([KMG]?i?B)$`)

func parseDockerMemMiB(usage string) (float64, error) {
	// Format from docker stats: "18.42MiB / 96MiB"
	parts := strings.Split(usage, "/")
	if len(parts) == 0 {
		return 0, fmt.Errorf("unexpected mem usage format: %q", usage)
	}
	m := memSizeRE.FindStringSubmatch(strings.TrimSpace(parts[0]))
	if len(m) != 3 {
		return 0, fmt.Errorf("cannot parse mem size %q", parts[0])
	}
	val, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, err
	}
	switch m[2] {
	case "B":
		return val / (1024 * 1024), nil
	case "KiB", "KB":
		return val / 1024, nil
	case "MiB", "MB":
		return val, nil
	case "GiB", "GB":
		return val * 1024, nil
	default:
		return 0, fmt.Errorf("unknown mem unit %q", m[2])
	}
}

func (e *netlabEnv) inspectRouterHealth(ctx context.Context, container string) (running bool, oomKilled bool, memMiB float64, err error) {
	inspectOut, err := e.runDocker(ctx, "inspect", "--format", "{{.State.Running}} {{.State.OOMKilled}}", container)
	if err != nil {
		return false, false, 0, err
	}
	fields := strings.Fields(inspectOut)
	if len(fields) != 2 {
		return false, false, 0, fmt.Errorf("unexpected inspect output: %q", inspectOut)
	}
	running = fields[0] == "true"
	oomKilled = fields[1] == "true"

	statsOut, err := e.runDocker(ctx, "stats", "--no-stream", "--format", "{{.MemUsage}}", container)
	if err != nil {
		return running, oomKilled, 0, err
	}
	memMiB, err = parseDockerMemMiB(statsOut)
	return running, oomKilled, memMiB, err
}

func TestNetlabComplexTopology(t *testing.T) {
	env := newNetlabEnv(t)
	env.composeUp(t)
	defer func() {
		if t.Failed() {
			env.dumpDiagnostics(t)
		}
		env.composeDown(t)
	}()

	// Phase 1: Prove real L3 NAT4/NAT3 isolation + RTT-weighted relay routing (z-router-tiny beats a-vps-us).
	t.Run("1_NATIsolation_And_RTTWeightedRelayRouting", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		// 1a. Verify client-home (192.168.100.10 behind NAT4) has ZERO direct L3 connectivity to client-office (10.50.0.10 behind NAT3).
		if out, err := env.execIn(ctx, "netlab-client-home", "ping", "-c", "1", "-W", "1", "10.50.0.10"); err == nil {
			t.Fatalf("expected L3 isolation between home_net and office_net, but direct ping succeeded:\n%s", out)
		}
		// 1b. Verify unsolicited TCP probe to nat-office WAN IP is blocked by stateful NAT3 firewall.
		if out, err := env.execIn(ctx, "netlab-client-home", "bash", "-lc", "timeout 2 bash -c '</dev/tcp/203.0.113.200/9528'"); err == nil {
			t.Fatalf("expected NAT3 stateful firewall to block unsolicited inbound TCP, but succeeded:\n%s", out)
		}
		t.Log("[netlab] L3 NAT4/NAT3 isolation verified: home_net <-> office_net direct reachability blocked")

		// 1c. Wait concurrently for client-home and client-office to converge over Mesh and measure real tc netem RTTs.
		var wg sync.WaitGroup
		errCh := make(chan error, 2)
		wg.Add(2)
		go func() {
			defer wg.Done()
			dl := time.Now().Add(45 * time.Second)
			for time.Now().Before(dl) {
				pctx, pcancel := context.WithTimeout(context.Background(), 5*time.Second)
				out, err := env.meshPeers(pctx, "netlab-client-office")
				pcancel()
				if err == nil {
					if p, ok := findPeer(out.Peers, "client-home"); ok && len(p.Route) == 3 {
						return
					}
				}
				time.Sleep(1500 * time.Millisecond)
			}
			errCh <- errors.New("client-office did not learn multi-hop route to client-home")
		}()
		go func() {
			defer wg.Done()
			// Assert RTT measurements AND that z-router-tiny (~10ms) beats alphabetically-earlier a-vps-us (~200ms).
			env.waitPeerCondition(t, "netlab-client-home", 50*time.Second,
				"client-home -> z-router-tiny -> client-office RTT-weighted route",
				func(out meshPeersOutput) (bool, string) {
					vps, okVPS := findPeer(out.Peers, "a-vps-us")
					rtr, okRtr := findPeer(out.Peers, "z-router-tiny")
					off, okOff := findPeer(out.Peers, "client-office")
					summary := fmt.Sprintf("a-vps-us(direct=%v rtt=%dms) z-router-tiny(direct=%v rtt=%dms) client-office(direct=%v route=%v rtt=%dms)",
						vps.Direct, vps.RTTMS, rtr.Direct, rtr.RTTMS, off.Direct, off.Route, off.RTTMS)
					if !okVPS || !okRtr || !okOff {
						return false, "waiting for all peers: " + summary
					}
					if !vps.Direct || vps.RTTMS < 70 {
						return false, "waiting for a-vps-us high RTT (>=70ms): " + summary
					}
					if !rtr.Direct || rtr.RTTMS <= 0 || rtr.RTTMS > 50 {
						return false, "waiting for z-router-tiny low RTT (1..50ms): " + summary
					}
					if off.Direct {
						return false, "unexpected direct link across NAT4/NAT3: " + summary
					}
					if len(off.Route) == 3 && off.Route[1] == "z-router-tiny" {
						return true, summary
					}
					return false, "waiting for z-router-tiny election: " + summary
				})
		}()
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		// 1d. Verify end-to-end encrypted RPC execution across NAT4 -> z-router-tiny -> NAT3.
		execCtx, execCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer execCancel()
		unameOut, err := env.execIn(execCtx, "netlab-client-home",
			"aethermesh", "mesh", "exec", "--socket", "/tmp/aether.sock", "--target", "client-office", "--", "uname -s")
		if err != nil {
			t.Fatalf("mesh exec client-home -> client-office failed: %v\n%s", err, unameOut)
		}
		if !strings.Contains(unameOut, "Linux") {
			t.Fatalf("unexpected mesh exec output: %q", unameOut)
		}
		t.Logf("[netlab] cross-NAT mesh exec verified: %q", strings.TrimSpace(unameOut))
	})

	// Phase 2: Stream 4 MiB binary file bidirectionally via stream-v1 through the constrained 96m/16MiB-heap router.
	t.Run("2_StreamV1_4MiB_Through_Constrained_OpenWrt_Router_NoOOM", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()

		// Create 4 MiB random payload inside client-home and hash it.
		srcHashOut, err := env.execIn(ctx, "netlab-client-home", "bash", "-lc",
			"dd if=/dev/urandom of=/tmp/netlab-4m.bin bs=1M count=4 status=none && sha256sum /tmp/netlab-4m.bin | awk '{print $1}'")
		if err != nil {
			t.Fatalf("generate 4 MiB payload: %v (%s)", err, srcHashOut)
		}
		wantSHA := strings.TrimSpace(srcHashOut)

		// Concurrently sample z-router-tiny peak RSS during the 4 MiB relayed transfer.
		stopSample := make(chan struct{})
		var peakMiB float64
		var sampleWG sync.WaitGroup
		sampleWG.Add(1)
		go func() {
			defer sampleWG.Done()
			ticker := time.NewTicker(400 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stopSample:
					return
				case <-ticker.C:
					sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
					_, _, mem, serr := env.inspectRouterHealth(sctx, "netlab-z-router-tiny")
					scancel()
					if serr == nil && mem > peakMiB {
						peakMiB = mem
					}
				}
			}
		}()

		t0 := time.Now()
		ulOut, err := env.execIn(ctx, "netlab-client-home",
			"aethermesh", "mesh", "cp", "--socket", "/tmp/aether.sock",
			"/tmp/netlab-4m.bin", "client-office:/tmp/netlab-4m-rx.bin")
		ulDur := time.Since(t0)
		if err != nil {
			close(stopSample)
			sampleWG.Wait()
			t.Fatalf("mesh cp upload 4 MiB via z-router-tiny failed: %v\n%s", err, ulOut)
		}

		t1 := time.Now()
		dlOut, err := env.execIn(ctx, "netlab-client-home",
			"aethermesh", "mesh", "cp", "--socket", "/tmp/aether.sock",
			"client-office:/tmp/netlab-4m-rx.bin", "/tmp/netlab-4m-back.bin")
		dlDur := time.Since(t1)
		close(stopSample)
		sampleWG.Wait()
		if err != nil {
			t.Fatalf("mesh cp download 4 MiB via z-router-tiny failed: %v\n%s", err, dlOut)
		}

		if !strings.Contains(ulOut, "stream-v1") || !strings.Contains(dlOut, "stream-v1") {
			t.Fatalf("expected stream-v1 transport in mesh cp output:\nUL=%s\nDL=%s", ulOut, dlOut)
		}

		remoteHashOut, err := env.execIn(ctx, "netlab-client-office", "bash", "-lc", "sha256sum /tmp/netlab-4m-rx.bin | awk '{print $1}'")
		if err != nil {
			t.Fatalf("hash remote file: %v (%s)", err, remoteHashOut)
		}
		backHashOut, err := env.execIn(ctx, "netlab-client-home", "bash", "-lc", "sha256sum /tmp/netlab-4m-back.bin | awk '{print $1}'")
		if err != nil {
			t.Fatalf("hash round-trip file: %v (%s)", err, backHashOut)
		}
		if strings.TrimSpace(remoteHashOut) != wantSHA || strings.TrimSpace(backHashOut) != wantSHA {
			t.Fatalf("4 MiB SHA-256 mismatch: want=%s remote=%s back=%s", wantSHA, remoteHashOut, backHashOut)
		}

		running, oomKilled, curMiB, err := env.inspectRouterHealth(ctx, "netlab-z-router-tiny")
		if err != nil {
			t.Fatalf("inspect z-router-tiny health: %v", err)
		}
		if !running || oomKilled {
			t.Fatalf("z-router-tiny unhealthy after 4 MiB stream: running=%v oomKilled=%v", running, oomKilled)
		}
		if curMiB > peakMiB {
			peakMiB = curMiB
		}
		t.Logf("[netlab] 4 MiB stream-v1 round-trip via z-router-tiny PASS: UL=%v DL=%v sha256=%s.. routerMemPeak=%.2fMiB (OOM=%v)",
			ulDur.Round(time.Millisecond), dlDur.Round(time.Millisecond), wantSHA[:12], peakMiB, oomKilled)
	})

	// Phase 3: Dynamically flip tc netem latency live (no restarts!) and assert Mesh reroutes to a-vps-us.
	t.Run("3_Dynamic_TC_Netem_Delay_Flip_Reroutes_Live", func(t *testing.T) {
		// Degrade z-router-tiny to ~320ms 2-hop RTT and improve a-vps-us to ~10ms 2-hop RTT.
		env.setNetem(t, "netlab-z-router-tiny", "delay 160ms 5ms")
		env.setNetem(t, "netlab-a-vps-us", "delay 5ms")

		// announceLoop probes neighbor RTTs every 10-15s and EWMA (alpha=0.3) converges in ~2-4 cycles.
		env.waitPeerCondition(t, "netlab-client-home", 90*time.Second,
			"client-home live reroute to a-vps-us after tc netem flip",
			func(out meshPeersOutput) (bool, string) {
				vps, _ := findPeer(out.Peers, "a-vps-us")
				rtr, _ := findPeer(out.Peers, "z-router-tiny")
				off, okOff := findPeer(out.Peers, "client-office")
				summary := fmt.Sprintf("a-vps-us(rtt=%dms) z-router-tiny(rtt=%dms) client-office(route=%v rtt=%dms)",
					vps.RTTMS, rtr.RTTMS, off.Route, off.RTTMS)
				if okOff && !off.Direct && vps.RTTMS > 0 && vps.RTTMS <= 45 && rtr.RTTMS >= 100 && len(off.Route) == 3 && off.Route[1] == "a-vps-us" {
					return true, summary
				}
				return false, summary
			})

		// Prove data plane works byte-exact over the newly elected a-vps-us relay.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out, err := env.execIn(ctx, "netlab-client-home", "bash", "-lc",
			"dd if=/dev/urandom of=/tmp/netlab-flip.bin bs=1K count=512 status=none && "+
				"aethermesh mesh cp --socket /tmp/aether.sock /tmp/netlab-flip.bin client-office:/tmp/netlab-flip-rx.bin")
		if err != nil {
			t.Fatalf("mesh cp after live tc netem flip failed: %v\n%s", err, out)
		}
		h1, err1 := env.execIn(ctx, "netlab-client-home", "bash", "-lc", "sha256sum /tmp/netlab-flip.bin | awk '{print $1}'")
		h2, err2 := env.execIn(ctx, "netlab-client-office", "bash", "-lc", "sha256sum /tmp/netlab-flip-rx.bin | awk '{print $1}'")
		if err1 != nil || err2 != nil || strings.TrimSpace(h1) != strings.TrimSpace(h2) {
			t.Fatalf("post-flip 512 KiB SHA-256 mismatch: h1=%q (%v) h2=%q (%v)", h1, err1, h2, err2)
		}
		t.Logf("[netlab] live tc netem reroute -> a-vps-us verified + 512 KiB stream-v1 byte-exact (%s..)", strings.TrimSpace(h1)[:12])
	})

	// Phase 4: Restore z-router-tiny, then hard-kill it (SIGKILL) and verify seamless failover to lossy WAN a-vps-us.
	t.Run("4_Relay_SIGKILL_Failover_To_Lossy_WAN_VPS", func(t *testing.T) {
		// Restore original latencies: z-router-tiny fast (5ms), a-vps-us high-latency lossy WAN (90ms + 1% loss).
		env.setNetem(t, "netlab-z-router-tiny", "delay 5ms")
		env.setNetem(t, "netlab-a-vps-us", "delay 90ms 5ms loss 1%")

		env.waitPeerCondition(t, "netlab-client-home", 90*time.Second,
			"route return to z-router-tiny before SIGKILL chaos test",
			func(out meshPeersOutput) (bool, string) {
				vps, _ := findPeer(out.Peers, "a-vps-us")
				rtr, _ := findPeer(out.Peers, "z-router-tiny")
				off, okOff := findPeer(out.Peers, "client-office")
				summary := fmt.Sprintf("a-vps-us(rtt=%dms) z-router-tiny(rtt=%dms) client-office(route=%v)",
					vps.RTTMS, rtr.RTTMS, off.Route)
				if okOff && !off.Direct && rtr.RTTMS > 0 && rtr.RTTMS <= 45 && vps.RTTMS >= 60 && len(off.Route) == 3 && off.Route[1] == "z-router-tiny" {
					return true, summary
				}
				return false, summary
			})

		// Abruptly SIGKILL the primary router relay (simulating power cut / kernel panic).
		killCtx, killCancel := context.WithTimeout(context.Background(), 15*time.Second)
		killOut, err := env.runDocker(killCtx, "kill", "netlab-z-router-tiny")
		killCancel()
		if err != nil {
			t.Fatalf("docker kill netlab-z-router-tiny failed: %v (%s)", err, killOut)
		}
		t.Log("[netlab] chaos injected: SIGKILL netlab-z-router-tiny")

		// Verify automatic failover onto surviving lossy WAN relay a-vps-us.
		env.waitPeerCondition(t, "netlab-client-home", 45*time.Second,
			"automatic failover to a-vps-us after z-router-tiny SIGKILL",
			func(out meshPeersOutput) (bool, string) {
				off, okOff := findPeer(out.Peers, "client-office")
				summary := fmt.Sprintf("client-office(ok=%v direct=%v route=%v rtt=%dms)", okOff, off.Direct, off.Route, off.RTTMS)
				if okOff && !off.Direct && len(off.Route) == 3 && off.Route[1] == "a-vps-us" {
					return true, summary
				}
				return false, summary
			})

		// Transfer 1 MiB random binary file across the surviving ~180ms + 1% loss WAN relay.
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		var buf bytes.Buffer
		out, err := env.execIn(ctx, "netlab-client-home", "bash", "-lc",
			"dd if=/dev/urandom of=/tmp/netlab-failover-1m.bin bs=1M count=1 status=none && "+
				"aethermesh mesh cp --socket /tmp/aether.sock /tmp/netlab-failover-1m.bin client-office:/tmp/netlab-failover-1m-rx.bin")
		buf.WriteString(out)
		if err != nil {
			t.Fatalf("1 MiB failover mesh cp over lossy WAN failed: %v\n%s", err, buf.String())
		}
		h1, err1 := env.execIn(ctx, "netlab-client-home", "bash", "-lc", "sha256sum /tmp/netlab-failover-1m.bin | awk '{print $1}'")
		h2, err2 := env.execIn(ctx, "netlab-client-office", "bash", "-lc", "sha256sum /tmp/netlab-failover-1m-rx.bin | awk '{print $1}'")
		if err1 != nil || err2 != nil || strings.TrimSpace(h1) != strings.TrimSpace(h2) {
			t.Fatalf("failover 1 MiB SHA-256 mismatch: h1=%q (%v) h2=%q (%v)", h1, err1, h2, err2)
		}
		t.Logf("[netlab] SIGKILL failover verified: 1 MiB stream-v1 over 180ms + 1%% loss WAN byte-exact (%s..)", strings.TrimSpace(h1)[:12])
	})
}
