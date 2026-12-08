package mesh

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/signal"
)

func TestNodeSpeedTestZeroDiskEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	tmpDir := t.TempDir()
	sigSrv, closeSrv := signal.NewMemoryBus()
	defer closeSrv()
	sigCli, closeCli := signal.NewMemoryBus()
	defer closeCli()

	srvNode := NewNode(Config{
		NodeID:           "spd-srv",
		UserKey:          "speedtest-unit-secret-key",
		PrivateOnly:      true,
		SignalURLs:       []string{sigSrv},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		PeerCachePath:    filepath.Join(tmpDir, "srv-cache.json"),
	}, p2p.ICEOptions{})
	if err := srvNode.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srvNode.Close()

	srvAddr := fmt.Sprintf("127.0.0.1:%d", srvNode.DirectTCPPort())
	cliNode := NewNode(Config{
		NodeID:           "spd-cli",
		UserKey:          "speedtest-unit-secret-key",
		PrivateOnly:      true,
		SignalURLs:       []string{sigCli},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs:   []string{srvAddr},
		PeerCachePath:    filepath.Join(tmpDir, "cli-cache.json"),
	}, p2p.ICEOptions{})
	if err := cliNode.Start(ctx); err != nil {
		t.Fatalf("cli.Start: %v", err)
	}
	defer cliNode.Close()

	deadline := time.Now().Add(8 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		for _, p := range cliNode.Peers() {
			if p.NodeID == "spd-srv" && p.Direct {
				ready = true
				break
			}
		}
		if ready {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatal("cliNode did not connect directly to spd-srv in time")
	}

	var progressTicks int
	res, err := cliNode.RunSpeedTest(ctx, "spd-srv", SpeedTestOptions{
		Streams:        2,
		Duration:       1 * time.Second,
		MaxMBPerStream: 8,
		PingCount:      2,
	}, func(p SpeedTestProgress) {
		progressTicks++
	})
	if err != nil {
		t.Fatalf("RunSpeedTest: %v", err)
	}
	if progressTicks == 0 {
		t.Fatal("expected progress callbacks")
	}
	if !res.Direct || res.PoolSize < 1 {
		t.Fatalf("expected direct link with pool>=1, got direct=%v pool=%d", res.Direct, res.PoolSize)
	}
	if res.PingAvgMs <= 0 {
		t.Fatalf("expected positive PingAvgMs, got %+v", res)
	}
	if res.SingleDL.Bytes <= 0 || res.SingleDL.Mbps <= 0 {
		t.Fatalf("expected positive SingleDL throughput, got %+v", res.SingleDL)
	}
	if res.MultiDL.Bytes <= 0 || res.MultiDL.Mbps <= 0 {
		t.Fatalf("expected positive MultiDL throughput, got %+v", res.MultiDL)
	}
	if res.MultiUL.Bytes <= 0 || res.MultiUL.Mbps <= 0 {
		t.Fatalf("expected positive MultiUL server-confirmed throughput, got %+v", res.MultiUL)
	}
	t.Logf("Loopback SpeedTest OK: ping=%.2fms singleDL=%.1fMbps multiDL=%.1fMbps multiUL=%.1fMbps pool=%d",
		res.PingAvgMs, res.SingleDL.Mbps, res.MultiDL.Mbps, res.MultiUL.Mbps, res.PoolSize)

	// Also verify high-speed bidirectional StreamWriteFile + StreamReadFile round-trip with SHA-256 verification.
	payload := make([]byte, 3*1024*1024+12345)
	for i := range payload {
		payload[i] = byte((i*131 + 17) & 0xff)
	}
	remoteFile := filepath.Join(tmpDir, "streamed", "test.bin")
	if err := cliNode.StreamWriteFile(ctx, "spd-srv", remoteFile, payload, nil); err != nil {
		t.Fatalf("StreamWriteFile: %v", err)
	}
	got, fsz, trunc, err := cliNode.StreamReadFile(ctx, "spd-srv", remoteFile, 16<<20)
	if err != nil {
		t.Fatalf("StreamReadFile: %v", err)
	}
	if trunc || fsz != int64(len(payload)) || len(got) != len(payload) {
		t.Fatalf("StreamReadFile metadata mismatch: fsz=%d got=%d trunc=%v", fsz, len(got), trunc)
	}
	for i := range payload {
		if got[i] != payload[i] {
			t.Fatalf("StreamReadFile byte mismatch at %d", i)
		}
	}
}
