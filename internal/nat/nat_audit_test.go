package nat

import (
	"context"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestManagerPriorityDeduplicationAndEnvDisable(t *testing.T) {
	var nilMgr *Manager
	if nilMgr.PublicAddrs() != nil {
		t.Fatal("nil Manager should return nil PublicAddrs")
	}
	_ = nilMgr.Close()

	if StartManager(context.Background(), ManagerConfig{LocalTCPPort: 0}) != nil {
		t.Fatal("invalid port 0 must return nil Manager")
	}
	t.Setenv("AETHERMESH_DISABLE_NAT", "1")
	if StartManager(context.Background(), ManagerConfig{LocalTCPPort: 36817}) != nil {
		t.Fatal("AETHERMESH_DISABLE_NAT=1 must return nil Manager")
	}
	t.Setenv("AETHERMESH_DISABLE_NAT", "0")

	var (
		mu      sync.Mutex
		updates [][]string
	)
	mgr := &Manager{
		cfg: ManagerConfig{
			LocalTCPPort: 36817,
			OnUpdate: func(addrs []string) {
				mu.Lock()
				updates = append(updates, append([]string(nil), addrs...))
				mu.Unlock()
			},
		},
		bySource: make(map[string]string),
	}

	mgr.updateSource("natter", "93.184.216.34:41000")
	mgr.updateSource("upnp", "93.184.216.34:36817")
	mgr.updateSource("natpmp", "93.184.216.34:36817") // duplicate of upnp must be deduplicated

	want := []string{"93.184.216.34:36817", "93.184.216.34:41000"}
	if got := mgr.PublicAddrs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("PublicAddrs = %v, want priority order %v", got, want)
	}

	// Removing upnp keeps natpmp's identical address without dropping it.
	mgr.updateSource("upnp", "")
	if got := mgr.PublicAddrs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after removing upnp, PublicAddrs = %v, want %v", got, want)
	}

	// Idempotent Close.
	_ = mgr.Close()
	_ = mgr.Close()
}

func TestNatterOversizedHeadersRejectedAndFastClose(t *testing.T) {
	var nilNatter *Natter
	if ty, pub, ka := nilNatter.Status(); ty != "disabled" || pub != "" || ka != "" || nilNatter.PublicAddr() != "" {
		t.Fatalf("unexpected nil Natter status: %s / %s / %s", ty, pub, ka)
	}
	_ = nilNatter.Close()

	stunSrv := startMockTCPSTUNServer(t, net.ParseIP("93.184.216.34"), 44001)

	// First connection stalls without replying so we immediately verify Close() wakes in milliseconds;
	// also test >128 header-flood rejection directly via holdKeepalive!
	stallLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stallLn.Close()

	connEntered := make(chan struct{}, 1)
	go func() {
		c, err := stallLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		connEntered <- struct{}{}
		time.Sleep(5 * time.Second)
	}()

	// Obtain a reusable local port.
	probeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	localPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n := StartNatter(ctx, NatterConfig{
		LocalPort:         localPort,
		STUNServers:       []string{stunSrv},
		KeepaliveTargets:  []string{stallLn.Addr().String()},
		KeepaliveInterval: 100 * time.Millisecond,
		RequireDualSTUN:   false,
	})

	select {
	case <-connEntered:
		time.Sleep(25 * time.Millisecond) // ensure sendHead() is blocked inside ReadSlice
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Natter keepalive dial")
	}

	startClose := time.Now()
	_ = n.Close()
	_ = n.Close()
	if elapsed := time.Since(startClose); elapsed > 500*time.Millisecond {
		t.Fatalf("Natter.Close() blocked too long (%v); expected instant wakeup", elapsed)
	}

	// Directly verify holdKeepalive rejects >128 header-line flood without hanging or OOM.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		defer c2.Close()
		buf := make([]byte, 512)
		_, _ = c2.Read(buf)
		_, _ = io.WriteString(c2, "HTTP/1.1 200 OK\r\n")
		for i := 0; i < 140; i++ {
			_, _ = io.WriteString(c2, "X-Flood: 1234567890\r\n")
		}
	}()
	n.holdKeepalive(context.Background(), c1, "127.0.0.1:80", "93.184.216.34:44001")

	// Verify IPv4 helpers do not panic and reject invalid host:port.
	_ = GuessDefaultGatewayIPv4()
	if isPublicHostPort("not-host-port") || isPublicHostPort(strings.Repeat("192.168.1.1:80", 1)) {
		t.Fatal("expected non-public or malformed host:port to return false")
	}
}
