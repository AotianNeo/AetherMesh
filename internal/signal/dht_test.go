package signal

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestDHTBootstrapIncludesLibtorrent(t *testing.T) {
	found := false
	for _, r := range defaultDHTRouters {
		if r == "dht.libtorrent.org:25401" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected dht.libtorrent.org:25401 in defaultDHTRouters, got %v", defaultDHTRouters)
	}

	addrs := resolveBootstrapAddrs("127.0.0.1:6881")
	if len(addrs) != 1 || addrs[0].IP.String() != "127.0.0.1" || addrs[0].Port != 6881 {
		t.Fatalf("unexpected resolveBootstrapAddrs result: %+v", addrs)
	}
	if bad := resolveBootstrapAddrs("invalid-no-port"); len(bad) != 0 {
		t.Fatalf("expected empty result for invalid bootstrap address, got %+v", bad)
	}
}

func TestParseDHTListenPortAndFixedBind(t *testing.T) {
	t.Setenv("AETHER_DHT_PORT", "19528")
	if got := parseDHTListenPort("dht://mainline"); got != 19528 {
		t.Fatalf("expected env port 19528, got %d", got)
	}
	if got := parseDHTListenPort("dht://mainline?port=29528"); got != 29528 {
		t.Fatalf("expected query port 29528 to override env, got %d", got)
	}
	if got := parseDHTListenPort("dht://mainline?port=99999"); got != 19528 {
		t.Fatalf("expected out-of-range query port to fall back to env, got %d", got)
	}

	// Reserve a free UDP port briefly to discover an available port on this machine.
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	freePort := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	t.Setenv("AETHER_DHT_PORT", strconv.Itoa(freePort))
	ch, err := connectDHT(context.Background(), Options{
		URL:   "dht://127.0.0.1:6881",
		Room:  "dht-port-room",
		Token: "dht-port-token",
	})
	if err != nil {
		t.Fatalf("connectDHT with fixed port failed: %v", err)
	}
	defer ch.Close()

	dc := ch.(*dhtChannel)
	actualPort := dc.conn.LocalAddr().(*net.UDPAddr).Port
	if actualPort != freePort {
		t.Fatalf("expected fixed UDP bind port %d, got %d", freePort, actualPort)
	}
}

func TestDHTCachePathTempFallback(t *testing.T) {
	t.Setenv("HOME", "")
	p := dhtCachePath()
	wantPrefix := filepath.Clean(os.TempDir())
	if !strings.HasPrefix(p, wantPrefix) || !strings.HasSuffix(p, "aethermesh-dht-cache.json") {
		t.Fatalf("unexpected fallback dhtCachePath: %q (want under %q)", p, wantPrefix)
	}
}
