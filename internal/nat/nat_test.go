package nat

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aethermesh/internal/transport"
)

func TestIsPublicIPv4(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"1.1.1.1", true},
		{"114.114.114.114", true},
		{"93.184.216.34", true},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"172.19.0.212", false},
		{"172.31.255.254", false},
		{"172.32.0.1", true},
		{"192.168.1.1", false},
		{"100.64.0.1", false},
		{"100.127.255.254", false},
		{"100.128.0.1", true},
		{"198.18.0.1", false},
		{"127.0.0.1", false},
		{"169.254.1.1", false},
		{"224.0.0.1", false},
		{"240.0.0.1", false},
		{"2001:db8::1", false},
	}
	for _, tc := range cases {
		got := IsPublicIPv4(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("IsPublicIPv4(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

// startMockTCPSTUNServer starts a minimal RFC 5389 TCP STUN responder returning mappedIP:mappedPort.
func startMockTCPSTUNServer(t *testing.T, mappedIP net.IP, mappedPort uint16) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock stun: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var req [20]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				const magic uint32 = 0x2112A442
				var resp [32]byte
				binary.BigEndian.PutUint16(resp[0:2], 0x0101) // Binding Success Response
				binary.BigEndian.PutUint16(resp[2:4], 12)     // attr length
				binary.BigEndian.PutUint32(resp[4:8], magic)
				copy(resp[8:20], req[8:20])
				// XOR-MAPPED-ADDRESS (0x0020)
				binary.BigEndian.PutUint16(resp[20:22], 0x0020)
				binary.BigEndian.PutUint16(resp[22:24], 8)
				resp[25] = 0x01 // IPv4
				binary.BigEndian.PutUint16(resp[26:28], mappedPort^uint16(magic>>16))
				v4 := mappedIP.To4()
				var magicBytes [4]byte
				binary.BigEndian.PutUint32(magicBytes[:], magic)
				for i := 0; i < 4; i++ {
					resp[28+i] = v4[i] ^ magicBytes[i]
				}
				_, _ = conn.Write(resp[:])
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestNatterDualSTUNKeepaliveAndSymmetricReject(t *testing.T) {
	// Start a SO_REUSEPORT listener (just like transport.Server does).
	lc := net.ListenConfig{Control: transport.ReusePortControl}
	ln, err := lc.Listen(context.Background(), "tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("reuseport listen: %v", err)
	}
	defer ln.Close()
	localPort := ln.Addr().(*net.TCPAddr).Port

	// Start mock HTTP keepalive server counting HEAD probes.
	var headCount atomic.Int32
	keepLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen keepalive: %v", err)
	}
	defer keepLn.Close()
	go func() {
		for {
			c, err := keepLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if strings.HasPrefix(line, "HEAD ") {
						headCount.Add(1)
					}
					for {
						hl, err := br.ReadString('\n')
						if err != nil {
							return
						}
						if hl == "\r\n" || hl == "\n" {
							break
						}
					}
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
				}
			}(c)
		}
	}()

	// 1. NAT1 / EIM case: both STUN servers agree on 93.184.216.34:42001.
	stun1 := startMockTCPSTUNServer(t, net.ParseIP("93.184.216.34"), 42001)
	stun2 := startMockTCPSTUNServer(t, net.ParseIP("93.184.216.34"), 42001)

	gotCh := make(chan string, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	n := StartNatter(ctx, NatterConfig{
		LocalPort:         localPort,
		STUNServers:       []string{stun1, stun2},
		KeepaliveTargets:  []string{keepLn.Addr().String()},
		KeepaliveInterval: 120 * time.Millisecond,
		RequireDualSTUN:   true,
		OnChange: func(pub string) {
			gotCh <- pub
		},
	})
	defer n.Close()

	select {
	case pub := <-gotCh:
		if pub != "93.184.216.34:42001" {
			t.Fatalf("got Natter public addr %q, want 93.184.216.34:42001", pub)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for Natter NAT1 discovery")
	}

	// Verify keepalive HEAD probes continue firing on the shared localPort.
	deadline := time.Now().Add(2 * time.Second)
	for headCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(30 * time.Millisecond)
	}
	if headCount.Load() < 2 {
		t.Fatalf("expected >=2 keepalive HEAD probes, got %d", headCount.Load())
	}
	_ = n.Close()

	// 2. Symmetric NAT case: STUN servers return different ports -> must reject.
	stunSym1 := startMockTCPSTUNServer(t, net.ParseIP("93.184.216.34"), 42001)
	stunSym2 := startMockTCPSTUNServer(t, net.ParseIP("93.184.216.34"), 42099)
	nSym := StartNatter(ctx, NatterConfig{
		LocalPort:        localPort,
		STUNServers:      []string{stunSym1, stunSym2},
		KeepaliveTargets: []string{keepLn.Addr().String()},
		RequireDualSTUN:  true,
	})
	defer nSym.Close()

	time.Sleep(300 * time.Millisecond)
	natType, pubAddr, _ := nSym.Status()
	if natType != "symmetric" || pubAddr != "" {
		t.Fatalf("expected symmetric rejection, got natType=%q pubAddr=%q", natType, pubAddr)
	}
}
