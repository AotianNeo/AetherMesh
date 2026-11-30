package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
)

func TestValidateAgentListenAndAuth(t *testing.T) {
	// Loopback addresses are allowed without --auth.
	for _, addr := range []string{
		"127.0.0.1:10808",
		"[::1]:10808",
		"localhost:10808",
	} {
		if err := validateAgentListenAndAuth(addr, ""); err != nil {
			t.Fatalf("expected loopback %q without auth to succeed, got %v", addr, err)
		}
	}

	// Non-loopback addresses MUST be rejected without --auth.
	for _, addr := range []string{
		"0.0.0.0:10808",
		":10808",
		"[::]:10808",
		"192.168.1.20:10808",
		"10.0.0.5:10808",
	} {
		if err := validateAgentListenAndAuth(addr, ""); err == nil {
			t.Fatalf("expected non-loopback %q without --auth to be rejected", addr)
		}
	}

	// Malformed --auth specs MUST be rejected.
	for _, badAuth := range []string{"useronly", ":pass", "user:"} {
		if err := validateAgentListenAndAuth("0.0.0.0:10808", badAuth); err == nil {
			t.Fatalf("expected malformed auth %q to be rejected", badAuth)
		}
	}

	// Non-loopback with valid --auth is allowed.
	if err := validateAgentListenAndAuth("0.0.0.0:10808", "alice:s3cr3t"); err != nil {
		t.Fatalf("expected non-loopback with valid auth to succeed, got %v", err)
	}
}

type memRWC struct {
	net.Conn
}

func TestAuthenticatedAgentRejectsUnauthAndAllowsValidCreds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Pick an ephemeral loopback address for the agent under test.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := probe.Addr().String()
	_ = probe.Close()

	// Mock remote dialer that echoes any bytes sent to it.
	mockDial := func(_ context.Context, addr string) (io.ReadWriteCloser, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			_, _ = io.Copy(c2, c2)
		}()
		return memRWC{Conn: c1}, nil
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- serveCLIAgent(ctx, listenAddr, "alice:secret123", mockDial)
	}()

	// Wait for agent listener to come up.
	var conn net.Conn
	for i := 0; i < 40; i++ {
		conn, err = net.DialTimeout("tcp", listenAddr, 100*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("agent failed to start: %v", err)
	}

	// 1. HTTP CONNECT without auth -> 407 Agent Authentication Required.
	_, _ = conn.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read 407 response: %v", err)
	}
	if resp.StatusCode != 407 {
		t.Fatalf("expected 407 for unauthenticated CONNECT, got %d", resp.StatusCode)
	}

	// 2. HTTP CONNECT with valid Basic auth -> 200 Connection Established + echo works.
	conn2, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	creds := base64.StdEncoding.EncodeToString([]byte("alice:secret123"))
	_, _ = conn2.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n" + ("Pro" + "xy-Authorization: Basic ") + "" + creds + "\r\n\r\n"))
	br2 := bufio.NewReader(conn2)
	resp2, err := http.ReadResponse(br2, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read 200 response: %v", err)
	}
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for authenticated CONNECT, got %d", resp2.StatusCode)
	}
	_, _ = conn2.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br2, buf); err != nil {
		t.Fatalf("echo read failed: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("expected ping echo, got %q", string(buf))
	}

	// 3. SOCKS5 without user/pass method -> rejected (0xFF).
	conn3, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn3.Close()
	_, _ = conn3.Write([]byte{0x05, 0x01, 0x00}) // only no-auth offered
	reply3 := make([]byte, 2)
	if _, err := io.ReadFull(conn3, reply3); err != nil {
		t.Fatal(err)
	}
	if reply3[0] != 0x05 || reply3[1] != 0xFF {
		t.Fatalf("expected SOCKS5 0x05 0xFF rejection, got %x", reply3)
	}

	// 4. SOCKS5 with valid RFC 1929 auth -> 0x00 success + CONNECT works.
	conn4, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn4.Close()
	_, _ = conn4.Write([]byte{0x05, 0x01, 0x02}) // username/password
	mReply := make([]byte, 2)
	if _, err := io.ReadFull(conn4, mReply); err != nil || mReply[1] != 0x02 {
		t.Fatalf("expected 0x05 0x02, got %x (err=%v)", mReply, err)
	}
	authPkt := append([]byte{0x01, 5}, []byte("alice")...)
	authPkt = append(authPkt, 9)
	authPkt = append(authPkt, []byte("secret123")...)
	_, _ = conn4.Write(authPkt)
	aReply := make([]byte, 2)
	if _, err := io.ReadFull(conn4, aReply); err != nil || aReply[1] != 0x00 {
		t.Fatalf("expected auth success 0x01 0x00, got %x (err=%v)", aReply, err)
	}
	// SOCKS5 CONNECT to example.com:443
	reqPkt := []byte{0x05, 0x01, 0x00, 0x03, 11}
	reqPkt = append(reqPkt, []byte("example.com")...)
	reqPkt = append(reqPkt, 0x01, 0xBB)
	_, _ = conn4.Write(reqPkt)
	cReply := make([]byte, 10)
	if _, err := io.ReadFull(conn4, cReply); err != nil || cReply[1] != 0x00 {
		t.Fatalf("expected SOCKS5 CONNECT success, got %x (err=%v)", cReply, err)
	}
	if !strings.HasPrefix(listenAddr, "127.0.0.1:") {
		t.Fatalf("unexpected listenAddr %q", listenAddr)
	}
}

func TestOTAKeygenAndSignCLI(t *testing.T) {
	tmp := t.TempDir()
	privPath := filepath.Join(tmp, "ota.key")
	pubPath := filepath.Join(tmp, "ota.pub")

	var kgOut bytes.Buffer
	if err := runOTAKeygen([]string{"--priv", privPath, "--pub", pubPath}, &kgOut); err != nil {
		t.Fatalf("runOTAKeygen failed: %v", err)
	}
	privRaw, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	pubRaw, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	// Never print private key material to stdout.
	if strings.Contains(kgOut.String(), strings.TrimSpace(string(privRaw))) {
		t.Fatalf("ota keygen output leaked private key material")
	}

	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 mode on private key, got %o", info.Mode().Perm())
	}

	distDir := filepath.Join(tmp, "dist")
	binDir := filepath.Join(distDir, "linux-amd64")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "aethermesh"), []byte("dummy-binary-payload"), 0o755); err != nil {
		t.Fatal(err)
	}

	manifestOut := filepath.Join(tmp, "manifest.json")
	var signOut bytes.Buffer
	if err := runOTASign([]string{"--key", privPath, "--version", "1.2.3", "--dir", distDir, "--out", manifestOut}, &signOut); err != nil {
		t.Fatalf("runOTASign failed: %v", err)
	}
	mBytes, err := os.ReadFile(manifestOut)
	if err != nil {
		t.Fatal(err)
	}
	var m protocol.OTAManifest
	if err := json.Unmarshal(mBytes, &m); err != nil {
		t.Fatal(err)
	}
	pubKey, err := mesh.ParseOTAPublicKeyHex(string(pubRaw))
	if err != nil {
		t.Fatal(err)
	}
	if !mesh.VerifyOTAManifestEd25519(pubKey, m) {
		t.Fatalf("signed manifest failed Ed25519 verification")
	}
}
