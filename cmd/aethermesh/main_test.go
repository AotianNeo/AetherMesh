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

	// Out-of-range or non-numeric ports MUST be rejected.
	for _, badPortAddr := range []string{"127.0.0.1:70000", "127.0.0.1:-1", "127.0.0.1:notaport", "bad-addr"} {
		if err := validateAgentListenAndAuth(badPortAddr, ""); err == nil {
			t.Fatalf("expected invalid listen addr %q to be rejected", badPortAddr)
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

func TestMeshCopySpecAndCLIValidation(t *testing.T) {
	// Windows drive letters must be treated as local paths, not <node>:<path>.
	for _, localSpec := range []string{`C:\Users\admin\file.txt`, `d:/work/a.bin`, `/tmp/local.bin`, `relative/path.txt`} {
		node, p, remote := splitMeshCopySpec(localSpec)
		if remote || node != "" || p != localSpec {
			t.Fatalf("expected %q to be local, got node=%q path=%q remote=%v", localSpec, node, p, remote)
		}
	}

	node, p, remote := splitMeshCopySpec(`win-pc:C:\Temp\out.bin`)
	if !remote || node != "win-pc" || p != `C:\Temp\out.bin` {
		t.Fatalf("unexpected remote split: node=%q path=%q remote=%v", node, p, remote)
	}

	tmp := t.TempDir()
	localFile := filepath.Join(tmp, "sample.txt")
	if err := os.WriteFile(localFile, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Validation errors before socket dial:
	for _, tc := range []struct {
		src, dst string
	}{
		{localFile, filepath.Join(tmp, "dst.txt")}, // both local
		{"nodeA:/a", "nodeB:/b"},                   // both remote
		{localFile, "nodeA:"},                      // empty remote path
		{"nodeA:", filepath.Join(tmp, "dst.txt")},  // empty remote src path
		{tmp, "nodeA:/tmp/x"},                      // local source is directory
	} {
		if err := runMeshCopy(filepath.Join(tmp, "missing.sock"), tc.src, tc.dst); err == nil {
			t.Fatalf("expected runMeshCopy(%q, %q) to fail validation", tc.src, tc.dst)
		}
	}

	// Directory destination auto-resolves remote basename; symlink destination is rejected.
	resolved, err := resolveLocalCopyDestination(tmp, `C:\Users\Public\report.pdf`)
	if err != nil || resolved != filepath.Join(tmp, "report.pdf") {
		t.Fatalf("unexpected resolved destination: %q (err=%v)", resolved, err)
	}
	symTarget := filepath.Join(tmp, "secret.txt")
	_ = os.WriteFile(symTarget, []byte("keep"), 0o600)
	symLink := filepath.Join(tmp, "link.txt")
	if err := os.Symlink(symTarget, symLink); err == nil {
		if _, err := resolveLocalCopyDestination(symLink, "/etc/hosts"); err == nil {
			t.Fatalf("expected symlink destination to be rejected")
		}
		if err := writeLocalFileAtomic(symLink, []byte("overwrite"), 0o644); err == nil {
			t.Fatalf("expected writeLocalFileAtomic to reject symlink")
		}
	}

	// Atomic write creates parent directories and writes exact bytes.
	nestedOut := filepath.Join(tmp, "sub", "dir", "downloaded.bin")
	if err := writeLocalFileAtomic(nestedOut, []byte("payload-ok"), 0o644); err != nil {
		t.Fatalf("writeLocalFileAtomic failed: %v", err)
	}
	got, err := os.ReadFile(nestedOut)
	if err != nil || string(got) != "payload-ok" {
		t.Fatalf("unexpected atomic file content: %q (err=%v)", string(got), err)
	}
}

func TestBuildCLIMeshJoinConfigAndSubcommandGuards(t *testing.T) {
	t.Setenv("AETHER_KEY", "")
	t.Setenv("AETHERMESH_CODE", "")
	t.Setenv("AETHER_BOOTSTRAP", "")
	t.Setenv("AETHER_DIRECT_ADDR", "")

	// Rejects missing or weak <16-char keys, invalid transport, invalid bootstrap, negative quotas.
	for _, bad := range [][]string{
		{},
		{"--key", "too-short"},
		{"--key", "0123456789abcdef", "--transport", "invalid-proto"},
		{"--key", "0123456789abcdef", "--bootstrap", "198.51.100.1"},
		{"--key", "0123456789abcdef", "--bootstrap", ":443"},
		{"--key", "0123456789abcdef", "--direct-addr", "203.0.113.2:99999"},
		{"--key", "0123456789abcdef", "--relay-max-kbps", "-1"},
	} {
		if _, _, _, _, err := buildCLIMeshJoinConfig(bad); err == nil {
			t.Fatalf("expected buildCLIMeshJoinConfig(%v) to fail", bad)
		}
	}

	cfg, _, sockPath, enableTUN, err := buildCLIMeshJoinConfig([]string{
		"--key", "cli-mesh-secret-key-2026",
		"--name", "mac-dev",
		"--trust", "friendA:control",
		"--trust", "friendB:tcp",
		"--trust", "friendC",
		"--bootstrap", "198.51.100.20:8443",
		"--direct-addr", "203.0.113.20:8443",
		"--no-bt",
		"--hide-relay",
		"--socket", "/tmp/custom-mesh.sock",
	})
	if err != nil {
		t.Fatalf("buildCLIMeshJoinConfig valid args failed: %v", err)
	}
	if enableTUN || sockPath != "/tmp/custom-mesh.sock" || !cfg.CanRelay || !cfg.HideRelay || !cfg.PrivateOnly {
		t.Fatalf("unexpected mesh join config: enableTUN=%v sock=%q cfg=%+v", enableTUN, sockPath, cfg)
	}
	if cfg.TrustedKeys["friendA"] != "control" || cfg.TrustedKeys["friendB"] != "tcp" || cfg.TrustedKeys["friendC"] != "chat" {
		t.Fatalf("unexpected TrustedKeys map: %+v", cfg.TrustedKeys)
	}
	if len(cfg.BootstrapAddrs) != 1 || cfg.BootstrapAddrs[0] != "198.51.100.20:8443" {
		t.Fatalf("unexpected BootstrapAddrs: %v", cfg.BootstrapAddrs)
	}

	// CLI subcommand input guards (upgrade / upload / download / mesh / ota / collectDistArtifacts).
	tmp := t.TempDir()
	notPE := filepath.Join(tmp, "bad.exe")
	_ = os.WriteFile(notPE, []byte("NOT-MZ-HEADER"), 0o644)
	if err := cmdUpgrade([]string{notPE}); err == nil || !strings.Contains(err.Error(), "MZ") {
		t.Fatalf("expected cmdUpgrade non-PE error, got %v", err)
	}
	if err := cmdUpgrade([]string{tmp}); err == nil {
		t.Fatalf("expected cmdUpgrade directory error")
	}
	if err := cmdUpload([]string{tmp, "/remote/out"}); err == nil {
		t.Fatalf("expected cmdUpload directory error")
	}
	if err := cmdDownload([]string{"--max-bytes", "0", "/remote/in", filepath.Join(tmp, "out")}); err == nil {
		t.Fatalf("expected cmdDownload --max-bytes=0 error")
	}
	if err := cmdMesh(nil); err == nil || !strings.Contains(err.Error(), "cp") || !strings.Contains(err.Error(), "ota") {
		t.Fatalf("expected cmdMesh usage with cp and ota, got %v", err)
	}
	if err := cmdOTA(nil); err == nil {
		t.Fatalf("expected cmdOTA empty args error")
	}

	// collectDistArtifacts skips symlinks and rejects empty artifacts.
	emptyDist := filepath.Join(tmp, "empty-dist", "linux-arm64")
	_ = os.MkdirAll(emptyDist, 0o755)
	_ = os.WriteFile(filepath.Join(emptyDist, "aethermesh-router"), nil, 0o755)
	if _, err := collectDistArtifacts(filepath.Join(tmp, "empty-dist")); err == nil {
		t.Fatalf("expected empty artifact error from collectDistArtifacts")
	}
}
