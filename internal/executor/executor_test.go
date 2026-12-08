package executor

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"aethermesh/internal/protocol"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

func TestEngineSysInfoAndExecFeatures(t *testing.T) {
	eng := NewEngine()
	info := eng.SysInfo(protocol.ConnInfo{Transport: "p2p", DirectP2P: true})
	if info.OS != runtime.GOOS || info.Arch != runtime.GOARCH || info.PID <= 0 || len(info.AvailableShells) == 0 || info.DefaultShell == "" {
		t.Fatalf("unexpected SysInfo: %+v", info)
	}
	if info.Connection.Transport != "p2p" || !info.Connection.DirectP2P {
		t.Fatalf("expected ConnInfo preserved, got %+v", info.Connection)
	}

	// Normal command with custom env + sanitized invalid env keys
	res := eng.Exec(context.Background(), protocol.ExecRequest{
		Command: "printf '%s' \"$AM_TEST_VAR\"",
		Shell:   "sh",
		Env: map[string]string{
			"AM_TEST_VAR": "hello-exec",
			"BAD=KEY":     "ignored",
			"NUL\x00KEY":  "ignored",
			"BAD_VAL":     "a\x00b",
			"":            "empty",
		},
	})
	if runtime.GOOS != "windows" {
		if res.ExitCode != 0 || res.Stdout != "hello-exec" {
			t.Fatalf("unexpected Exec result: %+v", res)
		}
	}

	// Non-zero exit code + stderr
	if runtime.GOOS != "windows" {
		resErr := eng.Exec(context.Background(), protocol.ExecRequest{
			Command: "echo err-msg >&2; exit 17",
			Shell:   "sh",
		})
		if resErr.ExitCode != 17 || !strings.Contains(resErr.Stderr, "err-msg") {
			t.Fatalf("expected exit 17 + stderr, got %+v", resErr)
		}

		// Output truncation
		resTrunc := eng.Exec(context.Background(), protocol.ExecRequest{
			Command:        "head -c 512 /dev/zero | tr '\\0' 'X'",
			Shell:          "sh",
			MaxOutputBytes: 64,
		})
		if !resTrunc.Truncated || len(resTrunc.Stdout) != 64 {
			t.Fatalf("expected truncated 64-byte output, got len=%d trunc=%v", len(resTrunc.Stdout), resTrunc.Truncated)
		}

		// Timeout termination (must complete promptly even with background child)
		start := time.Now()
		resTO := eng.Exec(context.Background(), protocol.ExecRequest{
			Command:    "sleep 20",
			Shell:      "sh",
			TimeoutSec: 1,
		})
		elapsed := time.Since(start)
		if !resTO.TimedOut || elapsed > 5*time.Second {
			t.Fatalf("expected prompt timeout, got timedOut=%v elapsed=%v res=%+v", resTO.TimedOut, elapsed, resTO)
		}
	}
}

func TestSessionManagerStatefulCwdExitCodeAndDeletedDirRecovery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell command assertions")
	}
	eng := NewEngine()

	// Invalid initial cwd must fail
	if _, err := eng.SessionCreate(protocol.SessionCreateRequest{Cwd: "/nonexistent-dir-xyz-999"}); err == nil {
		t.Fatal("expected error for nonexistent session cwd")
	}

	baseDir := t.TempDir()
	subDir := filepath.Join(baseDir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}

	sess, err := eng.SessionCreate(protocol.SessionCreateRequest{
		Shell: "sh",
		Cwd:   baseDir,
		Env:   map[string]string{"SESS_TOKEN": "persist-ok"},
	})
	if err != nil || sess.SessionID == "" {
		t.Fatalf("SessionCreate failed: %+v err=%v", sess, err)
	}

	// Step 1: cd into subDir and emit non-zero exit code (must preserve BOTH cwd and exit code!)
	r1, err := eng.SessionExec(context.Background(), protocol.SessionExecRequest{
		SessionID: sess.SessionID,
		Command:   "cd sub && echo \"$SESS_TOKEN\" && (exit 9)",
	})
	if err != nil {
		t.Fatalf("SessionExec 1: %v", err)
	}
	if r1.ExitCode != 9 || strings.TrimSpace(r1.Stdout) != "persist-ok" {
		t.Fatalf("expected exit=9 stdout=persist-ok, got %+v", r1)
	}
	realSub, _ := filepath.EvalSymlinks(subDir)
	realGot, _ := filepath.EvalSymlinks(r1.Cwd)
	if realGot != realSub {
		t.Fatalf("expected updated cwd %q, got %q", realSub, realGot)
	}

	// Step 2: delete subDir externally; SessionExec must self-heal instead of permanently bricking the session!
	if err := os.RemoveAll(subDir); err != nil {
		t.Fatal(err)
	}
	r2, err := eng.SessionExec(context.Background(), protocol.SessionExecRequest{
		SessionID: sess.SessionID,
		Command:   "echo RECOVERED",
	})
	if err != nil || r2.ExitCode != 0 || strings.TrimSpace(r2.Stdout) != "RECOVERED" {
		t.Fatalf("expected self-healed session after cwd deletion, got %+v err=%v", r2, err)
	}

	eng.SessionClose(sess.SessionID)
	if _, err := eng.SessionExec(context.Background(), protocol.SessionExecRequest{
		SessionID: sess.SessionID,
		Command:   "echo after-close",
	}); err == nil {
		t.Fatal("expected error executing on closed session")
	}
}

func TestFileReadWriteAndListBoundaries(t *testing.T) {
	eng := NewEngine()
	dir := t.TempDir()
	target := filepath.Join(dir, "a", "b", "hello.txt")

	// Validation errors
	if _, err := eng.FileWrite(protocol.FileWriteRequest{}); err == nil {
		t.Fatal("expected empty path error on FileWrite")
	}
	if _, err := eng.FileWrite(protocol.FileWriteRequest{Path: "bad\x00path"}); err == nil {
		t.Fatal("expected NUL path error on FileWrite")
	}
	if _, err := eng.FileWrite(protocol.FileWriteRequest{Path: target, ContentBase64: "%%%bad%%%"}); err == nil {
		t.Fatal("expected base64 error on FileWrite")
	}

	// Write + Append
	w1, err := eng.FileWrite(protocol.FileWriteRequest{
		Path:          target,
		ContentBase64: base64.StdEncoding.EncodeToString([]byte("Hello ")),
		CreateDirs:    true,
	})
	if err != nil || w1.BytesWritten != 6 {
		t.Fatalf("FileWrite 1 failed: %+v err=%v", w1, err)
	}
	w2, err := eng.FileWrite(protocol.FileWriteRequest{
		Path:          target,
		ContentBase64: base64.StdEncoding.EncodeToString([]byte("World!")),
		Append:        true,
	})
	if err != nil || w2.BytesWritten != 6 {
		t.Fatalf("FileWrite append failed: %+v err=%v", w2, err)
	}

	// Full read + truncated read + directory error + NUL error
	rFull, err := eng.FileRead(protocol.FileReadRequest{Path: target})
	if err != nil || rFull.Truncated || rFull.Size != 12 {
		t.Fatalf("FileRead full failed: %+v err=%v", rFull, err)
	}
	raw, _ := base64.StdEncoding.DecodeString(rFull.ContentBase64)
	if string(raw) != "Hello World!" {
		t.Fatalf("unexpected FileRead content: %q", string(raw))
	}

	rTrunc, err := eng.FileRead(protocol.FileReadRequest{Path: target, MaxBytes: 5})
	if err != nil || !rTrunc.Truncated {
		t.Fatalf("expected truncated FileRead, got %+v err=%v", rTrunc, err)
	}
	rawTrunc, _ := base64.StdEncoding.DecodeString(rTrunc.ContentBase64)
	if string(rawTrunc) != "Hello" {
		t.Fatalf("unexpected truncated content: %q", string(rawTrunc))
	}

	if _, err := eng.FileRead(protocol.FileReadRequest{Path: filepath.Dir(target)}); err == nil {
		t.Fatal("expected error reading a directory")
	}
	if _, err := eng.FileRead(protocol.FileReadRequest{Path: "bad\x00path"}); err == nil {
		t.Fatal("expected error on NUL path")
	}

	// FileList
	listed, err := eng.FileList(protocol.FileListRequest{Path: filepath.Join(dir, "a")})
	if err != nil || len(listed.Entries) != 1 || listed.Entries[0].Name != "b" || !listed.Entries[0].IsDir {
		t.Fatalf("unexpected FileList: %+v err=%v", listed, err)
	}
	if _, err := eng.FileList(protocol.FileListRequest{Path: "bad\x00dir"}); err == nil {
		t.Fatal("expected FileList NUL path error")
	}
}

func TestDecodeOutputGB18030AndPowerShellUTF16Encoding(t *testing.T) {
	if got := decodeOutput(nil); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}
	// Strip UTF-8 BOM
	bomUTF8 := append([]byte{0xEF, 0xBB, 0xBF}, []byte("正常UTF8")...)
	if got := decodeOutput(bomUTF8); got != "正常UTF8" {
		t.Fatalf("BOM strip failed: %q", got)
	}
	// GB18030 / GBK encoded Chinese console output (Windows cmd.exe CP936 simulation)
	gbkBytes, _, err := transform.Bytes(simplifiedchinese.GB18030.NewEncoder(), []byte("拒绝访问：管理员权限"))
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeOutput(gbkBytes); got != "拒绝访问：管理员权限" {
		t.Fatalf("GB18030 decode mismatch: got %q", got)
	}

	// Verify encodePowerShellCommand produces valid Base64 UTF-16LE with UTF-8 console preamble
	script := `Write-Output "你好 PowerShell"`
	encoded := encodePowerShellCommand(script)
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw)%2 != 0 {
		t.Fatalf("invalid base64 UTF-16LE payload: len=%d err=%v", len(raw), err)
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	decodedScript := string(utf16.Decode(u16))
	if !strings.Contains(decodedScript, "[Console]::OutputEncoding") || !strings.HasSuffix(decodedScript, script) {
		t.Fatalf("unexpected decoded PowerShell command: %q", decodedScript)
	}
}

func TestPTYManagerInProcessAndTermuxQuotingSafety(t *testing.T) {
	// Verify BuildTermuxSetupCommand neutralizes single quotes, command substitutions, and newlines
	maliciousKey := "ssh-ed25519 AAAAC3Nza ' && touch /tmp/pwn $(id) `uname`\nsecond-line"
	cmd := BuildTermuxSetupCommand(maliciousKey)
	if strings.Contains(cmd, "\n") {
		t.Fatalf("setup command must remain single-line, got %q", cmd)
	}
	if !strings.Contains(cmd, `'\''`) {
		t.Fatalf("expected POSIX single-quote escaping in setup command, got %q", cmd)
	}
	if gotEmpty := BuildTermuxSetupCommand("   "); gotEmpty != "pkg install -y openssh && sshd" {
		t.Fatalf("unexpected empty setup cmd: %q", gotEmpty)
	}

	// Verify validateLoopbackHostPort variants
	if hp, err := validateLoopbackHostPort("8022"); err != nil || hp != "127.0.0.1:8022" {
		t.Fatalf("plain port failed: hp=%q err=%v", hp, err)
	}
	if hp, err := validateLoopbackHostPort("localhost:9022"); err != nil || hp != "127.0.0.1:9022" {
		t.Fatalf("localhost failed: hp=%q err=%v", hp, err)
	}
	if hp, err := validateLoopbackHostPort("[::1]:8022"); err != nil || hp != "[::1]:8022" {
		t.Fatalf("ipv6 loopback failed: hp=%q err=%v", hp, err)
	}
	for _, bad := range []string{"0.0.0.0:8022", "8.8.8.8:22", "127.0.0.1:0", "127.0.0.1:99999", "not-a-host-port"} {
		if hp, err := validateLoopbackHostPort(bad); err == nil {
			t.Fatalf("expected %q to fail loopback validation, got %q", bad, hp)
		}
	}

	// Verify ensureAndroidEnv PATH injection
	env1 := ensureAndroidEnv([]string{"HOME=/data"})
	if len(env1) != 2 || !strings.Contains(env1[1], "/system/bin") {
		t.Fatalf("unexpected ensureAndroidEnv without PATH: %v", env1)
	}
	env2 := ensureAndroidEnv([]string{"PATH=/usr/local/bin"})
	if env2[0] != "PATH=/usr/local/bin:/system/bin:/system/xbin" {
		t.Fatalf("unexpected ensureAndroidEnv with PATH: %v", env2)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// Exercise PTYManager lifecycle (Open, WriteInput, Resize, Close, CloseAll)
	var mu sync.Mutex
	var out strings.Builder
	exitedCh := make(chan int, 1)
	mgr := NewPTYManager(
		func(_ string, data []byte) {
			mu.Lock()
			out.Write(data)
			mu.Unlock()
		},
		func(_ string, code int, _ string) {
			select {
			case exitedCh <- code:
			default:
			}
		},
	)
	defer mgr.CloseAll()

	if err := mgr.WriteInput("missing", ""); err == nil {
		t.Fatal("expected error for unknown PTY ID")
	}
	if err := mgr.Resize("missing", 80, 24); err == nil {
		t.Fatal("expected error resizing unknown PTY ID")
	}

	opened, err := mgr.Open(protocol.PTYOpenRequest{Shell: "sh", Cols: 0, Rows: 0})
	if err != nil {
		t.Fatalf("PTYManager.Open: %v", err)
	}
	if err := mgr.Resize(opened.PTYID, 100, 40); err != nil {
		t.Fatalf("PTYManager.Resize: %v", err)
	}
	if err := mgr.WriteInput(opened.PTYID, "%%%bad-b64%%%"); err == nil {
		t.Fatal("expected base64 error")
	}
	if err := mgr.WriteInput(opened.PTYID, base64.StdEncoding.EncodeToString([]byte("echo PTY_MGR_OK\nexit\n"))); err != nil {
		t.Fatalf("PTYManager.WriteInput: %v", err)
	}

	select {
	case <-exitedCh:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for PTY exit callback")
	}
	mu.Lock()
	gotOut := out.String()
	mu.Unlock()
	if !strings.Contains(gotOut, "PTY_MGR_OK") {
		t.Fatalf("expected PTY output to contain PTY_MGR_OK, got %q", gotOut)
	}
	// Double-close must be safe and idempotent.
	mgr.Close(opened.PTYID)
	mgr.CloseAll()

	// Exercise in-process PTYSupervisor fallback (daemonBin == ""), startPipeShell, prefixedPTYHandle, and TermuxStateDir.
	stateDir := t.TempDir()
	t.Setenv("AETHERMESH_DATA_DIR", stateDir)
	if got := TermuxStateDir(); got != stateDir {
		t.Fatalf("TermuxStateDir() = %q, want %q", got, stateDir)
	}
	if _, err := SaveTermuxConfig(stateDir, TermuxConfig{HostPort: "8022", Disabled: true}); err != nil {
		t.Fatalf("SaveTermuxConfig disabled: %v", err)
	}
	if st := ProbeTermuxStatus(stateDir); !st.Disabled || st.Mode != "disabled" {
		t.Fatalf("expected disabled TermuxStatus, got %+v", st)
	}

	ph, err := startPipeShell("/bin/sh", t.TempDir(), os.Environ())
	if err != nil {
		t.Fatalf("startPipeShell: %v", err)
	}
	pref := &prefixedPTYHandle{inner: ph, prefix: []byte("BANNER:")}
	small := make([]byte, 4)
	n1, _ := pref.Read(small)
	s1 := string(small[:n1])
	n2, _ := pref.Read(small)
	s2 := string(small[:n2])
	if s1+s2 != "BANNER:" {
		t.Fatalf("unexpected prefixedPTYHandle banner read: %q%q", s1, s2)
	}
	_ = pref.Resize(80, 24)
	_, _ = pref.Write([]byte("exit\n"))
	_, _ = pref.Wait(context.Background())
	_ = pref.Close()

	inProcMeta := filepath.Join(t.TempDir(), "inproc-meta")
	inProcSup := &PTYSupervisor{
		metaDir: inProcMeta,
		conns:   make(map[string]*supervisedPTY),
		acls:    make(map[string]*ptyACL),
	}
	inOpened, err := inProcSup.Open("owner-1", protocol.PTYOpenRequest{Shell: "sh", Cols: 80, Rows: 24})
	if err != nil {
		t.Fatalf("in-process PTYSupervisor.Open: %v", err)
	}
	if err := inProcSup.ResizeFor(inOpened.PTYID, "owner-1", 100, 30); err != nil {
		t.Fatalf("in-process ResizeFor: %v", err)
	}
	if err := inProcSup.CloseFor(inOpened.PTYID, "owner-1"); err != nil {
		t.Fatalf("in-process CloseFor: %v", err)
	}
}
