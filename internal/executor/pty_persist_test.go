package executor

import (
	"encoding/base64"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"aethermesh/internal/protocol"
)

func TestPTYDaemonSurvivesSupervisorCrashAndMultiSubscriber(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell assertion in this test targets Unix")
	}

	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "aethermesh-test-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../../cmd/aethermesh")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build test binary: %v\n%s", err, string(out))
	}

	metaDir := filepath.Join(tmpDir, "pty-meta")

	var mu1 sync.Mutex
	out1 := make(map[string]*strings.Builder)
	sup1 := NewPTYSupervisorWithDir(
		metaDir,
		binPath,
		func(subs []string, ptyID, dataB64 string) {
			raw, _ := base64.StdEncoding.DecodeString(dataB64)
			mu1.Lock()
			for _, s := range subs {
				if out1[s] == nil {
					out1[s] = &strings.Builder{}
				}
				out1[s].Write(raw)
			}
			mu1.Unlock()
		},
		nil,
	)

	opened, err := sup1.Open("device-A", protocol.PTYOpenRequest{
		Shell: "sh",
		Cols:  100,
		Rows:  30,
	})
	if err != nil {
		t.Fatalf("Open PTY failed: %v", err)
	}

	cmd1 := base64.StdEncoding.EncodeToString([]byte("echo CRASH_PROOF_OK\n"))
	if err := sup1.WriteInput(opened.PTYID, "device-A", cmd1); err != nil {
		t.Fatalf("WriteInput on sup1 failed: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu1.Lock()
		got := ""
		if out1["device-A"] != nil {
			got = out1["device-A"].String()
		}
		mu1.Unlock()
		if strings.Contains(got, "CRASH_PROOF_OK") {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	// Simulate AetherMesh crash / restart: detach supervisor 1 without killing daemon.
	sup1.DetachAll()

	var mu2 sync.Mutex
	out2 := make(map[string]*strings.Builder)
	sup2 := NewPTYSupervisorWithDir(
		metaDir,
		binPath,
		func(subs []string, ptyID, dataB64 string) {
			raw, _ := base64.StdEncoding.DecodeString(dataB64)
			mu2.Lock()
			for _, s := range subs {
				if out2[s] == nil {
					out2[s] = &strings.Builder{}
				}
				out2[s].Write(raw)
			}
			mu2.Unlock()
		},
		nil,
	)
	defer sup2.DetachAll()

	sessions := sup2.List("device-A")
	if len(sessions) != 1 || sessions[0].PTYID != opened.PTYID || !sessions[0].Alive {
		t.Fatalf("expected 1 surviving session %s for creator device-A, got %+v", opened.PTYID, sessions)
	}
	if unauthList := sup2.List("device-B"); len(unauthList) != 0 {
		t.Fatalf("expected 0 sessions for unauthorized device-B, got %+v", unauthList)
	}
	if _, err := sup2.Attach(opened.PTYID, "device-B", 100, 30); err == nil {
		t.Fatalf("expected unauthorized Attach for device-B to fail")
	}
	if err := sup2.WriteInput(opened.PTYID, "device-B", cmd1); err == nil {
		t.Fatalf("expected unauthorized WriteInput for device-B to fail")
	}
	if err := sup2.ResizeFor(opened.PTYID, "device-B", 80, 24); err == nil {
		t.Fatalf("expected unauthorized ResizeFor for device-B to fail")
	}
	if err := sup2.AuthorizeSubscriber(opened.PTYID, "device-B", "device-C"); err == nil {
		t.Fatalf("expected non-creator device-B AuthorizeSubscriber to fail")
	}

	if err := sup2.AuthorizeSubscriber(opened.PTYID, "device-A", "device-B"); err != nil {
		t.Fatalf("AuthorizeSubscriber device-B failed: %v", err)
	}
	if err := sup2.AuthorizeSubscriber(opened.PTYID, "device-A", "device-C"); err != nil {
		t.Fatalf("AuthorizeSubscriber device-C failed: %v", err)
	}
	if authList := sup2.List("device-B"); len(authList) != 1 || authList[0].PTYID != opened.PTYID {
		t.Fatalf("expected authorized device-B to list session %s, got %+v", opened.PTYID, authList)
	}

	attB, err := sup2.Attach(opened.PTYID, "device-B", 100, 30)
	if err != nil {
		t.Fatalf("Attach device-B failed: %v", err)
	}
	replayB, _ := base64.StdEncoding.DecodeString(attB.ScrollbackBase64)
	if !strings.Contains(string(replayB), "CRASH_PROOF_OK") {
		t.Fatalf("expected scrollback replay to contain CRASH_PROOF_OK, got %q", string(replayB))
	}

	if _, err := sup2.Attach(opened.PTYID, "device-C", 100, 30); err != nil {
		t.Fatalf("Attach device-C failed: %v", err)
	}

	cmd2 := base64.StdEncoding.EncodeToString([]byte("echo MULTI_DEVICE_OK\n"))
	if err := sup2.WriteInput(opened.PTYID, "device-B", cmd2); err != nil {
		t.Fatalf("WriteInput from device-B failed: %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	var gotB, gotC string
	for time.Now().Before(deadline) {
		mu2.Lock()
		if out2["device-B"] != nil {
			gotB = out2["device-B"].String()
		}
		if out2["device-C"] != nil {
			gotC = out2["device-C"].String()
		}
		mu2.Unlock()
		if strings.Contains(gotB, "MULTI_DEVICE_OK") && strings.Contains(gotC, "MULTI_DEVICE_OK") {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !strings.Contains(gotB, "MULTI_DEVICE_OK") || !strings.Contains(gotC, "MULTI_DEVICE_OK") {
		t.Fatalf("expected both device-B and device-C to receive MULTI_DEVICE_OK; B=%q C=%q", gotB, gotC)
	}

	if err := sup2.CloseFor(opened.PTYID, "device-B"); err == nil {
		t.Fatalf("expected non-creator CloseFor to fail")
	}
	if err := sup2.CloseFor(opened.PTYID, "device-A"); err != nil {
		t.Fatalf("expected creator CloseFor to succeed, got %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if after := sup2.List("device-A"); len(after) != 0 {
		t.Fatalf("expected 0 sessions after Close, got %+v", after)
	}
}
