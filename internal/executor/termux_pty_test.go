//go:build !router

package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"aethermesh/internal/protocol"
)

func startMockTermuxSSHD(t *testing.T, authorizedPub string) (addr string, resizeCh chan [2]int, cleanup func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	wantKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedPub))
	if err != nil {
		t.Fatalf("parse authorized key: %v", err)
	}
	wantBytes := wantKey.Marshal()

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), wantBytes) {
				return &ssh.Permissions{}, nil
			}
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock sshd: %v", err)
	}
	resizeCh = make(chan [2]int, 4)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				sconn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go func(c ssh.Channel, in <-chan *ssh.Request) {
						defer c.Close()
						for req := range in {
							switch req.Type {
							case "pty-req":
								_ = req.Reply(true, nil)
							case "window-change":
								if len(req.Payload) >= 8 {
									w := int(binary.BigEndian.Uint32(req.Payload[0:4]))
									h := int(binary.BigEndian.Uint32(req.Payload[4:8]))
									select {
									case resizeCh <- [2]int{w, h}:
									default:
									}
								}
								_ = req.Reply(true, nil)
							case "shell":
								_ = req.Reply(true, nil)
								go func() {
									_, _ = c.Write([]byte("TERMUX_WELCOME\r\n"))
									buf := make([]byte, 1024)
									for {
										n, rerr := c.Read(buf)
										if n > 0 {
											line := string(buf[:n])
											_, _ = c.Write([]byte("ECHO:" + line))
											if strings.Contains(line, "exit") {
												var exitPayload [4]byte
												binary.BigEndian.PutUint32(exitPayload[:], 0)
												_, _ = c.SendRequest("exit-status", false, exitPayload[:])
												_ = c.Close()
												return
											}
										}
										if rerr != nil {
											return
										}
									}
								}()
							case "exec":
								_ = req.Reply(true, nil)
								var payload struct{ Cmd string }
								_ = ssh.Unmarshal(req.Payload, &payload)
								_, _ = c.Write([]byte("EXEC_OK:" + payload.Cmd + "\n"))
								var exitPayload [4]byte
								binary.BigEndian.PutUint32(exitPayload[:], 0)
								_, _ = c.SendRequest("exit-status", false, exitPayload[:])
								_ = c.Close()
								return
							default:
								_ = req.Reply(false, nil)
							}
						}
					}(ch, chReqs)
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), resizeCh, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestTermuxSSHPTYAndExecEndToEnd(t *testing.T) {
	dir := t.TempDir()
	pubLine, _, err := EnsureTermuxSSHKey(dir)
	if err != nil {
		t.Fatalf("EnsureTermuxSSHKey: %v", err)
	}
	if !strings.HasPrefix(pubLine, "ssh-ed25519 ") {
		t.Fatalf("unexpected pubkey format: %q", pubLine)
	}

	// Non-loopback addresses must be strictly rejected.
	if _, err := SaveTermuxConfig(dir, TermuxConfig{HostPort: "192.168.1.2:8022"}); err == nil {
		t.Fatal("expected non-loopback host_port to be rejected")
	}

	addr, resizeCh, cleanup := startMockTermuxSSHD(t, pubLine)
	defer cleanup()

	if _, err := SaveTermuxConfig(dir, TermuxConfig{HostPort: addr}); err != nil {
		t.Fatalf("SaveTermuxConfig: %v", err)
	}

	st := ProbeTermuxStatus(dir)
	if !st.SSHReachable || st.Mode != "ssh" {
		t.Fatalf("expected ssh reachable status, got %+v", st)
	}

	h, shellUsed, cwdUsed, err := startTermuxSSHPTY(dir, "", 100, 30)
	if err != nil {
		t.Fatalf("startTermuxSSHPTY: %v", err)
	}
	defer h.Close()
	if !strings.HasPrefix(shellUsed, "termux-ssh (") {
		t.Fatalf("unexpected shellUsed: %q", shellUsed)
	}
	if cwdUsed != defaultTermuxHome {
		t.Fatalf("unexpected cwdUsed: %q", cwdUsed)
	}

	// Verify Resize passes (rows, cols) to SSH WindowChange so server sees cols=132, rows=43.
	if err := h.Resize(132, 43); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	select {
	case wh := <-resizeCh:
		if wh[0] != 132 || wh[1] != 43 {
			t.Fatalf("window-change mismatch: got cols=%d rows=%d want cols=132 rows=43", wh[0], wh[1])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for window-change event")
	}

	if _, err := h.Write([]byte("hello-termux\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	outBuf := make([]byte, 0, 256)
	tmp := make([]byte, 128)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		n, rerr := h.Read(tmp)
		if n > 0 {
			outBuf = append(outBuf, tmp[:n]...)
			if strings.Contains(string(outBuf), "ECHO:hello-termux") {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	if !strings.Contains(string(outBuf), "TERMUX_WELCOME") || !strings.Contains(string(outBuf), "ECHO:hello-termux") {
		t.Fatalf("unexpected PTY output: %q", string(outBuf))
	}

	_, _ = h.Write([]byte("exit\n"))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	code, werr := h.Wait(ctx)
	if werr != nil || code != 0 {
		t.Fatalf("Wait got code=%d err=%v", code, werr)
	}

	// Verify one-shot Exec via Termux SSH.
	execRes, ok := execViaTermuxSSH(context.Background(), dir, protocol.ExecRequest{Command: "uname -m"}, 4096)
	if !ok {
		t.Fatal("expected execViaTermuxSSH to succeed")
	}
	if execRes.ExitCode != 0 || !strings.Contains(execRes.Stdout, "EXEC_OK:") {
		t.Fatalf("unexpected exec response: %+v", execRes)
	}
}
