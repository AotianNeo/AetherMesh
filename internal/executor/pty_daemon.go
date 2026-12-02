package executor

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const ptyDaemonScrollbackLimit = 256 * 1024

type ptyDaemonMeta struct {
	PTYID     string `json:"pty_id"`
	Shell     string `json:"shell"`
	Cwd       string `json:"cwd"`
	PID       int    `json:"pid"`
	Addr      string `json:"addr"`
	Token     string `json:"token"`
	CreatedAt int64  `json:"created_at"`
}

type ptyIPCFrame struct {
	Type             string         `json:"type"`
	Token            string         `json:"token,omitempty"`
	Meta             *ptyDaemonMeta `json:"meta,omitempty"`
	DataBase64       string         `json:"data_b64,omitempty"`
	ScrollbackBase64 string         `json:"scrollback_b64,omitempty"`
	Cols             int            `json:"cols,omitempty"`
	Rows             int            `json:"rows,omitempty"`
	ExitCode         int            `json:"exit_code,omitempty"`
	Error            string         `json:"error,omitempty"`
}

type ptyDaemonClient struct {
	conn net.Conn
	mu   sync.Mutex
	enc  *json.Encoder
}

func (c *ptyDaemonClient) send(f ptyIPCFrame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return c.enc.Encode(f)
}

type ptyDaemonServer struct {
	meta       ptyDaemonMeta
	metaPath   string
	handle     PTYHandle
	ln         net.Listener
	mu         sync.Mutex
	clients    map[*ptyDaemonClient]struct{}
	scrollback []byte
	exited     bool
	exitCode   int
	exitErr    string
}

func (d *ptyDaemonServer) appendAndBroadcast(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	b64 := base64.StdEncoding.EncodeToString(chunk)

	d.mu.Lock()
	d.scrollback = append(d.scrollback, chunk...)
	if len(d.scrollback) > ptyDaemonScrollbackLimit {
		excess := len(d.scrollback) - ptyDaemonScrollbackLimit
		d.scrollback = append([]byte(nil), d.scrollback[excess:]...)
	}
	clients := make([]*ptyDaemonClient, 0, len(d.clients))
	for c := range d.clients {
		clients = append(clients, c)
	}
	d.mu.Unlock()

	frame := ptyIPCFrame{Type: "output", DataBase64: b64}
	for _, c := range clients {
		if err := c.send(frame); err != nil {
			d.removeClient(c)
		}
	}
}

func (d *ptyDaemonServer) removeClient(c *ptyDaemonClient) {
	d.mu.Lock()
	delete(d.clients, c)
	d.mu.Unlock()
	_ = c.conn.Close()
}

func (d *ptyDaemonServer) broadcastExit(code int, errMsg string) {
	d.mu.Lock()
	d.exited = true
	d.exitCode = code
	d.exitErr = errMsg
	clients := make([]*ptyDaemonClient, 0, len(d.clients))
	for c := range d.clients {
		clients = append(clients, c)
	}
	d.mu.Unlock()

	frame := ptyIPCFrame{Type: "exit", ExitCode: code, Error: errMsg}
	for _, c := range clients {
		_ = c.send(frame)
		_ = c.conn.Close()
	}
}

func (d *ptyDaemonServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	// First frame must authenticate within 5s.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if !scanner.Scan() {
		return
	}
	var authFrame ptyIPCFrame
	if err := json.Unmarshal(scanner.Bytes(), &authFrame); err != nil || authFrame.Type != "auth" || subtle.ConstantTimeCompare([]byte(authFrame.Token), []byte(d.meta.Token)) != 1 {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	client := &ptyDaemonClient{
		conn: conn,
		enc:  json.NewEncoder(conn),
	}

	d.mu.Lock()
	replay := make([]byte, len(d.scrollback))
	copy(replay, d.scrollback)
	exited := d.exited
	exitCode := d.exitCode
	exitErr := d.exitErr
	metaCopy := d.meta
	if !exited {
		d.clients[client] = struct{}{}
	}
	d.mu.Unlock()

	if err := client.send(ptyIPCFrame{
		Type:             "hello",
		Meta:             &metaCopy,
		ScrollbackBase64: base64.StdEncoding.EncodeToString(replay),
	}); err != nil {
		d.removeClient(client)
		return
	}
	if exited {
		_ = client.send(ptyIPCFrame{Type: "exit", ExitCode: exitCode, Error: exitErr})
		return
	}

	defer d.removeClient(client)
	for scanner.Scan() {
		var f ptyIPCFrame
		if err := json.Unmarshal(scanner.Bytes(), &f); err != nil {
			continue
		}
		switch f.Type {
		case "input":
			if raw, err := base64.StdEncoding.DecodeString(f.DataBase64); err == nil && len(raw) > 0 {
				_, _ = d.handle.Write(raw)
			}
		case "resize":
			if f.Cols > 0 && f.Rows > 0 {
				_ = d.handle.Resize(f.Cols, f.Rows)
			}
		case "ping":
			_ = client.send(ptyIPCFrame{Type: "pong"})
		case "kill":
			_ = d.handle.Close()
			return
		}
	}
}

// RunPTYDaemon starts a detached PTY host process with a 256KB scrollback buffer
// and a token-authenticated localhost IPC socket so AetherMesh crashes/restarts
// never terminate active interactive terminal sessions.
func RunPTYDaemon(id, shell, cwd string, cols, rows int, metaPath string) error {
	return runPTYDaemonCore(id, shell, cwd, cols, rows, metaPath, false)
}

// StartPTYDaemonInProcess starts the same localhost IPC PTY daemon inside the
// current process (used as an automatic fallback on mobile sandboxes where
// re-executing the host binary is unavailable).
func StartPTYDaemonInProcess(id, shell, cwd string, cols, rows int, metaPath string) error {
	return runPTYDaemonCore(id, shell, cwd, cols, rows, metaPath, true)
}

func runPTYDaemonCore(id, shell, cwd string, cols, rows int, metaPath string, inProcess bool) error {
	if id == "" || metaPath == "" {
		return fmt.Errorf("id and meta path are required")
	}
	if !inProcess {
		ignorePTYDaemonSignals()
	}

	if cols <= 0 {
		cols = 100
	}
	if rows <= 0 {
		rows = 30
	}

	h, shellUsed, cwdUsed, err := startPlatformPTY(shell, cwd, cols, rows)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = h.Close()
		return err
	}

	tokBytes := make([]byte, 32)
	if _, err := rand.Read(tokBytes); err != nil {
		_ = ln.Close()
		_ = h.Close()
		return err
	}

	meta := ptyDaemonMeta{
		PTYID:     id,
		Shell:     shellUsed,
		Cwd:       cwdUsed,
		PID:       os.Getpid(),
		Addr:      ln.Addr().String(),
		Token:     hex.EncodeToString(tokBytes),
		CreatedAt: time.Now().UnixMilli(),
	}

	if err := os.MkdirAll(filepath.Dir(metaPath), 0o700); err != nil {
		_ = ln.Close()
		_ = h.Close()
		return err
	}
	rawMeta, err := json.Marshal(meta)
	if err != nil {
		_ = ln.Close()
		_ = h.Close()
		return err
	}
	tmpPath := metaPath + ".tmp"
	if err := os.WriteFile(tmpPath, rawMeta, 0o600); err != nil {
		_ = ln.Close()
		_ = h.Close()
		return err
	}
	if err := os.Rename(tmpPath, metaPath); err != nil {
		_ = os.Remove(tmpPath)
		_ = ln.Close()
		_ = h.Close()
		return err
	}

	srv := &ptyDaemonServer{
		meta:     meta,
		metaPath: metaPath,
		handle:   h,
		ln:       ln,
		clients:  make(map[*ptyDaemonClient]struct{}),
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConn(conn)
		}
	}()

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 8192)
		for {
			n, err := h.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				srv.appendAndBroadcast(chunk)
			}
			if err != nil {
				return
			}
		}
	}()

	waitAndCleanup := func() {
		ctx := context.Background()
		exitCode, waitErr := h.Wait(ctx)
		select {
		case <-readDone:
		case <-time.After(80 * time.Millisecond):
		}
		_ = h.Close()
		select {
		case <-readDone:
		case <-time.After(200 * time.Millisecond):
		}

		errMsg := ""
		if waitErr != nil && !errors.Is(waitErr, context.Canceled) {
			errMsg = waitErr.Error()
		}
		srv.broadcastExit(exitCode, errMsg)
		_ = ln.Close()
		_ = os.Remove(metaPath)
	}

	if inProcess {
		go waitAndCleanup()
		return nil
	}
	waitAndCleanup()
	return nil
}
