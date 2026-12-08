package mesh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

func buildRawWriteHeader(path string, total uint64, sum [32]byte) []byte {
	pb := []byte(path)
	hdr := make([]byte, 8+len(pb)+8+32)
	copy(hdr[0:4], streamFileWriteMagic[:])
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(pb)))
	copy(hdr[8:8+len(pb)], pb)
	binary.BigEndian.PutUint64(hdr[8+len(pb):16+len(pb)], total)
	copy(hdr[16+len(pb):], sum[:])
	return hdr
}

func buildRawReadHeader(path string, maxBytes uint64) []byte {
	pb := []byte(path)
	req := make([]byte, 8+len(pb)+8)
	copy(req[0:4], streamFileReadMagic[:])
	binary.BigEndian.PutUint32(req[4:8], uint32(len(pb)))
	copy(req[8:8+len(pb)], pb)
	binary.BigEndian.PutUint64(req[8+len(pb):], maxBytes)
	return req
}

func readStreamReplyError(t *testing.T, r io.Reader) string {
	t.Helper()
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		t.Fatalf("read reply magic: %v", err)
	}
	if !bytes.Equal(magic[:], streamFileErrMagic[:]) {
		t.Fatalf("expected AEER magic, got %q (%x)", string(magic[:]), magic)
	}
	var lbuf [4]byte
	if _, err := io.ReadFull(r, lbuf[:]); err != nil {
		t.Fatalf("read AEER len: %v", err)
	}
	msg := make([]byte, binary.BigEndian.Uint32(lbuf[:]))
	if _, err := io.ReadFull(r, msg); err != nil {
		t.Fatalf("read AEER msg: %v", err)
	}
	return string(msg)
}

func TestStreamFileVirtualConnsBoundariesAndAtomicPreservation(t *testing.T) {
	// 1. IsStreamFileUnsupportedErr branches.
	if IsStreamFileUnsupportedErr(nil) {
		t.Fatal("nil error must not be unsupported")
	}
	for _, s := range []string{
		"remote dial __aether_filewrite__: connection refused",
		"address __aether_fileread__: missing port in address",
		"lookup __aether_filewrite__: no such host",
	} {
		if !IsStreamFileUnsupportedErr(errors.New(s)) {
			t.Fatalf("expected %q to match IsStreamFileUnsupportedErr", s)
		}
	}
	if IsStreamFileUnsupportedErr(errors.New("permission denied")) {
		t.Fatal("permission denied must not be classified as unsupported legacy peer")
	}

	// 2. net.Conn metadata & deadlines on both virtual conn types.
	wc := newStreamFileWriteConn()
	if wc.LocalAddr().Network() == "" || wc.RemoteAddr().String() != streamFileWriteAddr {
		t.Fatalf("unexpected writeConn addrs: %v / %v", wc.LocalAddr(), wc.RemoteAddr())
	}
	_ = wc.SetDeadline(time.Now())
	_ = wc.SetReadDeadline(time.Now())
	_ = wc.SetWriteDeadline(time.Now())
	_ = wc.Close()
	if !strings.Contains(readStreamReplyError(t, wc), "before header") {
		t.Fatal("expected close-before-header error reply")
	}
	if _, err := wc.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after Close, got %v", err)
	}

	rc := newStreamFileReadConn()
	if rc.LocalAddr().String() != streamFileReadAddr || rc.RemoteAddr().String() != streamFileReadAddr {
		t.Fatalf("unexpected readConn addrs")
	}
	_ = rc.SetDeadline(time.Now())
	_ = rc.SetReadDeadline(time.Now())
	_ = rc.SetWriteDeadline(time.Now())
	_ = rc.Close()
	if _, err := rc.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed on closed readConn, got %v", err)
	}
	if n, err := rc.Read(make([]byte, 8)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF on closed readConn, got n=%d err=%v", n, err)
	}

	// 3. streamFileWriteConn invalid framing & limits.
	for _, tc := range []struct {
		name    string
		frame   []byte
		wantSub string
	}{
		{"bad_magic", []byte("XXXX\x00\x00\x00\x04"), "invalid stream file write magic"},
		{"zero_path_len", []byte("AEFW\x00\x00\x00\x00"), "invalid target path length"},
		{"huge_path_len", []byte("AEFW\x00\x00\x20\x00"), "invalid target path length"},
		{"nul_in_path", buildRawWriteHeader("bad\x00path", 0, sha256.Sum256(nil)), "invalid stream file target path"},
		{"oversize_total", buildRawWriteHeader(filepath.Join(t.TempDir(), "x"), streamFileWriteMaxBytes+1, sha256.Sum256(nil)), "invalid stream file size"},
		{"target_is_dir", buildRawWriteHeader(t.TempDir(), 0, sha256.Sum256(nil)), "directory"},
		{"empty_file_bad_sha", buildRawWriteHeader(filepath.Join(t.TempDir(), "zero.bin"), 0, [32]byte{1, 2, 3}), "sha256 mismatch"},
	} {
		t.Run("write_"+tc.name, func(t *testing.T) {
			c := newStreamFileWriteConn()
			defer c.Close()
			// Feed byte-by-byte to exercise partial header accumulation.
			for i := 0; i < len(tc.frame); i++ {
				if _, err := c.Write(tc.frame[i : i+1]); err != nil {
					t.Fatalf("Write byte %d: %v", i, err)
				}
			}
			gotErr := readStreamReplyError(t, c)
			if !strings.Contains(gotErr, tc.wantSub) {
				t.Fatalf("got error %q, want substring %q", gotErr, tc.wantSub)
			}
		})
	}

	// 4. Pre-existing destination file MUST survive intact if overwrite fails mid-stream or on SHA-256 mismatch!
	tmpDir := t.TempDir()
	existingFile := filepath.Join(tmpDir, "important.cfg")
	origContent := []byte("original-precious-configuration-v1")
	if err := os.WriteFile(existingFile, origContent, 0o644); err != nil {
		t.Fatal(err)
	}

	// 4a: Premature close after half payload written.
	cTrunc := newStreamFileWriteConn()
	newPayload := []byte("replacement-payload-that-drops-halfway")
	hdrTrunc := buildRawWriteHeader(existingFile, uint64(len(newPayload)), sha256.Sum256(newPayload))
	_, _ = cTrunc.Write(append(hdrTrunc, newPayload[:10]...))
	_ = cTrunc.Close()
	if msg := readStreamReplyError(t, cTrunc); !strings.Contains(msg, "prematurely") {
		t.Fatalf("expected premature close error, got %q", msg)
	}
	afterTrunc, err := os.ReadFile(existingFile)
	if err != nil || !bytes.Equal(afterTrunc, origContent) {
		t.Fatalf("pre-existing file clobbered on premature close: got=%q err=%v", afterTrunc, err)
	}

	// 4b: Corrupt SHA-256 on full byte length.
	cBadSHA := newStreamFileWriteConn()
	hdrBad := buildRawWriteHeader(existingFile, uint64(len(newPayload)), sha256.Sum256([]byte("wrong")))
	_, _ = cBadSHA.Write(append(hdrBad, newPayload...))
	if msg := readStreamReplyError(t, cBadSHA); !strings.Contains(msg, "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch, got %q", msg)
	}
	_ = cBadSHA.Close()
	afterBad, err := os.ReadFile(existingFile)
	if err != nil || !bytes.Equal(afterBad, origContent) {
		t.Fatalf("pre-existing file clobbered on SHA-256 mismatch: got=%q err=%v", afterBad, err)
	}

	// Verify no leftover .aether-stream-* temp files remain in tmpDir.
	entries, _ := os.ReadDir(tmpDir)
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), ".aether-stream-") {
			t.Fatalf("leaked temp file in %s: %s", tmpDir, ent.Name())
		}
	}

	// 5. streamFileReadConn error & truncation branches.
	srcFile := filepath.Join(tmpDir, "sample.bin")
	sampleBytes := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	if err := os.WriteFile(srcFile, sampleBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		req     []byte
		wantSub string
	}{
		{"bad_magic", []byte("NOPE\x00\x00\x00\x04"), "invalid stream file read magic"},
		{"zero_len", []byte("AEFR\x00\x00\x00\x00"), "invalid read path length"},
		{"nul_path", buildRawReadHeader("a\x00b", 100), "invalid stream file read path"},
		{"missing_file", buildRawReadHeader(filepath.Join(tmpDir, "missing.bin"), 100), "no such file"},
		{"is_dir", buildRawReadHeader(tmpDir, 100), "cannot download directory"},
	} {
		t.Run("read_"+tc.name, func(t *testing.T) {
			c := newStreamFileReadConn()
			defer c.Close()
			for i := 0; i < len(tc.req); i++ {
				_, _ = c.Write(tc.req[i : i+1])
			}
			gotErr := readStreamReplyError(t, c)
			if !strings.Contains(strings.ToLower(gotErr), strings.ToLower(tc.wantSub)) {
				t.Fatalf("got %q, want substring %q", gotErr, tc.wantSub)
			}
		})
	}

	// Truncated read via streamReadFileToWriterWithDialer (maxBytes = 10 < 36).
	var outTrunc bytes.Buffer
	var gotHdrSend, gotHdrTotal int64
	var gotHdrTrunc bool
	fsz, trunc, err := streamReadFileToWriterWithDialer(
		context.Background(),
		func(_ context.Context, _, _ string) (io.ReadWriteCloser, error) {
			return newStreamFileReadConn(), nil
		},
		"local",
		srcFile,
		10,
		&outTrunc,
		func(sendBytes, fileSize int64, truncated bool) {
			gotHdrSend, gotHdrTotal, gotHdrTrunc = sendBytes, fileSize, truncated
		},
	)
	if err != nil {
		t.Fatalf("truncated streamReadFileToWriterWithDialer: %v", err)
	}
	if !trunc || !gotHdrTrunc || fsz != int64(len(sampleBytes)) || gotHdrTotal != fsz || gotHdrSend != 10 {
		t.Fatalf("unexpected truncation metadata: fsz=%d trunc=%v hdr=(%d,%d,%v)", fsz, trunc, gotHdrSend, gotHdrTotal, gotHdrTrunc)
	}
	if !bytes.Equal(outTrunc.Bytes(), sampleBytes[:10]) {
		t.Fatalf("unexpected truncated bytes: %q", outTrunc.String())
	}
}

type staticReplyConn struct {
	reply []byte
	off   int
}

func (s *staticReplyConn) Write(p []byte) (int, error) { return len(p), nil }
func (s *staticReplyConn) Read(p []byte) (int, error) {
	if s.off >= len(s.reply) {
		return 0, io.EOF
	}
	n := copy(p, s.reply[s.off:])
	s.off += n
	return n, nil
}
func (s *staticReplyConn) Close() error { return nil }

func TestStreamFileClientDialerMalformedRepliesAndLimits(t *testing.T) {
	ctx := context.Background()
	// Empty path rejected before dialing.
	if err := streamWriteFileWithDialer(ctx, nil, "t", "  ", []byte("a"), nil); err == nil {
		t.Fatal("expected empty remotePath error in streamWriteFileWithDialer")
	}
	if _, _, err := streamReadFileToWriterWithDialer(ctx, nil, "t", "", 10, io.Discard, nil); err == nil {
		t.Fatal("expected empty remotePath error in streamReadFileToWriterWithDialer")
	}

	// Empty AEER body must still return a non-empty error string.
	emptyAEER := append([]byte("AEER"), 0, 0, 0, 0)
	err := streamWriteFileWithDialer(ctx, func(context.Context, string, string) (io.ReadWriteCloser, error) {
		return &staticReplyConn{reply: emptyAEER}, nil
	}, "t", "/tmp/x", []byte("abc"), nil)
	if err == nil || strings.TrimSpace(err.Error()) == "" {
		t.Fatalf("expected non-empty error on 0-length AEER write reply, got %v", err)
	}

	_, _, err = streamReadFileToWriterWithDialer(ctx, func(context.Context, string, string) (io.ReadWriteCloser, error) {
		return &staticReplyConn{reply: emptyAEER}, nil
	}, "t", "/tmp/x", 64, io.Discard, nil)
	if err == nil || strings.TrimSpace(err.Error()) == "" {
		t.Fatalf("expected non-empty error on 0-length AEER read reply, got %v", err)
	}

	// Unexpected magic & short read detection on streamReadFileToWriterWithDialer.
	_, _, err = streamReadFileToWriterWithDialer(ctx, func(context.Context, string, string) (io.ReadWriteCloser, error) {
		return &staticReplyConn{reply: []byte("ZZZZ")}, nil
	}, "t", "/tmp/x", 64, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "unexpected stream read magic") {
		t.Fatalf("expected unexpected magic error, got %v", err)
	}

	shortReply := make([]byte, 21+3) // claims 10 bytes, only sends 3
	copy(shortReply[0:4], streamFileAckMagic[:])
	binary.BigEndian.PutUint64(shortReply[4:12], 10)
	binary.BigEndian.PutUint64(shortReply[12:20], 10)
	copy(shortReply[21:], "abc")
	_, _, err = streamReadFileToWriterWithDialer(ctx, func(context.Context, string, string) (io.ReadWriteCloser, error) {
		return &staticReplyConn{reply: shortReply}, nil
	}, "t", "/tmp/x", 64, io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "short stream read") {
		t.Fatalf("expected short stream read error, got %v", err)
	}
}

func TestStreamFileAccessControlBlocksCodeOnlyRelayOnlyAndHiddenRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. --code-only mode (UserKey == "") MUST block StreamWriteFile and StreamReadFile!
	sigCode, closeCode := signal.NewMemoryBus()
	defer closeCode()
	code, err := config.GeneratePairCode()
	if err != nil {
		t.Fatal(err)
	}
	codeA := NewNode(Config{
		NodeID:           "code-f-a",
		Room:             code.Room,
		Token:            code.Token,
		SignalURLs:       []string{sigCode},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	codeB := NewNode(Config{
		NodeID:           "code-f-b",
		Room:             code.Room,
		Token:            code.Token,
		SignalURLs:       []string{sigCode},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := codeA.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer codeA.Close()
	if err := codeB.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer codeB.Close()

	dl := time.Now().Add(8 * time.Second)
	for time.Now().Before(dl) {
		if codeA.PFSKeyID("code-f-b") != "" {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(secretFile, []byte("top-secret"), 0o600)
	pwnFile := filepath.Join(t.TempDir(), "pwned.txt")

	if err := codeA.StreamWriteFile(ctx, "code-f-b", pwnFile, []byte("exploit"), nil); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected --code-only StreamWriteFile to be denied, got %v", err)
	}
	if _, _, _, err := codeA.StreamReadFile(ctx, "code-f-b", secretFile, 1024); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected --code-only StreamReadFile to be denied, got %v", err)
	}
	if _, err := os.Stat(pwnFile); !os.IsNotExist(err) {
		t.Fatalf("--code-only peer created file on target: %v", err)
	}

	// 2. RelayOnly & HideRelay nodes MUST reject StreamWriteFile/StreamReadFile even with shared UserKey,
	// and HideRelay must also block MethodSysInfo/MethodTCPDial and mask realNodeID in MethodPing!
	userKey := "stream-acl-relayonly-key-2026"
	sigR, closeR := signal.NewMemoryBus()
	defer closeR()

	relayOnlyNode := NewNode(Config{
		NodeID:           "router-ro",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigR},
		RelayOnly:        true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	hiddenNode := NewNode(Config{
		NodeID:           "secret-hostname-relay",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigR},
		HideRelay:        true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	ownerCli := NewNode(Config{
		NodeID:           "owner-laptop",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigR},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})

	for _, nd := range []*Node{relayOnlyNode, hiddenNode, ownerCli} {
		if err := nd.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer nd.Close()
	}

	dl = time.Now().Add(10 * time.Second)
	for time.Now().Before(dl) {
		if ownerCli.PFSKeyID("router-ro") != "" && ownerCli.PFSKeyID(hiddenNode.RouteID()) != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	if err := ownerCli.StreamWriteFile(ctx, "router-ro", pwnFile, []byte("x"), nil); err == nil || !strings.Contains(err.Error(), "relay-only") {
		t.Fatalf("expected RelayOnly StreamWriteFile rejection, got %v", err)
	}
	if _, _, _, err := ownerCli.StreamReadFile(ctx, "router-ro", secretFile, 1024); err == nil || !strings.Contains(err.Error(), "relay-only") {
		t.Fatalf("expected RelayOnly StreamReadFile rejection, got %v", err)
	}

	// HideRelay checks: Ping masks realNodeID, SysInfo & DialTCP denied!
	var pingOut map[string]any
	if _, err := ownerCli.Call(ctx, hiddenNode.RouteID(), protocol.MethodPing, nil, &pingOut); err != nil {
		t.Fatalf("ping hiddenNode: %v", err)
	}
	if gotID, _ := pingOut["node_id"].(string); gotID == "secret-hostname-relay" || gotID != hiddenNode.RouteID() {
		t.Fatalf("HideRelay leaked realNodeID in MethodPing: got %q want %q", gotID, hiddenNode.RouteID())
	}
	if _, err := ownerCli.Call(ctx, hiddenNode.RouteID(), protocol.MethodSysInfo, nil, nil); err == nil || !strings.Contains(err.Error(), "relay-only") {
		t.Fatalf("expected HideRelay MethodSysInfo to be blocked, got %v", err)
	}
	if s, err := ownerCli.DialTCP(ctx, hiddenNode.RouteID(), "1.1.1.1:80"); err == nil {
		_ = s.Close()
		t.Fatalf("expected HideRelay MethodTCPDial to be blocked to prevent egress IP leak")
	}
}
