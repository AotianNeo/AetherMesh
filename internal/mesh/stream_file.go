package mesh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	streamFileWriteAddr     = "__aether_filewrite__"
	streamFileReadAddr      = "__aether_fileread__"
	streamFileWriteMaxBytes = 256 << 20 // 256 MiB safety cap
)

var (
	streamFileWriteMagic = [4]byte{'A', 'E', 'F', 'W'}
	streamFileReadMagic  = [4]byte{'A', 'E', 'F', 'R'}
	streamFileAckMagic   = [4]byte{'A', 'E', 'O', 'K'}
	streamFileErrMagic   = [4]byte{'A', 'E', 'E', 'R'}
)

func isStreamFileWriteAddress(addr string) bool {
	return addr == streamFileWriteAddr
}

func isStreamFileReadAddress(addr string) bool {
	return addr == streamFileReadAddr
}

// IsStreamFileUnsupportedErr reports whether err indicates the remote peer is an older
// AetherMesh build that does not yet expose __aether_filewrite__ / __aether_fileread__.
func IsStreamFileUnsupportedErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return bytes.Contains([]byte(s), []byte("remote dial __aether_file")) ||
		bytes.Contains([]byte(s), []byte("missing port")) ||
		bytes.Contains([]byte(s), []byte("no such host"))
}

// streamFileWriteConn is an in-memory virtual net.Conn that streams raw binary bytes
// straight onto disk over AetherMesh's high-throughput Binary Data V1 + multi-TCP pool,
// eliminating Base64 inflation and per-chunk RPC RTT stalls.
//
// Wire framing (client -> server):
//
//	[4B "AEFW"][4B pathLen BE][path UTF-8][8B totalBytes BE][32B expectedSHA256][raw payload...]
//
// Wire reply (server -> client):
//
//	[4B "AEOK"][8B writtenBytes BE]   or   [4B "AEER"][4B msgLen BE][err UTF-8]
type streamFileWriteConn struct {
	addr    speedtestDummyAddr
	mu      sync.Mutex
	hdrBuf  bytes.Buffer
	hdrDone bool

	targetPath  string
	tmpPath     string
	totalBytes  int64
	expectedSHA [32]byte
	written     int64
	file        *os.File
	hasher      hash.Hash

	doneOnce sync.Once
	doneCh   chan struct{}
	reply    []byte
	replyOff int
	closed   atomic.Bool
}

func newStreamFileWriteConn() net.Conn {
	return &streamFileWriteConn{
		addr:   speedtestDummyAddr(streamFileWriteAddr),
		doneCh: make(chan struct{}),
	}
}

func (c *streamFileWriteConn) finishLocked(err error) {
	if c.file != nil {
		if err == nil {
			if serr := c.file.Sync(); serr != nil {
				err = serr
			}
		}
		if cerr := c.file.Close(); err == nil && cerr != nil {
			err = cerr
		}
		c.file = nil
	}
	if err == nil && c.tmpPath != "" {
		_ = os.Chmod(c.tmpPath, 0o644)
		if rerr := os.Rename(c.tmpPath, c.targetPath); rerr != nil {
			err = fmt.Errorf("commit %s: %w", c.targetPath, rerr)
		} else {
			c.tmpPath = ""
		}
	}
	if c.tmpPath != "" {
		_ = os.Remove(c.tmpPath)
		c.tmpPath = ""
	}
	c.doneOnce.Do(func() {
		if err == nil {
			var ack [12]byte
			copy(ack[0:4], streamFileAckMagic[:])
			binary.BigEndian.PutUint64(ack[4:12], uint64(c.written))
			c.reply = ack[:]
		} else {
			msg := []byte(err.Error())
			if len(msg) > 512 {
				msg = msg[:512]
			}
			buf := make([]byte, 8+len(msg))
			copy(buf[0:4], streamFileErrMagic[:])
			binary.BigEndian.PutUint32(buf[4:8], uint32(len(msg)))
			copy(buf[8:], msg)
			c.reply = buf
		}
		close(c.doneCh)
	})
}

func (c *streamFileWriteConn) parseHeaderLocked() error {
	raw := c.hdrBuf.Bytes()
	if len(raw) < 8 {
		return nil
	}
	if !bytes.Equal(raw[0:4], streamFileWriteMagic[:]) {
		return errors.New("invalid stream file write magic")
	}
	pathLen := int(binary.BigEndian.Uint32(raw[4:8]))
	if pathLen <= 0 || pathLen > 4096 {
		return fmt.Errorf("invalid target path length: %d", pathLen)
	}
	need := 8 + pathLen + 8 + 32
	if len(raw) < need {
		return nil
	}
	targetPath := string(raw[8 : 8+pathLen])
	if strings.TrimSpace(targetPath) == "" || strings.ContainsRune(targetPath, 0) {
		return errors.New("invalid stream file target path")
	}
	totalBytes := int64(binary.BigEndian.Uint64(raw[8+pathLen : 16+pathLen]))
	if totalBytes < 0 || totalBytes > streamFileWriteMaxBytes {
		return fmt.Errorf("invalid stream file size: %d", totalBytes)
	}
	if st, err := os.Stat(targetPath); err == nil && st.IsDir() {
		return fmt.Errorf("target path %s is a directory", targetPath)
	}
	copy(c.expectedSHA[:], raw[16+pathLen:need])
	dir := filepath.Dir(targetPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
	}
	if dir == "" {
		dir = "."
	}
	f, err := os.CreateTemp(dir, ".aether-stream-*")
	if err != nil {
		return fmt.Errorf("open temp for %s: %w", targetPath, err)
	}
	c.targetPath = targetPath
	c.tmpPath = f.Name()
	c.totalBytes = totalBytes
	c.file = f
	c.hasher = sha256.New()
	c.hdrDone = true

	// Consume header and flush any payload bytes that arrived in the same chunk.
	leftover := append([]byte(nil), raw[need:]...)
	c.hdrBuf.Reset()
	if c.totalBytes == 0 {
		gotSum := c.hasher.Sum(nil)
		if !bytes.Equal(gotSum, c.expectedSHA[:]) {
			return fmt.Errorf("sha256 mismatch: want=%s got=%s",
				hex.EncodeToString(c.expectedSHA[:]), hex.EncodeToString(gotSum))
		}
		c.finishLocked(nil)
		return nil
	}
	if len(leftover) > 0 {
		return c.writePayloadLocked(leftover)
	}
	return nil
}

func (c *streamFileWriteConn) writePayloadLocked(p []byte) error {
	if c.file == nil {
		return nil
	}
	rem := c.totalBytes - c.written
	if rem <= 0 {
		return nil
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	if len(p) == 0 {
		return nil
	}
	if _, err := c.file.Write(p); err != nil {
		return fmt.Errorf("write %s: %w", c.targetPath, err)
	}
	_, _ = c.hasher.Write(p)
	c.written += int64(len(p))
	if c.written >= c.totalBytes {
		gotSum := c.hasher.Sum(nil)
		if !bytes.Equal(gotSum, c.expectedSHA[:]) {
			return fmt.Errorf("sha256 mismatch: want=%s got=%s",
				hex.EncodeToString(c.expectedSHA[:]), hex.EncodeToString(gotSum))
		}
		c.finishLocked(nil)
	}
	return nil
}

func (c *streamFileWriteConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.doneCh:
		return len(p), nil
	default:
	}
	if !c.hdrDone {
		_, _ = c.hdrBuf.Write(p)
		if err := c.parseHeaderLocked(); err != nil {
			c.finishLocked(err)
			return len(p), nil
		}
		return len(p), nil
	}
	if err := c.writePayloadLocked(p); err != nil {
		c.finishLocked(err)
	}
	return len(p), nil
}

func (c *streamFileWriteConn) Read(p []byte) (int, error) {
	<-c.doneCh
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.replyOff >= len(c.reply) {
		return 0, io.EOF
	}
	n := copy(p, c.reply[c.replyOff:])
	c.replyOff += n
	return n, nil
}

func (c *streamFileWriteConn) Close() error {
	c.closed.Store(true)
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.doneCh:
	default:
		if c.hdrDone && c.written < c.totalBytes {
			c.finishLocked(fmt.Errorf("stream closed prematurely (%d/%d bytes)", c.written, c.totalBytes))
		} else if !c.hdrDone {
			c.finishLocked(errors.New("stream closed before header"))
		} else {
			c.finishLocked(nil)
		}
	}
	return nil
}

func (c *streamFileWriteConn) LocalAddr() net.Addr                { return c.addr }
func (c *streamFileWriteConn) RemoteAddr() net.Addr               { return c.addr }
func (c *streamFileWriteConn) SetDeadline(t time.Time) error      { return nil }
func (c *streamFileWriteConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *streamFileWriteConn) SetWriteDeadline(t time.Time) error { return nil }

type streamTCPDialer func(ctx context.Context, targetNode, addr string) (io.ReadWriteCloser, error)

// StreamWriteFile pushes raw bytes to remotePath on targetNode over AetherMesh's
// full-speed Binary Data V1 stream (zero Base64, zero per-chunk RPC RTT stall) with
// inline streaming SHA-256 verification on the remote peer.
func (n *Node) StreamWriteFile(
	ctx context.Context,
	targetNode, remotePath string,
	data []byte,
	onProgress func(sent, total int64),
) error {
	return streamWriteFileWithDialer(ctx, func(dctx context.Context, t, addr string) (io.ReadWriteCloser, error) {
		return n.DialTCP(dctx, t, addr)
	}, targetNode, remotePath, data, onProgress)
}

// StreamWriteFile pushes raw bytes through the local mesh daemon over the high-speed Binary Data V1 stream.
func (c *LocalClient) StreamWriteFile(
	ctx context.Context,
	targetNode, remotePath string,
	data []byte,
	onProgress func(sent, total int64),
) error {
	return streamWriteFileWithDialer(ctx, c.DialTCP, targetNode, remotePath, data, onProgress)
}

func streamWriteFileWithDialer(
	ctx context.Context,
	dial streamTCPDialer,
	targetNode, remotePath string,
	data []byte,
	onProgress func(sent, total int64),
) error {
	if strings.TrimSpace(remotePath) == "" || strings.ContainsRune(remotePath, 0) {
		return errors.New("remote path is required")
	}
	if int64(len(data)) > streamFileWriteMaxBytes {
		return fmt.Errorf("file size %d exceeds %d MiB stream limit", len(data), streamFileWriteMaxBytes>>20)
	}
	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	stream, err := dial(dialCtx, targetNode, streamFileWriteAddr)
	cancel()
	if err != nil {
		return err
	}
	defer stream.Close()

	pathBytes := []byte(remotePath)
	sum := sha256.Sum256(data)
	hdr := make([]byte, 8+len(pathBytes)+8+32)
	copy(hdr[0:4], streamFileWriteMagic[:])
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(pathBytes)))
	copy(hdr[8:8+len(pathBytes)], pathBytes)
	binary.BigEndian.PutUint64(hdr[8+len(pathBytes):16+len(pathBytes)], uint64(len(data)))
	copy(hdr[16+len(pathBytes):], sum[:])

	if _, err := stream.Write(hdr); err != nil {
		return fmt.Errorf("stream header write: %w", err)
	}

	const writeStep = 64 * 1024
	total := int64(len(data))
	var sent int64
	for off := 0; off < len(data); off += writeStep {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		end := off + writeStep
		if end > len(data) {
			end = len(data)
		}
		nw, werr := stream.Write(data[off:end])
		if nw > 0 {
			sent += int64(nw)
			if onProgress != nil {
				onProgress(sent, total)
			}
		}
		if werr != nil {
			return fmt.Errorf("stream payload write at %d/%d: %w", sent, total, werr)
		}
	}

	// Read server-side SHA-256 verification ACK.
	type ackRes struct {
		err error
	}
	ackCh := make(chan ackRes, 1)
	go func() {
		var magic [4]byte
		if _, err := io.ReadFull(stream, magic[:]); err != nil {
			ackCh <- ackRes{err: fmt.Errorf("read stream ack: %w", err)}
			return
		}
		if bytes.Equal(magic[:], streamFileAckMagic[:]) {
			var szBuf [8]byte
			if _, err := io.ReadFull(stream, szBuf[:]); err != nil {
				ackCh <- ackRes{err: fmt.Errorf("read stream ack size: %w", err)}
				return
			}
			gotSz := int64(binary.BigEndian.Uint64(szBuf[:]))
			if gotSz != total {
				ackCh <- ackRes{err: fmt.Errorf("remote wrote %d bytes, want %d", gotSz, total)}
				return
			}
			ackCh <- ackRes{err: nil}
			return
		}
		if bytes.Equal(magic[:], streamFileErrMagic[:]) {
			var lenBuf [4]byte
			if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
				ackCh <- ackRes{err: errors.New("remote stream file write failed")}
				return
			}
			n := int(binary.BigEndian.Uint32(lenBuf[:]))
			if n > 512 {
				n = 512
			}
			msg := make([]byte, n)
			nr, _ := io.ReadFull(stream, msg)
			errText := strings.TrimSpace(string(msg[:nr]))
			if errText == "" {
				errText = "remote stream file write failed"
			}
			ackCh <- ackRes{err: errors.New(errText)}
			return
		}
		ackCh <- ackRes{err: fmt.Errorf("unexpected stream file ack magic %x", magic)}
	}()

	select {
	case res := <-ackCh:
		return res.err
	case <-ctx.Done():
		_ = stream.Close()
		return ctx.Err()
	}
}

// streamFileReadConn serves raw binary file downloads over AetherMesh's high-speed
// Binary Data V1 stream (zero Base64, zero per-chunk RPC RTT stalls).
//
// Wire request (client -> server):
//
//	[4B "AEFR"][4B pathLen BE][path UTF-8][8B maxBytes BE (0 = full file up to 256 MiB)]
//
// Wire reply (server -> client):
//
//	[4B "AEOK"][8B sendBytes BE][8B fileSize BE][1B truncated][raw bytes...]
//	or [4B "AEER"][4B msgLen BE][err UTF-8]
type streamFileReadConn struct {
	addr     speedtestDummyAddr
	mu       sync.Mutex
	reqBuf   bytes.Buffer
	readyCh  chan struct{}
	ready    bool
	replyHdr []byte
	hdrOff   int
	file     *os.File
	rem      int64
	closed   atomic.Bool
}

func newStreamFileReadConn() net.Conn {
	return &streamFileReadConn{
		addr:    speedtestDummyAddr(streamFileReadAddr),
		readyCh: make(chan struct{}),
	}
}

func (c *streamFileReadConn) setErrLocked(err error) {
	msg := []byte(err.Error())
	if len(msg) > 512 {
		msg = msg[:512]
	}
	buf := make([]byte, 8+len(msg))
	copy(buf[0:4], streamFileErrMagic[:])
	binary.BigEndian.PutUint32(buf[4:8], uint32(len(msg)))
	copy(buf[8:], msg)
	c.replyHdr = buf
	if !c.ready {
		c.ready = true
		close(c.readyCh)
	}
}

func (c *streamFileReadConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return len(p), nil
	}
	_, _ = c.reqBuf.Write(p)
	raw := c.reqBuf.Bytes()
	if len(raw) < 8 {
		return len(p), nil
	}
	if !bytes.Equal(raw[0:4], streamFileReadMagic[:]) {
		c.setErrLocked(errors.New("invalid stream file read magic"))
		return len(p), nil
	}
	pathLen := int(binary.BigEndian.Uint32(raw[4:8]))
	if pathLen <= 0 || pathLen > 4096 {
		c.setErrLocked(fmt.Errorf("invalid read path length: %d", pathLen))
		return len(p), nil
	}
	need := 8 + pathLen + 8
	if len(raw) < need {
		return len(p), nil
	}
	targetPath := string(raw[8 : 8+pathLen])
	if strings.TrimSpace(targetPath) == "" || strings.ContainsRune(targetPath, 0) {
		c.setErrLocked(errors.New("invalid stream file read path"))
		return len(p), nil
	}
	maxBytes := int64(binary.BigEndian.Uint64(raw[8+pathLen : need]))
	if maxBytes <= 0 || maxBytes > streamFileWriteMaxBytes {
		maxBytes = streamFileWriteMaxBytes
	}
	f, err := os.Open(targetPath)
	if err != nil {
		c.setErrLocked(err)
		return len(p), nil
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		c.setErrLocked(err)
		return len(p), nil
	}
	if st.IsDir() {
		_ = f.Close()
		c.setErrLocked(errors.New("cannot download directory"))
		return len(p), nil
	}
	fileSize := st.Size()
	sendBytes := fileSize
	var trunc byte
	if sendBytes > maxBytes {
		sendBytes = maxBytes
		trunc = 1
	}
	hdr := make([]byte, 21)
	copy(hdr[0:4], streamFileAckMagic[:])
	binary.BigEndian.PutUint64(hdr[4:12], uint64(sendBytes))
	binary.BigEndian.PutUint64(hdr[12:20], uint64(fileSize))
	hdr[20] = trunc
	c.replyHdr = hdr
	c.file = f
	c.rem = sendBytes
	c.ready = true
	close(c.readyCh)
	return len(p), nil
}

func (c *streamFileReadConn) Read(p []byte) (int, error) {
	<-c.readyCh
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return 0, io.EOF
	}
	if c.hdrOff < len(c.replyHdr) {
		n := copy(p, c.replyHdr[c.hdrOff:])
		c.hdrOff += n
		return n, nil
	}
	if c.file == nil || c.rem <= 0 {
		if c.file != nil {
			_ = c.file.Close()
			c.file = nil
		}
		return 0, io.EOF
	}
	limit := len(p)
	if int64(limit) > c.rem {
		limit = int(c.rem)
	}
	n, err := c.file.Read(p[:limit])
	c.rem -= int64(n)
	if c.rem <= 0 || err == io.EOF {
		_ = c.file.Close()
		c.file = nil
	}
	return n, err
}

func (c *streamFileReadConn) Close() error {
	c.closed.Store(true)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.file != nil {
		_ = c.file.Close()
		c.file = nil
	}
	if !c.ready {
		c.ready = true
		close(c.readyCh)
	}
	return nil
}

func (c *streamFileReadConn) LocalAddr() net.Addr                { return c.addr }
func (c *streamFileReadConn) RemoteAddr() net.Addr               { return c.addr }
func (c *streamFileReadConn) SetDeadline(t time.Time) error      { return nil }
func (c *streamFileReadConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *streamFileReadConn) SetWriteDeadline(t time.Time) error { return nil }

// StreamReadFileToWriter downloads remotePath from targetNode directly into dst over
// AetherMesh's high-speed Binary Data V1 stream (zero Base64, zero full-file RAM buffering).
func (n *Node) StreamReadFileToWriter(
	ctx context.Context,
	targetNode, remotePath string,
	maxBytes int64,
	dst io.Writer,
	onHeader func(sendBytes, fileSize int64, truncated bool),
) (fileSize int64, truncated bool, err error) {
	return streamReadFileToWriterWithDialer(ctx, func(dctx context.Context, t, addr string) (io.ReadWriteCloser, error) {
		return n.DialTCP(dctx, t, addr)
	}, targetNode, remotePath, maxBytes, dst, onHeader)
}

// StreamReadFileToWriter downloads remotePath through the local mesh daemon over the high-speed Binary Data V1 stream.
func (c *LocalClient) StreamReadFileToWriter(
	ctx context.Context,
	targetNode, remotePath string,
	maxBytes int64,
	dst io.Writer,
	onHeader func(sendBytes, fileSize int64, truncated bool),
) (fileSize int64, truncated bool, err error) {
	return streamReadFileToWriterWithDialer(ctx, c.DialTCP, targetNode, remotePath, maxBytes, dst, onHeader)
}

func streamReadFileToWriterWithDialer(
	ctx context.Context,
	dial streamTCPDialer,
	targetNode, remotePath string,
	maxBytes int64,
	dst io.Writer,
	onHeader func(sendBytes, fileSize int64, truncated bool),
) (fileSize int64, truncated bool, err error) {
	if strings.TrimSpace(remotePath) == "" || strings.ContainsRune(remotePath, 0) {
		return 0, false, errors.New("remote path is required")
	}
	if maxBytes <= 0 || maxBytes > streamFileWriteMaxBytes {
		maxBytes = streamFileWriteMaxBytes
	}
	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	stream, err := dial(dialCtx, targetNode, streamFileReadAddr)
	cancel()
	if err != nil {
		return 0, false, err
	}
	defer stream.Close()

	stopClose := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stopClose()

	pathBytes := []byte(remotePath)
	req := make([]byte, 8+len(pathBytes)+8)
	copy(req[0:4], streamFileReadMagic[:])
	binary.BigEndian.PutUint32(req[4:8], uint32(len(pathBytes)))
	copy(req[8:8+len(pathBytes)], pathBytes)
	binary.BigEndian.PutUint64(req[8+len(pathBytes):], uint64(maxBytes))
	if _, err := stream.Write(req); err != nil {
		return 0, false, fmt.Errorf("stream read req: %w", err)
	}

	var magic [4]byte
	if _, err := io.ReadFull(stream, magic[:]); err != nil {
		return 0, false, fmt.Errorf("stream read header: %w", err)
	}
	if bytes.Equal(magic[:], streamFileErrMagic[:]) {
		var lenBuf [4]byte
		if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
			return 0, false, errors.New("remote stream file read failed")
		}
		nLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		if nLen > 512 {
			nLen = 512
		}
		msg := make([]byte, nLen)
		nr, _ := io.ReadFull(stream, msg)
		errText := strings.TrimSpace(string(msg[:nr]))
		if errText == "" {
			errText = "remote stream file read failed"
		}
		return 0, false, errors.New(errText)
	}
	if !bytes.Equal(magic[:], streamFileAckMagic[:]) {
		return 0, false, fmt.Errorf("unexpected stream read magic %x", magic)
	}
	var meta [17]byte
	if _, err := io.ReadFull(stream, meta[:]); err != nil {
		return 0, false, fmt.Errorf("stream read meta: %w", err)
	}
	sendBytes := int64(binary.BigEndian.Uint64(meta[0:8]))
	fileSize = int64(binary.BigEndian.Uint64(meta[8:16]))
	truncated = meta[16] != 0
	if onHeader != nil {
		onHeader(sendBytes, fileSize, truncated)
	}
	if sendBytes > 0 {
		buf := make([]byte, 64*1024)
		written, cerr := io.CopyBuffer(dst, io.LimitReader(stream, sendBytes), buf)
		if cerr != nil {
			return fileSize, truncated, cerr
		}
		if written != sendBytes {
			return fileSize, truncated, fmt.Errorf("short stream read (%d/%d bytes)", written, sendBytes)
		}
	}
	return fileSize, truncated, nil
}

// StreamReadFile downloads remotePath from targetNode into memory over the high-speed binary stream.
func (n *Node) StreamReadFile(ctx context.Context, targetNode, remotePath string, maxBytes int64) ([]byte, int64, bool, error) {
	var buf bytes.Buffer
	fileSize, truncated, err := n.StreamReadFileToWriter(ctx, targetNode, remotePath, maxBytes, &buf, func(sendBytes, _ int64, _ bool) {
		if sendBytes > 0 && sendBytes <= 64<<20 {
			buf.Grow(int(sendBytes))
		}
	})
	if err != nil {
		return nil, 0, false, err
	}
	return buf.Bytes(), fileSize, truncated, nil
}
