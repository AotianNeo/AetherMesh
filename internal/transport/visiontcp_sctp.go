package transport

import (
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/logging"
	"github.com/pion/sctp"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	sctpTransportMTU    = 1140
	sctpMaxMessageBytes = 64 * 1024
	sctpFrameChunkMax   = 60 * 1024
	sctpReceiveBufBytes = 1024 * 1024

	sctpChunkMore byte = 0x00
	sctpChunkFin  byte = 0x01
)

var silentSCTPLogger = func() logging.LoggerFactory {
	f := logging.NewDefaultLoggerFactory()
	f.DefaultLogLevel = logging.LogLevelDisabled
	return f
}()

var visionDgramBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, VisionTCPMaxDatagram)
		return &b
	},
}

func deriveVisionDatagramAEAD(linkKey []byte) (cipher.AEAD, error) {
	if len(linkKey) == 0 {
		return nil, errors.New("empty visiontcp datagram link key")
	}
	mac := hmac.New(sha256.New, linkKey)
	mac.Write([]byte("aethermesh-vtcp-dgram-v1"))
	return chacha20poly1305.NewX(mac.Sum(nil))
}

func sealPooledDatagram(conn net.Conn, aead cipher.AEAD, prefix *[stealthNonceLen]byte, counter *atomic.Uint64, p []byte) (int, error) {
	need := chacha20poly1305.NonceSizeX + len(p) + chacha20poly1305.Overhead
	bp := visionDgramBufPool.Get().(*[]byte)
	buf := *bp
	pooled := cap(buf) >= need
	if !pooled {
		buf = make([]byte, chacha20poly1305.NonceSizeX, need)
	} else {
		buf = buf[:chacha20poly1305.NonceSizeX]
	}

	copy(buf[:stealthNonceLen], prefix[:])
	binary.BigEndian.PutUint64(buf[stealthNonceLen:chacha20poly1305.NonceSizeX], counter.Add(1))

	pkt := aead.Seal(buf, buf, p, nil)
	_, err := conn.Write(pkt)
	if pooled {
		visionDgramBufPool.Put(bp)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

type clientStealthDatagramConn struct {
	net.Conn
	aead         cipher.AEAD
	noncePrefix  [stealthNonceLen]byte
	writeCounter atomic.Uint64
}

func newClientStealthDatagramConn(raw net.Conn, linkKey []byte) (net.Conn, error) {
	aead, err := deriveVisionDatagramAEAD(linkKey)
	if err != nil {
		return nil, err
	}
	c := &clientStealthDatagramConn{
		Conn: raw,
		aead: aead,
	}
	if _, err := rand.Read(c.noncePrefix[:]); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *clientStealthDatagramConn) Write(p []byte) (int, error) {
	return sealPooledDatagram(c.Conn, c.aead, &c.noncePrefix, &c.writeCounter, p)
}

func (c *clientStealthDatagramConn) Read(b []byte) (int, error) {
	tmpPtr := visionDgramBufPool.Get().(*[]byte)
	defer visionDgramBufPool.Put(tmpPtr)
	tmp := (*tmpPtr)[:cap(*tmpPtr)]

	plainPtr := visionDgramBufPool.Get().(*[]byte)
	defer visionDgramBufPool.Put(plainPtr)
	plainDst := (*plainPtr)[:0]

	minLen := chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead
	for {
		n, err := c.Conn.Read(tmp)
		if err != nil {
			return 0, err
		}
		if n < minLen {
			continue
		}
		plain, oerr := c.aead.Open(plainDst, tmp[:chacha20poly1305.NonceSizeX], tmp[chacha20poly1305.NonceSizeX:n], nil)
		if oerr != nil {
			continue
		}
		return copyDatagram(b, plain)
	}
}

type serverStealthDatagramConn struct {
	net.Conn
	candidates   []cipher.AEAD
	replay       *nonceReplayCache
	noncePrefix  [stealthNonceLen]byte
	writeCounter atomic.Uint64

	mu         sync.RWMutex
	pinned     cipher.AEAD
	sawInvalid atomic.Bool
}

func newServerStealthDatagramConn(raw net.Conn, linkKeys [][]byte, replay *nonceReplayCache) (*serverStealthDatagramConn, error) {
	cands := make([]cipher.AEAD, 0, len(linkKeys))
	for _, k := range linkKeys {
		if len(k) == 0 {
			continue
		}
		aead, err := deriveVisionDatagramAEAD(k)
		if err != nil {
			return nil, err
		}
		cands = append(cands, aead)
	}
	if len(cands) == 0 {
		return nil, errors.New("no stealth datagram link keys configured")
	}
	s := &serverStealthDatagramConn{
		Conn:       raw,
		candidates: cands,
		replay:     replay,
	}
	if _, err := rand.Read(s.noncePrefix[:]); err != nil {
		return nil, err
	}
	return s, nil
}

func (c *serverStealthDatagramConn) Read(b []byte) (int, error) {
	tmpPtr := visionDgramBufPool.Get().(*[]byte)
	defer visionDgramBufPool.Put(tmpPtr)
	tmp := (*tmpPtr)[:cap(*tmpPtr)]

	plainPtr := visionDgramBufPool.Get().(*[]byte)
	defer visionDgramBufPool.Put(plainPtr)
	plainDst := (*plainPtr)[:0]

	minLen := chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead
	for {
		n, err := c.Conn.Read(tmp)
		if err != nil {
			return 0, err
		}
		if n < minLen {
			c.sawInvalid.Store(true)
			continue
		}

		c.mu.RLock()
		pinned := c.pinned
		c.mu.RUnlock()

		nonce := tmp[:chacha20poly1305.NonceSizeX]
		ciphertext := tmp[chacha20poly1305.NonceSizeX:n]

		if pinned != nil {
			plain, oerr := pinned.Open(plainDst, nonce, ciphertext, nil)
			if oerr != nil {
				c.sawInvalid.Store(true)
				continue
			}
			return copyDatagram(b, plain)
		}

		matched := false
		for _, aead := range c.candidates {
			plain, oerr := aead.Open(plainDst, nonce, ciphertext, nil)
			if oerr != nil {
				continue
			}
			if c.replay != nil {
				var n16 [stealthNonceLen]byte
				copy(n16[:], nonce[:stealthNonceLen])
				if !c.replay.checkAndMark(n16, time.Now().UTC()) {
					c.sawInvalid.Store(true)
					matched = true
					break
				}
			}
			c.mu.Lock()
			if c.pinned == nil {
				c.pinned = aead
			}
			c.mu.Unlock()
			return copyDatagram(b, plain)
		}
		if !matched {
			c.sawInvalid.Store(true)
		}
	}
}

func (c *serverStealthDatagramConn) Write(p []byte) (int, error) {
	c.mu.RLock()
	pinned := c.pinned
	c.mu.RUnlock()
	if pinned == nil {
		return 0, errors.New("stealth datagram key not yet established")
	}
	return sealPooledDatagram(c.Conn, pinned, &c.noncePrefix, &c.writeCounter, p)
}

type prependNetConn struct {
	net.Conn
	mu    sync.Mutex
	first []byte
}

func (p *prependNetConn) Read(b []byte) (int, error) {
	p.mu.Lock()
	first := p.first
	p.first = nil
	p.mu.Unlock()
	if first != nil {
		return copyDatagram(b, first)
	}
	return p.Conn.Read(b)
}

var _ FrameConn = (*sctpFrameConn)(nil)

type sctpFrameConn struct {
	arq        *visionARQConn
	assoc      *sctp.Association
	stream     *sctp.Stream
	rawConn    net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr

	readMu    sync.Mutex
	writeMu   sync.Mutex
	readBuf   [sctpMaxMessageBytes]byte
	closeOnce sync.Once
}

func buildSCTPConfig(dgramConn net.Conn) sctp.Config {
	return sctp.Config{
		NetConn:              dgramConn,
		LoggerFactory:        silentSCTPLogger,
		BlockWrite:           true,
		MTU:                  sctpTransportMTU,
		MaxReceiveBufferSize: sctpReceiveBufBytes,
		MaxMessageSize:       sctpMaxMessageBytes,
		RTOMax:               2500,
	}
}

func dialSCTPFrameConn(ctx context.Context, dgramConn net.Conn, localAddr, remoteAddr net.Addr) (*sctpFrameConn, error) {
	arq, err := dialVisionARQConn(ctx, dgramConn, localAddr, remoteAddr)
	if err != nil {
		return nil, err
	}
	return &sctpFrameConn{
		arq:        arq,
		rawConn:    dgramConn,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
	}, nil
}

// dialSCTPFrameConnLegacy dials a legacy v1 SCTP association (used for v1 compatibility tests).
func dialSCTPFrameConnLegacy(ctx context.Context, dgramConn net.Conn, localAddr, remoteAddr net.Addr) (*sctpFrameConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	stop := context.AfterFunc(ctx, func() {
		_ = dgramConn.SetDeadline(time.Now())
	})
	assoc, err := sctp.ClientContext(ctx, buildSCTPConfig(dgramConn))
	stop()
	if err != nil {
		_ = dgramConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if ctx.Err() != nil {
		_ = assoc.Close()
		_ = dgramConn.Close()
		return nil, ctx.Err()
	}
	_ = dgramConn.SetDeadline(time.Time{})

	stream, err := assoc.OpenStream(0, sctp.PayloadTypeWebRTCBinary)
	if err != nil {
		_ = assoc.Close()
		_ = dgramConn.Close()
		return nil, err
	}
	stream.SetReliabilityParams(false, sctp.ReliabilityTypeReliable, 0)
	return &sctpFrameConn{
		assoc:      assoc,
		stream:     stream,
		rawConn:    dgramConn,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
	}, nil
}

func acceptSCTPFrameConn(ctx context.Context, dgramConn net.Conn, localAddr, remoteAddr net.Addr) (*sctpFrameConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	stop := context.AfterFunc(ctx, func() {
		_ = dgramConn.SetDeadline(time.Now())
	})

	firstBuf := make([]byte, VisionTCPMaxDatagram)
	n, err := dgramConn.Read(firstBuf)
	if err != nil {
		stop()
		_ = dgramConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	firstPkt := firstBuf[:n]

	if isVisionARQHello(firstPkt) {
		stop()
		if ctx.Err() != nil {
			_ = dgramConn.Close()
			return nil, ctx.Err()
		}
		arq, aerr := acceptVisionARQConn(dgramConn, localAddr, remoteAddr, firstPkt)
		if aerr != nil {
			_ = dgramConn.Close()
			return nil, aerr
		}
		return &sctpFrameConn{
			arq:        arq,
			rawConn:    dgramConn,
			localAddr:  localAddr,
			remoteAddr: remoteAddr,
		}, nil
	}

	// Backward compatibility: replay the initial datagram into legacy v1 pion/sctp server.
	prependConn := &prependNetConn{
		Conn:  dgramConn,
		first: append([]byte(nil), firstPkt...),
	}
	assoc, err := sctp.Server(buildSCTPConfig(prependConn))
	stop()
	if err != nil {
		_ = dgramConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if ctx.Err() != nil {
		_ = assoc.Close()
		_ = dgramConn.Close()
		return nil, ctx.Err()
	}
	_ = dgramConn.SetDeadline(time.Time{})

	stream, err := assoc.OpenStream(0, sctp.PayloadTypeWebRTCBinary)
	if err != nil {
		_ = assoc.Close()
		_ = dgramConn.Close()
		return nil, err
	}
	stream.SetReliabilityParams(false, sctp.ReliabilityTypeReliable, 0)
	return &sctpFrameConn{
		assoc:      assoc,
		stream:     stream,
		rawConn:    dgramConn,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
	}, nil
}

func (f *sctpFrameConn) TransportName() string { return "visiontcp" }
func (f *sctpFrameConn) LocalAddr() net.Addr   { return f.localAddr }
func (f *sctpFrameConn) RemoteAddr() net.Addr  { return f.remoteAddr }

func (f *sctpFrameConn) WriteFrame(data []byte) error {
	if f.arq != nil {
		return f.arq.WriteFrame(data)
	}
	if len(data) > MaxFrameBytes {
		return fmt.Errorf("frame too large: %d > %d", len(data), MaxFrameBytes)
	}
	f.writeMu.Lock()
	defer f.writeMu.Unlock()

	_ = f.stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = f.stream.SetWriteDeadline(time.Time{}) }()

	if len(data) == 0 {
		_, err := f.stream.WriteSCTP([]byte{sctpChunkFin}, sctp.PayloadTypeWebRTCBinary)
		return err
	}

	for off := 0; off < len(data); off += sctpFrameChunkMax {
		end := off + sctpFrameChunkMax
		if end > len(data) {
			end = len(data)
		}
		flag := sctpChunkMore
		if end == len(data) {
			flag = sctpChunkFin
		}
		pkt := make([]byte, 1+(end-off))
		pkt[0] = flag
		copy(pkt[1:], data[off:end])
		if _, err := f.stream.WriteSCTP(pkt, sctp.PayloadTypeWebRTCBinary); err != nil {
			return err
		}
	}
	return nil
}

func (f *sctpFrameConn) ReadFrame() ([]byte, error) {
	if f.arq != nil {
		return f.arq.ReadFrame()
	}
	f.readMu.Lock()
	defer f.readMu.Unlock()

	var accum []byte
	for {
		n, _, err := f.stream.ReadSCTP(f.readBuf[:])
		if err != nil {
			return nil, err
		}
		if n < 1 {
			continue
		}
		flag := f.readBuf[0]
		chunk := f.readBuf[1:n]
		if flag != sctpChunkMore && flag != sctpChunkFin {
			return nil, fmt.Errorf("invalid sctp frame flag: %#x", flag)
		}
		if flag == sctpChunkFin && len(accum) == 0 {
			out := make([]byte, len(chunk))
			copy(out, chunk)
			return out, nil
		}
		if len(accum)+len(chunk) > MaxFrameBytes {
			return nil, fmt.Errorf("frame exceeds max size: %d > %d", len(accum)+len(chunk), MaxFrameBytes)
		}
		accum = append(accum, chunk...)
		if flag == sctpChunkFin {
			return accum, nil
		}
	}
}

func (f *sctpFrameConn) Close() error {
	var err error
	f.closeOnce.Do(func() {
		if f.arq != nil {
			err = f.arq.Close()
			return
		}
		if f.stream != nil {
			_ = f.stream.SetDeadline(time.Now())
		}
		if f.rawConn != nil {
			_ = f.rawConn.SetDeadline(time.Now())
		}
		if f.assoc != nil {
			err = f.assoc.Close()
		}
		if f.rawConn != nil {
			_ = f.rawConn.Close()
		}
	})
	return err
}
