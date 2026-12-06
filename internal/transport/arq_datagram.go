package transport

import (
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// VisionTCPMaxDatagram is the maximum datagram payload size carried by the BBR/SACK
// ARQ engine over UDP (legacy constant name retained for internal callers).
const VisionTCPMaxDatagram = 1340

var arqDgramBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

func copyDatagram(dst, src []byte) (int, error) {
	n := copy(dst, src)
	if n < len(src) {
		return n, io.ErrShortBuffer
	}
	return n, nil
}

func deriveDirectionalAEAD(sessionKey []byte, label string) (cipher.AEAD, error) {
	if len(sessionKey) == 0 {
		return nil, errors.New("empty datagram session key")
	}
	mac := hmac.New(sha256.New, sessionKey)
	mac.Write([]byte(label))
	return chacha20poly1305.NewX(mac.Sum(nil))
}

func sealPooledDatagram(conn net.Conn, aead cipher.AEAD, prefix *[stealthNonceLen]byte, counter *atomic.Uint64, p []byte) (int, error) {
	need := chacha20poly1305.NonceSizeX + len(p) + chacha20poly1305.Overhead
	bp := arqDgramBufPool.Get().(*[]byte)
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
		arqDgramBufPool.Put(bp)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

type directionalDatagramConn struct {
	net.Conn
	txAEAD       cipher.AEAD
	rxAEAD       cipher.AEAD
	noncePrefix  [stealthNonceLen]byte
	writeCounter atomic.Uint64
}

// WrapEncryptedDatagramConn wraps an arbitrary datagram net.Conn (e.g. punched UDP)
// with bidirectional XChaCha20-Poly1305 authenticated encryption using separate c2s/s2c subkeys.
func WrapEncryptedDatagramConn(raw net.Conn, sessionKey []byte, isClient bool) (net.Conn, error) {
	c2s, err := deriveDirectionalAEAD(sessionKey, "aethermesh-p2p-dgram-c2s-v2")
	if err != nil {
		return nil, err
	}
	s2c, err := deriveDirectionalAEAD(sessionKey, "aethermesh-p2p-dgram-s2c-v2")
	if err != nil {
		return nil, err
	}
	tx, rx := s2c, c2s
	if isClient {
		tx, rx = c2s, s2c
	}
	c := &directionalDatagramConn{
		Conn:   raw,
		txAEAD: tx,
		rxAEAD: rx,
	}
	if _, err := rand.Read(c.noncePrefix[:]); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *directionalDatagramConn) Write(p []byte) (int, error) {
	return sealPooledDatagram(c.Conn, c.txAEAD, &c.noncePrefix, &c.writeCounter, p)
}

func (c *directionalDatagramConn) Read(b []byte) (int, error) {
	tmpPtr := arqDgramBufPool.Get().(*[]byte)
	defer arqDgramBufPool.Put(tmpPtr)
	tmp := (*tmpPtr)[:cap(*tmpPtr)]

	plainPtr := arqDgramBufPool.Get().(*[]byte)
	defer arqDgramBufPool.Put(plainPtr)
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
		plain, oerr := c.rxAEAD.Open(plainDst, tmp[:chacha20poly1305.NonceSizeX], tmp[chacha20poly1305.NonceSizeX:n], nil)
		if oerr != nil {
			continue
		}
		return copyDatagram(b, plain)
	}
}

var _ FrameConn = (*arqFrameConn)(nil)

type arqFrameConn struct {
	arq           *visionARQConn
	rawConn       net.Conn
	localAddr     net.Addr
	remoteAddr    net.Addr
	transportName string
	closeOnce     sync.Once
}

// DialARQFrameConn runs the BBR/SACK ARQ handshake as client over any datagram net.Conn.
func DialARQFrameConn(ctx context.Context, dgramConn net.Conn, localAddr, remoteAddr net.Addr, transportName string) (FrameConn, error) {
	arq, err := dialVisionARQConn(ctx, dgramConn, localAddr, remoteAddr)
	if err != nil {
		return nil, err
	}
	if transportName == "" {
		transportName = "udp-punch"
	}
	return &arqFrameConn{
		arq:           arq,
		rawConn:       dgramConn,
		localAddr:     localAddr,
		remoteAddr:    remoteAddr,
		transportName: transportName,
	}, nil
}

// AcceptARQFrameConn accepts an incoming BBR/SACK ARQ handshake as server over any datagram net.Conn.
func AcceptARQFrameConn(ctx context.Context, dgramConn net.Conn, localAddr, remoteAddr net.Addr, transportName string) (FrameConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	stop := context.AfterFunc(ctx, func() {
		_ = dgramConn.SetDeadline(time.Now())
	})

	firstBuf := make([]byte, VisionTCPMaxDatagram)
	n, err := dgramConn.Read(firstBuf)
	stop()
	if err != nil {
		_ = dgramConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	_ = dgramConn.SetDeadline(time.Time{})
	firstPkt := firstBuf[:n]

	if !isVisionARQHello(firstPkt) {
		_ = dgramConn.Close()
		return nil, errors.New("unexpected non-ARQ initial datagram")
	}
	if ctx.Err() != nil {
		_ = dgramConn.Close()
		return nil, ctx.Err()
	}
	arq, aerr := acceptVisionARQConn(dgramConn, localAddr, remoteAddr, firstPkt)
	if aerr != nil {
		_ = dgramConn.Close()
		return nil, aerr
	}
	if transportName == "" {
		transportName = "udp-punch"
	}
	return &arqFrameConn{
		arq:           arq,
		rawConn:       dgramConn,
		localAddr:     localAddr,
		remoteAddr:    remoteAddr,
		transportName: transportName,
	}, nil
}

func (f *arqFrameConn) TransportName() string {
	if f.transportName != "" {
		return f.transportName
	}
	return "udp-punch"
}

func (f *arqFrameConn) LocalAddr() net.Addr  { return f.localAddr }
func (f *arqFrameConn) RemoteAddr() net.Addr { return f.remoteAddr }

func (f *arqFrameConn) WriteFrame(data []byte) error {
	return f.arq.WriteFrame(data)
}

func (f *arqFrameConn) ReadFrame() ([]byte, error) {
	return f.arq.ReadFrame()
}

func (f *arqFrameConn) Close() error {
	var err error
	f.closeOnce.Do(func() {
		if f.arq != nil {
			err = f.arq.Close()
		} else if f.rawConn != nil {
			err = f.rawConn.Close()
		}
	})
	return err
}
