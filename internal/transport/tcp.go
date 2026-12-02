package transport

import (
	"context"
	"net"
	"sync"
	"time"
)

type tcpFrameConn struct {
	conn    net.Conn
	writeMu sync.Mutex
	readMu  sync.Mutex
}

func wrapTCPConn(c net.Conn) *tcpFrameConn {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
	return &tcpFrameConn{conn: c}
}

func (t *tcpFrameConn) ReadFrame() ([]byte, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	return readLenFrame(t.conn)
}

func (t *tcpFrameConn) WriteFrame(data []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return writeLenFrame(t.conn, data)
}

func (t *tcpFrameConn) LocalAddr() net.Addr  { return t.conn.LocalAddr() }
func (t *tcpFrameConn) RemoteAddr() net.Addr { return t.conn.RemoteAddr() }
func (t *tcpFrameConn) TransportName() string {
	return "tcp"
}
func (t *tcpFrameConn) Close() error { return t.conn.Close() }

// DialTCP establishes a Real TCP framed connection and exchanges RouteIDs.
func DialTCP(ctx context.Context, addr string, opts DialOptions) (FrameConn, string, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	d := net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
		Control:   BindDialerToPreferredInterface,
	}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", err
	}
	fc := wrapTCPConn(raw)
	var remoteID string
	if len(opts.LinkKey) > 0 {
		remoteID, err = exchangeRouteIDStealth(ctx, fc, opts.LocalRouteID, opts.LinkKey, false, nil)
	} else {
		remoteID, err = exchangeRouteID(ctx, fc, opts.LocalRouteID)
	}
	if err != nil {
		_ = fc.Close()
		return nil, "", err
	}
	return fc, remoteID, nil
}
