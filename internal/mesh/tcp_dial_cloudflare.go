//go:build cloudflare

package mesh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall/js"
	"time"
)

type cfAddr string

func (a cfAddr) Network() string { return "tcp" }
func (a cfAddr) String() string  { return string(a) }

type cfSocketConn struct {
	socketID   string
	remoteAddr string
	readCh     chan []byte
	readBuf    bytes.Buffer
	errCh      chan error
	closeOnce  sync.Once
	closedCh   chan struct{}
}

var (
	cfConnMu  sync.Mutex
	cfConns   = make(map[string]*cfSocketConn)
	cfHooked  bool
)

func ensureCFCallbacks() {
	cfConnMu.Lock()
	defer cfConnMu.Unlock()
	if cfHooked {
		return
	}
	cfHooked = true
	js.Global().Set("__cfOnTCPData", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 2 {
			return nil
		}
		id := args[0].String()
		arr := args[1]
		buf := make([]byte, arr.Get("byteLength").Int())
		js.CopyBytesToGo(buf, arr)
		cfConnMu.Lock()
		c := cfConns[id]
		cfConnMu.Unlock()
		if c != nil {
			select {
			case c.readCh <- buf:
			case <-c.closedCh:
			}
		}
		return nil
	}))
	js.Global().Set("__cfOnTCPClose", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return nil
		}
		id := args[0].String()
		errMsg := ""
		if len(args) > 1 && args[1].Type() == js.TypeString {
			errMsg = args[1].String()
		}
		cfConnMu.Lock()
		c := cfConns[id]
		delete(cfConns, id)
		cfConnMu.Unlock()
		if c != nil {
			if errMsg != "" {
				select {
				case c.errCh <- errors.New(errMsg):
				default:
				}
			}
			c.markClosed()
		}
		return nil
	}))
}

func (c *cfSocketConn) markClosed() {
	c.closeOnce.Do(func() {
		close(c.closedCh)
	})
}

func (c *cfSocketConn) Read(p []byte) (int, error) {
	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}
	select {
	case chunk := <-c.readCh:
		c.readBuf.Write(chunk)
		return c.readBuf.Read(p)
	case err := <-c.errCh:
		if c.readBuf.Len() > 0 {
			return c.readBuf.Read(p)
		}
		return 0, err
	case <-c.closedCh:
		if len(c.readCh) > 0 {
			chunk := <-c.readCh
			c.readBuf.Write(chunk)
			return c.readBuf.Read(p)
		}
		return 0, io.EOF
	}
}

func (c *cfSocketConn) Write(p []byte) (int, error) {
	select {
	case <-c.closedCh:
		return 0, net.ErrClosed
	default:
	}
	writeFn := js.Global().Get("__cfTCPWrite")
	if writeFn.Type() != js.TypeFunction {
		return 0, errors.New("cloudflare socket bridge unavailable")
	}
	jsArr := js.Global().Get("Uint8Array").New(len(p))
	js.CopyBytesToJS(jsArr, p)
	res := writeFn.Invoke(c.socketID, jsArr)
	if res.Type() == js.TypeString && res.String() != "" {
		return 0, errors.New(res.String())
	}
	return len(p), nil
}

func (c *cfSocketConn) Close() error {
	c.markClosed()
	cfConnMu.Lock()
	delete(cfConns, c.socketID)
	cfConnMu.Unlock()
	if closeFn := js.Global().Get("__cfTCPClose"); closeFn.Type() == js.TypeFunction {
		closeFn.Invoke(c.socketID)
	}
	return nil
}

func (c *cfSocketConn) LocalAddr() net.Addr              { return cfAddr("cloudflare-edge:0") }
func (c *cfSocketConn) RemoteAddr() net.Addr             { return cfAddr(c.remoteAddr) }
func (c *cfSocketConn) SetDeadline(_ time.Time) error     { return nil }
func (c *cfSocketConn) SetReadDeadline(_ time.Time) error { return nil }
func (c *cfSocketConn) SetWriteDeadline(_ time.Time) error { return nil }

func dialMeshTCP(ctx context.Context, timeout time.Duration, _ *net.Resolver, address string, _ bool) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q: %w", address, err)
	}
	host = strings.Trim(host, "[]")
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		return nil, fmt.Errorf("cloudflare edge refuses local hostname %s", host)
	}
	if ip := net.ParseIP(host); ip != nil && !isPublicRoutableIP(ip) {
		return nil, fmt.Errorf("cloudflare edge refuses private/loopback/metadata IP %s", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	ensureCFCallbacks()
	openFn := js.Global().Get("__cfTCPConnect")
	if openFn.Type() != js.TypeFunction {
		return nil, errors.New("cloudflare:sockets bridge unavailable in runtime")
	}
	socketID := fmt.Sprintf("cf-%d", time.Now().UnixNano())
	c := &cfSocketConn{
		socketID:   socketID,
		remoteAddr: address,
		readCh:     make(chan []byte, 64),
		errCh:      make(chan error, 1),
		closedCh:   make(chan struct{}),
	}
	cfConnMu.Lock()
	cfConns[socketID] = c
	cfConnMu.Unlock()

	promise := openFn.Invoke(socketID, host, port)
	done := make(chan error, 1)
	thenFn := js.FuncOf(func(_ js.Value, args []js.Value) any {
		done <- nil
		return nil
	})
	catchFn := js.FuncOf(func(_ js.Value, args []js.Value) any {
		msg := "cloudflare socket connect failed"
		if len(args) > 0 {
			msg = args[0].String()
		}
		done <- errors.New(msg)
		return nil
	})
	defer thenFn.Release()
	defer catchFn.Release()
	promise.Call("then", thenFn).Call("catch", catchFn)

	waitCtx := ctx
	if waitCtx == nil {
		var cancel context.CancelFunc
		waitCtx, cancel = context.WithTimeout(context.Background(), timeout)
		defer cancel()
	}
	select {
	case err := <-done:
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	case <-waitCtx.Done():
		_ = c.Close()
		return nil, waitCtx.Err()
	}
}
