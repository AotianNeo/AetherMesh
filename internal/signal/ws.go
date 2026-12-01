//go:build !cloudflare

package signal

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

type wsChannel struct {
	conn   *websocket.Conn
	codec  *codec
	recvCh chan Message
	ctx    context.Context
	cancel context.CancelFunc
	sendMu sync.Mutex
	once   sync.Once
}

// prepareWSURLAndClient parses an optional edge_ip query parameter, strips it from the wire URL,
// and configures TLS SNI + custom TCP dial target so censored networks can reach Cloudflare edge IPs
// without poisoned DNS.
func prepareWSURLAndClient(rawURL, topic string) (string, *http.Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", nil, fmt.Errorf("parse ws signal URL: %w", err)
	}
	q := u.Query()
	edgeIP := strings.TrimSpace(q.Get("edge_ip"))
	q.Del("edge_ip")
	if topic != "" {
		q.Set("topic", topic)
	}
	u.RawQuery = q.Encode()

	var httpClient *http.Client
	if edgeIP != "" {
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			if strings.EqualFold(u.Scheme, "wss") {
				port = "443"
			} else {
				port = "80"
			}
		}
		dialTarget := net.JoinHostPort(edgeIP, port)
		tr := http.DefaultTransport.(*http.Transport).Clone()
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, dialTarget)
		}
		if strings.EqualFold(u.Scheme, "wss") {
			tr.TLSClientConfig = &tls.Config{ServerName: host}
		}
		httpClient = &http.Client{Transport: tr}
	}
	return u.String(), httpClient, nil
}

func connectWS(ctx context.Context, opts Options) (Channel, error) {
	c, err := newCodec(opts.Room, opts.Token)
	if err != nil {
		return nil, err
	}

	dialURL, httpClient, err := prepareWSURLAndClient(opts.URL, c.topic)
	if err != nil {
		return nil, err
	}

	hdr := http.Header{}
	hdr.Set("User-Agent", "ws/8.18.0")
	dialOpts := &websocket.DialOptions{
		HTTPHeader: hdr,
		HTTPClient: httpClient,
	}
	conn, _, err := websocket.Dial(ctx, dialURL, dialOpts)
	if err != nil {
		return nil, fmt.Errorf("ws connect %s: %w", opts.URL, err)
	}
	conn.SetReadLimit(maxSignalMessageBytes)

	wctx, cancel := context.WithCancel(context.Background())
	ch := &wsChannel{
		conn:   conn,
		codec:  c,
		recvCh: make(chan Message, 256),
		ctx:    wctx,
		cancel: cancel,
	}

	go ch.readLoop()
	return ch, nil
}

func (w *wsChannel) readLoop() {
	defer func() {
		_ = w.Close()
		close(w.recvCh)
	}()
	for {
		_, data, err := w.conn.Read(w.ctx)
		if err != nil {
			return
		}
		msg, ok, err := w.codec.decode(data)
		if err != nil || !ok {
			continue
		}
		select {
		case w.recvCh <- msg:
		default:
		}
	}
}

func (w *wsChannel) Send(ctx context.Context, msg Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	payload, err := w.codec.encode(msg)
	if err != nil {
		return err
	}
	w.sendMu.Lock()
	defer w.sendMu.Unlock()
	wctx, cancel := context.WithTimeout(w.ctx, signalWriteTimeout)
	defer cancel()
	return w.conn.Write(wctx, websocket.MessageText, payload)
}

func (w *wsChannel) Receive() <-chan Message {
	return w.recvCh
}

func (w *wsChannel) Close() error {
	w.once.Do(func() {
		w.cancel()
		_ = w.conn.Close(websocket.StatusNormalClosure, "")
	})
	return nil
}
