package signal

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"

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

func connectWS(ctx context.Context, opts Options) (Channel, error) {
	c, err := newCodec(opts.Room, opts.Token)
	if err != nil {
		return nil, err
	}

	u, err := url.Parse(opts.URL)
	if err != nil {
		return nil, fmt.Errorf("parse ws signal URL: %w", err)
	}
	q := u.Query()
	q.Set("topic", c.topic)
	u.RawQuery = q.Encode()

	hdr := http.Header{}
	hdr.Set("User-Agent", "ws/8.18.0")
	conn, _, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{
		HTTPHeader: hdr,
	})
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
