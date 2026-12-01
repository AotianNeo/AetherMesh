//go:build !cloudflare

package signal

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/google/uuid"
)

type wtOfferDesc struct {
	Type string `json:"type"`
	SDP  string `json:"sdp"`
}

type wtOffer struct {
	OfferID string      `json:"offer_id"`
	Offer   wtOfferDesc `json:"offer"`
}

type wtAnnounce struct {
	Action     string    `json:"action"`
	InfoHash   string    `json:"info_hash"`
	PeerID     string    `json:"peer_id"`
	NumWant    int       `json:"numwant,omitempty"`
	Uploaded   int64     `json:"uploaded"`
	Downloaded int64     `json:"downloaded"`
	Left       int64     `json:"left"`
	Offers     []wtOffer `json:"offers,omitempty"`
}

type wtInbound struct {
	Action     string       `json:"action"`
	InfoHash   string       `json:"info_hash"`
	PeerID     string       `json:"peer_id"`
	OfferID    string       `json:"offer_id"`
	Offer      *wtOfferDesc `json:"offer"`
	Answer     *wtOfferDesc `json:"answer"`
	Offers     []wtOffer    `json:"offers"`
	Interval   int          `json:"interval"`
}

const wtOfferCount = 3

type wtChannel struct {
	conn         *websocket.Conn
	codec        *codec
	room         string
	token        string
	ihMu         sync.Mutex
	infoHashDate string
	infoHash     string
	peerID       string
	recvCh       chan Message
	ctx          context.Context
	cancel       context.CancelFunc
	writeMu      sync.Mutex
}

func latin1String(b []byte) string {
	runes := make([]rune, len(b))
	for i, v := range b {
		runes[i] = rune(v)
	}
	return string(runes)
}

func connectWebTorrent(ctx context.Context, opts Options) (Channel, error) {
	raw := strings.TrimSpace(opts.URL)
	hostPath := strings.TrimPrefix(raw, "wt://")
	hostPath = strings.TrimPrefix(hostPath, "WT://")
	scheme := "wss://"
	if strings.HasPrefix(hostPath, "127.0.0.1") || strings.HasPrefix(hostPath, "localhost") || strings.HasPrefix(hostPath, "[::1]") {
		scheme = "ws://"
	}
	wsURL := scheme + hostPath

	hdr := http.Header{}
	hdr.Set("User-Agent", "WebTorrent/1.9.7")
	dialCtx, dialCancel := context.WithTimeout(ctx, 10*time.Second)
	conn, _, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: hdr,
	})
	dialCancel()
	if err != nil {
		return nil, fmt.Errorf("webtorrent dial %s: %w", wsURL, err)
	}
	conn.SetReadLimit(1 << 20)

	c, err := newCodec(opts.Room, opts.Token)
	if err != nil {
		_ = conn.CloseNow()
		return nil, err
	}

	today := time.Now().UTC().Format("2006-01-02")
	ih := dhtInfoHash(opts.Room, opts.Token, today)
	var pid [20]byte
	copy(pid[:8], []byte("-WW0100-"))
	_, _ = rand.Read(pid[8:])

	wctx, cancel := context.WithCancel(context.Background())
	w := &wtChannel{
		conn:         conn,
		codec:        c,
		room:         opts.Room,
		token:        opts.Token,
		infoHashDate: today,
		infoHash:     latin1String(ih[:]),
		peerID:       latin1String(pid[:]),
		recvCh:       make(chan Message, 128),
		ctx:          wctx,
		cancel:       cancel,
	}

	// Initial standard WebTorrent announce so the tracker joins us into the swarm.
	initAnn := wtAnnounce{
		Action:     "announce",
		InfoHash:   w.infoHash,
		PeerID:     w.peerID,
		NumWant:    wtOfferCount,
		Uploaded:   0,
		Downloaded: 0,
		Left:       1,
	}
	if err := w.writeJSON(initAnn); err != nil {
		_ = conn.CloseNow()
		cancel()
		return nil, fmt.Errorf("webtorrent initial announce: %w", err)
	}

	go w.readLoop()
	go w.rotateLoop()
	return w, nil
}

func (w *wtChannel) writeJSON(v any) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	wctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	return wsjson.Write(wctx, w.conn, v)
}

func (w *wtChannel) currentInfoHash() (string, bool) {
	today := time.Now().UTC().Format("2006-01-02")
	w.ihMu.Lock()
	defer w.ihMu.Unlock()
	if w.infoHashDate != today || w.infoHash == "" {
		ih := dhtInfoHash(w.room, w.token, today)
		w.infoHashDate = today
		w.infoHash = latin1String(ih[:])
		return w.infoHash, true
	}
	return w.infoHash, false
}

func (w *wtChannel) rotateLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-w.ctx.Done():
			return
		case <-ticker.C:
			if ih, rotated := w.currentInfoHash(); rotated {
				_ = w.writeJSON(wtAnnounce{
					Action:     "announce",
					InfoHash:   ih,
					PeerID:     w.peerID,
					NumWant:    wtOfferCount,
					Uploaded:   0,
					Downloaded: 0,
					Left:       1,
				})
			}
		}
	}
}

func wrapWebTorrentSDP(enc []byte) string {
	var randBuf [48]byte
	_, _ = rand.Read(randBuf[:])
	sessID := binary.BigEndian.Uint64(randBuf[:8]) & 0x7fffffffffffffff
	ufrag := hex.EncodeToString(randBuf[8:12])
	pwd := hex.EncodeToString(randBuf[12:24])

	var fpParts [32]string
	for i := 0; i < 32; i++ {
		fpParts[i] = fmt.Sprintf("%02X", randBuf[16+i%32])
	}
	fp := strings.Join(fpParts[:], ":")
	b64 := base64.RawStdEncoding.EncodeToString(enc)

	return strings.Join([]string{
		"v=0",
		fmt.Sprintf("o=- %d 2 IN IP4 127.0.0.1", sessID),
		"s=-",
		"t=0 0",
		"a=group:BUNDLE 0",
		"a=extmap-allow-mixed",
		"a=msid-semantic: WMS",
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
		"c=IN IP4 0.0.0.0",
		"a=ice-ufrag:" + ufrag,
		"a=ice-pwd:" + pwd,
		"a=ice-options:trickle",
		"a=fingerprint:sha-256 " + fp,
		"a=setup:actpass",
		"a=mid:0",
		"a=sctp-port:5000",
		"a=max-message-size:262144",
		"a=fmtp:98 sprop-parameter-sets=" + b64,
		"",
	}, "\r\n")
}

func unwrapWebTorrentSDP(sdp string) ([]byte, bool) {
	for _, line := range strings.Split(sdp, "\n") {
		line = strings.TrimSpace(line)
		const prefix = "a=fmtp:98 sprop-parameter-sets="
		if strings.HasPrefix(line, prefix) {
			b64 := strings.TrimPrefix(line, prefix)
			if raw, err := base64.RawStdEncoding.DecodeString(b64); err == nil {
				return raw, true
			}
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
				return raw, true
			}
		}
	}
	return nil, false
}

func (w *wtChannel) Send(ctx context.Context, msg Message) error {
	offers := make([]wtOffer, wtOfferCount)
	for i := range offers {
		enc, err := w.codec.encode(msg)
		if err != nil {
			return err
		}
		offers[i] = wtOffer{
			OfferID: uuid.NewString()[:12],
			Offer: wtOfferDesc{
				Type: "offer",
				SDP:  wrapWebTorrentSDP(enc),
			},
		}
	}
	ih, _ := w.currentInfoHash()
	ann := wtAnnounce{
		Action:     "announce",
		InfoHash:   ih,
		PeerID:     w.peerID,
		NumWant:    wtOfferCount,
		Uploaded:   0,
		Downloaded: 0,
		Left:       1,
		Offers:     offers,
	}
	return w.writeJSON(ann)
}

func (w *wtChannel) Receive() <-chan Message { return w.recvCh }

func (w *wtChannel) Close() error {
	w.cancel()
	return w.conn.Close(websocket.StatusNormalClosure, "")
}

func (w *wtChannel) readLoop() {
	defer close(w.recvCh)
	for {
		_, data, err := w.conn.Read(w.ctx)
		if err != nil {
			return
		}
		var in wtInbound
		if json.Unmarshal(data, &in) != nil {
			continue
		}
		var candidates []string
		if in.Offer != nil && in.Offer.SDP != "" {
			candidates = append(candidates, in.Offer.SDP)
		}
		if in.Answer != nil && in.Answer.SDP != "" {
			candidates = append(candidates, in.Answer.SDP)
		}
		for _, o := range in.Offers {
			if o.Offer.SDP != "" {
				candidates = append(candidates, o.Offer.SDP)
			}
		}
		for _, sdp := range candidates {
			raw, ok := unwrapWebTorrentSDP(sdp)
			if !ok {
				continue
			}
			if msg, valid, err := w.codec.decode(raw); err == nil && valid {
				select {
				case w.recvCh <- msg:
				case <-w.ctx.Done():
					return
				}
			}
		}
	}
}
