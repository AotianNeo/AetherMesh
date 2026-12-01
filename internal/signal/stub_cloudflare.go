//go:build cloudflare

package signal

import (
	"context"
	"errors"
	"sync"
)

func connectLAN(_ context.Context, _ Options) (Channel, error) {
	return nil, errors.New("lan signaling disabled on cloudflare edge")
}
func connectDHT(_ context.Context, _ Options) (Channel, error) {
	return nil, errors.New("dht signaling disabled on cloudflare edge")
}
func connectWebTorrent(_ context.Context, _ Options) (Channel, error) {
	return nil, errors.New("webtorrent signaling disabled on cloudflare edge")
}
func connectWS(_ context.Context, _ Options) (Channel, error) {
	return nil, errors.New("outbound ws signaling disabled on cloudflare edge")
}

// MultiOptions mirrors native multi-channel options for cloudflare edge builds.
type MultiOptions struct {
	URLs          []string
	Room          string
	Token         string
	AutoReconnect bool
}

type noopChannel struct {
	recvCh chan Message
	once   sync.Once
}

// ConnectMulti returns a no-op signaling channel inside Cloudflare DO WASM,
// where peer signaling travels in-band over attached WSS FrameConns.
func ConnectMulti(_ context.Context, _ MultiOptions) (Channel, error) {
	return &noopChannel{recvCh: make(chan Message)}, nil
}

func (n *noopChannel) Send(_ context.Context, _ Message) error { return nil }
func (n *noopChannel) Receive() <-chan Message                 { return n.recvCh }
func (n *noopChannel) Close() error {
	n.once.Do(func() { close(n.recvCh) })
	return nil
}
