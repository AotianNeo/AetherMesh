//go:build cloudflare

package p2p

import (
	"context"
	"errors"

	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

// ICEOptions configures ICE STUN/TURN servers (unused in WASM edge mode).
type ICEOptions struct {
	STUNServers []string
	DisableSTUN bool
	TURNServer  string
	TURNUser    string
	TURNPass    string
	ForceRelay  bool
}

// Tunnel wraps an RPC transport tunnel (custom WSS/FrameConn on Cloudflare WASM).
type Tunnel struct {
	RPC         *protocol.RPCChannel
	customInfo  *protocol.ConnInfo
	customClose func() error
	doneCh      chan struct{}
}

// NewCustomTunnel wraps a non-WebRTC transport as a Tunnel.
func NewCustomTunnel(rpc *protocol.RPCChannel, closeFn func() error, info protocol.ConnInfo) *Tunnel {
	if info.ICEState == "" {
		info.ICEState = "connected"
	}
	return &Tunnel{
		RPC:         rpc,
		customInfo:  &info,
		customClose: closeFn,
		doneCh:      make(chan struct{}),
	}
}

func (t *Tunnel) Done() <-chan struct{} { return t.doneCh }

func (t *Tunnel) Close() error {
	if t.RPC != nil {
		t.RPC.Close()
	}
	var err error
	if t.customClose != nil {
		err = t.customClose()
	}
	select {
	case <-t.doneCh:
	default:
		close(t.doneCh)
	}
	return err
}

func (t *Tunnel) ConnInfo() protocol.ConnInfo {
	if t.customInfo != nil {
		return *t.customInfo
	}
	return protocol.ConnInfo{ICEState: "connected"}
}

type HostSession struct {
	Tunnel *Tunnel
}

func (h *HostSession) AddRemoteCandidates(_ []string) {}

func DialWithChannel(_ context.Context, _ signal.Channel, _ string, _ ICEOptions) (*Tunnel, error) {
	return nil, errors.New("webrtc dial disabled in cloudflare wasm build")
}

func AcceptOffer(
	_ context.Context,
	_ signal.Message,
	_ signal.Channel,
	_ ICEOptions,
	_ func(t *Tunnel) protocol.RequestHandler,
	_ func(t *Tunnel),
	_ func(t *Tunnel),
) (*HostSession, error) {
	return nil, errors.New("webrtc accept disabled in cloudflare wasm build")
}
