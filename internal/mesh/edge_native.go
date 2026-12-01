//go:build !cloudflare

package mesh

import (
	"context"
	"log"
	"net/url"
	"strings"
	"time"

	wcrypto "aethermesh/internal/crypto"
	"aethermesh/internal/transport"
)

func (n *Node) startEdgeRelayLoops() {
	if len(n.cfg.EdgeRelayURLs) == 0 {
		return
	}
	topic := wcrypto.TopicHash(n.cfg.Room, n.cfg.Token)
	for _, raw := range n.cfg.EdgeRelayURLs {
		target := strings.TrimSpace(raw)
		if target == "" {
			continue
		}
		go n.edgeRelayLoop(target, topic)
	}
}

func (n *Node) edgeRelayLoop(rawURL, topic string) {
	dialTarget := withEdgeTopic(rawURL, topic)
	backoff := 2 * time.Second
	for {
		if n.ctx.Err() != nil {
			return
		}
		dCtx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
		fc, remoteID, err := transport.DialWSS(dCtx, dialTarget, transport.DialOptions{
			LocalRouteID: n.cfg.NodeID,
			LinkKey:      n.deriveStealthLinkKey(),
		})
		cancel()
		if err != nil {
			log.Printf("[mesh:%s] edge relay dial failed (%v); retrying in %s", n.cfg.NodeID, err, backoff)
			select {
			case <-n.ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 15*time.Second {
				backoff += 3 * time.Second
			}
			continue
		}

		backoff = 2 * time.Second
		if remoteID == "" || remoteID == n.cfg.NodeID {
			_ = fc.Close()
			select {
			case <-n.ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}
		tun := n.wrapFrameConnAsTunnel(remoteID, fc)
		n.registerNeighbor(remoteID, tun)
		log.Printf("[mesh:%s] edge wss neighbor UP: %s (%s)", n.cfg.NodeID, remoteID, fc.RemoteAddr())

		select {
		case <-tun.Done():
			log.Printf("[mesh:%s] edge wss neighbor DOWN: %s; reconnecting", n.cfg.NodeID, remoteID)
		case <-n.ctx.Done():
			_ = tun.Close()
			return
		}
	}
}

func withEdgeTopic(rawURL, topic string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	if q.Get("topic") == "" && topic != "" {
		q.Set("topic", topic)
		u.RawQuery = q.Encode()
	}
	return u.String()
}
