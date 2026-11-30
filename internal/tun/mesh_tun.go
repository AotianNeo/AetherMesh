package tun

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"aethermesh/internal/mesh"
)

const DefaultMTU = 1360

// MeshTUN bridges a Layer-3 virtual network interface (10.24.0.0/16) to the
// encrypted AetherMesh overlay while keeping default routes & system DNS untouched
// so existing VPN/TUN adapters coexist without any routing conflict.
type MeshTUN struct {
	node      *mesh.Node
	dev       tun.Device
	ifaceName string
	localIP   string
	cancel    context.CancelFunc

	vipMu        sync.RWMutex
	vipToNode    map[string]string
	hasHostsHash bool
	lastHostHash [32]byte
}

func Start(ctx context.Context, node *mesh.Node) (*MeshTUN, error) {
	if node == nil {
		return nil, fmt.Errorf("mesh node is nil")
	}
	localIP := node.VirtualIP()
	if localIP == "" {
		return nil, fmt.Errorf("virtual IP requires UserKey to be configured")
	}

	dev, ifaceName, err := createPlatformTUN(DefaultMTU)
	if err != nil {
		return nil, fmt.Errorf("create TUN device: %w", err)
	}
	if err := configureInterface(ifaceName, localIP, DefaultMTU); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("configure TUN %s (%s): %w", ifaceName, localIP, err)
	}

	tctx, cancel := context.WithCancel(ctx)
	mt := &MeshTUN{
		node:      node,
		dev:       dev,
		ifaceName: ifaceName,
		localIP:   localIP,
		cancel:    cancel,
		vipToNode: make(map[string]string),
	}
	mt.refreshPeers()

	node.SetIPHandler(func(_ string, pkt []byte) {
		if len(pkt) < 20 || (pkt[0]>>4) != 4 {
			return
		}
		buf := make([]byte, tunOffset+len(pkt))
		copy(buf[tunOffset:], pkt)
		_, _ = dev.Write([][]byte{buf}, tunOffset)
	})

	go mt.readLoop(tctx)
	go mt.syncLoop(tctx)
	return mt, nil
}

func (m *MeshTUN) IfaceName() string { return m.ifaceName }
func (m *MeshTUN) LocalIP() string   { return m.localIP }

func (m *MeshTUN) Close() error {
	m.cancel()
	m.node.SetIPHandler(nil)
	clearManagedHosts()
	return m.dev.Close()
}

func (m *MeshTUN) refreshPeers() {
	peers := m.node.Peers()
	next := make(map[string]string, len(peers))
	var entries []string
	entries = append(entries, mesh.FormatMeshHostsEntry(m.localIP, m.node.NodeID()))
	for _, p := range peers {
		if p.Friend || p.VirtualIP == "" {
			continue
		}
		next[p.VirtualIP] = p.NodeID
		entries = append(entries, mesh.FormatMeshHostsEntry(p.VirtualIP, p.NodeID))
	}
	nextHash := hashManagedEntries(entries)
	m.vipMu.Lock()
	m.vipToNode = next
	unchanged := m.hasHostsHash && m.lastHostHash == nextHash
	if !unchanged {
		m.lastHostHash = nextHash
		m.hasHostsHash = true
	}
	m.vipMu.Unlock()
	if !unchanged {
		syncManagedHosts(entries)
	}
}

func (m *MeshTUN) syncLoop(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.refreshPeers()
		}
	}
}

func (m *MeshTUN) readLoop(ctx context.Context) {
	const batch = 1
	bufs := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, tunOffset+DefaultMTU+128)
	}

	for {
		if ctx.Err() != nil {
			return
		}
		n, err := m.dev.Read(bufs, sizes, tunOffset)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			pktLen := sizes[i]
			if pktLen < 20 {
				continue
			}
			pkt := bufs[i][tunOffset : tunOffset+pktLen]
			if (pkt[0] >> 4) != 4 {
				continue
			}
			dstIP := net.IP(pkt[16:20]).String()

			m.vipMu.RLock()
			if dstIP == "10.24.255.255" || dstIP == "255.255.255.255" {
				targets := make([]string, 0, len(m.vipToNode))
				for _, nodeID := range m.vipToNode {
					targets = append(targets, nodeID)
				}
				m.vipMu.RUnlock()
				for _, tgt := range targets {
					_ = m.node.SendIPPacket(ctx, tgt, pkt)
				}
				continue
			}
			target, ok := m.vipToNode[dstIP]
			m.vipMu.RUnlock()
			if ok {
				_ = m.node.SendIPPacket(ctx, target, pkt)
			}
		}
	}
}
