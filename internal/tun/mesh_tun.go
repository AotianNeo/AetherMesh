package tun

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"aethermesh/internal/mesh"
	"golang.zx2c4.com/wireguard/tun"
)

const DefaultMTU = 1360

type meshOverlayNode interface {
	VirtualIP() string
	NodeID() string
	Peers() []mesh.PeerInfo
	SetIPHandler(fn func(srcNode string, pkt []byte))
	SendIPPacket(ctx context.Context, dstNodeID string, rawIPv4 []byte) error
}

// MeshTUN bridges a Layer-3 virtual network interface (10.24.0.0/16) to the
// encrypted AetherMesh overlay while keeping default routes & system DNS untouched
// so existing VPN/TUN adapters coexist without any routing conflict.
type MeshTUN struct {
	node      meshOverlayNode
	dev       tun.Device
	ifaceName string
	localIP   string
	localV4   net.IP
	hostsPath string
	cancel    context.CancelFunc

	writeMu   sync.Mutex
	closed    bool
	closeOnce sync.Once
	wg        sync.WaitGroup

	vipMu        sync.RWMutex
	vipToNode    map[string]string
	hasHostsHash bool
	lastHostHash [32]byte
}

func validateInboundMeshIPv4(pkt []byte, localV4 net.IP) bool {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 || len(localV4) != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return false
	}
	// Source IP must belong to the 10.24.0.0/16 Mesh overlay.
	if pkt[12] != 10 || pkt[13] != 24 {
		return false
	}
	dst := pkt[16:20]
	if bytes.Equal(dst, localV4) {
		return true
	}
	if (dst[0] == 10 && dst[1] == 24 && dst[2] == 255 && dst[3] == 255) ||
		(dst[0] == 255 && dst[1] == 255 && dst[2] == 255 && dst[3] == 255) {
		return true
	}
	return false
}

func Start(ctx context.Context, node *mesh.Node) (*MeshTUN, error) {
	if node == nil {
		return nil, fmt.Errorf("mesh node is nil")
	}
	localIP := node.VirtualIP()
	if localIP == "" {
		return nil, fmt.Errorf("virtual IP requires UserKey to be configured")
	}
	if _, err := validateOverlayIPv4(localIP); err != nil {
		return nil, err
	}

	dev, ifaceName, err := createPlatformTUN(DefaultMTU)
	if err != nil {
		return nil, fmt.Errorf("create TUN device: %w", err)
	}
	if err := configureInterface(ifaceName, localIP, DefaultMTU); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("configure TUN %s (%s): %w", ifaceName, localIP, err)
	}
	return startWithDevice(ctx, node, dev, ifaceName, hostsFilePath(), 2*time.Second)
}

func startWithDevice(
	ctx context.Context,
	node meshOverlayNode,
	dev tun.Device,
	ifaceName string,
	hostsPath string,
	syncInterval time.Duration,
) (*MeshTUN, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	localIP := node.VirtualIP()
	localV4, err := validateOverlayIPv4(localIP)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	if syncInterval <= 0 {
		syncInterval = 2 * time.Second
	}

	tctx, cancel := context.WithCancel(ctx)
	mt := &MeshTUN{
		node:      node,
		dev:       dev,
		ifaceName: ifaceName,
		localIP:   v4String(localV4),
		localV4:   append(net.IP(nil), localV4...),
		hostsPath: hostsPath,
		cancel:    cancel,
		vipToNode: make(map[string]string),
	}
	mt.refreshPeers()

	node.SetIPHandler(func(_ string, pkt []byte) {
		if !validateInboundMeshIPv4(pkt, mt.localV4) {
			return
		}
		buf := make([]byte, tunOffset+len(pkt))
		copy(buf[tunOffset:], pkt)
		mt.writeMu.Lock()
		if !mt.closed {
			_, _ = mt.dev.Write([][]byte{buf}, tunOffset)
		}
		mt.writeMu.Unlock()
	})

	mt.wg.Add(2)
	go mt.readLoop(tctx)
	go mt.syncLoop(tctx, syncInterval)
	return mt, nil
}

func v4String(v4 net.IP) string {
	return net.IP(v4).String()
}

func (m *MeshTUN) IfaceName() string { return m.ifaceName }
func (m *MeshTUN) LocalIP() string   { return m.localIP }

func (m *MeshTUN) Close() error {
	var err error
	m.closeOnce.Do(func() {
		m.cancel()
		m.node.SetIPHandler(nil)
		m.writeMu.Lock()
		m.closed = true
		m.writeMu.Unlock()
		err = m.dev.Close()
		m.wg.Wait()
		clearManagedHostsAt(m.hostsPath)
	})
	return err
}

func (m *MeshTUN) refreshPeers() {
	peers := m.node.Peers()
	next := make(map[string]string, len(peers))
	var entries []string
	if selfEntry, ok := formatSafeMeshHostEntry(m.localIP, m.node.NodeID()); ok {
		entries = append(entries, selfEntry)
	}
	var peerEntries []string
	for _, p := range peers {
		if p.Friend || p.VirtualIP == "" {
			continue
		}
		v4, err := validateOverlayIPv4(p.VirtualIP)
		if err != nil || p.NodeID == "" {
			continue
		}
		vipStr := v4.String()
		next[vipStr] = p.NodeID
		if pe, ok := formatSafeMeshHostEntry(vipStr, p.NodeID); ok {
			peerEntries = append(peerEntries, pe)
		}
	}
	sort.Strings(peerEntries)
	entries = append(entries, peerEntries...)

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
		syncManagedHostsAt(m.hostsPath, entries)
	}
}

func (m *MeshTUN) syncLoop(ctx context.Context, interval time.Duration) {
	defer m.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			m.refreshPeers()
		}
	}
}

func (m *MeshTUN) readLoop(ctx context.Context) {
	defer m.wg.Done()
	batch := m.dev.BatchSize()
	if batch < 1 {
		batch = 1
	}
	const maxIPv4Packet = 65535
	bufs := make([][]byte, batch)
	sizes := make([]int, batch)
	for i := range bufs {
		bufs[i] = make([]byte, tunOffset+maxIPv4Packet)
	}

	for {
		if ctx.Err() != nil {
			return
		}
		n, err := m.dev.Read(bufs, sizes, tunOffset)
		if err != nil {
			return
		}
		if n > len(bufs) {
			n = len(bufs)
		}
		for i := 0; i < n; i++ {
			pktLen := sizes[i]
			if pktLen < 20 || pktLen > maxIPv4Packet {
				continue
			}
			pkt := bufs[i][tunOffset : tunOffset+pktLen]
			if (pkt[0] >> 4) != 4 {
				continue
			}
			ihl := int(pkt[0]&0x0f) * 4
			if ihl < 20 || pktLen < ihl {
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
				if len(targets) > 0 {
					sort.Strings(targets)
					pktCopy := make([]byte, pktLen)
					copy(pktCopy, pkt)
					for _, tgt := range targets {
						_ = m.node.SendIPPacket(ctx, tgt, pktCopy)
					}
				}
				continue
			}
			target, ok := m.vipToNode[dstIP]
			m.vipMu.RUnlock()
			if ok {
				pktCopy := make([]byte, pktLen)
				copy(pktCopy, pkt)
				_ = m.node.SendIPPacket(ctx, target, pktCopy)
			}
		}
	}
}
