package mobileengine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"aethermesh/internal/config"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
)

// StandaloneTunnel runs the AetherMesh node and UserspaceTUNRouter inside an
// isolated OS NetworkExtension process (such as iOS NEPacketTunnelProvider).
type StandaloneTunnel struct {
	mu        sync.Mutex
	account   *mesh.SessionAccount
	node      *mesh.Node
	cancel    context.CancelFunc
	startDone chan struct{}
	router    *UserspaceTUNRouter
	vip       string
}

// StartStandaloneTunnel loads the persisted Session Account from dataDir,
// connects to the decentralized Mesh, and starts the userspace L3 TUN router.
func StartStandaloneTunnel(dataDir, mode, exitPeer, dnsServers string) (*StandaloneTunnel, error) {
	if strings.TrimSpace(dnsServers) != "" {
		InstallDNSFallback(dnsServers)
	}
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data_dir is required")
	}
	acc, err := mesh.LoadSessionAccount(filepath.Join(dataDir, mesh.SessionAccountFileName))
	if err != nil {
		return nil, err
	}

	trusted := make(map[string]string)
	if raw, err := os.ReadFile(filepath.Join(dataDir, "contacts.json")); err == nil {
		var list []MobileContact
		if json.Unmarshal(raw, &list) == nil {
			for _, c := range list {
				if strings.TrimSpace(c.AccountID) != "" {
					sc := c.Scope
					if sc == "" {
						sc = "chat"
					}
					trusted[c.AccountID] = sc
				}
			}
		}
	}

	var bootstrapAddrs []string
	if raw, err := os.ReadFile(filepath.Join(dataDir, "vpn_settings.json")); err == nil {
		var vst vpnSettings
		if json.Unmarshal(raw, &vst) == nil {
			if strings.TrimSpace(mode) == "" && (vst.Mode == "global" || vst.Mode == "split") {
				mode = vst.Mode
			}
			if strings.TrimSpace(exitPeer) == "" && strings.TrimSpace(vst.ExitPeer) != "" {
				exitPeer = strings.TrimSpace(vst.ExitPeer)
			}
			for _, addr := range vst.BootstrapAddrs {
				if trimmed := strings.TrimSpace(addr); trimmed != "" {
					bootstrapAddrs = append(bootstrapAddrs, trimmed)
				}
			}
		}
	}

	displayName := strings.TrimSpace(acc.DisplayName)
	if displayName == "" && len(acc.AccountID) >= 8 {
		displayName = "ios-" + acc.AccountID[2:8]
	}
	vip := mesh.VirtualIPString(acc.MeshUserKey, displayName)
	if vip == "" {
		vip = DefaultFallbackVIP
	}

	urls := append([]string(nil), config.DefaultSignalURLs...)
	urls = config.EnsureLANSignal(urls)

	ctx, cancel := context.WithCancel(context.Background())
	node := mesh.NewNode(mesh.Config{
		NodeID:           displayName,
		Identity:         acc.Identity,
		UserKey:          acc.MeshUserKey,
		TrustedKeys:      trusted,
		PrivateOnly:      true,
		Room:             config.DefaultGlobalMeshRoom,
		Token:            config.DefaultGlobalMeshToken,
		SignalURLs:       urls,
		CanRelay:         false,
		TransportMode:    "auto",
		DirectListenAddr: ":0",
		BootstrapAddrs:   bootstrapAddrs,
		PeerCachePath:    filepath.Join(dataDir, "known_peers.json"),
	}, p2p.ICEOptions{})

	router := NewUserspaceTUNRouter(node, mode, exitPeer, vip)
	startDone := make(chan struct{})
	st := &StandaloneTunnel{
		account:   acc,
		node:      node,
		cancel:    cancel,
		startDone: startDone,
		router:    router,
		vip:       vip,
	}

	go func() {
		defer close(startDone)
		if err := node.Start(ctx); err == nil {
			if nv := strings.TrimSpace(node.VirtualIP()); nv != "" {
				router.UpdateConfig(node, mode, exitPeer, nv)
			}
		}
	}()
	return st, nil
}

// VirtualIP returns the 10.24.x.y IPv4 address assigned to the tunnel interface.
func (s *StandaloneTunnel) VirtualIP() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.router != nil {
		if v := s.router.LocalVIP(); v != "" {
			return v
		}
	}
	return s.vip
}

// PushPacket ingests an outbound IPv4 packet from NEPacketTunnelFlow.
func (s *StandaloneTunnel) PushPacket(pkt []byte) {
	s.mu.Lock()
	r := s.router
	s.mu.Unlock()
	if r != nil {
		r.PushPacket(pkt)
	}
}

// PopPacket blocks until an inbound IPv4 packet is ready for NEPacketTunnelFlow.
func (s *StandaloneTunnel) PopPacket(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	r := s.router
	s.mu.Unlock()
	if r == nil {
		return nil, errors.New("tunnel closed")
	}
	return r.PopPacket(ctx)
}

// Close tears down the router, Mesh node, and wipes key material.
func (s *StandaloneTunnel) Close() error {
	s.mu.Lock()
	router := s.router
	s.router = nil
	node := s.node
	s.node = nil
	cancel := s.cancel
	s.cancel = nil
	startDone := s.startDone
	s.startDone = nil
	acc := s.account
	s.account = nil
	s.mu.Unlock()

	if router != nil {
		_ = router.Close()
	}
	if cancel != nil {
		cancel()
	}
	if startDone != nil {
		<-startDone
	}
	if node != nil {
		_ = node.Close()
	}
	if acc != nil {
		acc.Wipe()
	}
	return nil
}
