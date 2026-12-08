package nat

import (
	"context"
	"os"
	"strings"
	"sync"
)

// ManagerConfig configures automatic public TCP port exposure (UPnP + NAT-PMP + Natter NAT1).
type ManagerConfig struct {
	LocalTCPPort  int
	DisableNatter bool
	DisableUPnP   bool
	DisableNATPMP bool
	OnUpdate      func(publicAddrs []string)
}

// Manager coordinates UPnP IGD, NAT-PMP, and Natter NAT1 persistent keepalive
// for a single SO_REUSEPORT local TCP listener port.
type Manager struct {
	cfg ManagerConfig

	mu       sync.RWMutex
	bySource map[string]string
	lastList []string

	natter      *Natter
	closeExtras func()
	closeOnce   sync.Once
}

// StartManager launches enabled NAT exposure workers and invokes cfg.OnUpdate
// whenever the deduplicated set of exposed public IPv4:port addresses changes.
func StartManager(ctx context.Context, cfg ManagerConfig) *Manager {
	if cfg.LocalTCPPort <= 0 || cfg.LocalTCPPort > 65535 {
		return nil
	}
	if strings.TrimSpace(os.Getenv("AETHERMESH_DISABLE_NAT")) == "1" {
		return nil
	}
	m := &Manager{
		cfg:      cfg,
		bySource: make(map[string]string),
	}

	m.startGatewayMappers(ctx)

	if !cfg.DisableNatter && strings.TrimSpace(os.Getenv("AETHERMESH_DISABLE_NATTER")) != "1" {
		m.natter = StartNatter(ctx, NatterConfig{
			LocalPort:       cfg.LocalTCPPort,
			RequireDualSTUN: true,
			OnChange: func(addr string) {
				m.updateSource("natter", addr)
			},
		})
	}
	return m
}

func (m *Manager) updateSource(source, addr string) {
	addr = strings.TrimSpace(addr)
	m.mu.Lock()
	if addr == "" {
		delete(m.bySource, source)
	} else {
		m.bySource[source] = addr
	}
	next := m.collectLocked()
	changed := !stringSlicesEqual(m.lastList, next)
	if changed {
		m.lastList = next
	}
	m.mu.Unlock()

	if changed && m.cfg.OnUpdate != nil {
		m.cfg.OnUpdate(next)
	}
}

func (m *Manager) collectLocked() []string {
	// Stable priority order: UPnP -> NAT-PMP -> Natter NAT1.
	order := []string{"upnp", "natpmp", "natter"}
	seen := make(map[string]struct{}, len(m.bySource))
	out := make([]string, 0, len(m.bySource))
	for _, k := range order {
		if v := m.bySource[k]; v != "" {
			if _, dup := seen[v]; !dup {
				seen[v] = struct{}{}
				out = append(out, v)
			}
		}
	}
	return out
}

// PublicAddrs returns the current snapshot of exposed public IPv4:port addresses.
func (m *Manager) PublicAddrs() []string {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]string(nil), m.lastList...)
}

// Close tears down all mappers, removes UPnP/NAT-PMP leases, and closes Natter keepalive.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		if m.natter != nil {
			_ = m.natter.Close()
		}
		if m.closeExtras != nil {
			m.closeExtras()
		}
	})
	return nil
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
