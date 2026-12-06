//go:build !router

package nat

import (
	"context"
	"os"
	"strings"
)

func (m *Manager) startGatewayMappers(ctx context.Context) {
	var upnp *UPnPMapper
	var pmp *NATPMPMapper

	if !m.cfg.DisableUPnP && strings.TrimSpace(os.Getenv("AETHERMESH_DISABLE_UPNP")) != "1" {
		upnp = StartUPnP(ctx, m.cfg.LocalTCPPort, func(addr string) {
			m.updateSource("upnp", addr)
		})
	}
	if !m.cfg.DisableNATPMP && strings.TrimSpace(os.Getenv("AETHERMESH_DISABLE_NATPMP")) != "1" {
		pmp = StartNATPMP(ctx, m.cfg.LocalTCPPort, func(addr string) {
			m.updateSource("natpmp", addr)
		})
	}

	m.closeExtras = func() {
		if upnp != nil {
			_ = upnp.Close()
		}
		if pmp != nil {
			_ = pmp.Close()
		}
	}
}
