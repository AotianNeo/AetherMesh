//go:build router

package nat

import "context"

// On router builds, the node runs on the gateway itself so LAN UPnP/NAT-PMP
// discovery is compiled out to save flash/RAM while keeping Natter NAT1 active.
func (m *Manager) startGatewayMappers(ctx context.Context) {}
