//go:build router || cloudflare

package desktop

import (
	"errors"
	"aethermesh/internal/protocol"
)

// Manager is a no-op stub for minimal router builds.
type Manager struct{}

func NewManager(_ func(subscribers []string, frame protocol.DesktopFrameEvent)) *Manager {
	return &Manager{}
}

func (m *Manager) Start(_ string, _ protocol.DesktopStartRequest) (protocol.DesktopStartResponse, error) {
	return protocol.DesktopStartResponse{}, errors.New("desktop capture disabled in router build")
}

func (m *Manager) Stop(_ string) {}
func (m *Manager) Close()        {}
func (m *Manager) InjectInput(_ protocol.DesktopInputEvent) error {
	return errors.New("desktop input disabled in router build")
}
