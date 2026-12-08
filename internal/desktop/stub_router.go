//go:build router || ios || android

package desktop

import (
	"errors"

	"aethermesh/internal/protocol"
)

// Manager is a no-op stub for router, iOS, and Android builds.
type Manager struct{}

func NewManager(_ func(subscribers []string, frame protocol.DesktopFrameEvent)) *Manager {
	return &Manager{}
}

func (m *Manager) Start(_ string, _ protocol.DesktopStartRequest) (protocol.DesktopStartResponse, error) {
	return protocol.DesktopStartResponse{}, errors.New("desktop capture disabled in this build")
}

func (m *Manager) Stop(_ string) {}
func (m *Manager) Close()        {}

func (m *Manager) SubscribeBinary(_, _ string) (<-chan []byte, func(), error) {
	return nil, nil, errors.New("desktop stream disabled in this build")
}

func (m *Manager) RequestKeyframe() {}

func (m *Manager) InjectInput(_ protocol.DesktopInputEvent) error {
	return errors.New("desktop input disabled in this build")
}

func (m *Manager) InjectInputFor(_ string, _ protocol.DesktopInputEvent) error {
	return errors.New("desktop input disabled in this build")
}

func (m *Manager) Clipboard(_ protocol.DesktopClipboardRequest) (protocol.DesktopClipboardResponse, error) {
	return protocol.DesktopClipboardResponse{}, errors.New("desktop clipboard disabled in this build")
}

func (m *Manager) Action(_ protocol.DesktopActionRequest) (protocol.DesktopActionResponse, error) {
	return protocol.DesktopActionResponse{}, errors.New("desktop actions disabled in this build")
}
