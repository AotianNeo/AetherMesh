//go:build darwin && !cgo && !router && !ios

package desktop

import "aethermesh/internal/protocol"

func injectPlatformInput(ev protocol.DesktopInputEvent) error {
	return injectJXAInput(ev)
}
