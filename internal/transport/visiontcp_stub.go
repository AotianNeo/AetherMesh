//go:build !linux && !darwin

package transport

import (
	"context"
	"net"
)

// VisionTCPSupported returns false on non-Linux/non-macOS platforms (auto-falls back to Real TCP).
func VisionTCPSupported() bool {
	return false
}

// VisionTCPv6Supported returns false on non-Linux/non-macOS platforms.
func VisionTCPv6Supported() bool {
	return false
}

// VisionTCPPrivilegeHint explains why VisionTCP fell back on this platform.
func VisionTCPPrivilegeHint() string {
	return "VisionTCP requires Administrator privileges + WinDivert on this platform (currently using Real TCP fallback)."
}

// VisionTCPListener stub on non-Linux/non-macOS platforms.
type VisionTCPListener struct{}

func (f *VisionTCPListener) Port() uint16                       { return 0 }
func (f *VisionTCPListener) AcceptConn() (*VisionTCPConn, error) { return nil, ErrVisionTCPNotSupported }
func (f *VisionTCPListener) Accept() (FrameConn, error)         { return nil, ErrVisionTCPNotSupported }
func (f *VisionTCPListener) Close() error                       { return nil }

// ListenVisionTCP returns ErrVisionTCPNotSupported on non-Linux/non-macOS platforms.
func ListenVisionTCP(addr string) (*VisionTCPListener, error) {
	return nil, ErrVisionTCPNotSupported
}

// ListenVisionTCPPacketConn returns ErrVisionTCPNotSupported on non-Linux/non-macOS platforms.
func ListenVisionTCPPacketConn(addr string) (*VisionTCPPacketConn, error) {
	return nil, ErrVisionTCPNotSupported
}

// DialVisionTCPConn returns ErrVisionTCPNotSupported on non-Linux/non-macOS platforms.
func DialVisionTCPConn(ctx context.Context, addr string) (*VisionTCPConn, error) {
	return nil, ErrVisionTCPNotSupported
}

// DialVisionTCP returns ErrVisionTCPNotSupported on non-Linux/non-macOS platforms.
func DialVisionTCP(ctx context.Context, addr, localRouteID string) (FrameConn, string, error) {
	return DialVisionTCPWithKey(ctx, addr, localRouteID, nil)
}

// DialVisionTCPWithKey returns ErrVisionTCPNotSupported on non-Linux/non-macOS platforms.
func DialVisionTCPWithKey(ctx context.Context, addr, localRouteID string, _ []byte) (FrameConn, string, error) {
	_ = net.IPv4zero
	return nil, "", ErrVisionTCPNotSupported
}
