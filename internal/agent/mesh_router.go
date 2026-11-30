package agent

import (
	"context"
	"io"
	"net"
	"strings"
	"time"
)

// MeshNodeDialFunc opens a TCP connection through a named Mesh peer.
type MeshNodeDialFunc func(ctx context.Context, nodeID, addr string) (io.ReadWriteCloser, error)

// ResolveMeshTarget checks whether addr targets a *.mesh virtual hostname
// (e.g. "home-router.mesh:80" or "alice-pc.mesh:3389"). If so, it returns
// (nodeID, "127.0.0.1:"+port, true).
func ResolveMeshTarget(addr string) (nodeID, targetAddr string, isMesh bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", addr, false
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.HasSuffix(lower, ".mesh") && len(lower) > len(".mesh") {
		node := strings.TrimSuffix(lower, ".mesh")
		return node, net.JoinHostPort("127.0.0.1", port), true
	}
	return "", addr, false
}

// NewMeshSmartDialer returns a DialFunc that automatically routes *.mesh:<port>
// traffic to the corresponding Mesh peer's local service, and routes all other
// internet traffic either via defaultExitNode (if non-empty) or direct TCP.
func NewMeshSmartDialer(meshDial MeshNodeDialFunc, defaultExitNode string) DialFunc {
	return func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		if nodeID, innerAddr, ok := ResolveMeshTarget(addr); ok {
			return meshDial(ctx, nodeID, innerAddr)
		}
		if defaultExitNode != "" {
			return meshDial(ctx, defaultExitNode, addr)
		}
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	}
}
