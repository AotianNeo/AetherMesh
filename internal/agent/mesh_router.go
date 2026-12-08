package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// MeshNodeDialFunc opens a TCP connection through a named Mesh peer.
type MeshNodeDialFunc func(ctx context.Context, nodeID, addr string) (io.ReadWriteCloser, error)

// ResolveMeshTarget checks whether addr targets a *.mesh virtual hostname
// (e.g. "home-router.mesh:80" or "alice-pc.mesh:3389"). If so, it returns
// (nodeID, "127.0.0.1:"+port, true).
func ResolveMeshTarget(addr string) (nodeID, targetAddr string, isMesh bool) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", addr, false
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", addr, false
	}
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if strings.HasSuffix(lower, ".mesh") && len(lower) > len(".mesh") {
		node := strings.TrimSpace(strings.TrimSuffix(lower, ".mesh"))
		if node == "" || strings.HasSuffix(node, ".") || strings.HasPrefix(node, ".") || strings.ContainsAny(node, " \t\r\n/@\\") {
			return "", addr, false
		}
		return node, net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), true
	}
	return "", addr, false
}

// NewMeshSmartDialer returns a DialFunc that automatically routes *.mesh:<port>
// traffic to the corresponding Mesh peer's local service, and routes all other
// internet traffic either via defaultExitNode (if non-empty) or direct TCP.
func NewMeshSmartDialer(meshDial MeshNodeDialFunc, defaultExitNode string) DialFunc {
	exitNode := strings.TrimSpace(defaultExitNode)
	return func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		if nodeID, innerAddr, ok := ResolveMeshTarget(addr); ok {
			if meshDial == nil {
				return nil, errors.New("mesh dialer is nil")
			}
			return meshDial(ctx, nodeID, innerAddr)
		}
		if exitNode != "" {
			if meshDial == nil {
				return nil, errors.New("mesh dialer is nil")
			}
			return meshDial(ctx, exitNode, addr)
		}
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	}
}
