package agent

import (
	"context"
	"io"
	"net"
	"testing"
)

func TestMeshSmartDialerRouting(t *testing.T) {
	var calledNode, calledAddr string
	mockMeshDial := func(ctx context.Context, nodeID, addr string) (io.ReadWriteCloser, error) {
		calledNode = nodeID
		calledAddr = addr
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	dialer := NewMeshSmartDialer(mockMeshDial, "vps-us")

	// 1. *.mesh domain must route directly to the named node's loopback port.
	c, err := dialer(context.Background(), "home-router.mesh:80")
	if err != nil {
		t.Fatalf("dial .mesh failed: %v", err)
	}
	_ = c.Close()
	if calledNode != "home-router" || calledAddr != "127.0.0.1:80" {
		t.Fatalf("unexpected .mesh route: node=%q addr=%q", calledNode, calledAddr)
	}

	// 2. Normal external domain must route through defaultExitNode ("vps-us").
	c2, err := dialer(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("dial external failed: %v", err)
	}
	_ = c2.Close()
	if calledNode != "vps-us" || calledAddr != "example.com:443" {
		t.Fatalf("unexpected exit route: node=%q addr=%q", calledNode, calledAddr)
	}
}
