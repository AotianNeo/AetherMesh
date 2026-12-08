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

	// 3. Edge cases for ResolveMeshTarget & nil meshDial safety & direct local TCP fallback.
	if node, inner, ok := ResolveMeshTarget("Alice-PC.MESH.:3389"); !ok || node != "alice-pc" || inner != "127.0.0.1:3389" {
		t.Fatalf("unexpected case/dot .mesh resolution: node=%q inner=%q ok=%v", node, inner, ok)
	}
	for _, bad := range []string{"", "no-port.mesh", ".mesh:80", "..mesh:80", "node.mesh:0", "node.mesh:70000", "bad/node.mesh:80"} {
		if _, _, ok := ResolveMeshTarget(bad); ok {
			t.Fatalf("expected ResolveMeshTarget(%q) to return false", bad)
		}
	}

	nilSmart := NewMeshSmartDialer(nil, "exit-1")
	if _, err := nilSmart(context.Background(), "home.mesh:80"); err == nil {
		t.Fatal("expected error when meshDial is nil on .mesh target")
	}
	if _, err := nilSmart(context.Background(), "example.com:80"); err == nil {
		t.Fatal("expected error when meshDial is nil with defaultExitNode")
	}

	// Direct TCP fallback when defaultExitNode == ""
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()
	directSmart := NewMeshSmartDialer(mockMeshDial, "")
	dc, err := directSmart(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatalf("direct smart dial failed: %v", err)
	}
	_ = dc.Close()
}
