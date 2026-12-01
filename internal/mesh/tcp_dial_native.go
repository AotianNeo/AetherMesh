//go:build !cloudflare

package mesh

import (
	"context"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
)

func publicOnlyDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid dialed address %q: %w", address, err)
	}
	host = strings.Trim(host, "[]")
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	ip := net.ParseIP(host)
	if !isPublicRoutableIP(ip) {
		return fmt.Errorf("tcp friend cannot dial private/loopback/metadata IP %s", host)
	}
	return nil
}

func dialMeshTCP(ctx context.Context, timeout time.Duration, resolver *net.Resolver, address string, publicOnly bool) (net.Conn, error) {
	d := &net.Dialer{
		Timeout:  timeout,
		Resolver: resolver,
	}
	if publicOnly {
		d.Control = publicOnlyDialControl
	}
	return d.DialContext(ctx, "tcp", address)
}
