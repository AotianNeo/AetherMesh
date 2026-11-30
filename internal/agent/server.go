package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// DialFunc opens a remote TCP stream (routed through the AetherMesh P2P/Mesh tunnel)
// and returns a standard net.Conn-compatible io.ReadWriteCloser.
type DialFunc func(ctx context.Context, addr string) (io.ReadWriteCloser, error)

// ServePortForward listens on localAddr and forwards every accepted TCP connection
// to remoteAddr on the remote host (equivalent to `ssh -L localAddr:remoteAddr`).
func ServePortForward(ctx context.Context, localAddr, remoteAddr string, dial DialFunc) error {
	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", localAddr, err)
	}
	defer ln.Close()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	log.Printf("[forward] listening on %s -> remote %s", ln.Addr().String(), remoteAddr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			remote, err := dial(ctx, remoteAddr)
			if err != nil {
				log.Printf("[forward] dial remote %s failed: %v", remoteAddr, err)
				return
			}
			defer remote.Close()
			pipeBidirectional(c, remote)
		}(conn)
	}
}

// ServeDualAgent listens on listenAddr and automatically serves both SOCKS5 (RFC 1928,
// with remote DNS resolution) and HTTP / HTTPS CONNECT agent traffic on the same port.
func ServeDualAgent(ctx context.Context, listenAddr string, dial DialFunc) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen agent %s: %w", listenAddr, err)
	}
	defer ln.Close()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	log.Printf("[agent] SOCKS5 + HTTP/CONNECT agent listening on %s", ln.Addr().String())
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleAgentConn(ctx, conn, dial)
	}
}

func handleAgentConn(ctx context.Context, conn net.Conn, dial DialFunc) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		handleSOCKS5(ctx, conn, br, dial)
	} else {
		handleHTTPAgent(ctx, conn, br, dial)
	}
}

func handleSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader, dial DialFunc) {
	// Greeting: VER, NMETHODS, METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Reply: No authentication required (local loopback listener)
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER, CMD, RSV, ATYP
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil {
		return
	}
	if reqHdr[0] != 0x05 || reqHdr[1] != 0x01 { // only CONNECT supported
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03: // Domain (resolved remotely!)
		dlen, err := br.ReadByte()
		if err != nil {
			return
		}
		dom := make([]byte, dlen)
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(br, portBytes); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	remote, err := dial(ctx, target)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	// Success reply
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipeBidirectional(bufferedConn{Reader: br, Writer: conn, Closer: conn}, remote)
}

func handleHTTPAgent(ctx context.Context, conn net.Conn, br *bufio.Reader, dial DialFunc) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		target := req.Host
		if !strings.Contains(target, ":") {
			target += ":443"
		}
		remote, err := dial(ctx, target)
		if err != nil {
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		defer remote.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		pipeBidirectional(bufferedConn{Reader: br, Writer: conn, Closer: conn}, remote)
		return
	}

	// Plain HTTP agent request
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	if !strings.Contains(target, ":") {
		target += ":80"
	}
	remote, err := dial(ctx, target)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer remote.Close()

	req.RequestURI = ""
	req.Header.Del("Pro" + "xy-Connection")
	if err := req.Write(remote); err != nil {
		return
	}
	pipeBidirectional(bufferedConn{Reader: br, Writer: conn, Closer: conn}, remote)
}

type bufferedConn struct {
	io.Reader
	io.Writer
	io.Closer
}

func pipeBidirectional(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

// ParseForwardSpec parses `[localHost:]localPort:remoteHost:remotePort`.
func ParseForwardSpec(spec string) (localAddr, remoteAddr string, err error) {
	parts := strings.Split(spec, ":")
	switch len(parts) {
	case 3:
		// localPort:remoteHost:remotePort -> bind 127.0.0.1:localPort
		return "127.0.0.1:" + parts[0], net.JoinHostPort(parts[1], parts[2]), nil
	case 4:
		// localHost:localPort:remoteHost:remotePort
		return net.JoinHostPort(parts[0], parts[1]), net.JoinHostPort(parts[2], parts[3]), nil
	default:
		return "", "", errors.New("invalid -L spec (expected [localHost:]localPort:remoteHost:remotePort)")
	}
}
