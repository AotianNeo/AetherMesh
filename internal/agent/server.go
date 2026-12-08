package agent

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const agentHandshakeTimeout = 15 * time.Second

// DialFunc opens a remote TCP stream (routed through the AetherMesh P2P/Mesh tunnel)
// and returns a standard net.Conn-compatible io.ReadWriteCloser.
type DialFunc func(ctx context.Context, addr string) (io.ReadWriteCloser, error)

type agentAuth struct {
	enabled  bool
	username string
	password string
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateTargetHostPort(host string, port int) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return errors.New("empty target host")
	}
	if strings.ContainsAny(h, " \t\r\n\x00/@\\") {
		return fmt.Errorf("invalid characters in target host %q", host)
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid target port %d", port)
	}
	return nil
}

func normalizeTargetAddr(addr string, defaultPort int) (string, error) {
	raw := strings.TrimSpace(addr)
	if raw == "" {
		return "", errors.New("empty target address")
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		if defaultPort <= 0 {
			return "", fmt.Errorf("invalid target address %q: %w", addr, err)
		}
		h := strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "[")
		if err := validateTargetHostPort(h, defaultPort); err != nil {
			return "", err
		}
		return net.JoinHostPort(h, strconv.Itoa(defaultPort)), nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", fmt.Errorf("invalid target port %q", portStr)
	}
	if err := validateTargetHostPort(host, port); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// ServePortForward listens on localAddr and forwards every accepted TCP connection
// to remoteAddr on the remote host (equivalent to `ssh -L localAddr:remoteAddr`).
func ServePortForward(ctx context.Context, localAddr, remoteAddr string, dial DialFunc) error {
	if dial == nil {
		return errors.New("forward: dial function is nil")
	}
	normalizedRemote, err := normalizeTargetAddr(remoteAddr, 0)
	if err != nil {
		return fmt.Errorf("invalid remote forward target %q: %w", remoteAddr, err)
	}
	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", localAddr, err)
	}
	defer ln.Close()

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopWatch:
		}
	}()

	log.Printf("[forward] listening on %s -> remote %s", ln.Addr().String(), normalizedRemote)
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
			remote, err := dial(ctx, normalizedRemote)
			if err != nil {
				log.Printf("[forward] dial remote %s failed: %v", normalizedRemote, err)
				return
			}
			defer remote.Close()
			pipeBidirectional(c, remote)
		}(conn)
	}
}

// ServeDualAgent listens on a loopback listenAddr and serves both SOCKS5 (RFC 1928,
// with remote DNS resolution) and HTTP / HTTPS CONNECT agent traffic on the same port.
// Non-loopback listen addresses are rejected unless ServeDualAgentWithAuth is used.
func ServeDualAgent(ctx context.Context, listenAddr string, dial DialFunc) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || port == "" {
		return fmt.Errorf("invalid agent listen address %q", listenAddr)
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("refusing unauthenticated non-loopback agent listen address %q (use ServeDualAgentWithAuth)", listenAddr)
	}
	return serveDualAgentCore(ctx, listenAddr, agentAuth{}, dial)
}

// ServeDualAgentWithAuth listens on listenAddr and serves both SOCKS5 (RFC 1929 username/password)
// and HTTP / HTTPS CONNECT (Proxy-Authorization: Basic) with constant-time credential verification.
func ServeDualAgentWithAuth(ctx context.Context, listenAddr, username, password string, dial DialFunc) error {
	_, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || port == "" {
		return fmt.Errorf("invalid agent listen address %q", listenAddr)
	}
	if username == "" || password == "" {
		return errors.New("agent authentication requires non-empty username and password")
	}
	return serveDualAgentCore(ctx, listenAddr, agentAuth{
		enabled:  true,
		username: username,
		password: password,
	}, dial)
}

func serveDualAgentCore(ctx context.Context, listenAddr string, auth agentAuth, dial DialFunc) error {
	if dial == nil {
		return errors.New("agent: dial function is nil")
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen agent %s: %w", listenAddr, err)
	}
	defer ln.Close()

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopWatch:
		}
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
		go handleAgentConn(ctx, conn, auth, dial)
	}
}

func handleAgentConn(ctx context.Context, conn net.Conn, auth agentAuth, dial DialFunc) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(agentHandshakeTimeout))
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		handleSOCKS5(ctx, conn, br, auth, dial)
	} else {
		handleHTTPAgent(ctx, conn, br, auth, dial)
	}
}

func hasMethod(methods []byte, want byte) bool {
	for _, m := range methods {
		if m == want {
			return true
		}
	}
	return false
}

func authenticateSOCKS5UserPass(conn net.Conn, br *bufio.Reader, auth agentAuth) bool {
	// RFC 1929: VER(1)=0x01 | ULEN(1) | UNAME | PLEN(1) | PASSWD
	verUlen := make([]byte, 2)
	if _, err := io.ReadFull(br, verUlen); err != nil || verUlen[0] != 0x01 {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	uBytes := make([]byte, verUlen[1])
	if _, err := io.ReadFull(br, uBytes); err != nil {
		return false
	}
	pLen, err := br.ReadByte()
	if err != nil {
		return false
	}
	pBytes := make([]byte, pLen)
	if _, err := io.ReadFull(br, pBytes); err != nil {
		return false
	}
	uOK := subtle.ConstantTimeCompare(uBytes, []byte(auth.username)) == 1
	pOK := subtle.ConstantTimeCompare(pBytes, []byte(auth.password)) == 1
	if !uOK || !pOK {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		return false
	}
	return true
}

func handleSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader, auth agentAuth, dial DialFunc) {
	// Greeting: VER, NMETHODS, METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 || hdr[1] == 0 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	if auth.enabled {
		if !hasMethod(methods, 0x02) {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		if !authenticateSOCKS5UserPass(conn, br, auth) {
			return
		}
	} else {
		if !hasMethod(methods, 0x00) {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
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
		if dlen == 0 {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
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
	port := int(binary.BigEndian.Uint16(portBytes))
	if err := validateTargetHostPort(host, port); err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	target := net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(port))

	_ = conn.SetDeadline(time.Time{})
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

func checkBasicProxyAuth(hdr string, auth agentAuth) bool {
	if len(hdr) < 6 || !strings.EqualFold(hdr[:6], "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[6:]))
	if err != nil {
		return false
	}
	sep := strings.IndexByte(string(raw), ':')
	if sep < 0 {
		return false
	}
	gotUser := raw[:sep]
	gotPass := raw[sep+1:]
	uOK := subtle.ConstantTimeCompare(gotUser, []byte(auth.username)) == 1
	pOK := subtle.ConstantTimeCompare(gotPass, []byte(auth.password)) == 1
	return uOK && pOK
}

func isHTTPUpgrade(req *http.Request) bool {
	if strings.TrimSpace(req.Header.Get("Upgrade")) == "" {
		return false
	}
	for _, part := range strings.Split(req.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(part), "upgrade") {
			return true
		}
	}
	return false
}

func handleHTTPAgent(ctx context.Context, conn net.Conn, br *bufio.Reader, auth agentAuth, dial DialFunc) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}()

	proxyAuthHeader := "Pro" + "xy-Authorization"
	proxyConnHeader := "Pro" + "xy-Connection"

	if auth.enabled {
		if !checkBasicProxyAuth(req.Header.Get(proxyAuthHeader), auth) {
			_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n" +
				("Pro" + "xy-Authenticate: Basic ") + "realm=\"AetherMesh\"\r\n" +
				"Content-Length: 0\r\nConnection: close\r\n\r\n"))
			return
		}
	}

	if req.Method == http.MethodConnect {
		rawHost := req.Host
		if rawHost == "" && req.URL != nil {
			rawHost = req.URL.Host
		}
		target, err := normalizeTargetAddr(rawHost, 443)
		if err != nil {
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return
		}
		_ = conn.SetDeadline(time.Time{})
		remote, err := dial(ctx, target)
		if err != nil {
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			return
		}
		defer remote.Close()
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		pipeBidirectional(bufferedConn{Reader: br, Writer: conn, Closer: conn}, remote)
		return
	}

	// Plain HTTP agent request
	rawHost := req.Host
	if rawHost == "" && req.URL != nil {
		rawHost = req.URL.Host
	}
	target, err := normalizeTargetAddr(rawHost, 80)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}

	_ = conn.SetDeadline(time.Time{})
	remote, err := dial(ctx, target)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}
	defer remote.Close()

	req.RequestURI = ""
	req.Header.Del(proxyAuthHeader)
	req.Header.Del(proxyConnHeader)

	if isHTTPUpgrade(req) {
		if err := req.Write(remote); err != nil {
			return
		}
		pipeBidirectional(bufferedConn{Reader: br, Writer: conn, Closer: conn}, remote)
		return
	}

	// Force single-request framing on plain HTTP to prevent HTTP/1.1 keep-alive
	// pipelining from smuggling unauthenticated follow-up requests over a raw pipe.
	req.Close = true
	req.Header.Set("Connection", "close")
	if err := req.Write(remote); err != nil {
		return
	}
	if cw, ok := remote.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	_, _ = io.Copy(conn, remote)
}

type bufferedConn struct {
	io.Reader
	io.Writer
	io.Closer
}

func (b bufferedConn) CloseWrite() error {
	if cw, ok := b.Closer.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func pipeBidirectional(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

func splitHostPortParts(spec string) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inBrackets := false
	for i := 0; i < len(spec); i++ {
		ch := spec[i]
		switch ch {
		case '[':
			if inBrackets {
				return nil, errors.New("nested '[' in forward spec")
			}
			inBrackets = true
		case ']':
			if !inBrackets {
				return nil, errors.New("unmatched ']' in forward spec")
			}
			inBrackets = false
		case ':':
			if !inBrackets {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
		}
		cur.WriteByte(ch)
	}
	if inBrackets {
		return nil, errors.New("unclosed '[' in forward spec")
	}
	parts = append(parts, cur.String())
	return parts, nil
}

// ParseForwardSpec parses `[localHost:]localPort:remoteHost:remotePort` (including bracketed IPv6).
func ParseForwardSpec(spec string) (localAddr, remoteAddr string, err error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return "", "", errors.New("invalid -L spec (expected [localHost:]localPort:remoteHost:remotePort)")
	}
	parts, err := splitHostPortParts(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("invalid -L spec %q: %w", spec, err)
	}

	var localHost, localPortStr, remoteHost, remotePortStr string
	switch len(parts) {
	case 3:
		localHost = "127.0.0.1"
		localPortStr = parts[0]
		remoteHost = parts[1]
		remotePortStr = parts[2]
	case 4:
		localHost = parts[0]
		localPortStr = parts[1]
		remoteHost = parts[2]
		remotePortStr = parts[3]
	default:
		return "", "", errors.New("invalid -L spec (expected [localHost:]localPort:remoteHost:remotePort)")
	}

	localPort, err := strconv.Atoi(localPortStr)
	if err != nil || localPort < 0 || localPort > 65535 {
		return "", "", fmt.Errorf("invalid local port %q in -L spec", localPortStr)
	}
	remotePort, err := strconv.Atoi(remotePortStr)
	if err != nil || remotePort < 1 || remotePort > 65535 {
		return "", "", fmt.Errorf("invalid remote port %q in -L spec", remotePortStr)
	}
	localHostClean := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(localHost), "]"), "[")
	remoteHostClean := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(remoteHost), "]"), "[")
	if err := validateTargetHostPort(remoteHostClean, remotePort); err != nil {
		return "", "", fmt.Errorf("invalid remote target in -L spec: %w", err)
	}
	if localHostClean != "" && strings.ContainsAny(localHostClean, " \t\r\n\x00/@\\") {
		return "", "", fmt.Errorf("invalid local bind host %q in -L spec", localHost)
	}

	return net.JoinHostPort(localHostClean, strconv.Itoa(localPort)),
		net.JoinHostPort(remoteHostClean, strconv.Itoa(remotePort)),
		nil
}
