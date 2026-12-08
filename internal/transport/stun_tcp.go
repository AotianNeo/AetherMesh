package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"time"
)

// DefaultRFC5389TCPSTUNServers lists verified public RFC 5389 TCP STUN responders.
var DefaultRFC5389TCPSTUNServers = []string{
	"stun.voip.blackberry.com:3478",
	"fwa.lifesizecloud.com:3478",
	"stun.freeswitch.org:3478",
	"turn.cloudflare.com:3478",
	"stun.hot-chilli.net:3478",
}

// ProbePublicTCPAddr performs a lightweight RFC 5389 STUN Binding Request over TCP
// (bound to localPort with SO_REUSEPORT when supported) to discover the NAT-mapped public TCP ip:port.
func ProbePublicTCPAddr(ctx context.Context, localPort uint16, stunTCPAddrs []string) (string, error) {
	return probePublicTCPAddr(ctx, localPort, stunTCPAddrs, false)
}

// ProbePublicTCPAddrStrict is like ProbePublicTCPAddr but fails instead of falling back
// to an ephemeral local port, ensuring the returned external port strictly corresponds
// to localPort (required by Natter NAT1 persistent exposure).
func ProbePublicTCPAddrStrict(ctx context.Context, localPort uint16, stunTCPAddrs []string) (string, error) {
	return probePublicTCPAddr(ctx, localPort, stunTCPAddrs, true)
}

func probePublicTCPAddr(ctx context.Context, localPort uint16, stunTCPAddrs []string, strictLocalPort bool) (string, error) {
	if len(stunTCPAddrs) == 0 {
		stunTCPAddrs = DefaultRFC5389TCPSTUNServers
	}
	var lastErr error
	for _, srv := range stunTCPAddrs {
		addr, err := probeSingleTCPSTUN(ctx, localPort, srv, strictLocalPort)
		if err == nil && addr != "" {
			return addr, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no tcp stun servers reachable")
	}
	return "", lastErr
}

func probeSingleTCPSTUN(ctx context.Context, localPort uint16, server string, strictLocalPort bool) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	d := net.Dialer{
		Timeout: 2500 * time.Millisecond,
		Control: ReusePortDialControl,
	}
	if localPort > 0 {
		d.LocalAddr = &net.TCPAddr{IP: net.IPv4zero, Port: int(localPort)}
	}
	conn, err := d.DialContext(ctx, "tcp4", server)
	if err != nil {
		if localPort > 0 && !strictLocalPort {
			d.LocalAddr = nil
			conn, err = d.DialContext(ctx, "tcp4", server)
		}
		if err != nil {
			return "", err
		}
	}
	defer conn.Close()

	deadline := time.Now().Add(2500 * time.Millisecond)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stop()

	var req [20]byte
	binary.BigEndian.PutUint16(req[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(req[2:4], 0)
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	_, _ = rand.Read(req[8:20])

	if _, err := conn.Write(req[:]); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	var hdr [20]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	if binary.BigEndian.Uint16(hdr[0:2]) != 0x0101 ||
		binary.BigEndian.Uint32(hdr[4:8]) != 0x2112A442 ||
		!bytes.Equal(hdr[8:20], req[8:20]) {
		return "", errors.New("invalid stun tcp response header")
	}
	msgLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if msgLen <= 0 || msgLen > 1024 || msgLen%4 != 0 {
		return "", errors.New("invalid stun tcp response length")
	}
	body := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, body); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	ip, port, ok := parseSTUNMappedAddr(body, hdr[4:20])
	if !ok {
		return "", errors.New("no mapped address in stun tcp response")
	}
	if localPort > 0 && d.LocalAddr == nil {
		port = localPort
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil
}

func parseSTUNMappedAddr(attrs, magicAndTx []byte) (net.IP, uint16, bool) {
	if len(magicAndTx) < 4 {
		return nil, 0, false
	}
	const magicCookie uint32 = 0x2112A442
	var fallbackIP net.IP
	var fallbackPort uint16

	off := 0
	for off+4 <= len(attrs) {
		aType := binary.BigEndian.Uint16(attrs[off : off+2])
		aLen := int(binary.BigEndian.Uint16(attrs[off+2 : off+4]))
		off += 4
		if off+aLen > len(attrs) {
			break
		}
		val := attrs[off : off+aLen]
		pad := (4 - (aLen % 4)) % 4
		off += aLen + pad

		if aType == 0x0020 && len(val) >= 8 && val[1] == 0x01 { // XOR-MAPPED-ADDRESS IPv4 (preferred over ALG-mutable MAPPED-ADDRESS)
			port := binary.BigEndian.Uint16(val[2:4]) ^ uint16(magicCookie>>16)
			ip := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				ip[i] = val[4+i] ^ magicAndTx[i]
			}
			if port > 0 && !ip.IsUnspecified() {
				return ip, port, true
			}
		}
		if aType == 0x0001 && len(val) >= 8 && val[1] == 0x01 && fallbackIP == nil { // MAPPED-ADDRESS IPv4 fallback
			port := binary.BigEndian.Uint16(val[2:4])
			ip := net.IPv4(val[4], val[5], val[6], val[7]).To4()
			if port > 0 && !ip.IsUnspecified() {
				fallbackIP = ip
				fallbackPort = port
			}
		}
	}
	if fallbackIP != nil {
		return fallbackIP, fallbackPort, true
	}
	return nil, 0, false
}
