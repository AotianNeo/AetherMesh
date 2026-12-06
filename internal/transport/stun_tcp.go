package transport

import (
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
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	var req [20]byte
	binary.BigEndian.PutUint16(req[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(req[2:4], 0)
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	_, _ = rand.Read(req[8:20])

	if _, err := conn.Write(req[:]); err != nil {
		return "", err
	}
	var hdr [20]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return "", err
	}
	if binary.BigEndian.Uint16(hdr[0:2]) != 0x0101 || binary.BigEndian.Uint32(hdr[4:8]) != 0x2112A442 {
		return "", errors.New("invalid stun tcp response header")
	}
	msgLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if msgLen <= 0 || msgLen > 1024 {
		return "", errors.New("invalid stun tcp response length")
	}
	body := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, body); err != nil {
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
	const magicCookie uint32 = 0x2112A442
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

		if aType == 0x0020 && len(val) >= 8 && val[1] == 0x01 { // XOR-MAPPED-ADDRESS IPv4
			port := binary.BigEndian.Uint16(val[2:4]) ^ uint16(magicCookie>>16)
			ip := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				ip[i] = val[4+i] ^ magicAndTx[i]
			}
			return ip, port, true
		}
		if aType == 0x0001 && len(val) >= 8 && val[1] == 0x01 { // MAPPED-ADDRESS IPv4
			port := binary.BigEndian.Uint16(val[2:4])
			ip := net.IPv4(val[4], val[5], val[6], val[7]).To4()
			return ip, port, true
		}
	}
	return nil, 0, false
}
