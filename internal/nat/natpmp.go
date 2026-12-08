//go:build !router

package nat

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	natPMPPort          = 5351
	natPMPVersion       = 0
	natPMPOpExtAddr     = 0
	natPMPOpMapTCP      = 2
	natPMPLeaseSeconds  = 3600
	natPMPRenewInterval = 25 * time.Minute
)

// NATPMPMapper maintains a zero-dependency RFC 6886 NAT-PMP TCP port mapping on the LAN gateway.
type NATPMPMapper struct {
	localPort           int
	gateways            []net.IP
	allowPrivateForTest bool
	onChange            func(publicAddr string)

	mu         sync.RWMutex
	activeGW   net.IP
	extPort    int
	publicAddr string

	cancel    context.CancelFunc
	doneCh    chan struct{}
	closeOnce sync.Once
}

// StartNATPMP starts asynchronous NAT-PMP discovery, mapping, and lease renewal.
func StartNATPMP(parent context.Context, localPort int, onChange func(publicAddr string)) *NATPMPMapper {
	ctx, cancel := context.WithCancel(parent)
	m := &NATPMPMapper{
		localPort: localPort,
		onChange:  onChange,
		cancel:    cancel,
		doneCh:    make(chan struct{}),
	}
	go m.run(ctx)
	return m
}

func (m *NATPMPMapper) PublicAddr() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.publicAddr
}

func (m *NATPMPMapper) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		m.cancel()
		<-m.doneCh

		m.mu.RLock()
		gw := m.activeGW
		extPort := m.extPort
		m.mu.RUnlock()
		if gw != nil && extPort > 0 {
			delCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			_, _ = natPMPMapTCP(delCtx, gw, m.localPort, extPort, 0)
			cancel()
		}
	})
	return nil
}

func (m *NATPMPMapper) setPublicAddr(addr string) {
	m.mu.Lock()
	changed := m.publicAddr != addr
	m.publicAddr = addr
	m.mu.Unlock()
	if changed && m.onChange != nil {
		m.onChange(addr)
	}
}

func (m *NATPMPMapper) run(ctx context.Context) {
	defer close(m.doneCh)
	if m.localPort <= 0 || m.localPort > 65535 {
		return
	}

	for {
		if ctx.Err() != nil {
			return
		}
		gws := m.gateways
		if len(gws) == 0 {
			gws = GuessDefaultGatewayIPv4()
		}
		var (
			activeGW net.IP
			extIP    net.IP
		)
		for _, gw := range gws {
			pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			ip, err := natPMPGetExternalIP(pctx, gw)
			cancel()
			if err == nil && ip != nil {
				activeGW = gw
				extIP = ip
				break
			}
		}
		if activeGW == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Minute):
				continue
			}
		}
		if !m.allowPrivateForTest && !IsPublicIPv4(extIP) {
			m.setPublicAddr("")
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Minute):
				continue
			}
		}

		mctx, mcancel := context.WithTimeout(ctx, 2*time.Second)
		extPort, err := natPMPMapTCP(mctx, activeGW, m.localPort, m.localPort, natPMPLeaseSeconds)
		mcancel()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Minute):
				continue
			}
		}

		pub := net.JoinHostPort(extIP.String(), strconv.Itoa(extPort))
		m.mu.Lock()
		m.activeGW = activeGW
		m.extPort = extPort
		m.mu.Unlock()
		log.Printf("[nat:pmp] port mapping active via %s: local tcp:%d -> public %s",
			activeGW.String(), m.localPort, pub)
		m.setPublicAddr(pub)

		ticker := time.NewTicker(natPMPRenewInterval)
		ok := true
		for ok {
			select {
			case <-ctx.Done():
				ticker.Stop()
				return
			case <-ticker.C:
				rctx, rcancel := context.WithTimeout(ctx, 2*time.Second)
				newIP, e1 := natPMPGetExternalIP(rctx, activeGW)
				newPort, e2 := natPMPMapTCP(rctx, activeGW, m.localPort, extPort, natPMPLeaseSeconds)
				rcancel()
				if e1 != nil || e2 != nil {
					ok = false
					break
				}
				if m.allowPrivateForTest || IsPublicIPv4(newIP) {
					extPort = newPort
					m.mu.Lock()
					m.extPort = newPort
					m.mu.Unlock()
					m.setPublicAddr(net.JoinHostPort(newIP.String(), strconv.Itoa(newPort)))
				} else {
					m.setPublicAddr("")
					ok = false
				}
			}
		}
		ticker.Stop()
	}
}

func natPMPExchange(ctx context.Context, gw net.IP, port int, req []byte) ([]byte, error) {
	if gw == nil || gw.To4() == nil {
		return nil, errors.New("invalid nat-pmp gateway ip")
	}
	if port <= 0 {
		port = natPMPPort
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: gw, Port: port})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(2 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	buf := make([]byte, 64)
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := conn.Write(req); err != nil {
			return nil, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := conn.Read(buf)
		if err == nil {
			return append([]byte(nil), buf[:n]...), nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("nat-pmp request timed out")
}

func natPMPGetExternalIP(ctx context.Context, gw net.IP) (net.IP, error) {
	return natPMPGetExternalIPOnPort(ctx, gw, natPMPPort)
}

func natPMPGetExternalIPOnPort(ctx context.Context, gw net.IP, port int) (net.IP, error) {
	resp, err := natPMPExchange(ctx, gw, port, []byte{natPMPVersion, natPMPOpExtAddr})
	if err != nil {
		return nil, err
	}
	if len(resp) < 12 || resp[0] != natPMPVersion || resp[1] != 128+natPMPOpExtAddr {
		return nil, errors.New("invalid nat-pmp external addr response")
	}
	code := binary.BigEndian.Uint16(resp[2:4])
	if code != 0 {
		return nil, fmt.Errorf("nat-pmp error code %d", code)
	}
	return net.IPv4(resp[8], resp[9], resp[10], resp[11]), nil
}

func natPMPMapTCP(ctx context.Context, gw net.IP, intPort, extPort int, lifetime uint32) (int, error) {
	return natPMPMapTCPOnPort(ctx, gw, natPMPPort, intPort, extPort, lifetime)
}

func natPMPMapTCPOnPort(ctx context.Context, gw net.IP, port int, intPort, extPort int, lifetime uint32) (int, error) {
	if intPort <= 0 || intPort > 65535 || extPort < 0 || extPort > 65535 {
		return 0, errors.New("invalid nat-pmp port range")
	}
	var req [12]byte
	req[0] = natPMPVersion
	req[1] = natPMPOpMapTCP
	binary.BigEndian.PutUint16(req[4:6], uint16(intPort))
	binary.BigEndian.PutUint16(req[6:8], uint16(extPort))
	binary.BigEndian.PutUint32(req[8:12], lifetime)

	resp, err := natPMPExchange(ctx, gw, port, req[:])
	if err != nil {
		return 0, err
	}
	if len(resp) < 16 || resp[0] != natPMPVersion || resp[1] != 128+natPMPOpMapTCP {
		return 0, errors.New("invalid nat-pmp map response")
	}
	code := binary.BigEndian.Uint16(resp[2:4])
	if code != 0 {
		return 0, fmt.Errorf("nat-pmp map error code %d", code)
	}
	mappedExt := int(binary.BigEndian.Uint16(resp[10:12]))
	if lifetime > 0 && mappedExt <= 0 {
		return 0, errors.New("nat-pmp returned zero external port")
	}
	return mappedExt, nil
}
