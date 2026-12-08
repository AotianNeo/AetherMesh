//go:build !router

package nat

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	upnpLeaseSeconds  = 3600
	upnpRenewInterval = 25 * time.Minute
	upnpMulticastAddr = "239.255.255.250:1900"
	upnpMappingDesc   = "AetherMesh"
)

type upnpGateway struct {
	controlURL  string
	serviceType string
}

// UPnPMapper maintains a zero-dependency UPnP IGD v1/v2 TCP port mapping on the LAN gateway.
type UPnPMapper struct {
	localPort           int
	allowPrivateForTest bool
	onChange            func(publicAddr string)

	mu         sync.RWMutex
	gw         *upnpGateway
	extIP      string
	extPort    int
	publicAddr string

	cancel    context.CancelFunc
	doneCh    chan struct{}
	closeOnce sync.Once
}

// StartUPnP starts asynchronous UPnP IGD discovery, mapping, and lease renewal for localPort.
func StartUPnP(parent context.Context, localPort int, onChange func(publicAddr string)) *UPnPMapper {
	ctx, cancel := context.WithCancel(parent)
	u := &UPnPMapper{
		localPort: localPort,
		onChange:  onChange,
		cancel:    cancel,
		doneCh:    make(chan struct{}),
	}
	go u.run(ctx)
	return u
}

func (u *UPnPMapper) PublicAddr() string {
	if u == nil {
		return ""
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.publicAddr
}

func (u *UPnPMapper) Close() error {
	if u == nil {
		return nil
	}
	u.closeOnce.Do(func() {
		u.cancel()
		<-u.doneCh

		u.mu.RLock()
		gw := u.gw
		extPort := u.extPort
		u.mu.RUnlock()
		if gw != nil && extPort > 0 {
			delCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = upnpDeletePortMapping(delCtx, gw, extPort, "TCP")
			cancel()
		}
	})
	return nil
}

func (u *UPnPMapper) setPublicAddr(addr string) {
	u.mu.Lock()
	changed := u.publicAddr != addr
	u.publicAddr = addr
	u.mu.Unlock()
	if changed && u.onChange != nil {
		u.onChange(addr)
	}
}

func (u *UPnPMapper) run(ctx context.Context) {
	defer close(u.doneCh)
	if u.localPort <= 0 || u.localPort > 65535 {
		return
	}

	for {
		if ctx.Err() != nil {
			return
		}
		localIP := LocalOutboundIPv4()
		if localIP == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
				continue
			}
		}

		discCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		gw, err := discoverUPnPGateway(discCtx)
		cancel()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Minute):
				continue
			}
		}

		extCtx, extCancel := context.WithTimeout(ctx, 3*time.Second)
		extIPStr, err := upnpGetExternalIP(extCtx, gw)
		extCancel()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Minute):
				continue
			}
		}

		extIP := net.ParseIP(strings.TrimSpace(extIPStr))
		if !u.allowPrivateForTest && !IsPublicIPv4(extIP) {
			// Gateway WAN is behind CGNAT/double-NAT; skip UPnP and let Natter handle NAT1.
			u.setPublicAddr("")
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Minute):
				continue
			}
		}

		mapCtx, mapCancel := context.WithTimeout(ctx, 4*time.Second)
		extPort, err := upnpAddPortMapping(mapCtx, gw, localIP.String(), u.localPort, u.localPort, "TCP", upnpLeaseSeconds)
		mapCancel()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Minute):
				continue
			}
		}

		pub := net.JoinHostPort(extIP.String(), strconv.Itoa(extPort))
		u.mu.Lock()
		u.gw = gw
		u.extIP = extIP.String()
		u.extPort = extPort
		u.mu.Unlock()
		log.Printf("[nat:upnp] port mapping active: local %s:%d -> public %s (lease=%ds)",
			localIP.String(), u.localPort, pub, upnpLeaseSeconds)
		u.setPublicAddr(pub)

		ticker := time.NewTicker(upnpRenewInterval)
		renewOK := true
		for renewOK {
			select {
			case <-ctx.Done():
				ticker.Stop()
				return
			case <-ticker.C:
				rCtx, rCancel := context.WithTimeout(ctx, 4*time.Second)
				newExtIP, e1 := upnpGetExternalIP(rCtx, gw)
				_, e2 := upnpAddPortMapping(rCtx, gw, localIP.String(), u.localPort, extPort, "TCP", upnpLeaseSeconds)
				rCancel()
				if e1 != nil || e2 != nil {
					renewOK = false
					break
				}
				if ip := net.ParseIP(strings.TrimSpace(newExtIP)); u.allowPrivateForTest || IsPublicIPv4(ip) {
					u.setPublicAddr(net.JoinHostPort(ip.String(), strconv.Itoa(extPort)))
				} else {
					u.setPublicAddr("")
					renewOK = false
				}
			}
		}
		ticker.Stop()
	}
}

func validateUPnPGatewayURL(rawURL string) (*url.URL, net.IP, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, nil, err
	}
	if !strings.EqualFold(u.Scheme, "http") || u.User != nil {
		return nil, nil, errors.New("upnp URL must use plain http without credentials")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, nil, errors.New("upnp URL must target a literal IPv4 gateway address")
	}
	v4 := ip.To4()
	if v4 == nil || v4.IsUnspecified() || v4.IsMulticast() || v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() {
		return nil, nil, errors.New("disallowed upnp gateway IPv4 address")
	}
	// Only permit LAN private ranges (RFC 1918), CGNAT LANs (100.64/10), or loopback (local unit tests);
	// reject cloud metadata (169.254.169.254), Fake-IP (198.18/15), Mesh VIP (10.24/16), and public WAN IPs.
	if (v4[0] == 10 && v4[1] == 24) || (v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) {
		return nil, nil, errors.New("disallowed overlay/fake-ip upnp gateway address")
	}
	isCarrierGrade := v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
	if !v4.IsPrivate() && !v4.IsLoopback() && !isCarrierGrade {
		return nil, nil, errors.New("upnp gateway URL must reside on a local private network")
	}
	return u, v4, nil
}

func discoverUPnPGateway(ctx context.Context) (*upnpGateway, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	dst, err := net.ResolveUDPAddr("udp4", upnpMulticastAddr)
	if err != nil {
		return nil, err
	}

	targets := []string{
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
		"urn:schemas-upnp-org:service:WANIPConnection:1",
		"urn:schemas-upnp-org:service:WANPPPConnection:1",
	}
	for _, st := range targets {
		req := fmt.Sprintf("M-SEARCH * HTTP/1.1\r\nHOST: %s\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n", upnpMulticastAddr, st)
		_, _ = conn.WriteToUDP([]byte(req), dst)
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(3 * time.Second)
	}
	_ = conn.SetReadDeadline(deadline)

	seenLoc := make(map[string]struct{})
	buf := make([]byte, 4096)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		loc := parseSSDPLocation(buf[:n])
		if loc == "" {
			continue
		}
		_, locIP, uerr := validateUPnPGatewayURL(loc)
		if uerr != nil || src == nil || src.IP == nil || !locIP.Equal(src.IP.To4()) {
			continue
		}
		if _, dup := seenLoc[loc]; dup {
			continue
		}
		seenLoc[loc] = struct{}{}
		if gw, ferr := fetchUPnPControlURL(ctx, loc); ferr == nil && gw != nil {
			return gw, nil
		}
	}
	return nil, errors.New("no UPnP IGD gateway discovered")
}

func parseSSDPLocation(raw []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if len(line) > 9 && strings.EqualFold(line[:9], "LOCATION:") {
			return strings.TrimSpace(line[9:])
		}
	}
	return ""
}

type upnpRootDesc struct {
	URLBase string     `xml:"URLBase"`
	Device  upnpDevice `xml:"device"`
}

type upnpDevice struct {
	Services []upnpService `xml:"serviceList>service"`
	Devices  []upnpDevice  `xml:"deviceList>device"`
}

type upnpService struct {
	ServiceType string `xml:"serviceType"`
	ControlURL  string `xml:"controlURL"`
}

func fetchUPnPControlURL(ctx context.Context, descURL string) (*upnpGateway, error) {
	if _, _, err := validateUPnPGatewayURL(descURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, descURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	return parseUPnPDeviceXML(descURL, body)
}

func parseUPnPDeviceXML(descURL string, body []byte) (*upnpGateway, error) {
	_, descIP, err := validateUPnPGatewayURL(descURL)
	if err != nil {
		return nil, err
	}
	var root upnpRootDesc
	if err := xml.Unmarshal(body, &root); err != nil {
		return nil, err
	}
	baseStr := strings.TrimSpace(root.URLBase)
	if baseStr == "" {
		baseStr = descURL
	}
	base, err := url.Parse(baseStr)
	if err != nil {
		return nil, err
	}

	var find func(d upnpDevice) *upnpService
	find = func(d upnpDevice) *upnpService {
		for i := range d.Services {
			st := d.Services[i].ServiceType
			if strings.Contains(st, ":WANIPConnection:") || strings.Contains(st, ":WANPPPConnection:") {
				return &d.Services[i]
			}
		}
		for i := range d.Devices {
			if svc := find(d.Devices[i]); svc != nil {
				return svc
			}
		}
		return nil
	}

	svc := find(root.Device)
	if svc == nil || strings.TrimSpace(svc.ControlURL) == "" {
		return nil, errors.New("WANIPConnection/WANPPPConnection service not found")
	}
	ref, err := url.Parse(strings.TrimSpace(svc.ControlURL))
	if err != nil {
		return nil, err
	}
	resolved := base.ResolveReference(ref).String()
	_, ctrlIP, err := validateUPnPGatewayURL(resolved)
	if err != nil || !ctrlIP.Equal(descIP) {
		return nil, errors.New("upnp controlURL host mismatch with descriptor gateway")
	}
	return &upnpGateway{
		controlURL:  resolved,
		serviceType: strings.TrimSpace(svc.ServiceType),
	}, nil
}

func upnpSOAPCall(ctx context.Context, gw *upnpGateway, action, bodyInner string) ([]byte, error) {
	envelope := fmt.Sprintf(
		`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>`,
		action, gw.serviceType, bodyInner, action,
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gw.controlURL, strings.NewReader(envelope))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", fmt.Sprintf(`"%s#%s"`, gw.serviceType, action))

	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return out, fmt.Errorf("upnp SOAP %s status %d", action, resp.StatusCode)
	}
	return out, nil
}

func upnpGetExternalIP(ctx context.Context, gw *upnpGateway) (string, error) {
	raw, err := upnpSOAPCall(ctx, gw, "GetExternalIPAddress", "")
	if err != nil {
		return "", err
	}
	return extractXMLTag(raw, "NewExternalIPAddress")
}

func upnpAddPortMapping(ctx context.Context, gw *upnpGateway, internalIP string, internalPort, externalPort int, proto string, leaseSec int) (int, error) {
	ip := net.ParseIP(strings.TrimSpace(internalIP))
	if ip == nil || ip.To4() == nil {
		return 0, errors.New("invalid upnp internal IPv4 address")
	}
	if internalPort <= 0 || internalPort > 65535 || externalPort <= 0 || externalPort > 65535 {
		return 0, errors.New("invalid upnp port range")
	}
	proto = strings.ToUpper(strings.TrimSpace(proto))
	if proto != "TCP" && proto != "UDP" {
		return 0, errors.New("invalid upnp protocol")
	}
	inner := fmt.Sprintf(
		"<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>%s</NewProtocol><NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>%s</NewPortMappingDescription><NewLeaseDuration>%d</NewLeaseDuration>",
		externalPort, proto, internalPort, ip.To4().String(), upnpMappingDesc, leaseSec,
	)
	if _, err := upnpSOAPCall(ctx, gw, "AddPortMapping", inner); err != nil {
		return 0, err
	}
	return externalPort, nil
}

func upnpDeletePortMapping(ctx context.Context, gw *upnpGateway, externalPort int, proto string) error {
	if externalPort <= 0 || externalPort > 65535 {
		return errors.New("invalid upnp external port")
	}
	proto = strings.ToUpper(strings.TrimSpace(proto))
	if proto != "TCP" && proto != "UDP" {
		return errors.New("invalid upnp protocol")
	}
	inner := fmt.Sprintf(
		"<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>%s</NewProtocol>",
		externalPort, proto,
	)
	_, err := upnpSOAPCall(ctx, gw, "DeletePortMapping", inner)
	return err
}

func extractXMLTag(raw []byte, tag string) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok && strings.EqualFold(se.Name.Local, tag) {
			var val string
			if err := dec.DecodeElement(&val, &se); err == nil {
				return strings.TrimSpace(val), nil
			}
		}
	}
	return "", fmt.Errorf("xml tag %s not found", tag)
}
