//go:build !router

package nat

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestUPnPXMLAndSOAPMock(t *testing.T) {
	var addCalled, delCalled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rootDesc.xml" {
			_, _ = io.WriteString(w, `<?xml version="1.0"?>
<root><device><deviceList><device><deviceList><device>
  <serviceList><service>
    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
    <controlURL>/ctl/IPConn</controlURL>
  </service></serviceList>
</device></deviceList></device></deviceList></device></root>`)
			return
		}
		if r.URL.Path == "/ctl/IPConn" {
			act := r.Header.Get("SOAPAction")
			switch {
			case strings.Contains(act, "GetExternalIPAddress"):
				_, _ = io.WriteString(w, `<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>1.2.3.4</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>`)
			case strings.Contains(act, "AddPortMapping"):
				addCalled.Store(true)
				_, _ = io.WriteString(w, `<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>`)
			case strings.Contains(act, "DeletePortMapping"):
				delCalled.Store(true)
				_, _ = io.WriteString(w, `<s:Envelope><s:Body><u:DeletePortMappingResponse/></s:Body></s:Envelope>`)
			}
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	ctx := context.Background()
	gw, err := fetchUPnPControlURL(ctx, srv.URL+"/rootDesc.xml")
	if err != nil {
		t.Fatalf("fetchUPnPControlURL: %v", err)
	}
	extIP, err := upnpGetExternalIP(ctx, gw)
	if err != nil || extIP != "1.2.3.4" {
		t.Fatalf("upnpGetExternalIP = (%q, %v), want 1.2.3.4", extIP, err)
	}
	extPort, err := upnpAddPortMapping(ctx, gw, "192.168.1.100", 36817, 36817, "TCP", 3600)
	if err != nil || extPort != 36817 || !addCalled.Load() {
		t.Fatalf("upnpAddPortMapping = (%d, %v, called=%v)", extPort, err, addCalled.Load())
	}
	if err := upnpDeletePortMapping(ctx, gw, 36817, "TCP"); err != nil || !delCalled.Load() {
		t.Fatalf("upnpDeletePortMapping = (%v, called=%v)", err, delCalled.Load())
	}
}

func TestNATPMPMockExchange(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 64)
		for {
			n, raddr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= 2 && buf[1] == natPMPOpExtAddr {
				var resp [12]byte
				resp[0] = 0
				resp[1] = 128 + natPMPOpExtAddr
				copy(resp[8:12], []byte{1, 2, 3, 4})
				_, _ = pc.WriteToUDP(resp[:], raddr)
			} else if n >= 12 && buf[1] == natPMPOpMapTCP {
				var resp [16]byte
				resp[0] = 0
				resp[1] = 128 + natPMPOpMapTCP
				copy(resp[8:10], buf[4:6])   // internal port
				copy(resp[10:12], buf[6:8])  // external port
				copy(resp[12:16], buf[8:12]) // lifetime
				_, _ = pc.WriteToUDP(resp[:], raddr)
			}
		}
	}()

	ctx := context.Background()
	ip, err := natPMPGetExternalIPOnPort(ctx, net.IPv4(127, 0, 0, 1), port)
	if err != nil || ip.String() != "1.2.3.4" {
		t.Fatalf("natPMPGetExternalIP = (%v, %v), want 1.2.3.4", ip, err)
	}
	mapped, err := natPMPMapTCPOnPort(ctx, net.IPv4(127, 0, 0, 1), port, 36817, 36817, 3600)
	if err != nil || mapped != 36817 {
		t.Fatalf("natPMPMapTCP = (%d, %v), want 36817", mapped, err)
	}
}

func TestUPnPSSRFAndValidationGuards(t *testing.T) {
	ctx := context.Background()

	// 1. Reject cloud metadata (169.254.169.254), public WAN IPs, non-http schemes, and DNS hostnames.
	for _, unsafeURL := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://93.184.216.34:1900/rootDesc.xml",
		"https://192.168.1.1:1900/rootDesc.xml",
		"file:///etc/passwd",
		"http://router.local:1900/rootDesc.xml",
		"http://user:pass@192.168.1.1:1900/rootDesc.xml",
		"http://198.18.0.1:1900/rootDesc.xml",
		"http://10.24.0.1:1900/rootDesc.xml",
	} {
		if _, err := fetchUPnPControlURL(ctx, unsafeURL); err == nil {
			t.Fatalf("expected SSRF/unsafe UPnP URL %q to be rejected", unsafeURL)
		}
	}

	// 2. Reject rogue XML <URLBase> or <controlURL> redirecting SOAP calls to a different host!
	crossHostXML := []byte(`<?xml version="1.0"?>
<root>
  <URLBase>http://192.168.1.99:8080/</URLBase>
  <device><serviceList><service>
    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
    <controlURL>/ctl/IPConn</controlURL>
  </service></serviceList></device>
</root>`)
	if _, err := parseUPnPDeviceXML("http://192.168.1.1:1900/rootDesc.xml", crossHostXML); err == nil {
		t.Fatal("expected cross-host URLBase redirection in UPnP XML to be rejected")
	}

	// 3. Reject invalid internalIP / port / protocol in upnpAddPortMapping & upnpDeletePortMapping.
	gw := &upnpGateway{controlURL: "http://127.0.0.1:1/ctl", serviceType: "urn:schemas-upnp-org:service:WANIPConnection:1"}
	if _, err := upnpAddPortMapping(ctx, gw, "192.168.1.1</NewInternalClient>", 8080, 8080, "TCP", 60); err == nil {
		t.Fatal("expected XML-injected internalIP to fail validation")
	}
	if _, err := upnpAddPortMapping(ctx, gw, "192.168.1.1", 0, 8080, "TCP", 60); err == nil {
		t.Fatal("expected port 0 to fail validation")
	}
	if err := upnpDeletePortMapping(ctx, gw, 8080, "ICMP"); err == nil {
		t.Fatal("expected unsupported protocol ICMP to fail validation")
	}
}

func TestNATPMPZeroPortAndErrorCodesRejected(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 64)
		for {
			n, raddr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= 12 && buf[1] == natPMPOpMapTCP {
				var resp [16]byte
				resp[0] = 0
				resp[1] = 128 + natPMPOpMapTCP
				// Return mapped external port = 0 despite non-zero lifetime -> must fail!
				_, _ = pc.WriteToUDP(resp[:], raddr)
			}
		}
	}()

	ctx := context.Background()
	if _, err := natPMPMapTCPOnPort(ctx, net.IPv4(127, 0, 0, 1), port, 36817, 36817, 3600); err == nil {
		t.Fatal("expected zero mapped external port with positive lifetime to fail")
	}
	if _, err := natPMPMapTCPOnPort(ctx, net.IPv4(127, 0, 0, 1), port, 0, 36817, 3600); err == nil {
		t.Fatal("expected invalid internal port 0 to fail")
	}
	if _, err := natPMPExchange(ctx, nil, port, []byte{0, 0}); err == nil {
		t.Fatal("expected nil gateway IP to fail")
	}

	// Verify SSDP LOCATION parser, XML tag extractor, and mapper nil/Close lifecycle.
	loc := parseSSDPLocation([]byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nlocation: http://192.168.1.1:1900/igd.xml\r\n\r\n"))
	if loc != "http://192.168.1.1:1900/igd.xml" {
		t.Fatalf("parseSSDPLocation = %q", loc)
	}
	if parseSSDPLocation([]byte("HTTP/1.1 200 OK\r\n\r\n")) != "" {
		t.Fatal("expected empty SSDP location when header missing")
	}
	if _, err := extractXMLTag([]byte("<root><other>1</other></root>"), "NewExternalIPAddress"); err == nil {
		t.Fatal("expected missing XML tag error")
	}

	var nilUPnP *UPnPMapper
	var nilPMP *NATPMPMapper
	if nilUPnP.PublicAddr() != "" || nilPMP.PublicAddr() != "" {
		t.Fatal("nil mapper PublicAddr must be empty")
	}
	_ = nilUPnP.Close()
	_ = nilPMP.Close()

	// Invalid port 0 exits mapper loops cleanly and Close() is idempotent.
	u0 := StartUPnP(ctx, 0, nil)
	_ = u0.Close()
	_ = u0.Close()
	p0 := StartNATPMP(ctx, 0, nil)
	_ = p0.Close()
	_ = p0.Close()
}
