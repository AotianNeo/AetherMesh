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
