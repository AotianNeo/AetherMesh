package mobileengine

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"aethermesh/internal/transport"
)

func TestSanitizeDNSServersExcludesTunnelAndFakeIP(t *testing.T) {
	_, tunNet, _ := net.ParseCIDR("172.19.0.1/30")
	got := sanitizeDNSServers([]string{
		"172.19.0.2",
		"198.18.0.2:53",
		"10.24.0.1",
		"127.0.0.1",
		"211.140.11.66",
		"2409:8020:2000::6",
	}, []*net.IPNet{tunNet})

	banned := map[string]bool{
		"172.19.0.2:53": true,
		"198.18.0.2:53": true,
		"10.24.0.1:53":  true,
		"127.0.0.1:53":  true,
	}
	var sawCarrierV4, sawCarrierV6, sawPublicV6 bool
	for _, s := range got {
		if banned[s] {
			t.Fatalf("poisoned/tunnel DNS %s leaked into sanitized list %v", s, got)
		}
		switch s {
		case "211.140.11.66:53":
			sawCarrierV4 = true
		case "[2409:8020:2000::6]:53":
			sawCarrierV6 = true
		case "[2400:3200::1]:53":
			sawPublicV6 = true
		}
	}
	if !sawCarrierV4 || !sawCarrierV6 || !sawPublicV6 {
		t.Fatalf("expected carrier v4/v6 and public v6 fallback DNS, got %v", got)
	}
}

func TestAPINetworkRefreshEndpoint(t *testing.T) {
	eng := NewEngine(t.TempDir(), "test-mobile-token-123456")
	defer eng.Close()
	defer transport.SetPreferredPhysicalInterface("")

	h := eng.Handler()

	// Unauthenticated request must be rejected.
	reqUnauth := httptest.NewRequest(http.MethodPost, "/api/network/refresh", bytes.NewBufferString(`{"dns":["211.140.11.66"]}`))
	reqUnauth.RemoteAddr = "127.0.0.1:54321"
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recUnauth.Code)
	}

	body := `{"dns":["198.18.0.2","211.140.11.66"],"interface":"rmnet_data3","transport":"cellular"}`
	req := httptest.NewRequest(http.MethodPost, "/api/network/refresh", bytes.NewBufferString(body))
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("X-Aether-Token", "test-mobile-token-123456")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d body=%s", rec.Code, rec.Body.String())
	}

	var resp struct {
		OK         bool     `json:"ok"`
		DNSServers []string `json:"dns_servers"`
		Interface  string   `json:"interface"`
		Transport  string   `json:"transport"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || resp.Interface != "rmnet_data3" || resp.Transport != "cellular" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if gotIf := transport.PreferredPhysicalInterface(); gotIf != "rmnet_data3" {
		t.Fatalf("expected preferred physical interface rmnet_data3, got %q", gotIf)
	}
	for _, s := range resp.DNSServers {
		if s == "198.18.0.2:53" {
			t.Fatalf("Fake-IP DNS 198.18.0.2 should have been filtered out")
		}
	}
}
