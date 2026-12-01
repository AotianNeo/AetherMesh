//go:build !cloudflare

package signal

import (
	"testing"
)

func TestPrepareWSURLAndClientEdgeIP(t *testing.T) {
	dialURL, client, err := prepareWSURLAndClient(
		"wss://aethermesh-edge.computeridiot999.workers.dev/signal?edge_ip=104.16.132.229",
		"03356d66bcd58f1b7c72f924a103bd24",
	)
	if err != nil {
		t.Fatalf("prepareWSURLAndClient: %v", err)
	}
	if dialURL != "wss://aethermesh-edge.computeridiot999.workers.dev/signal?topic=03356d66bcd58f1b7c72f924a103bd24" {
		t.Fatalf("unexpected dialURL: %q", dialURL)
	}
	if client == nil {
		t.Fatalf("expected custom httpClient when edge_ip is present")
	}
}
