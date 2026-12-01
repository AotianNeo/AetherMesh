//go:build !cloudflare

package p2p

import (
	"crypto/rand"
	"math/big"

	"github.com/pion/webrtc/v4"
)

// DefaultSTUNServers includes reliable domestic (CN) and global public STUN
// servers so NAT reflexive candidates are gathered quickly across regions.
var DefaultSTUNServers = []string{
	"stun:stun.miwifi.com:3478",
	"stun:stun.qq.com:3478",
	"stun:stun.cloudflare.com:3478",
	"stun:stun.l.google.com:19302",
}

// pickRandomSTUNServers selects up to n distinct STUN servers at random without
// mutating the input slice so each connection does not probe all vendors at once.
func pickRandomSTUNServers(pool []string, n int) []string {
	if len(pool) <= n {
		out := make([]string, len(pool))
		copy(out, pool)
		return out
	}
	shuffled := make([]string, len(pool))
	copy(shuffled, pool)
	for i := len(shuffled) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			continue
		}
		j := int(jBig.Int64())
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	}
	return shuffled[:n]
}

// ICEOptions configures ICE STUN/TURN servers for NAT traversal.
type ICEOptions struct {
	STUNServers []string
	DisableSTUN bool
	TURNServer  string
	TURNUser    string
	TURNPass    string
	ForceRelay  bool // When true with TURNServer, restricts ICE candidates to TURN relay only
}

func (o ICEOptions) toWebRTCConfig() webrtc.Configuration {
	var servers []webrtc.ICEServer
	if !o.DisableSTUN {
		stuns := o.STUNServers
		if len(stuns) == 0 {
			stuns = pickRandomSTUNServers(DefaultSTUNServers, 2)
		}
		servers = append(servers, webrtc.ICEServer{URLs: stuns})
	}
	if o.TURNServer != "" {
		urls := []string{o.TURNServer}
		// If user passed plain turn:host:port without transport, offer both UDP and TCP
		// so symmetric NAT and UDP-restricted cellular/corporate networks both succeed.
		if !containsTransport(o.TURNServer) {
			urls = []string{
				o.TURNServer + "?transport=udp",
				o.TURNServer + "?transport=tcp",
			}
		}
		servers = append(servers, webrtc.ICEServer{
			URLs:           urls,
			Username:       o.TURNUser,
			Credential:     o.TURNPass,
			CredentialType: webrtc.ICECredentialTypePassword,
		})
	}
	cfg := webrtc.Configuration{
		ICEServers: servers,
	}
	if o.ForceRelay && o.TURNServer != "" {
		cfg.ICETransportPolicy = webrtc.ICETransportPolicyRelay
	}
	return cfg
}

func containsTransport(u string) bool {
	for i := 0; i+10 <= len(u); i++ {
		if u[i:i+10] == "transport=" {
			return true
		}
	}
	return false
}
