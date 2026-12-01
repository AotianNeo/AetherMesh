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

// ICEOptions configures ICE STUN servers for NAT traversal.
type ICEOptions struct {
	STUNServers []string
	DisableSTUN bool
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
	return webrtc.Configuration{
		ICEServers: servers,
	}
}
