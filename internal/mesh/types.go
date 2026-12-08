package mesh

import (
	"time"

	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

const (
	DefaultTTL = 4
)

// Packet is a routable Mesh overlay frame that can traverse 1..N P2P hops.
// Any online endpoint in the Mesh can forward Packet toward Dst.
type Packet struct {
	PacketID   string            `json:"pkt_id"`
	Src        string            `json:"src"`
	Dst        string            `json:"dst"`
	Via        []string          `json:"via,omitempty"`
	TTL        int               `json:"ttl"`
	Envelope   protocol.Envelope `json:"envelope,omitempty"`
	KeyID      string            `json:"kid,omitempty"`
	EncPayload string            `json:"enc_payload,omitempty"`

	// In-memory metadata for zero-Base64 binary frame routing and stream-level TCP pool affinity.
	rawAEAD     []byte
	isBinary    bool
	innerBinary bool
	encrypted   bool
	streamID    string
}

// TopologyUpdate is exchanged between direct Mesh neighbors (Gossip / DHT-style
// peer-table propagation) so nodes learn multi-hop routes even without external signaling.
type TopologyUpdate struct {
	FromNode      string                    `json:"from_node"`
	Neighbors     []string                  `json:"neighbors"`
	CanRelay      bool                      `json:"can_relay"`
	Hidden        bool                      `json:"hidden,omitempty"`
	OS            string                    `json:"os,omitempty"`
	Arch          string                    `json:"arch,omitempty"`
	IsAdmin       bool                      `json:"is_admin,omitempty"`
	EncMeta       string                    `json:"enc_meta,omitempty"`
	BinaryDataV1  bool                      `json:"binary_data_v1,omitempty"`
	MaxTCPPool    int                       `json:"max_tcp_pool,omitempty"`
	NeighborRTTs  map[string]int            `json:"neighbor_rtts,omitempty"` // EWMA RTT in ms to each direct neighbor
	Known         map[string][]string       `json:"known,omitempty"`         // transitive adjacency learned from other peers
	KnownRTTs     map[string]map[string]int `json:"known_rtts,omitempty"`    // transitive edge RTTs (ms) for weighted shortest-path routing
	KnownMeta     map[string]string         `json:"known_meta,omitempty"`    // Floodfill-style opaque encrypted LeaseSet metadata
	KnownBinaryV1 map[string]bool           `json:"known_binary_v1,omitempty"`
}

// linkPingPayload is exchanged directly between Mesh neighbors to measure EWMA link RTT
// using sender-local monotonic nanosecond timestamps (immune to wall-clock skew).
type linkPingPayload struct {
	Seq    uint64 `json:"seq"`
	SentNS int64  `json:"sent_ns"`
}

// PeerInfo summarizes a known peer in the Mesh network and how it is currently reachable.
type PeerInfo struct {
	NodeID           string    `json:"node_id"`
	AccountID        string    `json:"account_id,omitempty"`
	VirtualIP        string    `json:"virtual_ip,omitempty"`
	OS               string    `json:"os,omitempty"`
	Arch             string    `json:"arch,omitempty"`
	IsAdmin          bool      `json:"is_admin"`
	CanRelay         bool      `json:"can_relay"`
	Hidden           bool      `json:"hidden,omitempty"`
	Friend           bool      `json:"friend,omitempty"`
	Scope            string    `json:"scope,omitempty"` // "chat", "tcp", or "all"
	Direct           bool      `json:"direct"`
	LAN              bool      `json:"lan,omitempty"`
	Transport        string    `json:"transport,omitempty"`
	PoolSize         int       `json:"pool_size,omitempty"`
	RemoteAddr       string    `json:"remote_addr,omitempty"`
	NextHop          string    `json:"next_hop,omitempty"`
	Route            []string  `json:"route,omitempty"`
	Hops             int       `json:"hops"`
	RTTMS            int       `json:"rtt_ms,omitempty"`
	Neighbors        []string  `json:"neighbors,omitempty"`
	DisplayNeighbors []string  `json:"display_neighbors,omitempty"`
	LastSeen         time.Time `json:"last_seen"`
}

// Config configures a Mesh node.
type Config struct {
	NodeID           string
	Identity         *DeviceIdentity   // Optional deterministic Ed25519 identity (e.g. derived from SessionAccount mnemonic)
	UserKey          string            // Optional E2E user isolation key: enables I2P-style blind relay + zero-knowledge discovery
	TrustedKeys      map[string]string // Optional friend UserKey -> scope ("chat", "tcp", "all")
	PrivateOnly      bool              // When true with UserKey, isolate signaling room/token and reject foreign announce/dial
	Room             string
	Token            string
	SignalURLs       []string
	CanRelay         bool
	RelayOnly        bool     // If true, forward Mesh packets for peers but refuse local exec/file RPCs
	HideRelay        bool     // Stealth relay mode: zero inbound ports, zero IP/fingerprint advertisement, invisible in peer lists
	GuardPeers       []string // Optional fixed entry/upstream guard RouteIDs for multi-hop route pinning
	RelayMaxStreams  int      // Max concurrent foreign relayed flows (0 = unlimited)
	RelayMaxKBps     int      // Max KB/s per foreign relayed flow (0 = unlimited)
	RelayTotalKBps   int      // Max total KB/s across all foreign relayed flows (0 = unlimited)
	OTACacheDir      string   // Optional override for signed OTA artifact cache directory
	OTAMaxCacheBytes int64    // Optional max OTA cache bytes (0 = auto based on free space)
	OTAAutoApply     bool     // If true, atomically self-replace when a newer signed artifact for self is cached
	TransportMode    string   // "auto" (VisionTCP -> Real TCP -> WebRTC), "visiontcp", "tcp", or "webrtc"
	DirectListenAddr string   // Optional listen addr for direct VisionTCP/TCP transport (e.g. ":0", ":9528")
	DirectAddrs      []string // Optional explicitly advertised direct host:port addresses
	BootstrapAddrs   []string // Optional direct host:port seed endpoints for cellular networks where UDP DHT is blocked
	PeerCachePath    string   // Optional override path for persistent known public peer endpoints cache
	// Optional filter for testing isolated topologies (e.g. blocking direct A<->C dial).
	AllowDirectPeer func(remoteNodeID string) bool
}

// InBandSignalEnvelope carries signaling messages (announce/offer/answer/candidates)
// over existing encrypted Mesh P2P neighbor links, bridging isolated signaling worlds
// such as BitTorrent DHT clients and zero-BT VPS relays.
type InBandSignalEnvelope struct {
	Msg    signal.Message `json:"msg"`
	TTL    int            `json:"ttl"`
	Origin string         `json:"origin,omitempty"`
}
