//go:build !router

package mesh

const (
	maxTCPPoolSize           = 8
	tcpStreamWindowMaxBytes  = 12 << 20 // 12 MiB unacked sliding send buffer (~384 Mbps/stream @ 250ms RTT)
	tcpStreamWindowMaxChunks = 4096     // Strictly < tunnel.maxReorderChunks (8192) to prevent span overflow
	meshRelayChCap           = 1024
	otaDefaultMaxCache       = 128 << 20 // 128 MiB
)
