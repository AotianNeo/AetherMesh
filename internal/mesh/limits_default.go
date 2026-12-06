//go:build !router

package mesh

const (
	maxTCPPoolSize           = 4
	tcpStreamWindowMaxBytes  = 4 << 20 // 4 MiB unacked sliding send buffer per active stream
	tcpStreamWindowMaxChunks = 1024    // Strictly < tunnel.maxReorderChunks (2048) to prevent span overflow
	meshRelayChCap           = 512
	otaDefaultMaxCache       = 128 << 20 // 128 MiB
)
