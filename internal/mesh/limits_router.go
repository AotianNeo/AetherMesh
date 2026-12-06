//go:build router

package mesh

const (
	maxTCPPoolSize           = 1
	tcpStreamWindowMaxBytes  = 256 << 10 // 256 KiB unacked sliding send buffer per active stream
	tcpStreamWindowMaxChunks = 64
	meshRelayChCap           = 64
	otaDefaultMaxCache       = 0 // Disable local OTA binary caching on flash-constrained routers
)
