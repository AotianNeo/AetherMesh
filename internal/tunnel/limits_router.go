//go:build router

package tunnel

const (
	maxReorderChunks = 128
	maxReorderBytes  = 512 << 10 // 512 KiB per stream reorder buffer on routers
)
