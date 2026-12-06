//go:build !router

package tunnel

const (
	maxReorderChunks = 2048
	maxReorderBytes  = 8 << 20 // 8 MiB per stream reorder buffer
)
