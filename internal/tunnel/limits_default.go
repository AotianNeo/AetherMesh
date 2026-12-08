//go:build !router

package tunnel

const (
	maxReorderChunks = 8192
	maxReorderBytes  = 48 << 20 // 48 MiB per stream reorder buffer for multi-TCP trans-Pacific striping
)
