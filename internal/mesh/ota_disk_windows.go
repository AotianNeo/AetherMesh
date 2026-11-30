//go:build windows

package mesh

func availableDiskBytes(_ string) uint64 {
	// Conservative non-zero fallback on Windows so desktop/server nodes cache normally.
	return 512 << 20
}
