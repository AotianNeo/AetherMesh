//go:build darwin && !cgo && !router && !ios

package desktop

func capturePlatformScreen(maxWidth, quality int, showCursor bool) ([]byte, int, int, error) {
	return captureScreencaptureCLI(maxWidth, quality, showCursor)
}
