//go:build !darwin || !cgo || router || ios

package desktop

func startHardwareVideoStream(_ HardwareStreamConfig, _ func(VideoFrame)) (HardwareVideoStream, error) {
	return nil, errHardwareStreamUnsupported
}
