//go:build !darwin || !cgo || router || ios

package desktop

// PlatformPermissions returns default granted status on platforms without macOS TCC gating.
func PlatformPermissions() PlatformPermissionStatus {
	return PlatformPermissionStatus{
		Supported:       false,
		ScreenRecording: true,
		Accessibility:   true,
	}
}

// RequestPlatformPermissions is a no-op outside macOS desktop builds.
func RequestPlatformPermissions(_ bool) PlatformPermissionStatus {
	return PlatformPermissions()
}
