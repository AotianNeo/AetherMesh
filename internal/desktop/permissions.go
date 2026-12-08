package desktop

// PlatformPermissionStatus reports host OS permissions required for remote desktop control.
type PlatformPermissionStatus struct {
	Supported       bool   `json:"supported"`
	ScreenRecording bool   `json:"screen_recording"`
	Accessibility   bool   `json:"accessibility"`
	Hint            string `json:"hint,omitempty"`
}
