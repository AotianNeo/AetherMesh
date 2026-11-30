//go:build darwin

package main

import (
	"strings"
	"testing"
)

func TestBuildLaunchDaemonPlistEscapingAndValidation(t *testing.T) {
	if _, err := buildLaunchDaemonPlist("relative/path", "127.0.0.1:10809", "/tmp/c.json", "/Users/a"); err == nil {
		t.Fatalf("expected relative execPath to fail")
	}
	if _, err := buildLaunchDaemonPlist("/Applications/AetherMesh.app/Contents/MacOS/aethermesh-gui", "0.0.0.0:10809", "/tmp/c.json", "/Users/a"); err == nil {
		t.Fatalf("expected non-loopback uiListen to fail")
	}
	xmlStr, err := buildLaunchDaemonPlist(
		"/Applications/Aether&Mesh.app/Contents/MacOS/aethermesh-gui",
		"127.0.0.1:10809",
		"/Users/alice/.aethermesh/gui-config.json",
		"/Users/alice",
	)
	if err != nil {
		t.Fatalf("buildLaunchDaemonPlist: %v", err)
	}
	if !strings.Contains(xmlStr, "com.aethermesh.daemon") || !strings.Contains(xmlStr, "&amp;") {
		t.Fatalf("unexpected plist XML:\n%s", xmlStr)
	}
	if !strings.Contains(xmlStr, "--headless") || !strings.Contains(xmlStr, "<key>HOME</key>") {
		t.Fatalf("missing required daemon args/env in plist:\n%s", xmlStr)
	}
}
