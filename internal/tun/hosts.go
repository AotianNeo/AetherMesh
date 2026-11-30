package tun

import (
	"crypto/sha256"
	"os"
	"runtime"
	"strings"
)

const (
	hostsBegin = "# BEGIN AetherMesh Managed"
	hostsEnd   = "# END AetherMesh Managed"
)

func hostsFilePath() string {
	if runtime.GOOS == "windows" {
		if root := os.Getenv("SystemRoot"); root != "" {
			return root + `\System32\drivers\etc\hosts`
		}
		return `C:\Windows\System32\drivers\etc\hosts`
	}
	return "/etc/hosts"
}

func hashManagedEntries(entries []string) [32]byte {
	return sha256.Sum256([]byte(strings.Join(entries, "\n")))
}

func syncManagedHosts(entries []string) {
	p := hostsFilePath()
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	cleaned := stripManagedBlock(string(raw))
	if len(entries) > 0 {
		var b strings.Builder
		b.WriteString(strings.TrimRight(cleaned, "\r\n"))
		b.WriteString("\n\n")
		b.WriteString(hostsBegin)
		b.WriteString("\n")
		for _, e := range entries {
			b.WriteString(e)
			b.WriteString("\n")
		}
		b.WriteString(hostsEnd)
		b.WriteString("\n")
		cleaned = b.String()
	}
	if sha256.Sum256([]byte(cleaned)) == sha256.Sum256(raw) {
		return
	}
	_ = os.WriteFile(p, []byte(cleaned), 0o644)
}

func clearManagedHosts() {
	p := hostsFilePath()
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	cleaned := stripManagedBlock(string(raw))
	if cleaned != string(raw) {
		_ = os.WriteFile(p, []byte(cleaned), 0o644)
	}
}

func stripManagedBlock(src string) string {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	var out []string
	inside := false
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == hostsBegin {
			inside = true
			continue
		}
		if t == hostsEnd {
			inside = false
			continue
		}
		if !inside {
			out = append(out, line)
		}
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n"
}
