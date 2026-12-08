package tun

import (
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"

	"aethermesh/internal/mesh"
)

const (
	hostsBegin = "# BEGIN AetherMesh Managed"
	hostsEnd   = "# END AetherMesh Managed"
)

var hostsMu sync.Mutex

func validateOverlayIPv4(ipStr string) (net.IP, error) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return nil, fmt.Errorf("invalid IPv4 address %q", ipStr)
	}
	v4 := ip.To4()
	if v4 == nil || v4[0] != 10 || v4[1] != 24 || (v4[2] == 0 && v4[3] == 0) || (v4[2] == 255 && v4[3] == 255) {
		return nil, fmt.Errorf("virtual IP %q outside 10.24.0.0/16 host range", ipStr)
	}
	return v4, nil
}

func validateInterfaceParams(ifaceName, localIP string, mtu int) error {
	name := strings.TrimSpace(ifaceName)
	if name == "" || len(name) > 64 {
		return fmt.Errorf("invalid TUN interface name %q", ifaceName)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x20 || c == 0x7f || c == '"' || c == '\'' || c == ';' || c == '&' || c == '|' || c == '`' {
			return fmt.Errorf("unsafe character in TUN interface name %q", ifaceName)
		}
	}
	if _, err := validateOverlayIPv4(localIP); err != nil {
		return err
	}
	if mtu < 576 || mtu > 65535 {
		return fmt.Errorf("invalid TUN MTU %d", mtu)
	}
	return nil
}

func isValidMeshHostLabel(nodeID string) bool {
	if len(nodeID) == 0 || len(nodeID) > 63 {
		return false
	}
	if nodeID[0] == '-' || nodeID[len(nodeID)-1] == '-' {
		return false
	}
	for i := 0; i < len(nodeID); i++ {
		c := nodeID[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func formatSafeMeshHostEntry(vip, nodeID string) (string, bool) {
	v4, err := validateOverlayIPv4(vip)
	if err != nil {
		return "", false
	}
	id := strings.TrimSpace(nodeID)
	if !isValidMeshHostLabel(id) {
		return "", false
	}
	return mesh.FormatMeshHostsEntry(v4.String(), id), true
}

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

func sanitizeHostsEntries(entries []string) []string {
	var safe []string
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" || strings.ContainsAny(e, "\r\n#") {
			continue
		}
		fields := strings.Fields(e)
		if len(fields) != 2 || !strings.HasSuffix(fields[1], ".mesh") {
			continue
		}
		label := strings.TrimSuffix(fields[1], ".mesh")
		if _, err := validateOverlayIPv4(fields[0]); err != nil || !isValidMeshHostLabel(label) {
			continue
		}
		safe = append(safe, fields[0]+" "+fields[1])
	}
	return safe
}

func syncManagedHosts(entries []string) {
	syncManagedHostsAt(hostsFilePath(), entries)
}

func syncManagedHostsAt(p string, entries []string) {
	if p == "" {
		return
	}
	safeEntries := sanitizeHostsEntries(entries)

	hostsMu.Lock()
	defer hostsMu.Unlock()

	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	cleaned := stripManagedBlock(string(raw))
	if len(safeEntries) > 0 {
		var b strings.Builder
		trimmed := strings.TrimRight(cleaned, "\r\n")
		if trimmed != "" {
			b.WriteString(trimmed)
			b.WriteString("\n\n")
		}
		b.WriteString(hostsBegin)
		b.WriteString("\n")
		for _, e := range safeEntries {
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
	clearManagedHostsAt(hostsFilePath())
}

func clearManagedHostsAt(p string) {
	if p == "" {
		return
	}
	hostsMu.Lock()
	defer hostsMu.Unlock()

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
