package main

import (
	"compress/gzip"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed payload*
var payloadFS embed.FS

const (
	appTaskName    = "AetherMesh"
	legacyTrayTask = "AetherMeshTray"
	daemonTaskName = "AetherMeshDaemon"

	maxExtractedBinaryBytes int64 = 256 << 20 // 256 MiB upper bound against decompression bombs
	maxSeedJSONBytes        int64 = 1 << 20   // 1 MiB upper bound for embedded seed.json
)

type seedConfig struct {
	MeshUserKey     string            `json:"mesh_user_key"`
	MeshTrustedKeys map[string]string `json:"mesh_trusted_keys,omitempty"`
	TrustRaw        string            `json:"trust_raw,omitempty"`
	SignalURLs      []string          `json:"signal_urls"`
	BootstrapAddrs  []string          `json:"bootstrap_addrs,omitempty"`
	AgentListen     string            `json:"agent_listen,omitempty"`
	AgentExit       string            `json:"agent_exit,omitempty"`
}

type setupFlags struct {
	Uninstall    bool
	ElevatedTask bool
	Silent       bool
}

func parseSetupFlags(args []string) setupFlags {
	out := setupFlags{
		ElevatedTask: true,
	}
	for _, a := range args {
		switch strings.ToLower(strings.TrimSpace(a)) {
		case "--uninstall", "/uninstall":
			out.Uninstall = true
		case "--elevated-task", "/elevated-task", "--highest":
			out.ElevatedTask = true
		case "--limited-task", "/limited-task":
			out.ElevatedTask = false
		case "--silent", "/silent", "-s":
			out.Silent = true
		}
	}
	return out
}

func buildElevationArgs(f setupFlags) []string {
	if f.Uninstall {
		args := []string{"--uninstall"}
		if f.Silent {
			args = append(args, "--silent")
		}
		return args
	}
	args := []string{"--elevated"}
	if !f.ElevatedTask {
		args = append(args, "--limited-task")
	}
	if f.Silent {
		args = append(args, "--silent")
	}
	return args
}

func buildLogonTaskArgs(appExe string, elevatedTask bool) []string {
	runLevel := "LIMITED"
	if elevatedTask {
		runLevel = "HIGHEST"
	}
	return []string{
		"/create", "/tn", appTaskName,
		"/tr", `"` + appExe + `" --minimized`,
		"/sc", "ONLOGON", "/rl", runLevel, "/f",
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func readSeedFromFS(fsys fs.FS, embedPath string) (seedConfig, error) {
	f, err := fsys.Open(embedPath)
	if err != nil {
		return seedConfig{}, fmt.Errorf("installer payload missing %s (build via scripts/build-win-setup.sh): %w", embedPath, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxSeedJSONBytes+1))
	if err != nil {
		return seedConfig{}, fmt.Errorf("read embedded seed: %w", err)
	}
	if int64(len(raw)) > maxSeedJSONBytes {
		return seedConfig{}, fmt.Errorf("embedded seed exceeds %d bytes", maxSeedJSONBytes)
	}
	var seed seedConfig
	if err := json.Unmarshal(raw, &seed); err != nil {
		return seedConfig{}, fmt.Errorf("parse embedded seed: %w", err)
	}
	return seed, nil
}

func extractGZFromFS(fsys fs.FS, embedPath, dstPath string, maxBytes int64, requirePE bool) error {
	cleanDst := filepath.Clean(strings.TrimSpace(dstPath))
	if cleanDst == "" || cleanDst == "." || cleanDst == string(filepath.Separator) {
		return fmt.Errorf("invalid destination path %q", dstPath)
	}
	if maxBytes <= 0 {
		maxBytes = maxExtractedBinaryBytes
	}
	if st, err := os.Lstat(cleanDst); err == nil {
		if st.IsDir() {
			return fmt.Errorf("destination %s is a directory", cleanDst)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", cleanDst)
		}
	}

	f, err := fsys.Open(embedPath)
	if err != nil {
		return fmt.Errorf("open embedded payload %s: %w", embedPath, err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("invalid gzip payload %s: %w", embedPath, err)
	}
	defer gz.Close()

	parentDir := filepath.Dir(cleanDst)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return err
	}
	if dirInfo, err := os.Lstat(parentDir); err != nil {
		return err
	} else if dirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to extract into symlinked directory %s", parentDir)
	}

	tmpFile, err := os.CreateTemp(parentDir, ".aethermesh-extract-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}

	var header [2]byte
	var headerRead int
	limited := io.LimitReader(gz, maxBytes+1)
	buf := make([]byte, 64*1024)
	var total int64
	for {
		nr, rerr := limited.Read(buf)
		if nr > 0 {
			for i := 0; i < nr && headerRead < len(header); i++ {
				header[headerRead] = buf[i]
				headerRead++
			}
			total += int64(nr)
			if total > maxBytes {
				cleanupTmp()
				return fmt.Errorf("extracted payload %s exceeds size limit (%d bytes)", embedPath, maxBytes)
			}
			if _, werr := tmpFile.Write(buf[:nr]); werr != nil {
				cleanupTmp()
				return werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			cleanupTmp()
			return rerr
		}
	}

	if total == 0 {
		cleanupTmp()
		return fmt.Errorf("extracted payload %s is empty", embedPath)
	}
	if requirePE && (headerRead < 2 || header[0] != 'M' || header[1] != 'Z') {
		cleanupTmp()
		return fmt.Errorf("extracted payload %s is not a valid Windows PE binary", embedPath)
	}
	if err := tmpFile.Chmod(0o755); err != nil {
		cleanupTmp()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		cleanupTmp()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, cleanDst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func normalizeStringSlice(v any) []string {
	var raw []string
	switch val := v.(type) {
	case []string:
		raw = val
	case []any:
		for _, item := range val {
			if s, ok := item.(string); ok {
				raw = append(raw, s)
			}
		}
	case string:
		raw = strings.Split(val, ",")
	}
	seen := make(map[string]struct{}, len(raw))
	var out []string
	for _, item := range raw {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func formatSeedTrustRaw(seed seedConfig) string {
	if tr := strings.TrimSpace(seed.TrustRaw); tr != "" {
		return tr
	}
	if len(seed.MeshTrustedKeys) == 0 {
		return ""
	}
	keys := make([]string, 0, len(seed.MeshTrustedKeys))
	for k := range seed.MeshTrustedKeys {
		if strings.TrimSpace(k) != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		scope := strings.TrimSpace(seed.MeshTrustedKeys[k])
		if scope == "" {
			scope = "chat"
		}
		lines = append(lines, strings.TrimSpace(k)+":"+scope)
	}
	return strings.Join(lines, "\n")
}

// mergeInstallerGUIConfig merges embedded installer seed settings with any existing
// gui-config.json map so upgrades never wipe existing keys, bootstrap_addrs, or
// advanced user settings (hide_relay, disable_lan, guard_peers, etc.).
func mergeInstallerGUIConfig(seed seedConfig, hostName string, existing map[string]any) map[string]any {
	out := make(map[string]any, len(existing)+8)
	for k, v := range existing {
		out[k] = v
	}

	existingStr := func(key string) string {
		if existing == nil {
			return ""
		}
		s, _ := existing[key].(string)
		return strings.TrimSpace(s)
	}

	seeded := strings.TrimSpace(seed.MeshUserKey) != ""
	seedSignals := strings.Join(normalizeStringSlice(seed.SignalURLs), ",")
	seedTrust := formatSeedTrustRaw(seed)
	seedBootstrap := normalizeStringSlice(seed.BootstrapAddrs)
	existingBootstrap := normalizeStringSlice(existing["bootstrap_addrs"])

	// user_key: seeded installer sets its key; unseeded installer preserves existing.
	if seeded {
		out["user_key"] = strings.TrimSpace(seed.MeshUserKey)
	} else if uk := existingStr("user_key"); uk != "" {
		out["user_key"] = uk
	} else {
		out["user_key"] = ""
	}

	// node_name: preserve existing customized device name on upgrade; fallback to hostName.
	if nn := existingStr("node_name"); nn != "" {
		out["node_name"] = nn
	} else {
		out["node_name"] = strings.TrimSpace(hostName)
	}

	// trust_raw: prefer non-empty seed trust; otherwise preserve existing.
	if seedTrust != "" {
		out["trust_raw"] = seedTrust
	} else if tr := existingStr("trust_raw"); tr != "" {
		out["trust_raw"] = tr
	} else {
		out["trust_raw"] = ""
	}

	// signal_urls: seeded installer applies its signal list if non-empty; unseeded installer preserves existing if non-empty.
	if seeded && seedSignals != "" {
		out["signal_urls"] = seedSignals
	} else if sig := existingStr("signal_urls"); sig != "" {
		out["signal_urls"] = sig
	} else {
		out["signal_urls"] = seedSignals
	}

	// bootstrap_addrs: prefer non-empty seed bootstrap_addrs; otherwise preserve existing bootstrap_addrs across all upgrades.
	switch {
	case len(seedBootstrap) > 0:
		out["bootstrap_addrs"] = seedBootstrap
	case len(existingBootstrap) > 0:
		out["bootstrap_addrs"] = existingBootstrap
	default:
		delete(out, "bootstrap_addrs")
	}

	// agent_listen / agent_exit: preserve existing custom values on unseeded upgrades, or when seed omits them.
	seedListen := strings.TrimSpace(seed.AgentListen)
	if exListen := existingStr("agent_listen"); exListen != "" && (!seeded || seedListen == "") {
		out["agent_listen"] = exListen
	} else if seedListen != "" {
		out["agent_listen"] = seedListen
	} else {
		out["agent_listen"] = existingStr("agent_listen")
	}

	seedExit := strings.TrimSpace(seed.AgentExit)
	if seedExit != "" {
		out["agent_exit"] = seedExit
	} else {
		out["agent_exit"] = existingStr("agent_exit")
	}

	return out
}

func writeMergedGUIConfigFile(guiCfgPath string, seed seedConfig, hostName string) error {
	if err := os.MkdirAll(filepath.Dir(guiCfgPath), 0o700); err != nil {
		return err
	}
	if st, err := os.Lstat(guiCfgPath); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write symlinked config %s", guiCfgPath)
	}
	var existing map[string]any
	if existingRaw, err := os.ReadFile(guiCfgPath); err == nil && len(existingRaw) > 0 {
		_ = json.Unmarshal(existingRaw, &existing)
	}
	merged := mergeInstallerGUIConfig(seed, hostName, existing)
	guiCfgBytes, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(guiCfgPath), ".gui-config-*.tmp")
	if err != nil {
		return fmt.Errorf("write %s: %w", guiCfgPath, err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(guiCfgBytes); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write %s: %w", guiCfgPath, err)
	}
	_ = tmpFile.Chmod(0o600)
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write %s: %w", guiCfgPath, err)
	}
	if err := os.Rename(tmpPath, guiCfgPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write %s: %w", guiCfgPath, err)
	}
	return nil
}
