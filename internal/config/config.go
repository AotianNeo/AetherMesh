package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"golang.org/x/crypto/argon2"
)

const (
	DefaultLANSignal       = "lan://multicast"
	DefaultDHTSignal       = "dht://mainline"
	CodePrefix             = "wina"
	MinNetworkKeyLength    = 16
	DefaultGlobalMeshRoom  = "aethermesh-global-v1"
	DefaultGlobalMeshToken = "aethermesh-shared-backbone-key-v1"

	signalArgonTime    uint32 = 3
	signalArgonMemory  uint32 = 32 * 1024
	signalArgonThreads uint8  = 2
)

// DefaultSignalURLs provides local LAN multicast + decentralized BitTorrent Mainline DHT
// bootstrapping out of the box without relying on central WebSocket servers.
var DefaultSignalURLs = []string{
	DefaultLANSignal,
	DefaultDHTSignal,
}

// EnvNoLAN returns true if AETHER_NO_LAN is set to 1/true/yes.
func EnvNoLAN() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("AETHER_NO_LAN")))
	return v == "1" || v == "true" || v == "yes"
}

// EnsureLANSignal prepends lan://multicast unless disabled by AETHER_NO_LAN or already present.
func EnsureLANSignal(urls []string) []string {
	if EnvNoLAN() {
		return urls
	}
	for _, u := range urls {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "lan://") {
			return urls
		}
	}
	return append([]string{DefaultLANSignal}, urls...)
}

// IsBTURL returns true when the signaling URL uses BitTorrent DHT.
func IsBTURL(u string) bool {
	l := strings.ToLower(strings.TrimSpace(u))
	return strings.HasPrefix(l, "dht://")
}

// EnvNoBT returns true if AETHER_NO_BT is set to 1/true/yes.
func EnvNoBT() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("AETHER_NO_BT")))
	return v == "1" || v == "true" || v == "yes"
}

// FilterSignalURLs strips BitTorrent-derived URLs when noBT is true or AETHER_NO_BT is set,
// keeping VPS hosts strictly free of BT/DHT traffic.
func FilterSignalURLs(urls []string, noBT bool) []string {
	if !noBT && !EnvNoBT() {
		return urls
	}
	var out []string
	for _, u := range urls {
		if !IsBTURL(u) {
			out = append(out, u)
		}
	}
	return out
}

// ParseSignalList splits a comma-separated list of signaling URLs and deduplicates them.
func ParseSignalList(raw string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		u := strings.TrimSpace(part)
		if u == "" {
			continue
		}
		if _, ok := seen[u]; !ok {
			seen[u] = struct{}{}
			out = append(out, u)
		}
	}
	return out
}

// MergeSignalURLs combines explicit URLs with optional extra URLs, preserving order without duplicates.
func MergeSignalURLs(lists ...[]string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, list := range lists {
		for _, raw := range list {
			u := strings.TrimSpace(raw)
			if u == "" {
				continue
			}
			if _, ok := seen[u]; !ok {
				seen[u] = struct{}{}
				out = append(out, u)
			}
		}
	}
	return out
}

// PairCode represents the room identifier and pre-shared secret used to
// rendezvous and authenticate both peers end-to-end.
type PairCode struct {
	Room  string `json:"room"`
	Token string `json:"token"`
}

// String formats the pair code as wina-<room>-<token>.
func (p PairCode) String() string {
	return fmt.Sprintf("%s-%s-%s", CodePrefix, p.Room, p.Token)
}

// GeneratePairCode creates a high-entropy random pair code.
func GeneratePairCode() (PairCode, error) {
	roomBytes := make([]byte, 4)
	if _, err := rand.Read(roomBytes); err != nil {
		return PairCode{}, fmt.Errorf("generate room id: %w", err)
	}
	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		return PairCode{}, fmt.Errorf("generate token: %w", err)
	}
	return PairCode{
		Room:  hex.EncodeToString(roomBytes),
		Token: hex.EncodeToString(tokenBytes),
	}, nil
}

func hasSpaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// ParsePairCode parses a wina-<room>-<token> string.
func ParsePairCode(raw string) (PairCode, error) {
	raw = strings.TrimSpace(raw)
	parts := strings.Split(raw, "-")
	if len(parts) != 3 || parts[0] != CodePrefix {
		return PairCode{}, fmt.Errorf("invalid pair code format (expected %s-<room>-<token>)", CodePrefix)
	}
	if len(parts[1]) < 4 || len(parts[2]) < MinNetworkKeyLength {
		return PairCode{}, fmt.Errorf("pair code room too short or token under %d chars", MinNetworkKeyLength)
	}
	if hasSpaceOrControl(parts[1]) || hasSpaceOrControl(parts[2]) {
		return PairCode{}, fmt.Errorf("pair code must not contain whitespace or control characters")
	}
	return PairCode{
		Room:  parts[1],
		Token: parts[2],
	}, nil
}

func deriveSignalRoomAndTokenArgon2id(secret, domain string) (room, token string) {
	salt := sha256.Sum256([]byte(domain))
	dk := argon2.IDKey([]byte(secret), salt[:], signalArgonTime, signalArgonMemory, signalArgonThreads, 48)
	defer clear(dk)
	return hex.EncodeToString(dk[:16]), hex.EncodeToString(dk[16:48])
}

// DerivePrivateSignalRoom derives an isolated signaling room and token from a
// userKey using Argon2id so nodes with a UserKey never share or fall back to
// hardcoded global defaults and resist offline dictionary oracle attacks on DHT/WS topics.
func DerivePrivateSignalRoom(userKey string) (room, token string) {
	k := strings.TrimSpace(userKey)
	if k == "" {
		return DefaultGlobalMeshRoom, DefaultGlobalMeshToken
	}
	return deriveSignalRoomAndTokenArgon2id(k, "aethermesh-private-signal-argon2id")
}

// ParseNetworkKey parses either a legacy wina-<room>-<token> pair code or an arbitrary
// user passphrase (>= 16 chars) using Argon2id key derivation.
func ParseNetworkKey(raw string) (PairCode, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, CodePrefix+"-") {
		return ParsePairCode(raw)
	}
	if len(raw) < MinNetworkKeyLength {
		return PairCode{}, fmt.Errorf("network key must be at least %d characters (or a valid %s-<room>-<token> code)", MinNetworkKeyLength, CodePrefix)
	}
	room, token := deriveSignalRoomAndTokenArgon2id(raw, "aethermesh-network-key-argon2id")
	return PairCode{
		Room:  room,
		Token: token,
	}, nil
}

// HostConfig holds persistent settings for the Windows/remote host daemon or tray.
type HostConfig struct {
	Room            string            `json:"room"`
	Token           string            `json:"token"`
	MeshUserKey     string            `json:"mesh_user_key,omitempty"`
	MeshTrustedKeys map[string]string `json:"mesh_trusted_keys,omitempty"`
	MeshRoom        string            `json:"mesh_room,omitempty"`
	MeshToken       string            `json:"mesh_token,omitempty"`
	MeshName        string            `json:"mesh_name,omitempty"`
	SignalURL       string            `json:"signal_url,omitempty"`
	SignalURLs      []string          `json:"signal_urls,omitempty"`
	BootstrapAddrs  []string          `json:"bootstrap_addrs,omitempty"`
	STUNServers     []string          `json:"stun_servers,omitempty"`
}

func allMemURLs(urls []string) bool {
	if len(urls) == 0 {
		return false
	}
	for _, u := range urls {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "mem://") {
			return false
		}
	}
	return true
}

// EffectiveSignalURLs returns the deduplicated ordered list of active signaling channels.
// If only a legacy single SignalURL is configured, DefaultSignalURLs are appended so
// the host remains reachable even if a private VPS goes down.
func (c HostConfig) EffectiveSignalURLs() []string {
	var primary []string
	if len(c.SignalURLs) > 0 {
		primary = append(primary, c.SignalURLs...)
	}
	if c.SignalURL != "" && len(c.SignalURLs) < 2 {
		primary = append([]string{c.SignalURL}, primary...)
	}
	primary = MergeSignalURLs(primary)

	var out []string
	if len(primary) == 0 {
		out = MergeSignalURLs(DefaultSignalURLs)
	} else if len(c.SignalURLs) >= 2 || allMemURLs(primary) {
		// If user explicitly listed multiple channels in SignalURLs (or is using an
		// isolated in-memory test bus), honor them without appending global brokers.
		out = primary
	} else {
		out = MergeSignalURLs(primary, DefaultSignalURLs)
	}
	out = FilterSignalURLs(out, false)
	if EnvNoLAN() {
		var noLAN []string
		for _, u := range out {
			if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "lan://") {
				noLAN = append(noLAN, u)
			}
		}
		out = noLAN
	}
	return out
}

func (c HostConfig) PairCode() PairCode {
	return PairCode{Room: c.Room, Token: c.Token}
}

// DefaultConfigDir returns the persistent config directory for the current OS.
func DefaultConfigDir() string {
	if runtime.GOOS == "windows" {
		if pd := os.Getenv("ProgramData"); pd != "" {
			return filepath.Join(pd, "AetherMesh")
		}
		return `C:\ProgramData\AetherMesh`
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".aethermesh"
	}
	return filepath.Join(home, ".aethermesh")
}

// DefaultConfigPath returns the path to config.json.
func DefaultConfigPath() string {
	return filepath.Join(DefaultConfigDir(), "config.json")
}

// DefaultLogDir returns the log directory.
func DefaultLogDir() string {
	return filepath.Join(DefaultConfigDir(), "logs")
}

// LoadOrCreateHostConfig loads host configuration from path, or creates one
// with a fresh random pair code if it does not exist.
func LoadOrCreateHostConfig(path string) (HostConfig, error) {
	if path == "" {
		path = DefaultConfigPath()
	}
	data, err := os.ReadFile(path)
	if err == nil {
		var cfg HostConfig
		if err := json.Unmarshal(data, &cfg); err != nil {
			return HostConfig{}, fmt.Errorf("parse config %s: %w", path, err)
		}
		if strings.TrimSpace(cfg.SignalURL) == "" {
			if merged := MergeSignalURLs(cfg.SignalURLs); len(merged) > 0 {
				cfg.SignalURL = merged[0]
			} else {
				cfg.SignalURL = DefaultDHTSignal
			}
		}
		if strings.TrimSpace(cfg.Room) == "" || strings.TrimSpace(cfg.Token) == "" {
			code, err := GeneratePairCode()
			if err != nil {
				return HostConfig{}, err
			}
			cfg.Room = code.Room
			cfg.Token = code.Token
			if err := SaveHostConfig(path, cfg); err != nil {
				return HostConfig{}, err
			}
		}
		return cfg, nil
	}
	if !os.IsNotExist(err) {
		return HostConfig{}, fmt.Errorf("read config %s: %w", path, err)
	}

	code, err := GeneratePairCode()
	if err != nil {
		return HostConfig{}, err
	}
	cfg := HostConfig{
		Room:       code.Room,
		Token:      code.Token,
		SignalURL:  DefaultDHTSignal,
		SignalURLs: append([]string(nil), DefaultSignalURLs...),
	}
	if err := SaveHostConfig(path, cfg); err != nil {
		return HostConfig{}, err
	}
	return cfg, nil
}

// SaveHostConfig persists HostConfig atomically with restricted 0600 permissions.
func SaveHostConfig(path string, cfg HostConfig) error {
	if path == "" {
		path = DefaultConfigPath()
	}
	dir := filepath.Dir(path)
	dirPerm := os.FileMode(0o700)
	if runtime.GOOS == "windows" {
		dirPerm = 0o755
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config %s: %w", path, err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chmod temp config %s: %w", path, err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write config %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync config %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("commit config %s: %w", path, err)
	}
	cleanupTmp = false
	if runtime.GOOS != "windows" {
		_ = os.Chmod(path, 0o600)
	}
	return nil
}
