package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/protocol"
)

// BuildVersion is the running binary version, overridable via -ldflags "-X aethermesh/internal/mesh.BuildVersion=...".
var BuildVersion = "0.2.0"

// EmbeddedOTAPublisherPublicKeyHex is the compiled-in Ed25519 publisher public key (32 bytes hex).
// Override at build time via -ldflags "-X aethermesh/internal/mesh.EmbeddedOTAPublisherPublicKeyHex=<64-hex>".
var EmbeddedOTAPublisherPublicKeyHex = "25c7d15859cd8b44407be55e842f09c8727b32f14a8d8c225e384368fc6745d6"

const (
	otaChunkSize        = 256 * 1024
	otaDefaultMaxCache  = 128 << 20 // 128 MiB
	otaLowDiskThreshold = 64 << 20  // 64 MiB free space guard for 16MB-flash routers
	otaEnvPubKey        = "AETHER_OTA_PUBKEY"
	otaPubKeyFileName   = "ota-publisher.pub"
)

var (
	otaVersionRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	allowedOTAOS = map[string]bool{
		"linux":   true,
		"darwin":  true,
		"windows": true,
		"freebsd": true,
		"openbsd": true,
		"netbsd":  true,
	}
	allowedOTAArch = map[string]bool{
		"amd64":    true,
		"arm64":    true,
		"386":      true,
		"arm":      true,
		"mips":     true,
		"mipsle":   true,
		"mips64":   true,
		"mips64le": true,
		"riscv64":  true,
		"ppc64":    true,
		"ppc64le":  true,
		"s390x":    true,
		"loong64":  true,
	}
	allowedOTAVariant = map[string]bool{
		"full":   true,
		"router": true,
	}
)

type parsedOTAVersion struct {
	nums []int
	pre  []string
}

func parseOTAVersion(v string) (parsedOTAVersion, error) {
	s := v
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = s[1:]
	}
	if s == "" {
		return parsedOTAVersion{}, fmt.Errorf("empty OTA version %q", v)
	}
	core := s
	var preParts []string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		core = s[:idx]
		preStr := s[idx+1:]
		if preStr == "" {
			return parsedOTAVersion{}, fmt.Errorf("empty prerelease in OTA version %q", v)
		}
		preParts = strings.Split(preStr, ".")
		for _, p := range preParts {
			if p == "" {
				return parsedOTAVersion{}, fmt.Errorf("empty prerelease identifier in OTA version %q", v)
			}
		}
	}
	rawNums := strings.Split(core, ".")
	if len(rawNums) == 0 || len(rawNums) > 8 {
		return parsedOTAVersion{}, fmt.Errorf("invalid version segments in %q", v)
	}
	nums := make([]int, len(rawNums))
	for i, seg := range rawNums {
		if seg == "" {
			return parsedOTAVersion{}, fmt.Errorf("empty version segment in %q", v)
		}
		for j := 0; j < len(seg); j++ {
			if seg[j] < '0' || seg[j] > '9' {
				return parsedOTAVersion{}, fmt.Errorf("non-numeric version segment %q in %q", seg, v)
			}
		}
		n, err := strconv.Atoi(seg)
		if err != nil || n < 0 {
			return parsedOTAVersion{}, fmt.Errorf("invalid numeric version segment %q in %q", seg, v)
		}
		nums[i] = n
	}
	return parsedOTAVersion{nums: nums, pre: preParts}, nil
}

// ValidateOTAVersion enforces the strict OTA version whitelist and semver syntax.
func ValidateOTAVersion(version string) error {
	if version == "" || version == "." {
		return errors.New("invalid OTA version: empty or '.'")
	}
	if strings.Contains(version, "..") || strings.ContainsAny(version, "/\\") {
		return fmt.Errorf("invalid OTA version %q: path traversal characters forbidden", version)
	}
	if !otaVersionRe.MatchString(version) {
		return fmt.Errorf("invalid OTA version %q: must match ^[a-zA-Z0-9._-]{1,64}$", version)
	}
	if _, err := parseOTAVersion(version); err != nil {
		return err
	}
	return nil
}

// CompareOTAVersions compares two validated OTA versions (SemVer ordering).
// Returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareOTAVersions(a, b string) (int, error) {
	if err := ValidateOTAVersion(a); err != nil {
		return 0, err
	}
	if err := ValidateOTAVersion(b); err != nil {
		return 0, err
	}
	pa, err := parseOTAVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseOTAVersion(b)
	if err != nil {
		return 0, err
	}
	maxLen := len(pa.nums)
	if len(pb.nums) > maxLen {
		maxLen = len(pb.nums)
	}
	for i := 0; i < maxLen; i++ {
		var va, vb int
		if i < len(pa.nums) {
			va = pa.nums[i]
		}
		if i < len(pb.nums) {
			vb = pb.nums[i]
		}
		if va < vb {
			return -1, nil
		}
		if va > vb {
			return 1, nil
		}
	}
	if len(pa.pre) == 0 && len(pb.pre) == 0 {
		return 0, nil
	}
	if len(pa.pre) == 0 {
		return 1, nil
	}
	if len(pb.pre) == 0 {
		return -1, nil
	}
	minPre := len(pa.pre)
	if len(pb.pre) < minPre {
		minPre = len(pb.pre)
	}
	for i := 0; i < minPre; i++ {
		cmp := comparePreIdentifier(pa.pre[i], pb.pre[i])
		if cmp != 0 {
			return cmp, nil
		}
	}
	if len(pa.pre) < len(pb.pre) {
		return -1, nil
	}
	if len(pa.pre) > len(pb.pre) {
		return 1, nil
	}
	return 0, nil
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func comparePreIdentifier(a, b string) int {
	aNum := isASCIIDigits(a)
	bNum := isASCIIDigits(b)
	switch {
	case aNum && bNum:
		ai, errA := strconv.Atoi(a)
		bi, errB := strconv.Atoi(b)
		if errA == nil && errB == nil {
			if ai < bi {
				return -1
			}
			if ai > bi {
				return 1
			}
			return 0
		}
	case aNum && !bNum:
		return -1
	case !aNum && bNum:
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// ValidateOTAArtifactKey strictly validates an os/arch/variant artifact target key.
func ValidateOTAArtifactKey(key string) (osName, arch, variant string, err error) {
	if key == "" || key != strings.TrimSpace(key) {
		return "", "", "", fmt.Errorf("invalid artifact key %q", key)
	}
	if strings.Contains(key, "..") || strings.ContainsRune(key, '\\') {
		return "", "", "", fmt.Errorf("invalid artifact key %q: traversal characters forbidden", key)
	}
	parts := strings.Split(key, "/")
	if len(parts) != 3 {
		return "", "", "", fmt.Errorf("invalid artifact key %q (want os/arch/variant)", key)
	}
	osName, arch, variant = parts[0], parts[1], parts[2]
	if !allowedOTAOS[osName] {
		return "", "", "", fmt.Errorf("unsupported OTA target OS %q in key %q", osName, key)
	}
	if !allowedOTAArch[arch] {
		return "", "", "", fmt.Errorf("unsupported OTA target arch %q in key %q", arch, key)
	}
	if !allowedOTAVariant[variant] {
		return "", "", "", fmt.Errorf("unsupported OTA target variant %q in key %q", variant, key)
	}
	return osName, arch, variant, nil
}

func canonicalManifestBytes(m protocol.OTAManifest) []byte {
	var b strings.Builder
	b.WriteString("aethermesh-ota-ed25519-v2\n")
	b.WriteString(m.Version)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(m.CreatedAt, 10))
	b.WriteByte('\n')
	keys := make([]string, 0, len(m.Artifacts))
	for k := range m.Artifacts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := m.Artifacts[k]
		b.WriteString(k)
		b.WriteByte('|')
		b.WriteString(a.OS)
		b.WriteByte('|')
		b.WriteString(a.Arch)
		b.WriteByte('|')
		b.WriteString(a.Variant)
		b.WriteByte('|')
		b.WriteString(strings.ToLower(a.SHA256))
		b.WriteByte('|')
		b.WriteString(strconv.FormatInt(a.Size, 10))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func validateManifestStructure(m protocol.OTAManifest) error {
	if err := ValidateOTAVersion(m.Version); err != nil {
		return err
	}
	if m.CreatedAt <= 0 {
		return errors.New("invalid OTA manifest: created_at must be positive")
	}
	if len(m.Artifacts) == 0 {
		return errors.New("invalid OTA manifest: artifacts are required")
	}
	for k, art := range m.Artifacts {
		osName, arch, variant, err := ValidateOTAArtifactKey(k)
		if err != nil {
			return err
		}
		if art.OS != osName || art.Arch != arch || art.Variant != variant {
			return fmt.Errorf("artifact %q metadata mismatch (%s/%s/%s)", k, art.OS, art.Arch, art.Variant)
		}
		if len(art.SHA256) != 64 {
			return fmt.Errorf("artifact %q invalid sha256 length", k)
		}
		if _, err := hex.DecodeString(art.SHA256); err != nil {
			return fmt.Errorf("artifact %q invalid sha256 hex: %w", k, err)
		}
		if art.Size <= 0 {
			return fmt.Errorf("artifact %q invalid size %d", k, art.Size)
		}
	}
	return nil
}

// GenerateOTAKeypair generates a fresh offline Ed25519 publisher signing keypair.
func GenerateOTAKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate Ed25519 OTA keypair: %w", err)
	}
	return pub, priv, nil
}

// GenerateOTAKeypairFiles generates an offline Ed25519 publisher keypair, writes the
// hex-encoded private key to privPath (mode 0600) and the hex-encoded public key to pubPath,
// and returns the public key hex string without logging or printing private key material.
func GenerateOTAKeypairFiles(privPath, pubPath string) (string, error) {
	privPath = strings.TrimSpace(privPath)
	pubPath = strings.TrimSpace(pubPath)
	if privPath == "" || pubPath == "" {
		return "", errors.New("privPath and pubPath are required")
	}
	pub, priv, err := GenerateOTAKeypair()
	if err != nil {
		return "", err
	}
	defer wipeBytes(priv)

	if err := os.MkdirAll(filepath.Dir(privPath), 0o755); err != nil {
		return "", fmt.Errorf("create private key dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(pubPath), 0o755); err != nil {
		return "", fmt.Errorf("create public key dir: %w", err)
	}

	privHex := make([]byte, hex.EncodedLen(len(priv))+1)
	hex.Encode(privHex, priv)
	privHex[len(privHex)-1] = '\n'
	defer wipeBytes(privHex)

	if err := os.WriteFile(privPath, privHex, 0o600); err != nil {
		return "", fmt.Errorf("write private key: %w", err)
	}
	if err := os.Chmod(privPath, 0o600); err != nil {
		return "", fmt.Errorf("chmod private key: %w", err)
	}

	pubHex := hex.EncodeToString(pub)
	if err := os.WriteFile(pubPath, []byte(pubHex+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("write public key: %w", err)
	}
	return pubHex, nil
}

// LoadOTAPrivateKey loads a hex-encoded Ed25519 publisher private key (64-byte full key or 32-byte seed).
func LoadOTAPrivateKey(privPath string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(strings.TrimSpace(privPath))
	if err != nil {
		return nil, fmt.Errorf("read OTA private key: %w", err)
	}
	defer wipeBytes(raw)

	trimmed := strings.TrimSpace(string(raw))
	decoded, err := hex.DecodeString(trimmed)
	if err != nil {
		return nil, errors.New("decode OTA private key hex failed")
	}
	defer wipeBytes(decoded)

	switch len(decoded) {
	case ed25519.PrivateKeySize:
		out := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(out, decoded)
		return out, nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	default:
		return nil, fmt.Errorf("invalid OTA private key length %d", len(decoded))
	}
}

// ParseOTAPublicKeyHex parses a 32-byte hex-encoded Ed25519 publisher public key.
func ParseOTAPublicKeyHex(pubHex string) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil {
		return nil, errors.New("invalid OTA public key hex")
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid OTA public key length %d (want %d)", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// ResolveOTAPublisherPublicKey returns the configured or embedded Ed25519 publisher public key.
// Precedence: AETHER_OTA_PUBKEY env var -> <DefaultConfigDir>/ota-publisher.pub -> EmbeddedOTAPublisherPublicKeyHex.
func ResolveOTAPublisherPublicKey() (ed25519.PublicKey, error) {
	if envHex := strings.TrimSpace(os.Getenv(otaEnvPubKey)); envHex != "" {
		return ParseOTAPublicKeyHex(envHex)
	}
	pubPath := filepath.Join(config.DefaultConfigDir(), otaPubKeyFileName)
	if data, err := os.ReadFile(pubPath); err == nil && strings.TrimSpace(string(data)) != "" {
		return ParseOTAPublicKeyHex(string(data))
	}
	return ParseOTAPublicKeyHex(EmbeddedOTAPublisherPublicKeyHex)
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// SignOTAManifest is disabled: group-key HMAC OTA signing is forbidden.
// Use SignOTAManifestEd25519 with an offline Ed25519 publisher key instead.
func SignOTAManifest(_ []byte, _ *protocol.OTAManifest) error {
	return errors.New("group-key HMAC OTA signing is forbidden; use offline Ed25519 SignOTAManifestEd25519")
}

// SignOTAManifestEd25519 validates m and signs it in-place with the offline Ed25519 publisher private key.
func SignOTAManifestEd25519(privKey ed25519.PrivateKey, m *protocol.OTAManifest) error {
	if len(privKey) != ed25519.PrivateKeySize {
		return errors.New("invalid Ed25519 private key")
	}
	if m == nil {
		return errors.New("invalid OTA manifest")
	}
	if m.CreatedAt == 0 {
		m.CreatedAt = time.Now().Unix()
	}
	if err := validateManifestStructure(*m); err != nil {
		return err
	}
	sig := ed25519.Sign(privKey, canonicalManifestBytes(*m))
	m.SigHex = hex.EncodeToString(sig)
	return nil
}

// BuildAndSignOTAManifest validates version and artifacts, builds a manifest, and signs it
// with the offline Ed25519 private key loaded from privKeyPath.
func BuildAndSignOTAManifest(privKeyPath, version string, artifacts map[string][]byte) (protocol.OTAManifest, error) {
	if err := ValidateOTAVersion(version); err != nil {
		return protocol.OTAManifest{}, err
	}
	if len(artifacts) == 0 {
		return protocol.OTAManifest{}, errors.New("at least one artifact is required")
	}
	privKey, err := LoadOTAPrivateKey(privKeyPath)
	if err != nil {
		return protocol.OTAManifest{}, err
	}
	defer wipeBytes(privKey)

	m := protocol.OTAManifest{
		Version:   version,
		CreatedAt: time.Now().Unix(),
		Artifacts: make(map[string]protocol.OTAArtifact, len(artifacts)),
	}
	for k, data := range artifacts {
		osName, arch, variant, err := ValidateOTAArtifactKey(k)
		if err != nil {
			return protocol.OTAManifest{}, err
		}
		if len(data) == 0 {
			return protocol.OTAManifest{}, fmt.Errorf("artifact %q is empty", k)
		}
		sum := sha256.Sum256(data)
		m.Artifacts[k] = protocol.OTAArtifact{
			OS:      osName,
			Arch:    arch,
			Variant: variant,
			SHA256:  hex.EncodeToString(sum[:]),
			Size:    int64(len(data)),
		}
	}
	if err := SignOTAManifestEd25519(privKey, &m); err != nil {
		return protocol.OTAManifest{}, err
	}
	return m, nil
}

// VerifyOTAManifestEd25519 validates m's structure and verifies its Ed25519 publisher signature.
func VerifyOTAManifestEd25519(pubKey ed25519.PublicKey, m protocol.OTAManifest) bool {
	if len(pubKey) != ed25519.PublicKeySize || m.SigHex == "" {
		return false
	}
	if err := validateManifestStructure(m); err != nil {
		return false
	}
	sig, err := hex.DecodeString(m.SigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pubKey, canonicalManifestBytes(m), sig)
}

// VerifyOTABinaryManifest verifies that a local staged binary (for targetOS, with fileSHA256 and fileSize)
// is authorized by a valid Ed25519-signed manifest without version downgrade against currentVersion.
func VerifyOTABinaryManifest(pubKey ed25519.PublicKey, m protocol.OTAManifest, targetOS, currentVersion, fileSHA256 string, fileSize int64) error {
	if !VerifyOTAManifestEd25519(pubKey, m) {
		return errors.New("invalid or forged Ed25519 OTA manifest signature")
	}
	if currentVersion != "" {
		cmp, err := CompareOTAVersions(m.Version, currentVersion)
		if err != nil {
			return fmt.Errorf("invalid manifest version: %w", err)
		}
		if cmp < 0 {
			return fmt.Errorf("refusing OTA downgrade from %s to %s", currentVersion, m.Version)
		}
	}
	wantHash := strings.ToLower(strings.TrimSpace(fileSHA256))
	for _, art := range m.Artifacts {
		if targetOS != "" && art.OS != targetOS {
			continue
		}
		gotHash := strings.ToLower(art.SHA256)
		if len(gotHash) == len(wantHash) && subtle.ConstantTimeCompare([]byte(gotHash), []byte(wantHash)) == 1 && art.Size == fileSize {
			return nil
		}
	}
	return fmt.Errorf("staged binary sha256 (%s) is not authorized by signed manifest v%s", wantHash, m.Version)
}

type otaManager struct {
	node          *Node
	cacheDir      string
	maxCacheBytes int64
	autoApply     bool

	mu         sync.Mutex
	pubKey     ed25519.PublicKey
	privKey    ed25519.PrivateKey
	manifest   *protocol.OTAManifest
	cachedKeys map[string]bool
	fetching   map[string]bool
	pushedTo   map[string]string // peerRouteID -> version last pushed
	appliedVer string
}

func newOTAManager(node *Node, cacheDir string, maxCacheBytes int64, autoApply bool) *otaManager {
	if strings.TrimSpace(cacheDir) == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			cacheDir = filepath.Join(home, ".aethermesh", "ota-cache")
		} else {
			cacheDir = filepath.Join(os.TempDir(), "aethermesh-ota")
		}
	}
	if abs, err := filepath.Abs(cacheDir); err == nil {
		cacheDir = abs
	}
	cacheDir = filepath.Clean(cacheDir)
	_ = os.MkdirAll(cacheDir, 0o755)
	if maxCacheBytes <= 0 {
		avail := availableDiskBytes(cacheDir)
		if avail > 0 && avail < otaLowDiskThreshold {
			maxCacheBytes = 0 // low-storage router: skip foreign platform artifacts
		} else {
			maxCacheBytes = otaDefaultMaxCache
		}
	}
	om := &otaManager{
		node:          node,
		cacheDir:      cacheDir,
		maxCacheBytes: maxCacheBytes,
		autoApply:     autoApply,
		cachedKeys:    make(map[string]bool),
		fetching:      make(map[string]bool),
		pushedTo:      make(map[string]string),
	}
	om.loadFromDisk()
	return om
}

// SetOTAPublisherPublicKey configures an explicit Ed25519 publisher public key on this node.
func (n *Node) SetOTAPublisherPublicKey(pubKey ed25519.PublicKey) error {
	if n == nil || n.ota == nil {
		return errors.New("ota not initialized")
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid Ed25519 public key length %d", len(pubKey))
	}
	cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(cp, pubKey)
	n.ota.mu.Lock()
	n.ota.pubKey = cp
	n.ota.mu.Unlock()
	return nil
}

// SetOTASignerPrivateKey configures an explicit offline Ed25519 publisher private key on this node
// for staging/signing releases without using the mesh group key.
func (n *Node) SetOTASignerPrivateKey(privKey ed25519.PrivateKey) error {
	if n == nil || n.ota == nil {
		return errors.New("ota not initialized")
	}
	if len(privKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid Ed25519 private key length %d", len(privKey))
	}
	cp := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(cp, privKey)
	n.ota.mu.Lock()
	n.ota.privKey = cp
	n.ota.mu.Unlock()
	return nil
}

// OTAStageSignedAndPush verifies an externally Ed25519-signed manifest and its artifacts,
// caches them safely, and broadcasts the manifest to own-UserKey peers.
func (n *Node) OTAStageSignedAndPush(m protocol.OTAManifest, artifacts map[string][]byte) error {
	if n == nil || n.ota == nil {
		return errors.New("ota not initialized")
	}
	if err := n.ota.StageSignedRelease(m, artifacts); err != nil {
		return err
	}
	n.ota.BroadcastManifest()
	return nil
}

func (o *otaManager) publisherPubKey() (ed25519.PublicKey, error) {
	o.mu.Lock()
	pk := o.pubKey
	o.mu.Unlock()
	if len(pk) == ed25519.PublicKeySize {
		return pk, nil
	}
	return ResolveOTAPublisherPublicKey()
}

func (o *otaManager) safeCacheJoin(elem ...string) (string, error) {
	base, err := filepath.Abs(o.cacheDir)
	if err != nil {
		return "", err
	}
	base = filepath.Clean(base)
	parts := make([]string, 0, 1+len(elem))
	parts = append(parts, base)
	parts = append(parts, elem...)
	joined := filepath.Clean(filepath.Join(parts...))
	rel, err := filepath.Rel(base, joined)
	if err != nil {
		return "", err
	}
	if rel == "" || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q escapes OTA cacheDir %q", joined, base)
	}
	return joined, nil
}

func sanitizeArtifactKey(key string) string {
	return strings.ReplaceAll(strings.TrimSpace(key), "/", "_") + ".bin"
}

func (o *otaManager) artifactPath(version, key string) (string, error) {
	if err := ValidateOTAVersion(version); err != nil {
		return "", err
	}
	if _, _, _, err := ValidateOTAArtifactKey(key); err != nil {
		return "", err
	}
	return o.safeCacheJoin(version, sanitizeArtifactKey(key))
}

func (o *otaManager) selfVariant() string {
	if exe, err := os.Executable(); err == nil {
		if strings.Contains(strings.ToLower(filepath.Base(exe)), "router") {
			return "router"
		}
	}
	return "full"
}

func (o *otaManager) selfKey() string {
	return runtime.GOOS + "/" + runtime.GOARCH + "/" + o.selfVariant()
}

func (o *otaManager) loadFromDisk() {
	manifestPath, err := o.safeCacheJoin("manifest.json")
	if err != nil {
		return
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return
	}
	var m protocol.OTAManifest
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	pubKey, err := o.publisherPubKey()
	if err != nil || !VerifyOTAManifestEd25519(pubKey, m) {
		return
	}
	if cmp, err := CompareOTAVersions(m.Version, BuildVersion); err != nil || cmp < 0 {
		return
	}
	o.mu.Lock()
	o.manifest = &m
	o.cachedKeys = make(map[string]bool)
	for k, art := range m.Artifacts {
		if p, err := o.artifactPath(m.Version, k); err == nil && verifyFileSHA256(p, art.SHA256) {
			o.cachedKeys[k] = true
		}
	}
	o.mu.Unlock()
}

func verifyFileSHA256(path, wantHex string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	got := hex.EncodeToString(h.Sum(nil))
	want := strings.ToLower(strings.TrimSpace(wantHex))
	return len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (o *otaManager) checkVersionNotDowngradeLocked(version string) error {
	if cmp, err := CompareOTAVersions(version, BuildVersion); err != nil {
		return err
	} else if cmp < 0 {
		return fmt.Errorf("OTA version %q is older than running BuildVersion %q", version, BuildVersion)
	}
	if o.appliedVer != "" {
		if cmp, err := CompareOTAVersions(version, o.appliedVer); err != nil {
			return err
		} else if cmp <= 0 {
			return fmt.Errorf("OTA version %q is not newer than applied version %q", version, o.appliedVer)
		}
	}
	if o.manifest != nil {
		if cmp, err := CompareOTAVersions(version, o.manifest.Version); err != nil {
			return err
		} else if cmp < 0 {
			return fmt.Errorf("OTA version downgrade rejected: %q < cached %q", version, o.manifest.Version)
		}
	}
	return nil
}

// StageSignedRelease verifies an Ed25519-signed manifest and writes its validated artifacts
// into cacheDir so this node can serve chunks and push updates to peers.
func (o *otaManager) StageSignedRelease(m protocol.OTAManifest, artifacts map[string][]byte) error {
	pubKey, err := o.publisherPubKey()
	if err != nil {
		return err
	}
	if !VerifyOTAManifestEd25519(pubKey, m) {
		return errors.New("invalid Ed25519 OTA manifest signature")
	}

	o.mu.Lock()
	err = o.checkVersionNotDowngradeLocked(m.Version)
	o.mu.Unlock()
	if err != nil {
		return err
	}

	verDir, err := o.safeCacheJoin(m.Version)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(verDir, 0o755); err != nil {
		return err
	}

	cached := make(map[string]bool, len(m.Artifacts))
	for k, art := range m.Artifacts {
		data, ok := artifacts[k]
		if !ok {
			return fmt.Errorf("missing artifact payload for %q", k)
		}
		if int64(len(data)) != art.Size {
			return fmt.Errorf("artifact %q size mismatch: got %d, want %d", k, len(data), art.Size)
		}
		sum := sha256.Sum256(data)
		gotHex := hex.EncodeToString(sum[:])
		if !strings.EqualFold(gotHex, art.SHA256) {
			return fmt.Errorf("artifact %q sha256 mismatch", k)
		}
		p, err := o.artifactPath(m.Version, k)
		if err != nil {
			return err
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return err
		}
		cached[k] = true
	}

	manifestPath, err := o.safeCacheJoin("manifest.json")
	if err != nil {
		return err
	}
	if raw, err := json.MarshalIndent(m, "", "  "); err == nil {
		_ = os.WriteFile(manifestPath, raw, 0o644)
	}

	copyM := m
	o.mu.Lock()
	o.manifest = &copyM
	o.cachedKeys = cached
	o.pushedTo = make(map[string]string)
	o.mu.Unlock()
	return nil
}

// StageLocalRelease writes artifacts to the local OTA cache and signs the manifest using the
// explicitly configured Ed25519 publisher private key. Group-key signing with e2eKey is forbidden.
func (o *otaManager) StageLocalRelease(version string, artifacts map[string][]byte) (protocol.OTAManifest, error) {
	if err := ValidateOTAVersion(version); err != nil {
		return protocol.OTAManifest{}, err
	}
	if len(artifacts) == 0 {
		return protocol.OTAManifest{}, errors.New("version and artifacts are required")
	}

	o.mu.Lock()
	privKey := o.privKey
	err := o.checkVersionNotDowngradeLocked(version)
	o.mu.Unlock()
	if err != nil {
		return protocol.OTAManifest{}, err
	}
	if len(privKey) != ed25519.PrivateKeySize {
		return protocol.OTAManifest{}, errors.New("group-key OTA signing is forbidden; sign releases offline with Ed25519 publisher key")
	}

	verDir, err := o.safeCacheJoin(version)
	if err != nil {
		return protocol.OTAManifest{}, err
	}
	if err := os.MkdirAll(verDir, 0o755); err != nil {
		return protocol.OTAManifest{}, err
	}

	m := protocol.OTAManifest{
		Version:   version,
		CreatedAt: time.Now().Unix(),
		Artifacts: make(map[string]protocol.OTAArtifact, len(artifacts)),
	}
	cached := make(map[string]bool, len(artifacts))
	for k, data := range artifacts {
		osName, arch, variant, err := ValidateOTAArtifactKey(k)
		if err != nil {
			return protocol.OTAManifest{}, err
		}
		if len(data) == 0 {
			return protocol.OTAManifest{}, fmt.Errorf("artifact %q is empty", k)
		}
		sum := sha256.Sum256(data)
		p, err := o.artifactPath(version, k)
		if err != nil {
			return protocol.OTAManifest{}, err
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return protocol.OTAManifest{}, err
		}
		m.Artifacts[k] = protocol.OTAArtifact{
			OS:      osName,
			Arch:    arch,
			Variant: variant,
			SHA256:  hex.EncodeToString(sum[:]),
			Size:    int64(len(data)),
		}
		cached[k] = true
	}

	if err := SignOTAManifestEd25519(privKey, &m); err != nil {
		return protocol.OTAManifest{}, err
	}
	manifestPath, err := o.safeCacheJoin("manifest.json")
	if err != nil {
		return protocol.OTAManifest{}, err
	}
	if raw, err := json.MarshalIndent(m, "", "  "); err == nil {
		_ = os.WriteFile(manifestPath, raw, 0o644)
	}

	o.mu.Lock()
	o.manifest = &m
	o.cachedKeys = cached
	o.pushedTo = make(map[string]string)
	o.mu.Unlock()
	return m, nil
}

// Status returns the current running version and cached OTA state.
func (o *otaManager) Status() protocol.OTAStatusResponse {
	o.mu.Lock()
	defer o.mu.Unlock()
	resp := protocol.OTAStatusResponse{
		CurrentVersion: BuildVersion,
		AutoApply:      o.autoApply,
	}
	if o.manifest != nil {
		resp.CachedVersion = o.manifest.Version
		for k, ok := range o.cachedKeys {
			if ok {
				resp.CachedKeys = append(resp.CachedKeys, k)
			}
		}
		sort.Strings(resp.CachedKeys)
	}
	return resp
}

// HandleFetchChunk serves a chunk from the local verified OTA cache.
func (o *otaManager) HandleFetchChunk(req protocol.OTAFetchChunkRequest) (protocol.OTAFetchChunkResponse, error) {
	if err := ValidateOTAVersion(req.Version); err != nil {
		return protocol.OTAFetchChunkResponse{}, fmt.Errorf("invalid chunk request: %w", err)
	}
	if _, _, _, err := ValidateOTAArtifactKey(req.Key); err != nil {
		return protocol.OTAFetchChunkResponse{}, fmt.Errorf("invalid chunk request: %w", err)
	}
	if req.Offset < 0 {
		return protocol.OTAFetchChunkResponse{}, errors.New("invalid chunk request: negative offset")
	}
	o.mu.Lock()
	has := o.manifest != nil && o.manifest.Version == req.Version && o.cachedKeys[req.Key]
	o.mu.Unlock()
	if !has {
		return protocol.OTAFetchChunkResponse{}, fmt.Errorf("artifact %s/%s not cached", req.Version, req.Key)
	}

	p, err := o.artifactPath(req.Version, req.Key)
	if err != nil {
		return protocol.OTAFetchChunkResponse{}, err
	}
	length := req.Length
	if length <= 0 || length > 512*1024 {
		length = otaChunkSize
	}
	f, err := os.Open(p)
	if err != nil {
		return protocol.OTAFetchChunkResponse{}, err
	}
	defer f.Close()

	buf := make([]byte, length)
	n, err := f.ReadAt(buf, req.Offset)
	if err != nil && err != io.EOF {
		return protocol.OTAFetchChunkResponse{}, err
	}
	eof := err == io.EOF || n < length
	return protocol.OTAFetchChunkResponse{
		DataBase64: base64.StdEncoding.EncodeToString(buf[:n]),
		EOF:        eof,
	}, nil
}

func (o *otaManager) shouldCacheArtifact(key string, size int64) bool {
	if key == o.selfKey() {
		// Always allow caching our own platform binary if disk isn't critically full.
		avail := availableDiskBytes(o.cacheDir)
		return avail == 0 || avail > uint64(size)+4<<20
	}
	if o.maxCacheBytes <= 0 {
		return false
	}
	return size <= o.maxCacheBytes
}

// OnManifest validates an incoming Ed25519-signed manifest, rejects downgrades/traversal,
// fetches missing artifacts from srcNode, and re-broadcasts to other same-UserKey peers.
func (o *otaManager) OnManifest(srcNode string, m protocol.OTAManifest) {
	pubKey, err := o.publisherPubKey()
	if err != nil || !VerifyOTAManifestEd25519(pubKey, m) {
		log.Printf("[ota:%s] rejected invalid/unsigned manifest v%s from %s", o.node.NodeID(), m.Version, srcNode)
		return
	}
	if _, err := o.safeCacheJoin(m.Version); err != nil {
		log.Printf("[ota:%s] rejected unsafe manifest version %q from %s: %v", o.node.NodeID(), m.Version, srcNode, err)
		return
	}
	if cmpBuild, err := CompareOTAVersions(m.Version, BuildVersion); err != nil || cmpBuild < 0 {
		log.Printf("[ota:%s] rejected downgrade manifest v%s (running v%s) from %s", o.node.NodeID(), m.Version, BuildVersion, srcNode)
		return
	}

	o.mu.Lock()
	if o.appliedVer != "" {
		if cmpApplied, err := CompareOTAVersions(m.Version, o.appliedVer); err != nil || cmpApplied <= 0 {
			o.mu.Unlock()
			log.Printf("[ota:%s] rejected downgrade/replay manifest v%s (applied v%s) from %s", o.node.NodeID(), m.Version, o.appliedVer, srcNode)
			return
		}
	}
	isNewerManifest := o.manifest == nil
	if o.manifest != nil {
		cmpCached, err := CompareOTAVersions(m.Version, o.manifest.Version)
		if err != nil || cmpCached < 0 {
			cachedVer := o.manifest.Version
			o.mu.Unlock()
			log.Printf("[ota:%s] rejected downgrade manifest v%s (cached v%s) from %s", o.node.NodeID(), m.Version, cachedVer, srcNode)
			return
		}
		if cmpCached == 0 {
			if m.CreatedAt < o.manifest.CreatedAt {
				o.mu.Unlock()
				return
			}
			if m.CreatedAt == o.manifest.CreatedAt && len(o.cachedKeys) == len(m.Artifacts) {
				o.mu.Unlock()
				return
			}
			if m.CreatedAt > o.manifest.CreatedAt {
				isNewerManifest = true
			}
		} else {
			isNewerManifest = true
		}
	}
	if isNewerManifest {
		copyM := m
		o.manifest = &copyM
		o.cachedKeys = make(map[string]bool)
		o.pushedTo = make(map[string]string)
		if manifestPath, err := o.safeCacheJoin("manifest.json"); err == nil {
			if raw, err := json.MarshalIndent(m, "", "  "); err == nil {
				_ = os.WriteFile(manifestPath, raw, 0o644)
			}
		}
	}

	var toFetch []string
	var totalBudget int64
	for k, art := range m.Artifacts {
		if o.cachedKeys[k] || o.fetching[m.Version+":"+k] {
			continue
		}
		artPath, err := o.artifactPath(m.Version, k)
		if err != nil {
			continue
		}
		if verifyFileSHA256(artPath, art.SHA256) {
			o.cachedKeys[k] = true
			continue
		}
		if !o.shouldCacheArtifact(k, art.Size) {
			continue
		}
		if k != o.selfKey() && totalBudget+art.Size > o.maxCacheBytes {
			continue
		}
		totalBudget += art.Size
		o.fetching[m.Version+":"+k] = true
		toFetch = append(toFetch, k)
	}
	o.mu.Unlock()

	if len(toFetch) > 0 {
		go o.fetchArtifacts(srcNode, m, toFetch)
	}
}

func (o *otaManager) fetchArtifacts(srcNode string, m protocol.OTAManifest, keys []string) {
	verDir, err := o.safeCacheJoin(m.Version)
	if err != nil {
		return
	}
	_ = os.MkdirAll(verDir, 0o755)

	anyCached := false
	for _, k := range keys {
		art := m.Artifacts[k]
		ok := o.fetchSingleArtifact(srcNode, m.Version, k, art)
		o.mu.Lock()
		delete(o.fetching, m.Version+":"+k)
		if ok {
			o.cachedKeys[k] = true
			anyCached = true
		}
		o.mu.Unlock()
	}

	if anyCached {
		o.BroadcastManifest()
		o.maybeAutoApply(m)
	}
}

func (o *otaManager) fetchSingleArtifact(srcNode, version, key string, art protocol.OTAArtifact) bool {
	if o.node.ctx == nil || o.node.ctx.Err() != nil {
		return false
	}
	dst, err := o.artifactPath(version, key)
	if err != nil {
		return false
	}
	tmp := dst + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return false
	}

	h := sha256.New()
	var offset int64
	success := false
	for {
		ctx, cancel := context.WithTimeout(o.node.ctx, 15*time.Second)
		var resp protocol.OTAFetchChunkResponse
		_, err := o.node.Call(ctx, srcNode, protocol.MethodOTAFetchChunk, protocol.OTAFetchChunkRequest{
			Version: version,
			Key:     key,
			Offset:  offset,
			Length:  otaChunkSize,
		}, &resp)
		cancel()
		if err != nil {
			break
		}
		chunk, err := base64.StdEncoding.DecodeString(resp.DataBase64)
		if err != nil {
			break
		}
		if offset+int64(len(chunk)) > art.Size {
			break
		}
		if len(chunk) > 0 {
			if _, err := f.Write(chunk); err != nil {
				break
			}
			_, _ = h.Write(chunk)
			offset += int64(len(chunk))
		}
		if resp.EOF || len(chunk) == 0 {
			got := hex.EncodeToString(h.Sum(nil))
			want := strings.ToLower(strings.TrimSpace(art.SHA256))
			success = len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 && offset == art.Size
			break
		}
	}
	_ = f.Close()
	if !success {
		_ = os.Remove(tmp)
		return false
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return false
	}
	return true
}

// BroadcastManifest sends the current signed manifest to all authorized same-UserKey peers.
func (o *otaManager) BroadcastManifest() {
	o.mu.Lock()
	m := o.manifest
	o.mu.Unlock()
	if m == nil || o.node.ctx == nil || o.node.ctx.Err() != nil {
		return
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return
	}

	o.node.mu.RLock()
	var targets []string
	for id, rec := range o.node.peers {
		if id != o.node.cfg.NodeID && !rec.friend && rec.scope == "all" {
			targets = append(targets, id)
		}
	}
	o.node.mu.RUnlock()

	for _, tgt := range targets {
		go o.sendManifestRaw(tgt, m.Version, raw)
	}
}

// MaybePushToPeer sends our cached signed manifest to a newly connected/discovered same-UserKey peer.
func (o *otaManager) MaybePushToPeer(peerRouteID string) {
	if peerRouteID == "" || peerRouteID == o.node.cfg.NodeID || !o.node.isOwnPeer(peerRouteID) {
		return
	}
	o.mu.Lock()
	m := o.manifest
	if m == nil || len(o.cachedKeys) == 0 || o.pushedTo[peerRouteID] == m.Version {
		o.mu.Unlock()
		return
	}
	ver := m.Version
	raw, err := json.Marshal(m)
	o.mu.Unlock()
	if err != nil {
		return
	}
	o.sendManifestRaw(peerRouteID, ver, raw)
}

func (o *otaManager) sendManifestRaw(targetRouteID, version string, raw json.RawMessage) {
	if o.node.ctx == nil || o.node.ctx.Err() != nil {
		return
	}
	var pkt Packet
	var err error
	for attempt := 0; attempt < 60; attempt++ {
		if o.node.ctx.Err() != nil {
			return
		}
		pkt, err = o.node.buildOutboundPacket(targetRouteID, protocol.Envelope{
			ID:     "ota-" + version,
			Type:   "event",
			Method: protocol.EventOTAManifest,
			Params: raw,
		})
		if err == nil {
			break
		}
		select {
		case <-o.node.ctx.Done():
			return
		case <-time.After(150 * time.Millisecond):
		}
	}
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(o.node.ctx, 8*time.Second)
	defer cancel()
	if err := o.node.forwardPacket(ctx, pkt); err == nil {
		o.mu.Lock()
		o.pushedTo[targetRouteID] = version
		o.mu.Unlock()
	}
}

func (o *otaManager) maybeAutoApply(m protocol.OTAManifest) {
	if !o.autoApply || m.Version == "" {
		return
	}
	if cmp, err := CompareOTAVersions(m.Version, BuildVersion); err != nil || cmp <= 0 {
		return
	}
	pubKey, err := o.publisherPubKey()
	if err != nil || !VerifyOTAManifestEd25519(pubKey, m) {
		return
	}
	selfK := o.selfKey()
	art, ok := m.Artifacts[selfK]
	if !ok {
		return
	}
	o.mu.Lock()
	hasSelf := o.cachedKeys[selfK]
	alreadyApplied := o.appliedVer == m.Version
	if hasSelf && !alreadyApplied {
		o.appliedVer = m.Version
	}
	o.mu.Unlock()
	if !hasSelf || alreadyApplied {
		return
	}

	exePath, err := os.Executable()
	if err != nil || exePath == "" {
		return
	}
	src, err := o.artifactPath(m.Version, selfK)
	if err != nil || !verifyFileSHA256(src, art.SHA256) {
		return
	}
	data, err := os.ReadFile(src)
	if err != nil || int64(len(data)) != art.Size {
		return
	}
	if runtime.GOOS == "windows" {
		staged := exePath + ".new.exe"
		if err := os.WriteFile(staged, data, 0o755); err != nil {
			return
		}
		if rawManifest, merr := json.MarshalIndent(m, "", "  "); merr == nil {
			_ = os.WriteFile(staged+".manifest.json", rawManifest, 0o644)
		}
		healthFile := filepath.Join(config.DefaultConfigDir(), "upgrade.health.ok")
		cmd := exec.Command(
			staged,
			"--apply-upgrade",
			"--target", exePath,
			"--backup", exePath+".bak",
			"--old-pid", strconv.Itoa(os.Getpid()),
			"--health-file", healthFile,
		)
		if err := cmd.Start(); err == nil {
			os.Exit(0)
		}
		return
	}

	newPath := exePath + ".new"
	if err := os.WriteFile(newPath, data, 0o755); err != nil {
		return
	}
	if err := os.Chmod(newPath, 0o755); err != nil {
		_ = os.Remove(newPath)
		return
	}
	if err := os.Rename(newPath, exePath); err != nil {
		_ = os.Remove(newPath)
		return
	}
	log.Printf("[ota:%s] applied v%s -> %s; exiting for supervisor restart", o.node.NodeID(), m.Version, exePath)
	os.Exit(0)
}
