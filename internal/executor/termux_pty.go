//go:build !router

package executor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/protocol"
	"golang.org/x/crypto/ssh"
)

const (
	defaultTermuxHostPort = "127.0.0.1:8022"
	defaultTermuxUser     = "termux"
	defaultTermuxHome     = "/data/data/com.termux/files/home"
	defaultTermuxPrefix   = "/data/data/com.termux/files/usr"
)

// TermuxConfig stores localhost connection settings for Termux sshd on Android.
type TermuxConfig struct {
	HostPort string `json:"host_port"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

// TermuxStatus describes live Termux shell reachability and one-click setup info.
type TermuxStatus struct {
	Android             bool   `json:"android"`
	Mode                string `json:"mode"` // "ssh" | "root_su" | "fallback_sh" | "disabled"
	SSHReachable        bool   `json:"ssh_reachable"`
	RootTermuxAvailable bool   `json:"root_termux_available"`
	HostPort            string `json:"host_port"`
	HasPassword         bool   `json:"has_password"`
	Disabled            bool   `json:"disabled"`
	PublicKey           string `json:"public_key"`
	SetupCommand        string `json:"setup_command"`
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// isAndroidRuntime detects Android even when built as GOOS=linux GOARCH=arm64 CGO_ENABLED=0.
func isAndroidRuntime() bool {
	if runtime.GOOS == "android" {
		return true
	}
	if runtime.GOOS != "linux" {
		return false
	}
	if strings.TrimSpace(os.Getenv("ANDROID_ROOT")) != "" {
		return true
	}
	if fileExists("/system/build.prop") || fileExists("/system/bin/linker64") || fileExists("/system/bin/linker") {
		return true
	}
	return fileExists("/system/bin/sh") && !fileExists("/bin/sh")
}

// TermuxStateDir returns the directory holding termux_ed25519.seed and termux_config.json.
func TermuxStateDir() string {
	if d := strings.TrimSpace(os.Getenv("AETHERMESH_DATA_DIR")); d != "" {
		return d
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".aethermesh")
	}
	return filepath.Join(os.TempDir(), "aethermesh-termux")
}

func validateLoopbackHostPort(raw string) (string, error) {
	hp := strings.TrimSpace(raw)
	if hp == "" {
		return defaultTermuxHostPort, nil
	}
	host, portStr, err := net.SplitHostPort(hp)
	if err != nil {
		// Allow plain port numbers like "8022".
		if p, perr := strconv.Atoi(hp); perr == nil && p >= 1 && p <= 65535 {
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(p)), nil
		}
		return "", fmt.Errorf("无效的本机地址 %q（示例：127.0.0.1:8022）", raw)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("无效端口 %q", portStr)
	}
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		h = "127.0.0.1"
	}
	ip := net.ParseIP(h)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("安全限制：仅允许连接本机回环地址（127.0.0.1 / ::1），已拒绝 %q", host)
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(p)), nil
}

func termuxConfigPath(dir string) string {
	if strings.TrimSpace(dir) == "" {
		dir = TermuxStateDir()
	}
	return filepath.Join(dir, "termux_config.json")
}

func termuxKeySeedPath(dir string) string {
	if strings.TrimSpace(dir) == "" {
		dir = TermuxStateDir()
	}
	return filepath.Join(dir, "termux_ed25519.seed")
}

// LoadTermuxConfig loads persisted Termux settings with safe defaults.
func LoadTermuxConfig(dir string) TermuxConfig {
	cfg := TermuxConfig{
		HostPort: defaultTermuxHostPort,
		User:     defaultTermuxUser,
	}
	raw, err := os.ReadFile(termuxConfigPath(dir))
	if err != nil {
		return cfg
	}
	var parsed TermuxConfig
	if json.Unmarshal(raw, &parsed) != nil {
		return cfg
	}
	if validHP, err := validateLoopbackHostPort(parsed.HostPort); err == nil {
		cfg.HostPort = validHP
	}
	if strings.TrimSpace(parsed.User) != "" {
		cfg.User = strings.TrimSpace(parsed.User)
	}
	cfg.Password = parsed.Password
	cfg.Disabled = parsed.Disabled
	return cfg
}

// SaveTermuxConfig validates and persists localhost Termux settings.
func SaveTermuxConfig(dir string, in TermuxConfig) (TermuxConfig, error) {
	if strings.TrimSpace(dir) == "" {
		dir = TermuxStateDir()
	}
	hp, err := validateLoopbackHostPort(in.HostPort)
	if err != nil {
		return TermuxConfig{}, err
	}
	user := strings.TrimSpace(in.User)
	if user == "" {
		user = defaultTermuxUser
	}
	cfg := TermuxConfig{
		HostPort: hp,
		User:     user,
		Password: in.Password,
		Disabled: in.Disabled,
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return TermuxConfig{}, err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return TermuxConfig{}, err
	}
	tmp := termuxConfigPath(dir) + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return TermuxConfig{}, err
	}
	if err := os.Rename(tmp, termuxConfigPath(dir)); err != nil {
		_ = os.Remove(tmp)
		return TermuxConfig{}, err
	}
	return cfg, nil
}

// EnsureTermuxSSHKey loads or generates the persistent Ed25519 client keypair for Termux sshd.
func EnsureTermuxSSHKey(dir string) (string, ssh.Signer, error) {
	if strings.TrimSpace(dir) == "" {
		dir = TermuxStateDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	seedPath := termuxKeySeedPath(dir)
	var seed []byte
	if raw, err := os.ReadFile(seedPath); err == nil {
		if decoded, derr := hex.DecodeString(strings.TrimSpace(string(raw))); derr == nil && len(decoded) == ed25519.SeedSize {
			seed = decoded
		}
	}
	if len(seed) != ed25519.SeedSize {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return "", nil, err
		}
		tmp := seedPath + ".tmp"
		if err := os.WriteFile(tmp, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
			return "", nil, err
		}
		if err := os.Rename(tmp, seedPath); err != nil {
			_ = os.Remove(tmp)
			return "", nil, err
		}
	}
	priv := ed25519.NewKeyFromSeed(seed)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return "", nil, err
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " aethermesh@local"
	return pubLine, signer, nil
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// BuildTermuxSetupCommand constructs an idempotent single-line Termux bootstrap command.
func BuildTermuxSetupCommand(pubKeyLine string) string {
	pub := strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, pubKeyLine))
	if pub == "" {
		return "pkg install -y openssh && sshd"
	}
	q := posixSingleQuote(pub)
	return fmt.Sprintf(
		"pkg install -y openssh && mkdir -p ~/.ssh ~/.termux && chmod 700 ~/.ssh && (grep -qF -- %s ~/.ssh/authorized_keys 2>/dev/null || printf '%%s\\n' %s >> ~/.ssh/authorized_keys) && chmod 600 ~/.ssh/authorized_keys && (grep -q '^allow-external-apps *= *true' ~/.termux/termux.properties 2>/dev/null || printf '\\nallow-external-apps = true\\n' >> ~/.termux/termux.properties) && (pgrep -x sshd >/dev/null || sshd) && echo 'AetherMesh Termux Shell 已就绪'",
		q, q,
	)
}

func probeTCPReachable(hostPort string, timeout time.Duration) bool {
	validHP, err := validateLoopbackHostPort(hostPort)
	if err != nil {
		return false
	}
	c, err := net.DialTimeout("tcp", validHP, timeout)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func findSuBinary() string {
	for _, candidate := range []string{"/system/bin/su", "/system/xbin/su", "/sbin/su", "/debug_ramdisk/su"} {
		if fileExists(candidate) {
			return candidate
		}
	}
	if p, err := exec.LookPath("su"); err == nil {
		return p
	}
	return ""
}

func probeRootTermuxUID(timeout time.Duration) (string, bool) {
	if !isAndroidRuntime() {
		return "", false
	}
	suBin := findSuBinary()
	if suBin == "" {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, suBin, "0", "/system/bin/sh", "-c",
		"if [ -x /data/data/com.termux/files/usr/bin/sh ]; then stat -c %u /data/data/com.termux 2>/dev/null; fi")
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	uid := strings.TrimSpace(string(out))
	if uid == "" {
		return "", false
	}
	if _, err := strconv.Atoi(uid); err != nil {
		return "", false
	}
	return uid, true
}

// ProbeTermuxStatus returns live local Termux connectivity and setup instructions.
func ProbeTermuxStatus(dir string) TermuxStatus {
	if strings.TrimSpace(dir) == "" {
		dir = TermuxStateDir()
	}
	cfg := LoadTermuxConfig(dir)
	pubLine, _, _ := EnsureTermuxSSHKey(dir)
	android := isAndroidRuntime()

	st := TermuxStatus{
		Android:      android,
		Mode:         "fallback_sh",
		HostPort:     cfg.HostPort,
		HasPassword:  cfg.Password != "",
		Disabled:     cfg.Disabled,
		PublicKey:    pubLine,
		SetupCommand: BuildTermuxSetupCommand(pubLine),
	}
	if cfg.Disabled {
		st.Mode = "disabled"
		return st
	}
	if probeTCPReachable(cfg.HostPort, 150*time.Millisecond) {
		st.SSHReachable = true
		st.Mode = "ssh"
		return st
	}
	if android {
		if _, ok := probeRootTermuxUID(400 * time.Millisecond); ok {
			st.RootTermuxAvailable = true
			st.Mode = "root_su"
		}
	}
	return st
}

func dialTermuxSSH(dir string, timeout time.Duration) (*ssh.Client, TermuxConfig, error) {
	cfg := LoadTermuxConfig(dir)
	if cfg.Disabled {
		return nil, cfg, errors.New("termux integration is disabled")
	}
	hp, err := validateLoopbackHostPort(cfg.HostPort)
	if err != nil {
		return nil, cfg, err
	}
	cfg.HostPort = hp

	_, signer, err := EnsureTermuxSSHKey(dir)
	if err != nil {
		return nil, cfg, fmt.Errorf("load termux ssh key: %w", err)
	}

	auths := []ssh.AuthMethod{ssh.PublicKeys(signer)}
	if cfg.Password != "" {
		pw := cfg.Password
		auths = append(auths,
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range questions {
					ans[i] = pw
				}
				return ans, nil
			}),
		)
	}

	user := cfg.User
	if user == "" {
		user = defaultTermuxUser
	}
	sshCfg := &ssh.ClientConfig{
		User: user,
		Auth: auths,
		// Safe because validateLoopbackHostPort strictly enforces 127.0.0.1 / ::1 loopback only.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         timeout,
	}

	conn, err := net.DialTimeout("tcp", hp, timeout)
	if err != nil {
		return nil, cfg, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout * 2))
	c, chans, reqs, err := ssh.NewClientConn(conn, hp, sshCfg)
	if err != nil {
		_ = conn.Close()
		return nil, cfg, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), cfg, nil
}

type sshTermuxPTYHandle struct {
	client *ssh.Client
	sess   *ssh.Session
	stdin  io.WriteCloser
	pr     *io.PipeReader
	pw     *io.PipeWriter
	once   sync.Once
}

func (h *sshTermuxPTYHandle) Read(p []byte) (int, error) {
	return h.pr.Read(p)
}

func (h *sshTermuxPTYHandle) Write(p []byte) (int, error) {
	return h.stdin.Write(p)
}

func (h *sshTermuxPTYHandle) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	// golang.org/x/crypto/ssh Session.WindowChange expects (height/rows, width/cols).
	return h.sess.WindowChange(rows, cols)
}

func (h *sshTermuxPTYHandle) Close() error {
	var closeErr error
	h.once.Do(func() {
		_ = h.stdin.Close()
		_ = h.sess.Close()
		closeErr = h.client.Close()
		_ = h.pw.Close()
	})
	return closeErr
}

func (h *sshTermuxPTYHandle) Wait(ctx context.Context) (int, error) {
	done := make(chan error, 1)
	go func() {
		done <- h.sess.Wait()
	}()
	select {
	case err := <-done:
		_ = h.Close()
		if err == nil {
			return 0, nil
		}
		var ee *ssh.ExitError
		if errors.As(err, &ee) {
			return ee.ExitStatus(), nil
		}
		var em *ssh.ExitMissingError
		if errors.As(err, &em) {
			return 0, nil
		}
		return -1, err
	case <-ctx.Done():
		_ = h.Close()
		return -1, ctx.Err()
	}
}

func startTermuxSSHPTY(dir, requestedCwd string, cols, rows int) (PTYHandle, string, string, error) {
	if cols <= 0 {
		cols = 100
	}
	if rows <= 0 {
		rows = 30
	}
	client, cfg, err := dialTermuxSSH(dir, 900*time.Millisecond)
	if err != nil {
		return nil, "", "", err
	}
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, "", "", err
	}

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 115200,
		ssh.TTY_OP_OSPEED: 115200,
	}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, "", "", fmt.Errorf("request termux pty: %w", err)
	}

	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, "", "", err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, "", "", err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, "", "", err
	}

	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, "", "", fmt.Errorf("start termux shell: %w", err)
	}

	pr, pw := io.Pipe()
	var copyWG sync.WaitGroup
	copyWG.Add(2)
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(pw, stdout)
	}()
	go func() {
		defer copyWG.Done()
		_, _ = io.Copy(pw, stderr)
	}()
	go func() {
		copyWG.Wait()
		_ = pw.Close()
	}()

	cwdUsed := defaultTermuxHome
	rc := strings.TrimSpace(requestedCwd)
	if rc != "" && rc != "/" && !strings.Contains(rc, "net.aethermesh.mobile") {
		cwdUsed = rc
	}
	return &sshTermuxPTYHandle{
		client: client,
		sess:   sess,
		stdin:  stdin,
		pr:     pr,
		pw:     pw,
	}, "termux-ssh (" + cfg.HostPort + ")", cwdUsed, nil
}

// execViaTermuxSSH runs a one-shot command inside Termux when sshd is reachable on Android.
func execViaTermuxSSH(ctx context.Context, dir string, req protocol.ExecRequest, maxBytes int) (protocol.ExecResponse, bool) {
	client, cfg, err := dialTermuxSSH(dir, 800*time.Millisecond)
	if err != nil {
		return protocol.ExecResponse{}, false
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return protocol.ExecResponse{}, false
	}
	defer sess.Close()

	stdoutBuf := newLimitedBuffer(maxBytes)
	stderrBuf := newLimitedBuffer(maxBytes)
	sess.Stdout = stdoutBuf
	sess.Stderr = stderrBuf

	cmdStr := fmt.Sprintf("export PATH=%s/bin:$PATH; %s", defaultTermuxPrefix, req.Command)
	if cwd := strings.TrimSpace(req.Cwd); cwd != "" && cwd != "/" && !strings.Contains(cwd, "net.aethermesh.mobile") && !strings.ContainsAny(cwd, "\r\n\x00") {
		cmdStr = fmt.Sprintf("cd -- %s 2>/dev/null || true; %s", posixSingleQuote(cwd), cmdStr)
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmdStr)
	}()

	var runErr error
	timedOut := false
	select {
	case runErr = <-done:
	case <-ctx.Done():
		timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		_ = sess.Close()
		_ = client.Close()
		runErr = <-done
	}

	exitCode := 0
	if runErr != nil {
		var ee *ssh.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitStatus()
		} else {
			exitCode = -1
		}
	}

	return protocol.ExecResponse{
		Stdout:    decodeOutput(stdoutBuf.Bytes()),
		Stderr:    decodeOutput(stderrBuf.Bytes()),
		ExitCode:  exitCode,
		TimedOut:  timedOut,
		Truncated: stdoutBuf.Truncated() || stderrBuf.Truncated(),
		ShellUsed: "termux-ssh (" + cfg.HostPort + ")",
		Cwd:       defaultTermuxHome,
	}, true
}

// prefixedPTYHandle prepends an initial banner (e.g. Termux setup tip on fallback) before inner output.
type prefixedPTYHandle struct {
	inner  PTYHandle
	mu     sync.Mutex
	prefix []byte
}

func (p *prefixedPTYHandle) Read(buf []byte) (int, error) {
	p.mu.Lock()
	if len(p.prefix) > 0 {
		n := copy(buf, p.prefix)
		p.prefix = p.prefix[n:]
		p.mu.Unlock()
		return n, nil
	}
	p.mu.Unlock()
	return p.inner.Read(buf)
}

func (p *prefixedPTYHandle) Write(buf []byte) (int, error)         { return p.inner.Write(buf) }
func (p *prefixedPTYHandle) Resize(cols, rows int) error           { return p.inner.Resize(cols, rows) }
func (p *prefixedPTYHandle) Close() error                          { return p.inner.Close() }
func (p *prefixedPTYHandle) Wait(ctx context.Context) (int, error) { return p.inner.Wait(ctx) }
