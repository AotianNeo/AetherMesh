package executor

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/protocol"
	"github.com/google/uuid"
)

type supervisedPTY struct {
	meta        ptyDaemonMeta
	conn        net.Conn
	enc         *json.Encoder
	writeMu     sync.Mutex
	mu          sync.Mutex
	scrollback  []byte
	subscribers map[string]struct{}
	alive       bool
}

func (p *supervisedPTY) isAlive() bool {
	p.mu.Lock()
	v := p.alive
	p.mu.Unlock()
	return v
}

func (p *supervisedPTY) markDead() {
	p.mu.Lock()
	p.alive = false
	p.mu.Unlock()
}

func (p *supervisedPTY) send(f ptyIPCFrame) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return p.enc.Encode(f)
}

func (p *supervisedPTY) addSubscriber(sub string) {
	if sub == "" {
		return
	}
	p.mu.Lock()
	p.subscribers[sub] = struct{}{}
	p.mu.Unlock()
}

func (p *supervisedPTY) listSubscribers() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.subscribers))
	for sub := range p.subscribers {
		out = append(out, sub)
	}
	return out
}

func (p *supervisedPTY) appendScrollback(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	p.mu.Lock()
	p.scrollback = append(p.scrollback, chunk...)
	if len(p.scrollback) > ptyDaemonScrollbackLimit {
		excess := len(p.scrollback) - ptyDaemonScrollbackLimit
		p.scrollback = append([]byte(nil), p.scrollback[excess:]...)
	}
	p.mu.Unlock()
}

func (p *supervisedPTY) scrollbackCopy() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]byte, len(p.scrollback))
	copy(out, p.scrollback)
	return out
}

// PTYSupervisor manages detached pty-daemon sidecars so interactive terminals
// survive AetherMesh crashes/restarts and can be shared across multiple peers.
type PTYSupervisor struct {
	metaDir   string
	daemonBin string
	onOutput  func(subscribers []string, ptyID, dataB64 string)
	onExit    func(subscribers []string, ptyID string, exitCode int, errMsg string)

	mu    sync.Mutex
	conns map[string]*supervisedPTY
	acls  map[string]*ptyACL
}

type ptyACL struct {
	Owner       string   `json:"owner"`
	Subscribers []string `json:"subscribers,omitempty"`
}

func validatePTYID(ptyID string) error {
	if ptyID == "" || len(ptyID) > 64 {
		return fmt.Errorf("invalid pty_id %q", ptyID)
	}
	for i := 0; i < len(ptyID); i++ {
		c := ptyID[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return fmt.Errorf("invalid pty_id %q", ptyID)
		}
	}
	return nil
}

func defaultPTYMetaDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "aethermesh-pty-sessions")
	}
	return filepath.Join(home, ".aethermesh", "pty-sessions")
}

// NewPTYSupervisor creates a crash-proof PTY supervisor using ~/.aethermesh/pty-sessions.
func NewPTYSupervisor(
	onOutput func(subscribers []string, ptyID, dataB64 string),
	onExit func(subscribers []string, ptyID string, exitCode int, errMsg string),
) *PTYSupervisor {
	exe, _ := os.Executable()
	return NewPTYSupervisorWithDir(defaultPTYMetaDir(), exe, onOutput, onExit)
}

// NewPTYSupervisorWithDir creates a PTYSupervisor backed by a specific metadata dir and binary.
func NewPTYSupervisorWithDir(
	metaDir string,
	daemonBin string,
	onOutput func(subscribers []string, ptyID, dataB64 string),
	onExit func(subscribers []string, ptyID string, exitCode int, errMsg string),
) *PTYSupervisor {
	if metaDir == "" {
		metaDir = defaultPTYMetaDir()
	}
	if daemonBin == "" {
		daemonBin, _ = os.Executable()
	}
	return &PTYSupervisor{
		metaDir:   metaDir,
		daemonBin: daemonBin,
		onOutput:  onOutput,
		onExit:    onExit,
		conns:     make(map[string]*supervisedPTY),
		acls:      make(map[string]*ptyACL),
	}
}

func (s *PTYSupervisor) metaPath(ptyID string) string {
	return filepath.Join(s.metaDir, ptyID+".json")
}

func (s *PTYSupervisor) aclPath(ptyID string) string {
	return filepath.Join(s.metaDir, ptyID+".acl.json")
}

func (s *PTYSupervisor) loadACLLocked(ptyID string) (*ptyACL, error) {
	if acl, ok := s.acls[ptyID]; ok && acl != nil {
		return acl, nil
	}
	raw, err := os.ReadFile(s.aclPath(ptyID))
	if err != nil {
		return nil, err
	}
	var acl ptyACL
	if err := json.Unmarshal(raw, &acl); err != nil {
		return nil, err
	}
	if acl.Owner == "" {
		return nil, fmt.Errorf("pty %s acl missing owner", ptyID)
	}
	s.acls[ptyID] = &acl
	return &acl, nil
}

func (s *PTYSupervisor) saveACLLocked(ptyID string, acl *ptyACL) error {
	if err := os.MkdirAll(s.metaDir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(acl)
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.aclPath(ptyID), raw, 0o600); err != nil {
		return err
	}
	s.acls[ptyID] = acl
	return nil
}

func (s *PTYSupervisor) isAuthorized(ptyID, subscriberID string) (isOwner bool, ok bool) {
	if validatePTYID(ptyID) != nil || strings.TrimSpace(subscriberID) == "" {
		return false, false
	}
	s.mu.Lock()
	acl, err := s.loadACLLocked(ptyID)
	if err != nil || acl == nil {
		s.mu.Unlock()
		return false, false
	}
	if acl.Owner == subscriberID {
		s.mu.Unlock()
		return true, true
	}
	for _, sub := range acl.Subscribers {
		if sub == subscriberID {
			s.mu.Unlock()
			return false, true
		}
	}
	s.mu.Unlock()
	return false, false
}

// AuthorizeSubscriber grants subscriberID permission to list, attach, and write to ptyID.
// Only the session creator (ownerID) may authorize additional subscribers.
func (s *PTYSupervisor) AuthorizeSubscriber(ptyID, ownerID, subscriberID string) error {
	if err := validatePTYID(ptyID); err != nil {
		return err
	}
	if strings.TrimSpace(ownerID) == "" || strings.TrimSpace(subscriberID) == "" {
		return fmt.Errorf("owner_id and subscriber_id are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	acl, err := s.loadACLLocked(ptyID)
	if err != nil {
		return fmt.Errorf("pty %s acl not found: %w", ptyID, err)
	}
	if acl.Owner != ownerID {
		return fmt.Errorf("permission denied: only session creator may authorize subscribers")
	}
	if subscriberID == acl.Owner {
		return nil
	}
	for _, existing := range acl.Subscribers {
		if existing == subscriberID {
			return nil
		}
	}
	acl.Subscribers = append(acl.Subscribers, subscriberID)
	return s.saveACLLocked(ptyID, acl)
}

func (s *PTYSupervisor) spawnDaemon(ptyID string, req protocol.PTYOpenRequest, cols, rows int, metaPath string) (<-chan error, error) {
	makeCmd := func(allowBreakaway bool) *exec.Cmd {
		args := []string{
			"pty-daemon",
			"--id", ptyID,
			"--shell", req.Shell,
			"--cwd", req.Cwd,
			"--cols", strconv.Itoa(cols),
			"--rows", strconv.Itoa(rows),
			"--meta", metaPath,
		}
		cmd := exec.Command(s.daemonBin, args...)
		configureDetachedPTYCmd(cmd, allowBreakaway)
		return cmd
	}

	if strings.TrimSpace(s.daemonBin) == "" {
		return nil, StartPTYDaemonInProcess(ptyID, req.Shell, req.Cwd, cols, rows, metaPath)
	}

	cmd := makeCmd(true)
	if err := cmd.Start(); err != nil {
		// On Windows inside restricted Job Objects, CREATE_BREAKAWAY_FROM_JOB can fail with ACCESS_DENIED.
		cmd = makeCmd(false)
		if err2 := cmd.Start(); err2 != nil {
			// Fallback to in-process PTY daemon on restricted mobile sandboxes (e.g. iOS / SELinux).
			if inErr := StartPTYDaemonInProcess(ptyID, req.Shell, req.Cwd, cols, rows, metaPath); inErr == nil {
				return nil, nil
			} else {
				return nil, inErr
			}
		}
	}
	doneCh := make(chan error, 1)
	go func() { doneCh <- cmd.Wait() }()
	return doneCh, nil
}

// Open spawns a new detached pty-daemon and binds ownership to subscriberID.
func (s *PTYSupervisor) Open(subscriberID string, req protocol.PTYOpenRequest) (protocol.PTYOpenResponse, error) {
	if strings.TrimSpace(subscriberID) == "" {
		return protocol.PTYOpenResponse{}, fmt.Errorf("subscriber_id is required")
	}
	cols, rows := req.Cols, req.Rows
	if cols <= 0 {
		cols = 100
	}
	if rows <= 0 {
		rows = 30
	}
	if err := os.MkdirAll(s.metaDir, 0o700); err != nil {
		return protocol.PTYOpenResponse{}, err
	}

	ptyID := uuid.NewString()[:8]
	metaPath := s.metaPath(ptyID)
	s.mu.Lock()
	if err := s.saveACLLocked(ptyID, &ptyACL{Owner: subscriberID}); err != nil {
		s.mu.Unlock()
		return protocol.PTYOpenResponse{}, err
	}
	s.mu.Unlock()

	procDone, err := s.spawnDaemon(ptyID, req, cols, rows, metaPath)
	if err != nil {
		s.mu.Lock()
		delete(s.acls, ptyID)
		s.mu.Unlock()
		_ = os.Remove(s.aclPath(ptyID))
		return protocol.PTYOpenResponse{}, fmt.Errorf("spawn pty-daemon: %w", err)
	}

	fallbackTried := false
	deadline := time.Now().Add(6 * time.Second)
	var meta ptyDaemonMeta
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(metaPath)
		if err == nil && json.Unmarshal(raw, &meta) == nil && meta.Addr != "" && meta.Token != "" {
			sp, err := s.connectDaemon(meta, subscriberID)
			if err == nil {
				if replay := sp.scrollbackCopy(); len(replay) > 0 && s.onOutput != nil {
					s.onOutput([]string{subscriberID}, sp.meta.PTYID, base64.StdEncoding.EncodeToString(replay))
				}
				return protocol.PTYOpenResponse{
					PTYID: sp.meta.PTYID,
					Shell: sp.meta.Shell,
					Cwd:   sp.meta.Cwd,
				}, nil
			}
		}
		if procDone != nil && !fallbackTried {
			select {
			case <-procDone:
				fallbackTried = true
				if _, statErr := os.Stat(metaPath); statErr != nil {
					if inErr := StartPTYDaemonInProcess(ptyID, req.Shell, req.Cwd, cols, rows, metaPath); inErr != nil {
						s.mu.Lock()
						delete(s.acls, ptyID)
						s.mu.Unlock()
						_ = os.Remove(s.aclPath(ptyID))
						return protocol.PTYOpenResponse{}, inErr
					}
					continue
				}
			default:
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	s.mu.Lock()
	delete(s.acls, ptyID)
	s.mu.Unlock()
	_ = os.Remove(s.aclPath(ptyID))
	return protocol.PTYOpenResponse{}, fmt.Errorf("timed out waiting for pty-daemon %s", ptyID)
}

func (s *PTYSupervisor) connectDaemon(meta ptyDaemonMeta, subscriberID string) (*supervisedPTY, error) {
	s.mu.Lock()
	if existing, ok := s.conns[meta.PTYID]; ok && existing.isAlive() {
		existing.addSubscriber(subscriberID)
		s.mu.Unlock()
		return existing, nil
	}
	s.mu.Unlock()

	conn, err := net.DialTimeout("tcp", meta.Addr, 2*time.Second)
	if err != nil {
		return nil, err
	}

	enc := json.NewEncoder(conn)
	if err := enc.Encode(ptyIPCFrame{Type: "auth", Token: meta.Token}); err != nil {
		_ = conn.Close()
		return nil, err
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if !scanner.Scan() {
		_ = conn.Close()
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("pty-daemon closed before hello")
	}
	_ = conn.SetReadDeadline(time.Time{})

	var hello ptyIPCFrame
	if err := json.Unmarshal(scanner.Bytes(), &hello); err != nil || hello.Type != "hello" {
		_ = conn.Close()
		return nil, fmt.Errorf("invalid hello from pty-daemon")
	}
	if hello.Meta != nil {
		meta = *hello.Meta
	}
	replay, _ := base64.StdEncoding.DecodeString(hello.ScrollbackBase64)

	sp := &supervisedPTY{
		meta:        meta,
		conn:        conn,
		enc:         enc,
		scrollback:  replay,
		subscribers: make(map[string]struct{}),
		alive:       true,
	}
	sp.addSubscriber(subscriberID)

	s.mu.Lock()
	if existing, ok := s.conns[meta.PTYID]; ok && existing.isAlive() {
		existing.addSubscriber(subscriberID)
		s.mu.Unlock()
		_ = conn.Close()
		return existing, nil
	}
	s.conns[meta.PTYID] = sp
	s.mu.Unlock()

	go s.readDaemonLoop(sp, scanner)
	return sp, nil
}

func (s *PTYSupervisor) readDaemonLoop(sp *supervisedPTY, scanner *bufio.Scanner) {
	defer func() {
		_ = sp.conn.Close()
		sp.markDead()
		s.mu.Lock()
		if cur, ok := s.conns[sp.meta.PTYID]; ok && cur == sp {
			delete(s.conns, sp.meta.PTYID)
		}
		s.mu.Unlock()
	}()

	for scanner.Scan() {
		var f ptyIPCFrame
		if err := json.Unmarshal(scanner.Bytes(), &f); err != nil {
			continue
		}
		switch f.Type {
		case "output":
			if raw, err := base64.StdEncoding.DecodeString(f.DataBase64); err == nil {
				sp.appendScrollback(raw)
			}
			if s.onOutput != nil {
				subs := sp.listSubscribers()
				if len(subs) > 0 {
					s.onOutput(subs, sp.meta.PTYID, f.DataBase64)
				}
			}
		case "exit":
			sp.markDead()
			s.mu.Lock()
			delete(s.acls, sp.meta.PTYID)
			s.mu.Unlock()
			_ = os.Remove(s.aclPath(sp.meta.PTYID))
			if s.onExit != nil {
				subs := sp.listSubscribers()
				if len(subs) > 0 {
					s.onExit(subs, sp.meta.PTYID, f.ExitCode, f.Error)
				}
			}
			return
		}
	}
}

func (s *PTYSupervisor) ensureConnected(ptyID, subscriberID string) (*supervisedPTY, error) {
	if err := validatePTYID(ptyID); err != nil {
		return nil, err
	}
	s.mu.Lock()
	if sp, ok := s.conns[ptyID]; ok && sp.isAlive() {
		sp.addSubscriber(subscriberID)
		s.mu.Unlock()
		return sp, nil
	}
	s.mu.Unlock()

	raw, err := os.ReadFile(s.metaPath(ptyID))
	if err != nil {
		return nil, fmt.Errorf("pty %s not found", ptyID)
	}
	var meta ptyDaemonMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	sp, err := s.connectDaemon(meta, subscriberID)
	if err != nil {
		s.mu.Lock()
		delete(s.acls, ptyID)
		s.mu.Unlock()
		_ = os.Remove(s.metaPath(ptyID))
		_ = os.Remove(s.aclPath(ptyID))
		return nil, fmt.Errorf("pty %s is no longer alive: %w", ptyID, err)
	}
	return sp, nil
}

// List scans persisted session metadata, reconnects to any surviving daemons,
// prunes dead metadata files, and returns live PTY sessions authorized for subscriberID.
func (s *PTYSupervisor) List(subscriberID string) []protocol.PTYSessionInfo {
	if strings.TrimSpace(subscriberID) == "" {
		return nil
	}
	entries, err := os.ReadDir(s.metaDir)
	if err != nil {
		return nil
	}
	out := make([]protocol.PTYSessionInfo, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".acl.json") {
			continue
		}
		ptyID := strings.TrimSuffix(name, ".json")
		if validatePTYID(ptyID) != nil {
			continue
		}
		sp, err := s.ensureConnected(ptyID, "")
		if err != nil {
			s.mu.Lock()
			delete(s.acls, ptyID)
			s.mu.Unlock()
			_ = os.Remove(filepath.Join(s.metaDir, name))
			_ = os.Remove(s.aclPath(ptyID))
			continue
		}
		if _, ok := s.isAuthorized(ptyID, subscriberID); !ok {
			continue
		}
		out = append(out, protocol.PTYSessionInfo{
			PTYID:     sp.meta.PTYID,
			Shell:     sp.meta.Shell,
			Cwd:       sp.meta.Cwd,
			PID:       sp.meta.PID,
			CreatedAt: sp.meta.CreatedAt,
			Alive:     true,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out
}

// Attach subscribes an authorized subscriberID to an existing live PTY session and returns its scrollback.
func (s *PTYSupervisor) Attach(ptyID, subscriberID string, cols, rows int) (protocol.PTYAttachResponse, error) {
	if err := validatePTYID(ptyID); err != nil {
		return protocol.PTYAttachResponse{}, err
	}
	if _, ok := s.isAuthorized(ptyID, subscriberID); !ok {
		return protocol.PTYAttachResponse{}, fmt.Errorf("permission denied: subscriber %q is not authorized for pty %s", subscriberID, ptyID)
	}
	sp, err := s.ensureConnected(ptyID, subscriberID)
	if err != nil {
		return protocol.PTYAttachResponse{}, err
	}
	if cols > 0 && rows > 0 {
		_ = sp.send(ptyIPCFrame{Type: "resize", Cols: cols, Rows: rows})
	}
	return protocol.PTYAttachResponse{
		Session: protocol.PTYSessionInfo{
			PTYID:     sp.meta.PTYID,
			Shell:     sp.meta.Shell,
			Cwd:       sp.meta.Cwd,
			PID:       sp.meta.PID,
			CreatedAt: sp.meta.CreatedAt,
			Alive:     true,
		},
		ScrollbackBase64: base64.StdEncoding.EncodeToString(sp.scrollbackCopy()),
	}, nil
}

// WriteInput forwards terminal input bytes from an authorized subscriberID to the PTY daemon.
func (s *PTYSupervisor) WriteInput(ptyID, subscriberID, dataB64 string) error {
	if err := validatePTYID(ptyID); err != nil {
		return err
	}
	if _, ok := s.isAuthorized(ptyID, subscriberID); !ok {
		return fmt.Errorf("permission denied: subscriber %q is not authorized for pty %s", subscriberID, ptyID)
	}
	sp, err := s.ensureConnected(ptyID, subscriberID)
	if err != nil {
		return err
	}
	return sp.send(ptyIPCFrame{Type: "input", DataBase64: dataB64})
}

// Resize updates the PTY dimensions.
func (s *PTYSupervisor) Resize(ptyID string, cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	sp, err := s.ensureConnected(ptyID, "")
	if err != nil {
		return err
	}
	return sp.send(ptyIPCFrame{Type: "resize", Cols: cols, Rows: rows})
}

// ResizeFor updates the PTY dimensions after verifying subscriberID is authorized.
func (s *PTYSupervisor) ResizeFor(ptyID, subscriberID string, cols, rows int) error {
	if err := validatePTYID(ptyID); err != nil {
		return err
	}
	if _, ok := s.isAuthorized(ptyID, subscriberID); !ok {
		return fmt.Errorf("permission denied: subscriber %q is not authorized for pty %s", subscriberID, ptyID)
	}
	return s.Resize(ptyID, cols, rows)
}

// Close explicitly terminates the PTY daemon and removes its metadata and ACL files.
func (s *PTYSupervisor) Close(ptyID string) {
	if validatePTYID(ptyID) != nil {
		return
	}
	s.mu.Lock()
	sp, ok := s.conns[ptyID]
	delete(s.conns, ptyID)
	delete(s.acls, ptyID)
	s.mu.Unlock()
	if ok {
		_ = sp.send(ptyIPCFrame{Type: "kill"})
		_ = sp.conn.Close()
	} else if raw, err := os.ReadFile(s.metaPath(ptyID)); err == nil {
		var meta ptyDaemonMeta
		if json.Unmarshal(raw, &meta) == nil {
			if c, err := s.connectDaemon(meta, ""); err == nil {
				_ = c.send(ptyIPCFrame{Type: "kill"})
				_ = c.conn.Close()
			}
		}
	}
	_ = os.Remove(s.metaPath(ptyID))
	_ = os.Remove(s.aclPath(ptyID))
}

// CloseFor terminates the PTY daemon only if subscriberID is the session creator.
func (s *PTYSupervisor) CloseFor(ptyID, subscriberID string) error {
	if err := validatePTYID(ptyID); err != nil {
		return err
	}
	isOwner, ok := s.isAuthorized(ptyID, subscriberID)
	if !ok || !isOwner {
		return fmt.Errorf("permission denied: only session creator may close pty %s", ptyID)
	}
	s.Close(ptyID)
	return nil
}

// DetachAll closes only supervisor IPC connections without killing running pty-daemons.
func (s *PTYSupervisor) DetachAll() {
	s.mu.Lock()
	conns := make([]*supervisedPTY, 0, len(s.conns))
	for _, sp := range s.conns {
		conns = append(conns, sp)
	}
	s.conns = make(map[string]*supervisedPTY)
	s.acls = make(map[string]*ptyACL)
	s.mu.Unlock()

	for _, sp := range conns {
		_ = sp.conn.Close()
	}
}
