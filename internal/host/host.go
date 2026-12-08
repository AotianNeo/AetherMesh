package host

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/executor"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
	"aethermesh/internal/tunnel"
)

// Status represents the live state of the remote host agent (reported to CLI or tray).
type Status struct {
	SignalingConnected bool
	ConnectedChannels  int
	TotalChannels      int
	ActivePeers        int
	LastPeerInfo       string
	LastError          string
	IsAdmin            bool
}

// UpgradeHook is invoked when the client requests a remote self-upgrade.
// It validates and launches the detached watchdog process, returning its PID.
type UpgradeHook func(req protocol.UpgradeRequest) (int, error)

const (
	maxPendingCandSessions = 64
	maxPendingCandsPerSess = 64
	pendingCandTTL         = 60 * time.Second
	seenOfferTTL           = 5 * time.Minute
)

func shortSessionID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}

func allMemSignalURLs(urls []string) bool {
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

type pendingCandEntry struct {
	createdAt time.Time
	cands     []string
}

type tunnelResources struct {
	pty        *executor.PTYManager
	tcp        *tunnel.TCPManager
	engine     *executor.Engine
	sessMu     sync.Mutex
	sessionIDs map[string]struct{}
}

func (r *tunnelResources) addSession(id string) {
	if r == nil || id == "" {
		return
	}
	r.sessMu.Lock()
	if r.sessionIDs == nil {
		r.sessionIDs = make(map[string]struct{})
	}
	r.sessionIDs[id] = struct{}{}
	r.sessMu.Unlock()
}

func (r *tunnelResources) removeSession(id string) {
	if r == nil || id == "" {
		return
	}
	r.sessMu.Lock()
	delete(r.sessionIDs, id)
	r.sessMu.Unlock()
}

func (r *tunnelResources) closeAll() {
	if r == nil {
		return
	}
	if r.pty != nil {
		r.pty.CloseAll()
	}
	if r.tcp != nil {
		r.tcp.CloseAll()
	}
	if r.engine != nil {
		r.sessMu.Lock()
		ids := make([]string, 0, len(r.sessionIDs))
		for id := range r.sessionIDs {
			ids = append(ids, id)
		}
		r.sessionIDs = nil
		r.sessMu.Unlock()
		for _, id := range ids {
			r.engine.SessionClose(id)
		}
	}
}

// Service runs the Windows/remote host loop: listens for encrypted signaling offers,
// performs ICE/STUN hole-punching, and serves concurrent RPC + interactive PTY + TCP tunnel streams.
type Service struct {
	cfg           config.HostConfig
	engine        *executor.Engine
	onStatus      func(Status)
	healthFile    string
	healthWritten atomic.Bool
	onUpgrade     UpgradeHook
	onRequestExit func()

	mu            sync.Mutex
	activeTunnels map[*p2p.Tunnel]*tunnelResources
	sigConnected  atomic.Bool
	connChannels  int
	totalChannels int
	lastPeerInfo  string
	lastErr       string
}

func NewService(cfg config.HostConfig, onStatus func(Status)) *Service {
	return &Service{
		cfg:           cfg,
		engine:        executor.NewEngine(),
		onStatus:      onStatus,
		activeTunnels: make(map[*p2p.Tunnel]*tunnelResources),
	}
}

// SetUpgradeSupport wires the optional health-probe file and multi-process upgrade hooks.
func (s *Service) SetUpgradeSupport(healthFile string, hook UpgradeHook, onRequestExit func()) {
	s.mu.Lock()
	s.healthFile = healthFile
	s.onUpgrade = hook
	s.onRequestExit = onRequestExit
	s.mu.Unlock()
}

func (s *Service) markHealthy() {
	s.mu.Lock()
	healthFile := s.healthFile
	s.mu.Unlock()
	if healthFile == "" || s.healthWritten.Swap(true) {
		return
	}
	payload := fmt.Sprintf("pid=%d ts=%d admin=%v\n", os.Getpid(), time.Now().Unix(), executor.IsAdmin())
	_ = os.WriteFile(healthFile, []byte(payload), 0o600)
}

func (s *Service) emitStatus() {
	if s.onStatus == nil {
		return
	}
	s.mu.Lock()
	st := Status{
		SignalingConnected: s.sigConnected.Load(),
		ConnectedChannels:  s.connChannels,
		TotalChannels:      s.totalChannels,
		ActivePeers:        len(s.activeTunnels),
		LastPeerInfo:       s.lastPeerInfo,
		LastError:          s.lastErr,
		IsAdmin:            executor.IsAdmin(),
	}
	s.mu.Unlock()
	s.onStatus(st)
}

// Run blocks until ctx is canceled, maintaining signaling readiness and accepting P2P sessions.
func (s *Service) Run(ctx context.Context) error {
	s.emitStatus()

	iceOpts := p2p.ICEOptions{
		STUNServers: s.cfg.STUNServers,
	}

	seenOffers := make(map[string]time.Time)
	var seenMu sync.Mutex

	defer func() {
		s.mu.Lock()
		for t, res := range s.activeTunnels {
			res.closeAll()
			_ = t.Close()
		}
		s.mu.Unlock()
	}()

	signalURLs := s.cfg.EffectiveSignalURLs()
	if len(s.cfg.STUNServers) == 0 && allMemSignalURLs(signalURLs) {
		iceOpts.DisableSTUN = true
	}
	s.mu.Lock()
	s.totalChannels = len(signalURLs)
	s.mu.Unlock()

	sigCh, err := signal.ConnectMulti(ctx, signal.MultiOptions{
		URLs:          signalURLs,
		Room:          s.cfg.Room,
		Token:         s.cfg.Token,
		AutoReconnect: true,
		OnStatus: func(st signal.MultiStatus) {
			s.sigConnected.Store(st.Connected > 0)
			s.mu.Lock()
			s.connChannels = st.Connected
			s.totalChannels = st.Total
			if st.Connected == 0 && len(st.Errors) > 0 {
				for u, e := range st.Errors {
					s.lastErr = fmt.Sprintf("%s: %s", u, e)
					break
				}
			} else {
				s.lastErr = ""
			}
			s.mu.Unlock()
			s.emitStatus()
		},
	})
	if err != nil {
		return err
	}
	defer sigCh.Close()

	log.Printf("[host] multi-channel signaling active (%d channels: %v, admin=%v)", len(signalURLs), signalURLs, executor.IsAdmin())

	// Also participate as an equal Mesh peer so any endpoint (Mac/Windows/VPS) can route or relay through this host.
	var meshCfg mesh.Config
	if uk := strings.TrimSpace(s.cfg.MeshUserKey); uk != "" {
		meshCfg = mesh.Config{
			NodeID:      s.cfg.MeshName,
			UserKey:     uk,
			TrustedKeys: s.cfg.MeshTrustedKeys,
			PrivateOnly: true,
			Room:        config.DefaultGlobalMeshRoom,
			Token:       config.DefaultGlobalMeshToken,
			SignalURLs:  signalURLs,
			CanRelay:    true,
		}
	} else {
		meshRoom := s.cfg.MeshRoom
		meshToken := s.cfg.MeshToken
		if meshRoom == "" || meshToken == "" {
			meshRoom = s.cfg.Room
			meshToken = s.cfg.Token
		}
		meshCfg = mesh.Config{
			NodeID:     s.cfg.MeshName,
			Room:       meshRoom,
			Token:      meshToken,
			SignalURLs: signalURLs,
			CanRelay:   true,
		}
	}
	meshCfg.TransportMode = "auto"
	meshCfg.DirectListenAddr = ":0"
	meshCfg.BootstrapAddrs = append([]string(nil), s.cfg.BootstrapAddrs...)
	meshNode := mesh.NewNode(meshCfg, iceOpts)
	if err := meshNode.Start(ctx); err != nil {
		log.Printf("[host] embedded mesh peer start warning: %v", err)
	} else {
		defer meshNode.Close()
		log.Printf("[host] embedded mesh peer active as %q", meshNode.NodeID())
	}

	return s.serveSignaling(ctx, sigCh, iceOpts, seenOffers, &seenMu)
}

func (s *Service) serveSignaling(
	ctx context.Context,
	sigCh signal.Channel,
	iceOpts p2p.ICEOptions,
	seenOffers map[string]time.Time,
	seenMu *sync.Mutex,
) error {
	var (
		sessMu         sync.Mutex
		sessions       = make(map[string]*p2p.HostSession)
		pendingCands   = make(map[string]*pendingCandEntry)
		closedSessions = make(map[string]time.Time)
	)
	defer func() {
		sessMu.Lock()
		activeSessions := make([]*p2p.HostSession, 0, len(sessions))
		for _, hs := range sessions {
			activeSessions = append(activeSessions, hs)
		}
		sessMu.Unlock()
		for _, hs := range activeSessions {
			if hs != nil && hs.Tunnel != nil {
				_ = hs.Tunnel.Close()
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg, ok := <-sigCh.Receive():
			if !ok {
				return fmt.Errorf("signaling channel closed")
			}
			if msg.Role != "client" || msg.SessionID == "" {
				continue
			}

			if msg.Type == "candidates" {
				now := time.Now()
				sessMu.Lock()
				for id, entry := range pendingCands {
					if now.Sub(entry.createdAt) > pendingCandTTL {
						delete(pendingCands, id)
					}
				}
				for id, ts := range closedSessions {
					if now.Sub(ts) > seenOfferTTL {
						delete(closedSessions, id)
					}
				}
				hs, exists := sessions[msg.SessionID]
				if !exists {
					if _, alreadyClosed := closedSessions[msg.SessionID]; !alreadyClosed && len(msg.Candidates) > 0 {
						entry, ok := pendingCands[msg.SessionID]
						if !ok && len(pendingCands) < maxPendingCandSessions {
							entry = &pendingCandEntry{createdAt: now}
							pendingCands[msg.SessionID] = entry
						}
						if entry != nil && len(entry.cands) < maxPendingCandsPerSess {
							rem := maxPendingCandsPerSess - len(entry.cands)
							if len(msg.Candidates) > rem {
								entry.cands = append(entry.cands, msg.Candidates[:rem]...)
							} else {
								entry.cands = append(entry.cands, msg.Candidates...)
							}
						}
					}
				}
				sessMu.Unlock()
				if exists {
					hs.AddRemoteCandidates(msg.Candidates)
				}
				continue
			}

			if msg.Type != "offer" {
				continue
			}

			seenMu.Lock()
			now := time.Now()
			for id, ts := range seenOffers {
				if now.Sub(ts) > seenOfferTTL {
					delete(seenOffers, id)
				}
			}
			if _, dup := seenOffers[msg.SessionID]; dup {
				seenMu.Unlock()
				continue
			}
			seenOffers[msg.SessionID] = now
			seenMu.Unlock()

			log.Printf("[host] received encrypted P2P offer (session=%s), starting Trickle ICE hole-punching...", shortSessionID(msg.SessionID))
			go func(offer signal.Message) {
				var res *tunnelResources
				var offerClosed bool
				hs, err := p2p.AcceptOffer(
					ctx,
					offer,
					sigCh,
					iceOpts,
					func(t *p2p.Tunnel) protocol.RequestHandler {
						ptyMgr := executor.NewPTYManager(
							func(ptyID string, data []byte) {
								if t.RPC != nil {
									_ = t.RPC.SendEvent(protocol.EventPTYOutput, protocol.PTYDataEvent{
										PTYID:      ptyID,
										DataBase64: base64.StdEncoding.EncodeToString(data),
									})
								}
							},
							func(ptyID string, exitCode int, errMsg string) {
								if t.RPC != nil {
									_ = t.RPC.SendEvent(protocol.EventPTYExit, protocol.PTYExitEvent{
										PTYID:    ptyID,
										ExitCode: exitCode,
										Error:    errMsg,
									})
								}
							},
						)
						tcpMgr := tunnel.NewTCPManager(
							func(streamID string, _ uint64, data []byte) {
								if t.RPC != nil {
									_ = t.RPC.SendEvent(protocol.EventTCPData, protocol.TCPDataEvent{
										StreamID:   streamID,
										DataBase64: base64.StdEncoding.EncodeToString(data),
									})
								}
							},
							func(streamID string, _ uint64, errMsg string) {
								if t.RPC != nil {
									_ = t.RPC.SendEvent(protocol.EventTCPClose, protocol.TCPCloseEvent{
										StreamID: streamID,
										Error:    errMsg,
									})
								}
							},
						)
						res = &tunnelResources{pty: ptyMgr, tcp: tcpMgr, engine: s.engine}
						return s.makeHandler(t, res)
					},
					func(t *p2p.Tunnel) {
						if t.RPC != nil && res != nil {
							t.RPC.SetEventHandler(s.makeEventHandler(res))
						}
						ci := t.ConnInfo()
						peerInfo := fmt.Sprintf("%s <-> %s (direct=%v)", ci.LocalCandidate, ci.RemoteCandidate, ci.DirectP2P)
						s.mu.Lock()
						s.activeTunnels[t] = res
						s.lastPeerInfo = peerInfo
						s.mu.Unlock()
						s.markHealthy()
						s.emitStatus()
						log.Printf("[host] P2P tunnel OPEN: %s", peerInfo)
					},
					func(t *p2p.Tunnel) {
						s.mu.Lock()
						r := s.activeTunnels[t]
						delete(s.activeTunnels, t)
						s.mu.Unlock()
						r.closeAll()
						if res != nil && res != r {
							res.closeAll()
						}
						sessMu.Lock()
						offerClosed = true
						closedSessions[offer.SessionID] = time.Now()
						delete(sessions, offer.SessionID)
						delete(pendingCands, offer.SessionID)
						sessMu.Unlock()
						s.emitStatus()
						log.Printf("[host] P2P tunnel closed")
					},
				)
				if err != nil {
					res.closeAll()
					sessMu.Lock()
					closedSessions[offer.SessionID] = time.Now()
					delete(pendingCands, offer.SessionID)
					sessMu.Unlock()
					log.Printf("[host] accept offer failed: %v", err)
					return
				}
				var queued []string
				sessMu.Lock()
				if !offerClosed {
					sessions[offer.SessionID] = hs
					if entry, ok := pendingCands[offer.SessionID]; ok {
						queued = entry.cands
					}
				}
				delete(pendingCands, offer.SessionID)
				sessMu.Unlock()
				if len(queued) > 0 {
					hs.AddRemoteCandidates(queued)
				}
			}(msg)
		}
	}
}

func (s *Service) makeEventHandler(res *tunnelResources) func(protocol.Envelope) {
	return func(ev protocol.Envelope) {
		if res == nil {
			return
		}
		switch ev.Method {
		case protocol.EventPTYInput:
			if res.pty == nil {
				return
			}
			var p protocol.PTYDataEvent
			if err := json.Unmarshal(ev.Params, &p); err == nil {
				_ = res.pty.WriteInput(p.PTYID, p.DataBase64)
			}
		case protocol.EventPTYResize:
			if res.pty == nil {
				return
			}
			var p protocol.PTYResizeEvent
			if err := json.Unmarshal(ev.Params, &p); err == nil {
				_ = res.pty.Resize(p.PTYID, p.Cols, p.Rows)
			}
		case protocol.EventTCPData:
			if res.tcp == nil {
				return
			}
			var p protocol.TCPDataEvent
			if err := json.Unmarshal(ev.Params, &p); err == nil {
				_ = res.tcp.Write(p.StreamID, p.DataBase64)
			}
		case protocol.EventTCPClose:
			if res.tcp == nil {
				return
			}
			var p protocol.TCPCloseEvent
			if err := json.Unmarshal(ev.Params, &p); err == nil {
				res.tcp.Close(p.StreamID)
			}
		}
	}
}

func (s *Service) makeHandler(t *p2p.Tunnel, res *tunnelResources) protocol.RequestHandler {
	return func(ctx context.Context, req protocol.Envelope) protocol.Envelope {
		switch req.Method {
		case protocol.MethodPing:
			return okEnvelope(map[string]any{"pong": true, "ts": time.Now().UnixMilli()})

		case protocol.MethodSysInfo:
			var ci protocol.ConnInfo
			if t != nil {
				ci = t.ConnInfo()
			}
			return okEnvelope(s.engine.SysInfo(ci))

		case protocol.MethodExec:
			var p protocol.ExecRequest
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errEnvelope("invalid exec params: " + err.Error())
			}
			return okEnvelope(s.engine.Exec(ctx, p))

		case protocol.MethodFileRead:
			var p protocol.FileReadRequest
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errEnvelope("invalid file_read params: " + err.Error())
			}
			res, err := s.engine.FileRead(p)
			if err != nil {
				return errEnvelope(err.Error())
			}
			return okEnvelope(res)

		case protocol.MethodFileWrite:
			var p protocol.FileWriteRequest
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errEnvelope("invalid file_write params: " + err.Error())
			}
			res, err := s.engine.FileWrite(p)
			if err != nil {
				return errEnvelope(err.Error())
			}
			return okEnvelope(res)

		case protocol.MethodFileList:
			var p protocol.FileListRequest
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errEnvelope("invalid file_list params: " + err.Error())
			}
			res, err := s.engine.FileList(p)
			if err != nil {
				return errEnvelope(err.Error())
			}
			return okEnvelope(res)

		case protocol.MethodSessionCreate:
			var p protocol.SessionCreateRequest
			if len(req.Params) > 0 {
				if err := json.Unmarshal(req.Params, &p); err != nil {
					return errEnvelope("invalid session_create params: " + err.Error())
				}
			}
			out, err := s.engine.SessionCreate(p)
			if err != nil {
				return errEnvelope(err.Error())
			}
			res.addSession(out.SessionID)
			return okEnvelope(out)

		case protocol.MethodSessionExec:
			var p protocol.SessionExecRequest
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errEnvelope("invalid session_exec params: " + err.Error())
			}
			out, err := s.engine.SessionExec(ctx, p)
			if err != nil {
				return errEnvelope(err.Error())
			}
			return okEnvelope(out)

		case protocol.MethodSessionClose:
			var p protocol.SessionCloseRequest
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errEnvelope("invalid session_close params: " + err.Error())
			}
			res.removeSession(p.SessionID)
			s.engine.SessionClose(p.SessionID)
			return okEnvelope(map[string]any{"closed": true})

		case protocol.MethodPTYOpen:
			if res == nil || res.pty == nil {
				return errEnvelope("pty manager unavailable")
			}
			var p protocol.PTYOpenRequest
			if len(req.Params) > 0 {
				if err := json.Unmarshal(req.Params, &p); err != nil {
					return errEnvelope("invalid pty_open params: " + err.Error())
				}
			}
			out, err := res.pty.Open(p)
			if err != nil {
				return errEnvelope(err.Error())
			}
			return okEnvelope(out)

		case protocol.MethodPTYClose:
			if res == nil || res.pty == nil {
				return errEnvelope("pty manager unavailable")
			}
			var p protocol.PTYCloseRequest
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errEnvelope("invalid pty_close params: " + err.Error())
			}
			res.pty.Close(p.PTYID)
			return okEnvelope(map[string]any{"closed": true})

		case protocol.MethodTCPDial:
			if res == nil || res.tcp == nil {
				return errEnvelope("tcp manager unavailable")
			}
			var p protocol.TCPDialRequest
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errEnvelope("invalid tcp_dial params: " + err.Error())
			}
			out, err := res.tcp.Dial(p)
			if err != nil {
				return errEnvelope(err.Error())
			}
			return okEnvelope(out)

		case protocol.MethodSelfUpgrade:
			s.mu.Lock()
			hook := s.onUpgrade
			exitFn := s.onRequestExit
			s.mu.Unlock()
			if hook == nil {
				return errEnvelope("self-upgrade is not enabled on this host")
			}
			var p protocol.UpgradeRequest
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errEnvelope("invalid self_upgrade params: " + err.Error())
			}
			updaterPID, err := hook(p)
			if err != nil {
				return errEnvelope(err.Error())
			}
			// Give the RPC response 600ms to flush over WebRTC before exiting cleanly
			// so the detached watchdog can atomically replace our executable.
			go func() {
				time.Sleep(600 * time.Millisecond)
				if exitFn != nil {
					exitFn()
				} else {
					os.Exit(0)
				}
			}()
			return okEnvelope(protocol.UpgradeResponse{
				Status:     "staged",
				UpdaterPID: updaterPID,
			})

		default:
			return errEnvelope("unknown method: " + req.Method)
		}
	}
}

func okEnvelope(v any) protocol.Envelope {
	raw, err := json.Marshal(v)
	if err != nil {
		return errEnvelope("marshal result: " + err.Error())
	}
	return protocol.Envelope{Result: raw}
}

func errEnvelope(msg string) protocol.Envelope {
	return protocol.Envelope{Error: msg}
}
