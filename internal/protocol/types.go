package protocol

import "encoding/json"

// RPC method names supported over the P2P DataChannel.
const (
	MethodPing             = "ping"
	MethodSysInfo          = "sysinfo"
	MethodExec             = "exec"
	MethodFileRead         = "file_read"
	MethodFileWrite        = "file_write"
	MethodFileList         = "file_list"
	MethodSessionCreate    = "session_create"
	MethodSessionExec      = "session_exec"
	MethodSessionClose     = "session_close"
	MethodPTYOpen          = "pty_open"
	MethodPTYList          = "pty_list"
	MethodPTYAttach        = "pty_attach"
	MethodPTYClose         = "pty_close"
	MethodSelfUpgrade      = "self_upgrade"
	MethodTCPDial          = "tcp_dial"
	MethodChatSend         = "chat_send"
	MethodOTAFetchChunk    = "ota_fetch_chunk"
	MethodOTAStatus        = "ota_status"
	MethodDesktopStart     = "desktop_start"
	MethodDesktopStop      = "desktop_stop"
	MethodDesktopClipboard = "desktop_clipboard"
	MethodDesktopAction    = "desktop_action"
	EventPTYInput          = "pty_input"
	EventPTYOutput         = "pty_output"
	EventPTYResize         = "pty_resize"
	EventPTYExit           = "pty_exit"
	EventTCPData           = "tcp_data"
	EventTCPClose          = "tcp_close"
	EventTCPAck            = "tcp_ack"
	EventMeshPacket        = "mesh_packet"
	EventMeshTopology      = "mesh_topology"
	EventMeshSignal        = "mesh_signal"
	EventMeshPing          = "mesh_ping"
	EventMeshPong          = "mesh_pong"
	EventMeshIP            = "mesh_ip"
	EventMeshRekey         = "mesh_rekey"
	EventOTAManifest       = "ota_manifest"
	EventDesktopFrame      = "desktop_frame"
	EventDesktopInput      = "desktop_input"
)

// Compact binary Mesh data-plane frame constants.
const (
	BinaryMagic0 byte = 0xAE
	BinaryMagic1 byte = 0x01

	BinaryFlagEncrypted   byte = 1 << 0
	BinaryFlagInnerBinary byte = 1 << 1

	BinarySubTCPData  byte = 0x01
	BinarySubTCPAck   byte = 0x02
	BinarySubTCPClose byte = 0x03
	BinarySubMeshIP   byte = 0x04
)

// Envelope is the top-level JSON RPC frame carried over the P2P transport.
type Envelope struct {
	ID     string          `json:"id"`
	Type   string          `json:"type"` // "req" or "resp"
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// ExecRequest requests running a command on the remote host.
type ExecRequest struct {
	Command        string            `json:"command"`
	Shell          string            `json:"shell,omitempty"` // auto | powershell | pwsh | cmd | sh | bash
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	TimeoutSec     int               `json:"timeout_sec,omitempty"`
	MaxOutputBytes int               `json:"max_output_bytes,omitempty"`
}

// ExecResponse returns structured execution output tailored for AI Agents.
type ExecResponse struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
	TimedOut   bool   `json:"timed_out"`
	Truncated  bool   `json:"truncated"`
	ShellUsed  string `json:"shell_used"`
	Cwd        string `json:"cwd"`
}

// SysInfoResponse describes the remote host environment and privilege level.
type SysInfoResponse struct {
	OS              string   `json:"os"`
	Arch            string   `json:"arch"`
	Hostname        string   `json:"hostname"`
	Username        string   `json:"username"`
	IsAdmin         bool     `json:"is_admin"`
	DefaultShell    string   `json:"default_shell"`
	AvailableShells []string `json:"available_shells"`
	Cwd             string   `json:"cwd"`
	NumCPU          int      `json:"num_cpu"`
	PID             int      `json:"pid"`
	BuildHash       string   `json:"build_hash,omitempty"`
	StartedAt       int64    `json:"started_at,omitempty"`
	Connection      ConnInfo `json:"connection,omitempty"`
}

// ConnInfo reports the negotiated ICE/P2P transport path.
type ConnInfo struct {
	Transport       string `json:"transport,omitempty"`
	ICEState        string `json:"ice_state"`
	LocalCandidate  string `json:"local_candidate,omitempty"`
	RemoteCandidate string `json:"remote_candidate,omitempty"`
	DirectP2P       bool   `json:"direct_p2p"`
}

// FileReadRequest reads a file from the remote host.
type FileReadRequest struct {
	Path     string `json:"path"`
	MaxBytes int    `json:"max_bytes,omitempty"`
}

// FileReadResponse returns base64-encoded file contents and metadata.
type FileReadResponse struct {
	Path          string `json:"path"`
	Size          int64  `json:"size"`
	Truncated     bool   `json:"truncated"`
	ContentBase64 string `json:"content_base64"`
}

// FileWriteRequest writes base64-encoded content to the remote host.
type FileWriteRequest struct {
	Path          string `json:"path"`
	ContentBase64 string `json:"content_base64"`
	CreateDirs    bool   `json:"create_dirs,omitempty"`
	Append        bool   `json:"append,omitempty"`
}

// FileWriteResponse confirms bytes written.
type FileWriteResponse struct {
	Path         string `json:"path"`
	BytesWritten int    `json:"bytes_written"`
}

// FileListRequest lists a directory on the remote host.
type FileListRequest struct {
	Path string `json:"path"`
}

// FileEntry describes a single file or directory entry.
type FileEntry struct {
	Name    string `json:"name"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	ModTime string `json:"mod_time"`
}

// FileListResponse returns directory entries.
type FileListResponse struct {
	Path    string      `json:"path"`
	Entries []FileEntry `json:"entries"`
}

// SessionCreateRequest creates a stateful shell session preserving cwd/env.
type SessionCreateRequest struct {
	Shell string            `json:"shell,omitempty"`
	Cwd   string            `json:"cwd,omitempty"`
	Env   map[string]string `json:"env,omitempty"`
}

// SessionCreateResponse returns the allocated session ID.
type SessionCreateResponse struct {
	SessionID string `json:"session_id"`
	Shell     string `json:"shell"`
	Cwd       string `json:"cwd"`
}

// SessionExecRequest executes a command inside an existing stateful session.
type SessionExecRequest struct {
	SessionID      string `json:"session_id"`
	Command        string `json:"command"`
	TimeoutSec     int    `json:"timeout_sec,omitempty"`
	MaxOutputBytes int    `json:"max_output_bytes,omitempty"`
}

// SessionCloseRequest closes a stateful session.
type SessionCloseRequest struct {
	SessionID string `json:"session_id"`
}

// PTYOpenRequest starts an interactive ConPTY/PTY shell session.
type PTYOpenRequest struct {
	Shell string `json:"shell,omitempty"` // auto | pwsh | powershell | cmd | bash | zsh | sh
	Cwd   string `json:"cwd,omitempty"`
	Cols  int    `json:"cols,omitempty"`
	Rows  int    `json:"rows,omitempty"`
}

// PTYOpenResponse returns the allocated PTY ID and resolved shell/cwd.
type PTYOpenResponse struct {
	PTYID string `json:"pty_id"`
	Shell string `json:"shell"`
	Cwd   string `json:"cwd"`
}

// PTYDataEvent carries raw terminal bytes (input or output) encoded as base64.
type PTYDataEvent struct {
	PTYID      string `json:"pty_id"`
	DataBase64 string `json:"data_b64"`
}

// PTYResizeEvent updates the remote pseudo-terminal dimensions.
type PTYResizeEvent struct {
	PTYID string `json:"pty_id"`
	Cols  int    `json:"cols"`
	Rows  int    `json:"rows"`
}

// PTYExitEvent notifies the client that the remote PTY process has exited.
type PTYExitEvent struct {
	PTYID    string `json:"pty_id"`
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error,omitempty"`
}

// PTYCloseRequest forcibly terminates a remote PTY session.
type PTYCloseRequest struct {
	PTYID string `json:"pty_id"`
}

// PTYSessionInfo describes a persistent PTY session running on a host.
type PTYSessionInfo struct {
	PTYID     string `json:"pty_id"`
	Shell     string `json:"shell"`
	Cwd       string `json:"cwd"`
	PID       int    `json:"pid"`
	CreatedAt int64  `json:"created_at"`
	Alive     bool   `json:"alive"`
}

// PTYListResponse lists all live persistent PTY sessions on a host.
type PTYListResponse struct {
	Sessions []PTYSessionInfo `json:"sessions"`
}

// PTYAttachRequest subscribes the caller to an existing persistent PTY session.
type PTYAttachRequest struct {
	PTYID string `json:"pty_id"`
	Cols  int    `json:"cols,omitempty"`
	Rows  int    `json:"rows,omitempty"`
}

// PTYAttachResponse returns session metadata and base64-encoded scrollback history.
type PTYAttachResponse struct {
	Session          PTYSessionInfo `json:"session"`
	ScrollbackBase64 string         `json:"scrollback_b64"`
}

// UpgradeRequest instructs the remote host to stage a detached multi-process self-upgrade.
type UpgradeRequest struct {
	StagedPath string `json:"staged_path"`
	SHA256     string `json:"sha256"`
}

// UpgradeResponse confirms the detached watchdog PID has been spawned.
type UpgradeResponse struct {
	Status     string `json:"status"`
	UpdaterPID int    `json:"updater_pid"`
}

// TCPDialRequest opens a remote TCP connection on the Host (used by -L port forward and SOCKS5/HTTP agent).
type TCPDialRequest struct {
	Address    string `json:"address"` // host:port (DNS resolved on remote host)
	StreamID   string `json:"stream_id,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
}

// TCPDialResponse returns the allocated stream ID for the opened remote TCP connection.
type TCPDialResponse struct {
	StreamID   string `json:"stream_id"`
	RemoteAddr string `json:"remote_addr,omitempty"`
}

// TCPDataEvent carries raw TCP payload bytes over the P2P DataChannel.
type TCPDataEvent struct {
	StreamID   string `json:"stream_id"`
	Seq        uint64 `json:"seq,omitempty"`
	DataBase64 string `json:"data_b64"`
}

// TCPCloseEvent closes a multiplexed remote TCP stream.
type TCPCloseEvent struct {
	StreamID string `json:"stream_id"`
	FinalSeq uint64 `json:"final_seq,omitempty"`
	Error    string `json:"error,omitempty"`
}

// TCPAckEvent acknowledges contiguous in-order delivery up to AckSeq for a multiplexed TCP stream.
type TCPAckEvent struct {
	StreamID string `json:"stream_id"`
	AckSeq   uint64 `json:"ack_seq"`
}

// IPPacketEvent carries a raw Layer-3 IPv4 packet across the encrypted Mesh overlay.
type IPPacketEvent struct {
	DataBase64 string `json:"data_b64"`
}

// ChatMessage represents an end-to-end encrypted peer-to-peer chat message.
type ChatMessage struct {
	ID        string `json:"id"`
	From      string `json:"from"`
	To        string `json:"to"`
	Text      string `json:"text"`
	Timestamp int64  `json:"ts"`
}

// DesktopClipboardMaxBytes limits bidirectional clipboard payloads to 30 KiB.
const DesktopClipboardMaxBytes = 30 * 1024

// DesktopStartRequest starts or updates a shared remote desktop capture stream.
const (
	DesktopStreamAddress       = "__aether_desktop_stream__"
	DesktopStreamHeaderSize    = 26
	DesktopCodecH264           = byte(1)
	DesktopCodecJPEG           = byte(2)
	DesktopFlagKeyframe        = byte(0x01)
	DesktopCtrlRequestKeyframe = byte('K')
)

type DesktopStartRequest struct {
	FPS         int    `json:"fps,omitempty"`
	Quality     int    `json:"quality,omitempty"`
	MaxWidth    int    `json:"max_width,omitempty"`
	ViewOnly    bool   `json:"view_only,omitempty"`
	ShowCursor  *bool  `json:"show_cursor,omitempty"`
	Codec       string `json:"codec,omitempty"`        // "h264" | "jpeg" | "" (auto)
	BitrateKbps int    `json:"bitrate_kbps,omitempty"` // optional target bitrate for H.264 hardware stream
}

// DesktopStartResponse returns the active desktop session dimensions and access mode.
type DesktopStartResponse struct {
	SessionID  string `json:"session_id"`
	Width      int    `json:"width"`
	Height     int    `json:"height"`
	ViewOnly   bool   `json:"view_only,omitempty"`
	Codec      string `json:"codec,omitempty"`       // negotiated codec: "h264" | "jpeg"
	StreamAddr string `json:"stream_addr,omitempty"` // "__aether_desktop_stream__" when binary stream is supported
}

// DesktopStopRequest unsubscribes a viewer from the remote desktop stream.
type DesktopStopRequest struct {
	SessionID string `json:"session_id,omitempty"`
}

// DesktopFrameEvent carries a compressed screen frame over legacy RPC events.
type DesktopFrameEvent struct {
	SessionID  string `json:"session_id"`
	Seq        uint64 `json:"seq"`
	Width      int    `json:"width"`
	Height     int    `json:"height"`
	Format     string `json:"format"`
	KeyFrame   bool   `json:"keyframe,omitempty"`
	DataBase64 string `json:"data_b64"`
	Timestamp  int64  `json:"ts"`
}

// DesktopInputEvent carries normalized (0..1) mouse, keyboard, text, and combo events.
type DesktopInputEvent struct {
	SessionID string   `json:"session_id,omitempty"`
	Kind      string   `json:"kind"` // "move" | "rel_move" | "down" | "up" | "dblclick" | "wheel" | "key" | "text" | "combo" | "release_all"
	X         float64  `json:"x,omitempty"`
	Y         float64  `json:"y,omitempty"`
	DX        float64  `json:"dx,omitempty"`
	DY        float64  `json:"dy,omitempty"`
	Button    int      `json:"button,omitempty"` // 0=left, 1=middle, 2=right
	DeltaX    int      `json:"delta_x,omitempty"`
	DeltaY    int      `json:"delta_y,omitempty"`
	Key       string   `json:"key,omitempty"`
	Code      string   `json:"code,omitempty"`
	Text      string   `json:"text,omitempty"`
	Modifiers []string `json:"modifiers,omitempty"`
	Combo     string   `json:"combo,omitempty"`
	Pressed   bool     `json:"pressed,omitempty"`
}

// DesktopClipboardRequest gets or sets the remote host clipboard (max 30 KiB).
type DesktopClipboardRequest struct {
	Op   string `json:"op"` // "get" | "set"
	Text string `json:"text,omitempty"`
}

// DesktopClipboardResponse returns the clipboard operation status and text.
type DesktopClipboardResponse struct {
	OK   bool   `json:"ok"`
	Text string `json:"text"`
}

// DesktopActionRequest triggers a host desktop or power quick action.
type DesktopActionRequest struct {
	Action  string `json:"action"` // "lock" | "show_desktop" | "task_manager" | "reboot" | "shutdown"
	Confirm bool   `json:"confirm,omitempty"`
}

// DesktopActionResponse reports the result of a desktop quick action.
type DesktopActionResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

// OTAArtifact describes one platform/variant binary in a signed OTA release.
type OTAArtifact struct {
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Variant string `json:"variant"` // "full" or "router"
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

// OTAManifest is a UserKey-authenticated release descriptor propagated via store-and-forward.
type OTAManifest struct {
	Version   string                 `json:"version"`
	CreatedAt int64                  `json:"created_at"`
	Artifacts map[string]OTAArtifact `json:"artifacts"`
	SigHex    string                 `json:"sig_hex"`
}

// OTAFetchChunkRequest requests a 256KB-aligned chunk of a cached OTA artifact.
type OTAFetchChunkRequest struct {
	Version string `json:"version"`
	Key     string `json:"key"`
	Offset  int64  `json:"offset"`
	Length  int    `json:"length"`
}

// OTAFetchChunkResponse returns a base64-encoded OTA artifact chunk.
type OTAFetchChunkResponse struct {
	DataBase64 string `json:"data_b64"`
	EOF        bool   `json:"eof"`
}

// OTAStatusResponse reports a node's running version and cached OTA state.
type OTAStatusResponse struct {
	CurrentVersion string   `json:"current_version"`
	CachedVersion  string   `json:"cached_version,omitempty"`
	CachedKeys     []string `json:"cached_keys,omitempty"`
	AutoApply      bool     `json:"auto_apply"`
}
