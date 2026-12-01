//go:build cloudflare

package executor

import (
	"context"
	"errors"

	"aethermesh/internal/protocol"
)

func IsAdmin() bool { return false }

type Engine struct{}

func NewEngine() *Engine { return &Engine{} }

func (e *Engine) SysInfo(_ protocol.ConnInfo) protocol.SysInfoResponse {
	return protocol.SysInfoResponse{
		Hostname:     "cloudflare-edge",
		OS:           "cloudflare-workers",
		Arch:         "wasm",
		Username:     "edge",
		IsAdmin:      false,
		DefaultShell: "disabled",
		NumCPU:       1,
	}
}

func (e *Engine) Exec(_ context.Context, _ protocol.ExecRequest) protocol.ExecResponse {
	return protocol.ExecResponse{
		Stderr:   "shell exec disabled on cloudflare edge",
		ExitCode: 126,
	}
}

func (e *Engine) FileRead(_ protocol.FileReadRequest) (protocol.FileReadResponse, error) {
	return protocol.FileReadResponse{}, errors.New("file access disabled on cloudflare edge")
}

func (e *Engine) FileWrite(_ protocol.FileWriteRequest) (protocol.FileWriteResponse, error) {
	return protocol.FileWriteResponse{}, errors.New("file access disabled on cloudflare edge")
}

func (e *Engine) FileList(_ protocol.FileListRequest) (protocol.FileListResponse, error) {
	return protocol.FileListResponse{}, errors.New("file access disabled on cloudflare edge")
}

type PTYSupervisor struct{}

func NewPTYSupervisor(
	_ func(subscribers []string, ptyID, dataB64 string),
	_ func(subscribers []string, ptyID string, exitCode int, errMsg string),
) *PTYSupervisor {
	return &PTYSupervisor{}
}

func NewPTYSupervisorWithDir(
	_ string,
	_ string,
	onOut func(subscribers []string, ptyID, dataB64 string),
	onExit func(subscribers []string, ptyID string, exitCode int, errMsg string),
) *PTYSupervisor {
	return NewPTYSupervisor(onOut, onExit)
}

func (p *PTYSupervisor) Open(_ string, _ protocol.PTYOpenRequest) (protocol.PTYOpenResponse, error) {
	return protocol.PTYOpenResponse{}, errors.New("pty disabled on cloudflare edge")
}

func (p *PTYSupervisor) List(_ string) []protocol.PTYSessionInfo { return nil }

func (p *PTYSupervisor) Attach(_ string, _ string, _, _ int) (protocol.PTYAttachResponse, error) {
	return protocol.PTYAttachResponse{}, errors.New("pty disabled on cloudflare edge")
}

func (p *PTYSupervisor) WriteInput(_, _, _ string) error   { return errors.New("pty disabled") }
func (p *PTYSupervisor) ResizeFor(_, _ string, _, _ int) error { return errors.New("pty disabled") }
func (p *PTYSupervisor) CloseFor(_, _ string) error        { return errors.New("pty disabled") }
func (p *PTYSupervisor) DetachAll()                        {}
