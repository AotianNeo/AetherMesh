//go:build router

package executor

import (
	"context"
	"errors"
	"os"
	"time"

	"aethermesh/internal/protocol"
)

const (
	defaultTermuxHostPort = "127.0.0.1:8022"
	defaultTermuxHome     = "/tmp"
)

type TermuxConfig struct {
	HostPort string `json:"host_port"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

type TermuxStatus struct {
	Android             bool   `json:"android"`
	Mode                string `json:"mode"`
	SSHReachable        bool   `json:"ssh_reachable"`
	RootTermuxAvailable bool   `json:"root_termux_available"`
	HostPort            string `json:"host_port"`
	HasPassword         bool   `json:"has_password"`
	Disabled            bool   `json:"disabled"`
	PublicKey           string `json:"public_key"`
	SetupCommand        string `json:"setup_command"`
}

type prefixedPTYHandle struct {
	inner  PTYHandle
	prefix []byte
}

func (p *prefixedPTYHandle) Read(buf []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(buf, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.inner.Read(buf)
}
func (p *prefixedPTYHandle) Write(buf []byte) (int, error) { return p.inner.Write(buf) }
func (p *prefixedPTYHandle) Resize(cols, rows int) error   { return p.inner.Resize(cols, rows) }
func (p *prefixedPTYHandle) Close() error                  { return p.inner.Close() }
func (p *prefixedPTYHandle) Wait(ctx context.Context) (int, error) {
	return p.inner.Wait(ctx)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
func findSuBinary() string                                        { return "" }
func isAndroidRuntime() bool                                      { return false }
func TermuxStateDir() string                                      { return "" }
func LoadTermuxConfig(string) TermuxConfig                        { return TermuxConfig{Disabled: true} }
func SaveTermuxConfig(string, TermuxConfig) (TermuxConfig, error) { return TermuxConfig{Disabled: true}, errors.New("termux unsupported on router") }
func ProbeTermuxStatus(string) TermuxStatus                       { return TermuxStatus{Mode: "disabled", Disabled: true} }
func probeRootTermuxUID(time.Duration) (string, bool)             { return "", false }
func startTermuxSSHPTY(string, string, int, int) (PTYHandle, string, string, error) {
	return nil, "", "", errors.New("termux ssh unsupported on router")
}
func execViaTermuxSSH(context.Context, string, protocol.ExecRequest, int) (protocol.ExecResponse, bool) {
	return protocol.ExecResponse{}, false
}
