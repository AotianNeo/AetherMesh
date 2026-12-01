//go:build linux && !cloudflare

package signal

import "syscall"

const linuxSOReusePort = 15

func setLANReuseSockOpt(_, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		if sockErr == nil {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, linuxSOReusePort, 1)
		}
	}); err != nil {
		return err
	}
	return sockErr
}
