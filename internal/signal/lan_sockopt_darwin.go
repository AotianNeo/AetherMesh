//go:build (darwin || freebsd || openbsd || netbsd) && !cloudflare

package signal

import "syscall"

func setLANReuseSockOpt(_, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		if sockErr == nil {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1)
		}
	}); err != nil {
		return err
	}
	return sockErr
}
