//go:build darwin && !router && !ios

package desktop

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func resolveDarwinBin(name string) string {
	switch name {
	case "screencapture":
		if _, err := os.Stat("/usr/sbin/screencapture"); err == nil {
			return "/usr/sbin/screencapture"
		}
	case "pbpaste":
		if _, err := os.Stat("/usr/bin/pbpaste"); err == nil {
			return "/usr/bin/pbpaste"
		}
	case "pbcopy":
		if _, err := os.Stat("/usr/bin/pbcopy"); err == nil {
			return "/usr/bin/pbcopy"
		}
	case "open":
		if _, err := os.Stat("/usr/bin/open"); err == nil {
			return "/usr/bin/open"
		}
	case "osascript":
		if _, err := os.Stat("/usr/bin/osascript"); err == nil {
			return "/usr/bin/osascript"
		}
	case "pmset":
		if _, err := os.Stat("/usr/bin/pmset"); err == nil {
			return "/usr/bin/pmset"
		}
	case "launchctl":
		if _, err := os.Stat("/bin/launchctl"); err == nil {
			return "/bin/launchctl"
		}
	case "stat":
		if _, err := os.Stat("/usr/bin/stat"); err == nil {
			return "/usr/bin/stat"
		}
	case "shutdown":
		if _, err := os.Stat("/sbin/shutdown"); err == nil {
			return "/sbin/shutdown"
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name
}

// consoleUserUID returns the UID of the logged-in macOS GUI console user when running as root.
func consoleUserUID() (int, bool) {
	if os.Geteuid() != 0 {
		return 0, false
	}
	out, err := exec.Command(resolveDarwinBin("stat"), "-f", "%u", "/dev/console").Output()
	if err != nil {
		return 0, false
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || uid <= 0 {
		return 0, false
	}
	return uid, true
}

// consoleCmd executes a command inside the active GUI user session when running as root LaunchDaemon,
// or directly when running as a normal GUI user.
func consoleCmd(name string, args ...string) *exec.Cmd {
	bin := resolveDarwinBin(name)
	if uid, ok := consoleUserUID(); ok {
		launchArgs := make([]string, 0, len(args)+3)
		launchArgs = append(launchArgs, "asuser", strconv.Itoa(uid), bin)
		launchArgs = append(launchArgs, args...)
		return exec.Command(resolveDarwinBin("launchctl"), launchArgs...)
	}
	return exec.Command(bin, args...)
}

func darwinUTF8Env() []string {
	return append(os.Environ(),
		"LANG=en_US.UTF-8",
		"LC_ALL=en_US.UTF-8",
		"LC_CTYPE=UTF-8",
	)
}
