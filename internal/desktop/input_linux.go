//go:build linux && !router && !cloudflare

package desktop

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"aethermesh/internal/protocol"
)

func injectPlatformInput(ev protocol.DesktopInputEvent) error {
	if _, err := exec.LookPath("xdotool"); err != nil {
		return nil
	}
	out, err := exec.Command("xdotool", "getdisplaygeometry").Output()
	if err != nil {
		return err
	}
	parts := strings.Fields(string(out))
	if len(parts) < 2 {
		return fmt.Errorf("unexpected geometry: %s", string(out))
	}
	w, _ := strconv.Atoi(parts[0])
	h, _ := strconv.Atoi(parts[1])
	x := int(ev.X * float64(w))
	y := int(ev.Y * float64(h))

	btn := "1"
	if ev.Button == 1 {
		btn = "2"
	} else if ev.Button == 2 {
		btn = "3"
	}

	switch ev.Kind {
	case "move":
		return exec.Command("xdotool", "mousemove", strconv.Itoa(x), strconv.Itoa(y)).Run()
	case "down":
		return exec.Command("xdotool", "mousemove", strconv.Itoa(x), strconv.Itoa(y), "mousedown", btn).Run()
	case "up":
		return exec.Command("xdotool", "mousemove", strconv.Itoa(x), strconv.Itoa(y), "mouseup", btn).Run()
	case "wheel":
		if ev.DeltaY > 0 {
			return exec.Command("xdotool", "click", "5").Run()
		}
		if ev.DeltaY < 0 {
			return exec.Command("xdotool", "click", "4").Run()
		}
	case "key":
		if ev.Pressed {
			return exec.Command("xdotool", "keydown", ev.Key).Run()
		}
		return exec.Command("xdotool", "keyup", ev.Key).Run()
	}
	return nil
}
