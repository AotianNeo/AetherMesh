package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"sync"
	"time"
	"unsafe"

	"aethermesh/internal/mobileengine"
)

var (
	iosMu     sync.Mutex
	iosEngine *mobileengine.Engine
	iosURL    string
	iosTunnel *mobileengine.StandaloneTunnel
)

func marshalCJSON(v any) *C.char {
	b, _ := json.Marshal(v)
	return C.CString(string(b))
}

//export AetherStartMobileEngine
func AetherStartMobileEngine(listenC, dataDirC, tokenC, dnsC *C.char) *C.char {
	listenAddr := C.GoString(listenC)
	dataDir := C.GoString(dataDirC)
	token := C.GoString(tokenC)
	dnsList := C.GoString(dnsC)

	iosMu.Lock()
	defer iosMu.Unlock()

	if iosEngine != nil && iosURL != "" {
		return marshalCJSON(map[string]any{"ok": true, "url": iosURL})
	}
	if dnsList != "" {
		mobileengine.InstallDNSFallback(dnsList)
	}
	eng := mobileengine.NewEngine(dataDir, token)
	eng.StartMeshIfAccountPresent()
	bound, err := eng.StartHTTP(listenAddr)
	if err != nil {
		_ = eng.Close()
		return marshalCJSON(map[string]any{"ok": false, "error": err.Error()})
	}
	iosEngine = eng
	iosURL = "http://" + bound
	return marshalCJSON(map[string]any{"ok": true, "url": iosURL})
}

//export AetherStopMobileEngine
func AetherStopMobileEngine() {
	iosMu.Lock()
	eng := iosEngine
	iosEngine = nil
	iosURL = ""
	iosMu.Unlock()
	if eng != nil {
		_ = eng.Close()
	}
}

//export AetherSetSystemVpnActive
func AetherSetSystemVpnActive(active C.int, modeC, exitPeerC *C.char) *C.char {
	mode := C.GoString(modeC)
	exitPeer := C.GoString(exitPeerC)

	iosMu.Lock()
	eng := iosEngine
	iosMu.Unlock()
	if eng == nil {
		return marshalCJSON(map[string]any{"ok": false, "error": "engine not started"})
	}
	snap, err := eng.SetNativeVPNState(active != 0, mode, exitPeer)
	if err != nil {
		return marshalCJSON(map[string]any{"ok": false, "error": err.Error()})
	}
	snap["ok"] = true
	return marshalCJSON(snap)
}

//export AetherStartStandaloneTunnel
func AetherStartStandaloneTunnel(dataDirC, modeC, exitPeerC, dnsC *C.char) *C.char {
	dataDir := C.GoString(dataDirC)
	mode := C.GoString(modeC)
	exitPeer := C.GoString(exitPeerC)
	dnsList := C.GoString(dnsC)

	iosMu.Lock()
	old := iosTunnel
	iosTunnel = nil
	iosMu.Unlock()
	if old != nil {
		_ = old.Close()
	}

	st, err := mobileengine.StartStandaloneTunnel(dataDir, mode, exitPeer, dnsList)
	if err != nil {
		return marshalCJSON(map[string]any{"ok": false, "error": err.Error()})
	}
	iosMu.Lock()
	iosTunnel = st
	iosMu.Unlock()
	return marshalCJSON(map[string]any{
		"ok":         true,
		"virtual_ip": st.VirtualIP(),
		"dns":        mobileengine.DefaultGatewayIP,
		"mtu":        mobileengine.DefaultTunnelMTU,
	})
}

//export AetherStopStandaloneTunnel
func AetherStopStandaloneTunnel() {
	iosMu.Lock()
	st := iosTunnel
	iosTunnel = nil
	iosMu.Unlock()
	if st != nil {
		_ = st.Close()
	}
}

//export AetherPushTunPacket
func AetherPushTunPacket(data unsafe.Pointer, length C.int) {
	if data == nil || length <= 0 || length > 65535 {
		return
	}
	pkt := C.GoBytes(data, length)

	iosMu.Lock()
	st := iosTunnel
	eng := iosEngine
	iosMu.Unlock()

	if st != nil {
		st.PushPacket(pkt)
		return
	}
	if eng != nil {
		eng.PushTUNPacket(pkt)
	}
}

//export AetherPopTunPacket
func AetherPopTunPacket(outBuf unsafe.Pointer, maxLen C.int, timeoutMs C.int) C.int {
	if outBuf == nil || maxLen <= 0 {
		return -1
	}
	iosMu.Lock()
	st := iosTunnel
	eng := iosEngine
	iosMu.Unlock()

	if st == nil && eng == nil {
		return -1
	}
	dur := time.Duration(timeoutMs) * time.Millisecond
	if dur <= 0 {
		dur = 250 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), dur)
	defer cancel()

	var (
		pkt []byte
		err error
	)
	if st != nil {
		pkt, err = st.PopPacket(ctx)
	} else {
		pkt, err = eng.PopTUNPacket(ctx)
	}
	if err != nil {
		if err == context.DeadlineExceeded {
			return 0
		}
		return -1
	}
	if len(pkt) == 0 {
		return 0
	}
	if len(pkt) > int(maxLen) {
		return 0
	}
	dst := unsafe.Slice((*byte)(outBuf), int(maxLen))
	copy(dst, pkt)
	return C.int(len(pkt))
}

//export AetherFreeString
func AetherFreeString(ptr *C.char) {
	if ptr != nil {
		C.free(unsafe.Pointer(ptr))
	}
}

func main() {}
