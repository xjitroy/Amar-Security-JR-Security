// Amar Security — WireGuard JNI bridge (VPN Mode, v2.1).
//
// Small cgo wrapper around wireguard-go (MIT) exposing the classic
// wgTurnOn/wgTurnOff/wgGetSocket/wgGetConfig C API used by
// com.appcontrol.pro.v2.vpnmode.WireGuardNative. The Android
// VpnService owns the TUN fd and protect()s the bind sockets.

package main

/*
#include <stdlib.h>
#include <string.h>
*/
import "C"

import (
	"os"
	"sync"
	"unsafe"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type tunnel struct {
	dev  *device.Device
	bind conn.Bind
}

var (
	mu      sync.Mutex
	tunnels = map[int32]*tunnel{}
	nextID  int32 = 1
)

//export wgTurnOn
func wgTurnOn(ifname *C.char, tunFd C.int, settings *C.char, mtu C.int) C.int {
	tunFile := os.NewFile(uintptr(tunFd), "tun")
	tunDev, err := tun.CreateTUNFromFile(tunFile, int(mtu))
	if err != nil {
		return -1
	}
	bind := conn.NewStdNetBind()
	logger := device.NewLogger(device.LogLevelError, "[wg] ")
	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(C.GoString(settings)); err != nil {
		dev.Close()
		return -1
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return -1
	}
	mu.Lock()
	id := nextID
	nextID++
	tunnels[id] = &tunnel{dev: dev, bind: bind}
	mu.Unlock()
	return C.int(id)
}

//export wgTurnOff
func wgTurnOff(handle C.int) {
	mu.Lock()
	t, ok := tunnels[int32(handle)]
	if ok {
		delete(tunnels, int32(handle))
	}
	mu.Unlock()
	if ok {
		t.dev.Close()
	}
}

//export wgGetSocketV4
func wgGetSocketV4(handle C.int) C.int {
	mu.Lock()
	t, ok := tunnels[int32(handle)]
	mu.Unlock()
	if !ok {
		return -1
	}
	if peek, ok := t.bind.(conn.PeekLookAtSocketFd); ok {
		if fd, err := peek.PeekLookAtSocketFd4(); err == nil {
			return C.int(fd)
		}
	}
	return -1
}

//export wgGetSocketV6
func wgGetSocketV6(handle C.int) C.int {
	mu.Lock()
	t, ok := tunnels[int32(handle)]
	mu.Unlock()
	if !ok {
		return -1
	}
	if peek, ok := t.bind.(conn.PeekLookAtSocketFd); ok {
		if fd, err := peek.PeekLookAtSocketFd6(); err == nil {
			return C.int(fd)
		}
	}
	return -1
}

//export wgGetConfig
func wgGetConfig(handle C.int) *C.char {
	mu.Lock()
	t, ok := tunnels[int32(handle)]
	mu.Unlock()
	if !ok {
		return nil
	}
	conf, err := t.dev.IpcGet()
	if err != nil {
		return nil
	}
	return C.CString(conf)
}

//export wgFreeString
func wgFreeString(ptr *C.char) {
	C.free(unsafe.Pointer(ptr))
}

//export wgVersion
func wgVersion() *C.char {
	return C.CString("wireguard-go (Amar bridge)")
}

func main() {}
