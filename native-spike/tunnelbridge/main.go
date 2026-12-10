// Amar Security — tunnel bridge (unified Security Engine, v2.1).
//
// One userspace netstack (gVisor via wireguard-go's tun/netstack) sits
// behind a local SOCKS5 proxy. Two tunnel kinds feed it:
//
//   - WireGuard (imported configs): wireguard-go device on the
//     netstack TUN.
//   - OpenVPN (VPN Gate / Riseup): the OpenVPN3 core gets a SOCK_DGRAM
//     socketpair end as its "TUN" fd; packets pump between the pair
//     and the netstack TUN. Inspection (acp-net) stays in front of
//     both: relay sockets connect to this SOCKS5 proxy, so inspected
//     traffic egresses inside the encrypted tunnel.
//
// C API (consumed via the JNI shim in amar_tunnel_jni.c):
//   tunnelWgStart(uapi, addrsCsv, dnsCsv, mtu) -> 0 ok / -1 error
//   tunnelOvpnBridgeCreate(addrsCsv, dnsCsv, mtu) -> fd for OpenVPN3
//   tunnelStop()                    stop active tunnel + SOCKS server
//   tunnelSocksPort()               127.0.0.1 SOCKS5 port (0 = none)
//   tunnelWgSocketFd4/6()           bind socket fds for protect()
//   tunnelWgStats()                 UAPI get text (free with tunnelFreeString)
//   tunnelSocksStats()              JSON {up,down} byte counters
//   tunnelLastError()               last error text
//   tunnelVersion()

package main

/*
#include <stdlib.h>
#include <string.h>
*/
import "C"

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type activeTunnel struct {
	kind   string // "wg" | "ovpn"
	socks  *socksServer
	wgDev  *device.Device
	wgBind conn.Bind
	// OpenVPN bridge state
	bridgeFile *os.File // our socketpair end (pump side)
	tunDev     tun.Device
	pumpDone   chan struct{}
}

var (
	mu        sync.Mutex
	active    *activeTunnel
	lastError string
)

func setError(format string, args ...any) {
	mu.Lock()
	lastError = fmt.Sprintf(format, args...)
	mu.Unlock()
}

func parseAddrs(csv string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		// Accept CIDR ("10.0.0.2/32") and bare addresses.
		if strings.Contains(part, "/") {
			prefix, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, err
			}
			out = append(out, prefix.Addr())
			continue
		}
		addr, err := netip.ParseAddr(part)
		if err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	return out, nil
}

func stopLocked() {
	if active == nil {
		return
	}
	if active.socks != nil {
		active.socks.close()
	}
	if active.wgDev != nil {
		active.wgDev.Close()
	}
	if active.bridgeFile != nil {
		active.bridgeFile.Close()
	}
	if active.tunDev != nil {
		active.tunDev.Close()
	}
	if active.pumpDone != nil {
		<-active.pumpDone
	}
	active = nil
}

//export tunnelWgStart
func tunnelWgStart(uapi *C.char, addrsCsv *C.char, dnsCsv *C.char, mtu C.int) C.int {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()

	addrs, err := parseAddrs(C.GoString(addrsCsv))
	if err != nil || len(addrs) == 0 {
		setErrorLocked("wg: bad local addresses: %v", err)
		return -1
	}
	dns, _ := parseAddrs(C.GoString(dnsCsv))
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	tunDev, ns, err := netstack.CreateNetTUN(addrs, dns, int(mtu))
	if err != nil {
		setErrorLocked("wg: netstack: %v", err)
		return -1
	}
	bind := conn.NewStdNetBind()
	logger := device.NewLogger(device.LogLevelError, "[wg] ")
	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(C.GoString(uapi)); err != nil {
		dev.Close()
		setErrorLocked("wg: ipc set: %v", err)
		return -1
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		setErrorLocked("wg: up: %v", err)
		return -1
	}
	socks, err := startSocksServer(ns)
	if err != nil {
		dev.Close()
		setErrorLocked("wg: socks: %v", err)
		return -1
	}
	active = &activeTunnel{kind: "wg", socks: socks, wgDev: dev, wgBind: bind}
	return 0
}

//export tunnelOvpnBridgeCreate
func tunnelOvpnBridgeCreate(addrsCsv *C.char, dnsCsv *C.char, mtu C.int) C.int {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()

	addrs, err := parseAddrs(C.GoString(addrsCsv))
	if err != nil || len(addrs) == 0 {
		setErrorLocked("ovpn bridge: bad local addresses: %v", err)
		return -1
	}
	dns, _ := parseAddrs(C.GoString(dnsCsv))
	if len(dns) == 0 {
		dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	tunDev, ns, err := netstack.CreateNetTUN(addrs, dns, int(mtu))
	if err != nil {
		setErrorLocked("ovpn bridge: netstack: %v", err)
		return -1
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		tunDev.Close()
		setErrorLocked("ovpn bridge: socketpair: %v", err)
		return -1
	}
	// fds[0] goes to OpenVPN3 (its TUN); fds[1] stays with the pump.
	// Raise buffers so bursts of packets are not dropped.
	for _, fd := range fds {
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 1<<20)
	}
	pumpFile := os.NewFile(uintptr(fds[1]), "ovpn-bridge")
	socks, err := startSocksServer(ns)
	if err != nil {
		pumpFile.Close()
		unix.Close(fds[0])
		tunDev.Close()
		setErrorLocked("ovpn bridge: socks: %v", err)
		return -1
	}
	done := make(chan struct{})
	at := &activeTunnel{
		kind:       "ovpn",
		socks:      socks,
		bridgeFile: pumpFile,
		tunDev:     tunDev,
		pumpDone:   done,
	}
	active = at
	go pumpBridge(at, done)
	return C.int(fds[0])
}

// pumpBridge moves IP packets between the OpenVPN socketpair end and
// the netstack TUN in both directions until either side closes.
func pumpBridge(at *activeTunnel, done chan struct{}) {
	defer close(done)
	var wg sync.WaitGroup
	wg.Add(2)
	// OpenVPN -> netstack (packets the tunnel decrypted for us).
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			n, err := at.bridgeFile.Read(buf)
			if err != nil || n == 0 {
				return
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			if _, err := at.tunDev.Write([][]byte{pkt}, 0); err != nil {
				return
			}
		}
	}()
	// netstack -> OpenVPN (packets to encrypt and send).
	go func() {
		defer wg.Done()
		batch := at.tunDev.BatchSize()
		if batch <= 0 {
			batch = 1
		}
		bufs := make([][]byte, batch)
		sizes := make([]int, batch)
		for i := range bufs {
			bufs[i] = make([]byte, 65535)
		}
		for {
			n, err := at.tunDev.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				if _, err := at.bridgeFile.Write(bufs[i][:sizes[i]]); err != nil {
					return
				}
			}
		}
	}()
	wg.Wait()
}

//export tunnelStop
func tunnelStop() {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
}

//export tunnelSocksPort
func tunnelSocksPort() C.int {
	mu.Lock()
	defer mu.Unlock()
	if active == nil || active.socks == nil {
		return 0
	}
	return C.int(active.socks.port)
}

func wgSocketFd(v6 bool) C.int {
	mu.Lock()
	defer mu.Unlock()
	if active == nil || active.wgBind == nil {
		return -1
	}
	bind, ok := active.wgBind.(*conn.StdNetBind)
	if !ok {
		return -1
	}
	var fd int
	var err error
	if v6 {
		fd, err = bind.PeekLookAtSocketFd6()
	} else {
		fd, err = bind.PeekLookAtSocketFd4()
	}
	if err != nil {
		return -1
	}
	return C.int(fd)
}

//export tunnelWgSocketFd4
func tunnelWgSocketFd4() C.int { return wgSocketFd(false) }

//export tunnelWgSocketFd6
func tunnelWgSocketFd6() C.int { return wgSocketFd(true) }

//export tunnelWgStats
func tunnelWgStats() *C.char {
	mu.Lock()
	defer mu.Unlock()
	if active == nil || active.wgDev == nil {
		return C.CString("")
	}
	stats, err := active.wgDev.IpcGet()
	if err != nil {
		return C.CString("")
	}
	return C.CString(stats)
}

//export tunnelSocksStats
func tunnelSocksStats() *C.char {
	mu.Lock()
	defer mu.Unlock()
	if active == nil || active.socks == nil {
		return C.CString(`{"up":0,"down":0}`)
	}
	return C.CString(fmt.Sprintf(`{"up":%d,"down":%d}`,
		active.socks.bytesUp.Load(), active.socks.bytesDown.Load()))
}

//export tunnelLastError
func tunnelLastError() *C.char {
	mu.Lock()
	defer mu.Unlock()
	return C.CString(lastError)
}

//export tunnelFreeString
func tunnelFreeString(s *C.char) {
	C.free(unsafe.Pointer(s))
}

//export tunnelVersion
func tunnelVersion() *C.char {
	return C.CString("amar-tunnel 1.0 (wireguard-go netstack + socks5)")
}

func setErrorLocked(format string, args ...any) {
	lastError = fmt.Sprintf(format, args...)
}

func main() {}
