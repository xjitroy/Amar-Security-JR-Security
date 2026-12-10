package com.appcontrol.pro.v2.vpnmode

/**
 * JNI surface of the Go tunnel bridge (libamar_tunnel.so +
 * libamar_tunnel_jni.so): a gVisor netstack behind a local SOCKS5
 * proxy. WireGuard devices and the OpenVPN packet bridge both feed
 * the same netstack, so the Rust inspection engine egresses through
 * SOCKS5 identically for either tunnel kind.
 *
 * Native libraries ship for arm64-v8a; [available] is false when they
 * cannot load (other ABIs) — the UI then honestly reports the tunnel
 * core as unavailable while monitoring keeps working.
 */
object TunnelNative {

    @Volatile
    var available: Boolean = false
        private set

    init {
        available = runCatching {
            System.loadLibrary("amar_tunnel")
            System.loadLibrary("amar_tunnel_jni")
        }.isSuccess
    }

    /** Start a WireGuard device on the netstack. 0 = ok. */
    external fun nativeWgStart(uapi: String, addrsCsv: String, dnsCsv: String, mtu: Int): Int

    /**
     * Create the OpenVPN packet bridge: returns the socketpair fd the
     * OpenVPN3 core uses as its TUN, or -1 on failure. Starts the
     * netstack + SOCKS5 proxy with the tunnel-assigned addresses.
     */
    external fun nativeOvpnBridgeCreate(addrsCsv: String, dnsCsv: String, mtu: Int): Int

    external fun nativeTunnelStop()
    external fun nativeSocksPort(): Int
    external fun nativeWgSocketFd4(): Int
    external fun nativeWgSocketFd6(): Int

    /** WireGuard UAPI get text (handshake times, rx/tx counters). */
    external fun nativeWgStats(): String

    /** SOCKS5 byte counters as JSON {"up":…,"down":…}. */
    external fun nativeSocksStats(): String

    external fun nativeTunnelLastError(): String
    external fun nativeTunnelVersion(): String
}
