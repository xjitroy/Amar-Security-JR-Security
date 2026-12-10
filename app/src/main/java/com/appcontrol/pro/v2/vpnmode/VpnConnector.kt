package com.appcontrol.pro.v2.vpnmode

/**
 * Tunnel-establishment port for the unified pipeline. Implementations
 * bring up a tunnel (OpenVPN via the netstack packet bridge, or
 * WireGuard on the netstack) and then point the Rust inspection
 * engine's egress at the tunnel's SOCKS5 proxy
 * (NativeBridge.nativeSetEgress). Inspection runs before egress in
 * both cases; disconnect restores direct egress.
 */
interface VpnConnector {

    /**
     * Start establishing a tunnel to [server] and switch engine
     * egress to it. Returns when the tunnel transport reports
     * established, or fails. The caller enforces the per-server
     * timeout and calls [disconnect] on timeout/failure.
     * "Established" here is NOT yet "Connected" for the user — IP
     * verification still has to pass (see [IpVerification]).
     */
    suspend fun connect(server: VpnServer): ConnectOutcome

    /** Tear the tunnel down and restore direct egress. Any state. */
    suspend fun disconnect()

    /**
     * Suspend until an established session drops (transport disconnect,
     * revoke by another VPN, or native exit). Only meaningful after a
     * successful [connect].
     */
    suspend fun awaitSessionEnd(): String

    /** Session traffic counters, when the transport exposes them. */
    suspend fun stats(): TrafficCounters?
}

sealed interface ConnectOutcome {
    data object Established : ConnectOutcome
    data class Failed(val reason: String) : ConnectOutcome
}

data class TrafficCounters(val txBytes: Long, val rxBytes: Long)
