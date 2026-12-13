package com.appcontrol.pro.v2.vpnmode

import com.appcontrol.pro.jni.NativeBridge
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.net.InetAddress

/**
 * Unified-pipeline tunnel connectors. Both kinds end the same way:
 * tunnel up → engine egress switched to the tunnel's SOCKS5 proxy
 * (NativeBridge.nativeSetEgress) → failover engine verifies the exit
 * IP/country through that proxy. Disconnect restores direct egress
 * first, so inspected traffic never leaks onto a dead tunnel.
 */

/** Switch engine egress to the active tunnel's SOCKS5 proxy. */
internal fun activateTunnelEgress(): Boolean {
    val port = TunnelNative.nativeSocksPort()
    if (port <= 0) return false
    val reply = runCatching { NativeBridge.nativeSetEgress(port) }.getOrNull() ?: return false
    return runCatching {
        val ack = JSONObject(reply)
        ack.optBoolean("ok", false) && ack.optJSONObject("data")?.optBoolean("egressTunnel", false) == true
    }.getOrDefault(false)
}

/** Restore direct (monitoring-only) egress. */
internal fun deactivateTunnelEgress() {
    runCatching { NativeBridge.nativeSetEgress(0) }
}

/**
 * OpenVPN connector: OpenVPN3 core (libamar_ovpn.so) with its TUN fd
 * bridged into the Go netstack. TunBuilder callbacks accumulate the
 * pushed addresses/DNS/MTU; establish() creates the netstack bridge
 * and returns its fd. Socket protection delegates to the unified
 * VpnService (LocalVpnService.protect).
 */
class OpenVpnTunnelConnector(
    private val scope: CoroutineScope,
    private val protectSocket: (Int) -> Boolean,
) : VpnConnector {

    @Volatile
    private var sessionEnd: CompletableDeferred<String>? = null

    @Volatile
    private var nativeJob: Job? = null

    private val activationLock = Any()

    @Volatile
    private var connected: Boolean = false

    override suspend fun connect(server: VpnServer): ConnectOutcome {
        if (!OpenVpnNative.available || !TunnelNative.available) {
            return ConnectOutcome.Failed("tunnel-core-unavailable")
        }
        disconnect()
        val profiles = server.openVpnProfiles
        var lastReason = "openvpn-failed"
        for ((index, profile) in profiles.withIndex()) {
            val budgetMs = if (index == 0) FIRST_VARIANT_TIMEOUT_MS else VARIANT_TIMEOUT_MS
            val outcome = tryProfile(server, profile, budgetMs)
            if (outcome is ConnectOutcome.Established) return outcome
            lastReason = (outcome as ConnectOutcome.Failed).reason
            stopNative()
        }
        return ConnectOutcome.Failed(lastReason)
    }

    private suspend fun tryProfile(
        server: VpnServer,
        profile: String,
        budgetMs: Long,
    ): ConnectOutcome {
        val established = CompletableDeferred<ConnectOutcome>()
        val end = CompletableDeferred<String>()
        sessionEnd = end
        connected = false
        val callback = OvpnBridgeCallback(
            protectSocket = protectSocket,
            onConnected = {
                synchronized(activationLock) {
                    // A native callback from a stopped profile must never
                    // switch the Rust router back into that old tunnel.
                    if (sessionEnd === end && !end.isCompleted && !established.isCompleted) {
                        connected = activateTunnelEgress()
                        established.complete(if (connected) ConnectOutcome.Established
                            else ConnectOutcome.Failed("egress-switch-failed"))
                    }
                }
            },
            onFatal = { reason ->
                if (!established.isCompleted) {
                    established.complete(ConnectOutcome.Failed(reason))
                }
                end.complete(reason)
            },
            onReconnecting = {
                if (connected) end.complete("openvpn-reconnecting")
            },
        )
        nativeJob = scope.launch(Dispatchers.IO) {
            val resultJson = runCatching {
                OpenVpnNative.nativeStart(profile, server.username, server.password, callback)
            }.getOrElse { err -> """{"error":true,"message":"${err.message}"}""" }
            val message = runCatching {
                JSONObject(resultJson).optString("message", "session-ended")
            }.getOrDefault("session-ended")
            if (!established.isCompleted) {
                established.complete(ConnectOutcome.Failed(message))
            }
            end.complete(message)
        }
        return withTimeoutOrNull(budgetMs) { established.await() }
            ?: ConnectOutcome.Failed("openvpn-timeout")
    }

    override suspend fun disconnect() = stopNative()

    private suspend fun stopNative() {
        synchronized(activationLock) {
            sessionEnd?.complete("disconnected")
            sessionEnd = null
            connected = false
            deactivateTunnelEgress()
        }
        runCatching { OpenVpnNative.nativeStop() }
        withTimeoutOrNull(3_000L) { nativeJob?.join() }
        nativeJob = null
        runCatching { TunnelNative.nativeTunnelStop() }
    }

    override suspend fun awaitSessionEnd(): String {
        val end = sessionEnd ?: return "no-session"
        return end.await()
    }

    override suspend fun stats(): TrafficCounters? = withContext(Dispatchers.IO) {
        runCatching {
            val json = JSONObject(OpenVpnNative.nativeStats())
            TrafficCounters(
                txBytes = json.optLong("bytes_out", 0L),
                rxBytes = json.optLong("bytes_in", 0L),
            )
        }.getOrNull()
    }

    companion object {
        const val FIRST_VARIANT_TIMEOUT_MS: Long = 12_000L
        const val VARIANT_TIMEOUT_MS: Long = 6_000L
    }
}

/**
 * OpenVPN3 TunBuilder callback target. Method names/signatures must
 * match native-spike/amar_ovpn_bridge.cpp exactly. The "TUN" is the
 * Go netstack packet bridge — Amar's real TUN stays owned by the
 * Rust inspection engine.
 */
class OvpnBridgeCallback(
    private val protectSocket: (Int) -> Boolean,
    private val onConnected: () -> Unit,
    private val onFatal: (String) -> Unit,
    private val onReconnecting: () -> Unit,
) {
    private val addresses = mutableListOf<String>()
    private val dnsServers = mutableListOf<String>()

    @Volatile
    private var mtu: Int = 1500

    @Suppress("unused") // JNI callback
    fun ovpnProtectSocket(fd: Int): Boolean = runCatching { protectSocket(fd) }.getOrDefault(false)

    @Suppress("unused") // JNI callback
    fun ovpnEvent(name: String, info: String, error: Boolean, fatal: Boolean) {
        when {
            name == "CONNECTED" -> onConnected()
            name == "RECONNECTING" -> onReconnecting()
            fatal -> onFatal(info.ifBlank { name })
            error && (name == "AUTH_FAILED" || name == "CERT_VERIFY_FAIL") ->
                onFatal(info.ifBlank { name })
        }
    }

    @Suppress("unused") // JNI callback — logs intentionally dropped (privacy)
    fun ovpnLog(text: String) = Unit

    @Suppress("unused") // JNI callback
    fun ovpnTunNew(): Boolean {
        addresses.clear()
        dnsServers.clear()
        mtu = 1500
        return true
    }

    @Suppress("unused") // JNI callback
    fun ovpnTunSetRemoteAddress(address: String, ipv6: Boolean): Boolean = true

    @Suppress("unused") // JNI callback
    fun ovpnTunAddAddress(address: String, prefix: Int, gateway: String, ipv6: Boolean): Boolean {
        addresses += "$address/$prefix"
        return true
    }

    @Suppress("unused") // JNI callback
    fun ovpnTunRerouteGw(ipv4: Boolean, ipv6: Boolean): Boolean = true

    @Suppress("unused") // JNI callback
    fun ovpnTunAddRoute(address: String, prefix: Int, ipv6: Boolean): Boolean = true

    @Suppress("unused") // JNI callback
    fun ovpnTunExcludeRoute(address: String, prefix: Int, ipv6: Boolean): Boolean = true

    @Suppress("unused") // JNI callback
    fun ovpnTunAddDnsServer(address: String): Boolean {
        dnsServers += address
        return true
    }

    @Suppress("unused") // JNI callback
    fun ovpnTunSetMtu(mtu: Int): Boolean {
        this.mtu = mtu.coerceIn(1280, 1500)
        return true
    }

    @Suppress("unused") // JNI callback
    fun ovpnTunSetSessionName(name: String): Boolean = true

    @Suppress("unused") // JNI callback
    fun ovpnTunSetAllowFamily(af: Int, allow: Boolean): Boolean = true

    @Suppress("unused") // JNI callback
    fun ovpnTunEstablish(): Int {
        if (addresses.isEmpty()) return -1
        return runCatching {
            TunnelNative.nativeOvpnBridgeCreate(
                addresses.joinToString(","),
                dnsServers.joinToString(","),
                mtu,
            )
        }.getOrDefault(-1)
    }

    @Suppress("unused") // JNI callback
    fun ovpnTunTeardown(disconnect: Boolean) {
        // The bridge is torn down by TunnelNative.nativeTunnelStop()
        // from the connector after nativeStart returns.
    }
}

/**
 * WireGuard connector for optional imported configs: wireguard-go
 * device on the netstack, handshake-freshness as the session signal.
 */
class WireGuardTunnelConnector(
    private val protectSocket: (Int) -> Boolean,
) : VpnConnector {

    @Volatile
    private var sessionEnd: CompletableDeferred<String>? = null

    override suspend fun connect(server: VpnServer): ConnectOutcome {
        if (!TunnelNative.available) return ConnectOutcome.Failed("tunnel-core-unavailable")
        disconnect()
        val parsed = WireGuardConfigParser.parse(server.configText)
        val config = (parsed as? WgParseResult.Ok)?.config
            ?: return ConnectOutcome.Failed("wg-config-invalid")
        val peer = config.peer
        val endpoint = withContext(Dispatchers.IO) {
            runCatching {
                val (host, port) = WireGuardConfigParser.parseEndpoint(peer.endpoint)
                    ?: return@runCatching null
                val resolved = InetAddress.getByName(host).hostAddress ?: return@runCatching null
                if (resolved.contains(':')) "[$resolved]:$port" else "$resolved:$port"
            }.getOrNull()
        } ?: return ConnectOutcome.Failed("wg-endpoint-unresolved")

        val uapi = WireGuardConfigParser.toUapi(config, endpoint)
        val addrsCsv = config.addresses.joinToString(",")
        val dnsCsv = config.dnsServers.joinToString(",")
        val rc = runCatching {
            TunnelNative.nativeWgStart(uapi, addrsCsv, dnsCsv, WG_MTU)
        }.getOrDefault(-1)
        if (rc != 0) {
            val err = runCatching { TunnelNative.nativeTunnelLastError() }.getOrDefault("")
            return ConnectOutcome.Failed(err.ifBlank { "wg-start-failed" })
        }
        // Protect bind sockets (own package is also TUN-disallowed).
        runCatching { TunnelNative.nativeWgSocketFd4() }.getOrNull()
            ?.takeIf { it >= 0 }?.let { runCatching { protectSocket(it) } }
        runCatching { TunnelNative.nativeWgSocketFd6() }.getOrNull()
            ?.takeIf { it >= 0 }?.let { runCatching { protectSocket(it) } }

        // Wait for the first handshake.
        val deadline = System.currentTimeMillis() + HANDSHAKE_TIMEOUT_MS
        var handshaked = false
        while (System.currentTimeMillis() < deadline) {
            if (handshakeAgeSec() != null) {
                handshaked = true
                break
            }
            delay(250)
        }
        if (!handshaked) {
            disconnect()
            return ConnectOutcome.Failed("wg-handshake-timeout")
        }
        if (!activateTunnelEgress()) {
            disconnect()
            return ConnectOutcome.Failed("egress-switch-failed")
        }
        sessionEnd = CompletableDeferred()
        return ConnectOutcome.Established
    }

    override suspend fun disconnect() {
        deactivateTunnelEgress()
        runCatching { TunnelNative.nativeTunnelStop() }
        sessionEnd?.complete("disconnected")
    }

    override suspend fun awaitSessionEnd(): String {
        // Handshake staleness: WireGuard rekeys ~every 2 minutes under
        // traffic; >240 s without a handshake means the path is dead.
        while (true) {
            delay(5_000)
            val age = handshakeAgeSec()
            if (age == null || age > HANDSHAKE_STALE_SEC) {
                return "wg-handshake-stale"
            }
            if (sessionEnd?.isCompleted == true) return "disconnected"
        }
    }

    override suspend fun stats(): TrafficCounters? = withContext(Dispatchers.IO) {
        runCatching {
            WireGuardConfigParser.parseUapiStats(TunnelNative.nativeWgStats())
        }.getOrNull()
    }

    /** Seconds since the last handshake, or null when none yet. */
    private fun handshakeAgeSec(): Long? {
        val stats = runCatching { TunnelNative.nativeWgStats() }.getOrNull() ?: return null
        val match = HANDSHAKE_REGEX.find(stats) ?: return null
        val handshakeSec = match.groupValues[1].toLongOrNull() ?: return null
        if (handshakeSec <= 0L) return null
        val nowSec = System.currentTimeMillis() / 1000
        return (nowSec - handshakeSec).coerceAtLeast(0L)
    }

    companion object {
        const val WG_MTU: Int = 1280
        const val HANDSHAKE_TIMEOUT_MS: Long = 12_000L
        const val HANDSHAKE_STALE_SEC: Long = 240L
        val HANDSHAKE_REGEX: Regex = Regex("""last_handshake_time_sec=(\d+)""")
    }
}

/** Routes each candidate to its protocol connector. */
class RoutingTunnelConnector(
    private val openVpn: OpenVpnTunnelConnector,
    private val wireGuard: WireGuardTunnelConnector,
) : VpnConnector {

    @Volatile
    private var active: VpnConnector? = null

    override suspend fun connect(server: VpnServer): ConnectOutcome {
        val connector = when (server.protocol) {
            TunnelProtocol.OPENVPN -> openVpn
            TunnelProtocol.WIREGUARD -> wireGuard
        }
        active = connector
        return connector.connect(server)
    }

    override suspend fun disconnect() {
        active?.disconnect()
        active = null
    }

    override suspend fun awaitSessionEnd(): String =
        active?.awaitSessionEnd() ?: "no-session"

    override suspend fun stats(): TrafficCounters? = active?.stats()
}
