package `in`.amar.security

import android.net.Network
import android.net.VpnService
import android.net.InetAddresses
import java.net.InetSocketAddress
import java.nio.channels.SocketChannel

/**
 * Future TCP engine's upstream socket owner. Not wired to the VPN worker.
 * Construct/use/close only on one worker thread after explicit session consent.
 * No DNS, payload logging, automatic restart or implicit socket eviction.
 */
internal class ProtectedTcpSockets(
    private val service: VpnService,
    private val network: Network,
    hosts: List<String>,
    private val sessionEligible: () -> Boolean
) : AutoCloseable {
    internal data class Key(val hostIndex: Int, val localPort: Int, val remotePort: Int)
    private val destinations = hosts.map { InetAddresses.parseNumericAddress(it) }.also {
        require(it.size in 1..8 && it.distinct().size == it.size)
        require(it.none { address -> address.isAnyLocalAddress || address.isMulticastAddress })
    }
    private val sockets = linkedMapOf<Key, SocketChannel>()
    private var closed = false

    // Caller must obtain admission from validated TCP state and Rust route policy first.
    // The returned channel stays owned by this registry; no I/O after session revocation.
    fun open(key: Key): SocketChannel? {
        if (closed || !eligible()) { close(); return null }
        if (key.hostIndex !in destinations.indices || key.localPort !in 1..65535 ||
            key.remotePort !in 1..65535) return null
        sockets[key]?.let { return it.takeIf { channel -> channel.isOpen } }
        if (sockets.size >= 16) return null
        val channel = try { SocketChannel.open() } catch (_: Exception) { return null }
        return try {
            // Protect and bind before connect, never fall back to an unprotected socket.
            check(service.protect(channel.socket()))
            network.bindSocket(channel.socket())
            channel.configureBlocking(false)
            check(eligible())
            channel.connect(InetSocketAddress(destinations[key.hostIndex], key.remotePort))
            sockets[key] = channel
            channel
        } catch (_: Exception) {
            runCatching { channel.close() }
            null
        }
    }

    /** Check again on each worker iteration before connect completion or stream I/O. */
    fun eligible(): Boolean = !closed && runCatching { sessionEligible() }.getOrDefault(false)

    fun remove(key: Key) {
        sockets.remove(key)?.let { runCatching { it.close() } }
    }

    override fun close() {
        closed = true
        sockets.values.forEach { runCatching { it.close() } }
        sockets.clear()
    }
}
