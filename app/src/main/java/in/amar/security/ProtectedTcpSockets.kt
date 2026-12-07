package `in`.amar.security

import android.net.Network
import android.net.VpnService
import android.net.InetAddresses
import android.os.SystemClock
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel

/**
 * Single-worker upstream socket owner. Not wired to the VPN worker.
 * Call only after explicit session consent and validated Rust TCP admission.
 * No DNS, payload logging, automatic restart or implicit socket eviction.
 * Raw channels never escape this owner.
 */
internal class ProtectedTcpSockets(
    private val service: VpnService,
    private val network: Network,
    hosts: List<String>,
    private val sessionEligible: () -> Boolean
) : AutoCloseable {
    internal data class Key(val hostIndex: Int, val localPort: Int, val remotePort: Int)
    internal enum class Connection { CONNECTING, READY, FAILED }
    internal sealed interface Transfer {
        data class Bytes(val count: Int) : Transfer
        data object WouldBlock : Transfer
        data object EndOfStream : Transfer
        data object Failed : Transfer
    }
    private data class Entry(
        val channel: SocketChannel,
        val deadline: Long,
        var ready: Boolean,
        var eof: Boolean = false,
        var writeClosed: Boolean = false
    )
    private val destinations = hosts.map { InetAddresses.parseNumericAddress(it) }.also {
        require(it.size in 1..8 && it.distinct().size == it.size)
        require(it.none { address -> address.isAnyLocalAddress || address.isMulticastAddress })
    }
    private val sockets = linkedMapOf<Key, Entry>()
    private var closed = false

    /** A byte-for-byte destination check protects the Rust-to-Android host index mapping. */
    fun matchesDestination(key: Key, address: ByteArray): Boolean =
        key.hostIndex in destinations.indices &&
            destinations[key.hostIndex].address.contentEquals(address)

    private fun checkSession(): Boolean {
        if (closed) return false
        if (!runCatching { sessionEligible() }.getOrDefault(false)) {
            close()
            return false
        }
        return true
    }

    fun open(key: Key, remoteAddress: ByteArray): Connection {
        if (!checkSession()) return Connection.FAILED
        if (!matchesDestination(key, remoteAddress) || key.localPort !in 1..65535 ||
            key.remotePort !in 1..65535) return Connection.FAILED
        if (sockets.containsKey(key)) return pollConnect(key)
        if (sockets.size >= 16) return Connection.FAILED
        val channel = try { SocketChannel.open() } catch (_: Exception) { return Connection.FAILED }
        return try {
            check(service.protect(channel.socket()))
            network.bindSocket(channel.socket())
            channel.configureBlocking(false)
            check(checkSession())
            val ready = channel.connect(InetSocketAddress(destinations[key.hostIndex], key.remotePort))
            sockets[key] = Entry(channel, SystemClock.elapsedRealtime() + 15_000L, ready)
            if (ready) Connection.READY else Connection.CONNECTING
        } catch (_: Exception) {
            runCatching { channel.close() }
            Connection.FAILED
        }
    }

    /** Nonblocking completion. The worker must use readiness/deadline scheduling, not spin. */
    fun pollConnect(key: Key): Connection {
        if (!checkSession()) return Connection.FAILED
        val entry = sockets[key] ?: return Connection.FAILED
        if (entry.ready) return Connection.READY
        if (SystemClock.elapsedRealtime() >= entry.deadline) {
            remove(key)
            return Connection.FAILED
        }
        return try {
            entry.ready = entry.channel.finishConnect()
            if (entry.ready) Connection.READY else Connection.CONNECTING
        } catch (_: Exception) {
            remove(key)
            Connection.FAILED
        }
    }

    /** Caller supplies at most one relay-buffer-sized slice. Position advances only by actual I/O. */
    fun read(key: Key, buffer: ByteBuffer): Transfer {
        if (!checkSession() || buffer.isReadOnly || buffer.remaining() !in 1..4096) return Transfer.Failed
        val entry = sockets[key] ?: return Transfer.Failed
        if (!entry.ready) return Transfer.WouldBlock
        if (entry.eof) return Transfer.EndOfStream
        return try {
            when (val n = entry.channel.read(buffer)) {
                -1 -> { entry.eof = true; Transfer.EndOfStream }
                0 -> Transfer.WouldBlock
                else -> Transfer.Bytes(n)
            }
        } catch (_: Exception) {
            remove(key)
            Transfer.Failed
        }
    }

    fun write(key: Key, buffer: ByteBuffer): Transfer {
        if (!checkSession() || buffer.remaining() !in 1..4096) return Transfer.Failed
        val entry = sockets[key] ?: return Transfer.Failed
        if (entry.writeClosed) return Transfer.Failed
        if (!entry.ready) return Transfer.WouldBlock
        return try {
            val n = entry.channel.write(buffer)
            if (n == 0) Transfer.WouldBlock else Transfer.Bytes(n)
        } catch (_: Exception) {
            remove(key)
            Transfer.Failed
        }
    }

    /** Only called after the relay has drained its outbound bytes. Keeps read half alive. */
    fun shutdownWrite(key: Key): Boolean {
        if (!checkSession()) return false
        val entry = sockets[key] ?: return false
        if (!entry.ready) return false
        if (entry.writeClosed) return true
        return try {
            entry.channel.socket().shutdownOutput()
            entry.writeClosed = true
            true
        } catch (_: Exception) {
            remove(key)
            false
        }
    }

    fun remove(key: Key) {
        sockets.remove(key)?.let { runCatching { it.channel.close() } }
    }

    override fun close() {
        closed = true
        sockets.values.forEach { runCatching { it.channel.close() } }
        sockets.clear()
    }
}
