package com.appcontrol.pro.v2.vpnmode

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.random.Random

/**
 * Reachability prober for the merged pool (parallel pre-probing so
 * the first full connect usually succeeds):
 *
 * - VPN Gate UDP remotes: OpenVPN hard-reset ping → server hard-reset
 *   reply (real OpenVPN reachability + latency, no auth).
 * - VPN Gate TCP remotes / Riseup gateways: TCP connect latency
 *   (Riseup gateways listen on TCP 1194 too; a hard-reset probe could
 *   be dropped by tls-auth, so TCP connect is the honest probe).
 * - Imported WireGuard endpoints are not probed: they do not answer
 *   unauthenticated traffic; silence proves nothing.
 *
 * Probe sockets are protect()ed so they bypass the TUN while a
 * tunnel is up (reconnect probing). Probing is bounded by
 * [ProbeRanking.probeAll] (concurrency + timeouts); Riseup's small
 * gateway set is probed gently (one TCP connect per gateway).
 */
class AndroidServerProber(
    private val protectDatagram: (DatagramSocket) -> Boolean,
    private val protectSocket: (Socket) -> Boolean,
    private val timeoutMs: Int = 800,
) : ServerProber {

    override suspend fun probe(server: VpnServer): ProbeResult? {
        if (server.protocol == TunnelProtocol.WIREGUARD) return null
        return cancellableNetworkIo { cleanup ->
            val address = InetAddress.getByName(server.endpointHost)
            when {
                server.source == ServerSource.RISEUP -> probeTcp(server, address, 1194, cleanup)
                server.endpointUdp -> probeUdpOpenVpn(server, address, server.endpointPort, cleanup)
                else -> probeTcp(server, address, server.endpointPort, cleanup)
            }
        }
    }

    private fun probeTcp(
        server: VpnServer, address: InetAddress, port: Int, cleanup: (() -> Unit) -> Boolean,
    ): ProbeResult? {
        val socket = Socket()
        return try {
            if (!cleanup { socket.close() } || !protectSocket(socket)) return null
            val started = System.nanoTime()
            socket.connect(InetSocketAddress(address, port), timeoutMs)
            val latency = ((System.nanoTime() - started) / 1_000_000).toInt()
            ProbeResult(server.id, reachable = true, latencyMs = latency.coerceAtLeast(1))
        } catch (e: Exception) {
            ProbeResult(server.id, reachable = false, latencyMs = null)
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun probeUdpOpenVpn(
        server: VpnServer, address: InetAddress, port: Int, cleanup: (() -> Unit) -> Boolean,
    ): ProbeResult? {
        val socket = DatagramSocket()
        return try {
            if (!cleanup { socket.close() } || !protectDatagram(socket)) return null
            socket.connect(address, port)
            socket.soTimeout = timeoutMs
            val ping = OvpnProbePacket.buildHardResetClient(Random.nextLong())
            val started = System.nanoTime()
            socket.send(DatagramPacket(ping, ping.size, address, port))
            val buffer = ByteArray(2048)
            val reply = DatagramPacket(buffer, buffer.size)
            socket.receive(reply)
            val latency = ((System.nanoTime() - started) / 1_000_000).toInt()
            val reachable = OvpnProbePacket.isHardResetServerResponse(buffer, reply.length)
            ProbeResult(
                server.id,
                reachable = reachable,
                latencyMs = if (reachable) latency.coerceAtLeast(1) else null,
            )
        } catch (e: Exception) {
            ProbeResult(server.id, reachable = false, latencyMs = null)
        } finally {
            runCatching { socket.close() }
        }
    }

}
