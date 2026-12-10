package com.appcontrol.pro.v2.vpnmode

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.Socket
import java.net.SocketTimeoutException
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
 * - Imported WireGuard endpoints: connected-UDP probe — an ICMP
 *   port-unreachable means dead; silence means probably alive
 *   (WireGuard never replies to unauthenticated packets).
 *
 * Probe sockets are protect()ed so they bypass the TUN while a
 * tunnel is up (reconnect probing). Probing is bounded by
 * [ProbeRanking.probeAll] (concurrency + timeouts); Riseup's small
 * gateway set is probed gently (one TCP connect per gateway).
 */
class AndroidServerProber(
    private val protectDatagram: (DatagramSocket) -> Boolean,
    private val protectSocket: (Socket) -> Boolean,
    private val timeoutMs: Int = 2_500,
) : ServerProber {

    override suspend fun probe(server: VpnServer): ProbeResult? {
        return withContext(Dispatchers.IO) {
            runCatching {
                val address = InetAddress.getByName(server.endpointHost)
                when {
                    server.protocol == TunnelProtocol.WIREGUARD ->
                        probeWireGuard(server, address, server.endpointPort)
                    server.source == ServerSource.RISEUP ->
                        probeTcp(server, address, 1194)
                    server.endpointUdp ->
                        probeUdpOpenVpn(server, address, server.endpointPort)
                    else ->
                        probeTcp(server, address, server.endpointPort)
                }
            }.getOrElse { ProbeResult(server.id, reachable = false, latencyMs = null) }
        }
    }

    private fun probeTcp(server: VpnServer, address: InetAddress, port: Int): ProbeResult {
        val socket = Socket()
        return try {
            runCatching { protectSocket(socket) }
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

    private fun probeUdpOpenVpn(server: VpnServer, address: InetAddress, port: Int): ProbeResult {
        val socket = DatagramSocket()
        return try {
            runCatching { protectDatagram(socket) }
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

    private fun probeWireGuard(server: VpnServer, address: InetAddress, port: Int): ProbeResult {
        val socket = DatagramSocket()
        return try {
            runCatching { protectDatagram(socket) }
            socket.soTimeout = timeoutMs
            socket.connect(address, port)
            // One zero byte: WireGuard drops it silently; a dead port
            // answers with ICMP port-unreachable on connected UDP.
            socket.send(DatagramPacket(byteArrayOf(0), 1))
            val buffer = ByteArray(64)
            try {
                socket.receive(DatagramPacket(buffer, buffer.size))
                ProbeResult(server.id, reachable = true, latencyMs = null)
            } catch (e: PortUnreachableException) {
                ProbeResult(server.id, reachable = false, latencyMs = null)
            } catch (e: SocketTimeoutException) {
                ProbeResult(server.id, reachable = true, latencyMs = null)
            }
        } catch (e: Exception) {
            ProbeResult(server.id, reachable = false, latencyMs = null)
        } finally {
            runCatching { socket.close() }
        }
    }
}
