package com.appcontrol.pro.v2.vpnmode

import java.util.Base64

/**
 * Pure parser for WireGuard .conf files (the format free Proton /
 * Windscribe accounts hand out) plus conversion to the wireguard-go
 * UAPI text format. Unit-tested on the JVM.
 *
 * Supported: [Interface] PrivateKey, Address (comma list), DNS, MTU;
 * [Peer] PublicKey, PresharedKey, Endpoint, AllowedIPs,
 * PersistentKeepalive. One peer (the common free-account shape);
 * extra peers are reported as an error rather than silently dropped.
 */
data class WgPeer(
    val publicKeyB64: String,
    val presharedKeyB64: String?,
    val endpoint: String,
    val allowedIps: List<String>,
    val keepaliveSeconds: Int?,
)

data class WgConfig(
    val privateKeyB64: String,
    val addresses: List<String>,
    val dnsServers: List<String>,
    val mtu: Int?,
    val peer: WgPeer,
)

sealed interface WgParseResult {
    data class Ok(val config: WgConfig) : WgParseResult
    data class Error(val message: String) : WgParseResult
}

object WireGuardConfigParser {

    fun parse(text: String): WgParseResult {
        var section = ""
        var peerCount = 0
        val iface = HashMap<String, String>()
        val peer = HashMap<String, String>()
        for (raw in text.lineSequence()) {
            val line = raw.substringBefore("#").trim()
            if (line.isEmpty()) continue
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.trim('[', ']').trim().lowercase()
                if (section == "peer") peerCount++
                continue
            }
            val eq = line.indexOf('=')
            if (eq <= 0) continue
            val key = line.substring(0, eq).trim().lowercase()
            val value = line.substring(eq + 1).trim()
            when (section) {
                "interface" -> iface[key] = value
                "peer" -> peer[key] = value
            }
        }
        if (peerCount == 0) return WgParseResult.Error("No [Peer] section found.")
        if (peerCount > 1) return WgParseResult.Error("Multiple peers are not supported yet.")

        val privateKey = iface["privatekey"] ?: return WgParseResult.Error("Missing PrivateKey.")
        if (!isWgKey(privateKey)) return WgParseResult.Error("PrivateKey is not a valid WireGuard key.")
        val addresses = splitList(iface["address"])
        if (addresses.isEmpty()) return WgParseResult.Error("Missing Interface Address.")
        if (addresses.any { parseCidr(it) == null }) {
            return WgParseResult.Error("Interface Address contains an invalid CIDR entry.")
        }
        val publicKey = peer["publickey"] ?: return WgParseResult.Error("Missing peer PublicKey.")
        if (!isWgKey(publicKey)) return WgParseResult.Error("PublicKey is not a valid WireGuard key.")
        val preshared = peer["presharedkey"]
        if (preshared != null && !isWgKey(preshared)) {
            return WgParseResult.Error("PresharedKey is not a valid WireGuard key.")
        }
        val endpoint = peer["endpoint"] ?: return WgParseResult.Error("Missing peer Endpoint.")
        if (parseEndpoint(endpoint) == null) {
            return WgParseResult.Error("Endpoint must look like host:port.")
        }
        val allowedIps = splitList(peer["allowedips"]).ifEmpty { listOf("0.0.0.0/0", "::/0") }
        if (allowedIps.any { parseCidr(it) == null }) {
            return WgParseResult.Error("AllowedIPs contains an invalid CIDR entry.")
        }
        return WgParseResult.Ok(
            WgConfig(
                privateKeyB64 = privateKey,
                addresses = addresses,
                dnsServers = splitList(iface["dns"]),
                mtu = iface["mtu"]?.toIntOrNull()?.takeIf { it in 576..9000 },
                peer = WgPeer(
                    publicKeyB64 = publicKey,
                    presharedKeyB64 = preshared,
                    endpoint = endpoint,
                    allowedIps = allowedIps,
                    keepaliveSeconds = peer["persistentkeepalive"]?.toIntOrNull()?.takeIf { it >= 0 },
                ),
            ),
        )
    }

    /**
     * wireguard-go UAPI config text. Keys become hex; the endpoint host
     * must already be an IP literal (the service resolves hostnames
     * before calling this, because resolution must happen outside the
     * tunnel).
     */
    fun toUapi(config: WgConfig, resolvedEndpoint: String): String {
        val sb = StringBuilder()
        sb.append("private_key=").append(b64ToHex(config.privateKeyB64)).append('\n')
        sb.append("public_key=").append(b64ToHex(config.peer.publicKeyB64)).append('\n')
        config.peer.presharedKeyB64?.let {
            sb.append("preshared_key=").append(b64ToHex(it)).append('\n')
        }
        sb.append("endpoint=").append(resolvedEndpoint).append('\n')
        config.peer.keepaliveSeconds?.let {
            sb.append("persistent_keepalive_interval=").append(it).append('\n')
        }
        for (cidr in config.peer.allowedIps) {
            sb.append("allowed_ip=").append(cidr).append('\n')
        }
        return sb.toString()
    }

    /** (address, prefixLength) for "10.2.0.2/32" / "fd00::2/128". */
    fun parseCidr(cidr: String): Pair<String, Int>? {
        val slash = cidr.lastIndexOf('/')
        if (slash <= 0) return null
        val addr = cidr.substring(0, slash).trim()
        val prefix = cidr.substring(slash + 1).trim().toIntOrNull() ?: return null
        val isV6 = addr.contains(":")
        if (isV6) {
            if (prefix !in 0..128 || !VpnGateParser.isIpv6(addr)) return null
        } else {
            if (prefix !in 0..32 || !VpnGateParser.isIpv4(addr)) return null
        }
        return addr to prefix
    }

    /** (host, port) for "host:port" / "[ipv6]:port". */
    fun parseEndpoint(endpoint: String): Pair<String, Int>? {
        val e = endpoint.trim()
        if (e.startsWith("[")) {
            val close = e.indexOf(']')
            if (close < 0 || close + 1 >= e.length || e[close + 1] != ':') return null
            val host = e.substring(1, close)
            val port = e.substring(close + 2).toIntOrNull() ?: return null
            return if (port in 1..65535 && host.isNotEmpty()) host to port else null
        }
        val colon = e.lastIndexOf(':')
        if (colon <= 0) return null
        val host = e.substring(0, colon)
        val port = e.substring(colon + 1).toIntOrNull() ?: return null
        return if (port in 1..65535 && host.isNotBlank() && !host.contains(" ")) host to port else null
    }

    fun isWgKey(value: String): Boolean {
        val bytes = runCatching { Base64.getDecoder().decode(value.trim()) }.getOrNull()
            ?: return false
        return bytes.size == 32
    }

    fun b64ToHex(b64: String): String {
        val bytes = Base64.getDecoder().decode(b64.trim())
        return bytes.joinToString("") { "%02x".format(it) }
    }

    /** Parse tx_bytes/rx_bytes out of a wireguard-go UAPI get-config reply. */
    fun parseUapiStats(uapi: String): TrafficCounters? {
        var tx: Long? = null
        var rx: Long? = null
        for (raw in uapi.lineSequence()) {
            val line = raw.trim()
            when {
                line.startsWith("tx_bytes=") -> tx = line.removePrefix("tx_bytes=").toLongOrNull()
                line.startsWith("rx_bytes=") -> rx = line.removePrefix("rx_bytes=").toLongOrNull()
            }
        }
        return if (tx != null && rx != null) TrafficCounters(tx, rx) else null
    }

    private fun splitList(value: String?): List<String> =
        value?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() } ?: emptyList()
}
