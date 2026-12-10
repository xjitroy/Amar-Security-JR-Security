package com.appcontrol.pro.v2.vpnmode

import java.util.Base64

/**
 * Pure parsers for the VPN Gate public server list and for the OpenVPN
 * profiles inside it. No Android dependencies — unit-tested on the JVM.
 *
 * VPN Gate CSV API (https://www.vpngate.net/api/iphone/):
 * ```
 * *vpn_servers
 * #HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,
 *  Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,
 *  OpenVPN_ConfigData_Base64
 * public-vpn-192,219.100.37.209,2940710,18,173036351,Japan,JP,...
 * ```
 * Operator/Message are free text and may contain commas, so rows are
 * parsed with a real CSV reader and, when a row has extra fields, the
 * surplus is folded into Message (the base64 config is always last).
 */

data class OvpnRemote(val host: String, val port: Int, val proto: String)

object VpnGateParser {

    /** VPN Gate's public username/password for auth-user-pass profiles. */
    const val VPNGATE_USERNAME: String = "vpn"
    const val VPNGATE_PASSWORD: String = "vpn"

    private val EXPECTED_COLUMNS = listOf(
        "HostName", "IP", "Score", "Ping", "Speed", "CountryLong",
        "CountryShort", "NumVpnSessions", "Uptime", "TotalUsers",
        "TotalTraffic", "LogType", "Operator", "Message",
        "OpenVPN_ConfigData_Base64",
    )

    fun parseVpnGateCsv(text: String): List<VpnServer> {
        val lines = text.lineSequence()
            .map { it.trimEnd('\r') }
            .filter { it.isNotBlank() }
            .toList()
        val headerIdx = lines.indexOfFirst { it.startsWith("#HostName") }
        if (headerIdx < 0) return emptyList()
        val header = splitCsvLine(lines[headerIdx].removePrefix("#"))
        val col = EXPECTED_COLUMNS.associateWith { name ->
            header.indexOfFirst { it.trim().equals(name, ignoreCase = true) }
        }
        if (col.values.any { it < 0 }) return emptyList()

        val out = ArrayList<VpnServer>()
        for (i in headerIdx + 1 until lines.size) {
            val line = lines[i]
            if (line.startsWith("*") || line.startsWith("#")) continue
            parseRow(line, col)?.let(out::add)
        }
        return out
    }

    private fun parseRow(line: String, col: Map<String, Int>): VpnServer? {
        val fields = splitCsvLine(line)
        val expected = EXPECTED_COLUMNS.size
        if (fields.size < expected) return null
        fun field(name: String): String {
            val idx = col.getValue(name)
            return when {
                // Surplus commas belong to Message; config stays last.
                fields.size > expected && name == "OpenVPN_ConfigData_Base64" -> fields.last()
                fields.size > expected && name == "Message" ->
                    fields.subList(idx, fields.size - 1).joinToString(",")
                else -> fields[idx]
            }.trim()
        }

        val ip = field("IP")
        if (!isIpLiteral(ip)) return null
        val configText = decodeConfig(field("OpenVPN_ConfigData_Base64")) ?: return null
        if (parseRemote(configText) == null) return null

        val countryShort = field("CountryShort").uppercase()
        if (countryShort.length != 2) return null
        val pingRaw = field("Ping").toIntOrNull()
        val needsAuth = configNeedsAuth(configText)
        val remote = parseRemote(configText)
        return VpnServer(
            hostName = field("HostName").ifBlank { ip },
            ip = ip,
            score = field("Score").toLongOrNull() ?: 0L,
            pingMs = pingRaw?.takeIf { it >= 0 },
            speedBps = field("Speed").toLongOrNull() ?: 0L,
            countryLong = field("CountryLong").ifBlank { countryShort },
            countryShort = countryShort,
            sessions = field("NumVpnSessions").toIntOrNull() ?: 0,
            operator = field("Operator"),
            logType = field("LogType"),
            configText = configText,
            username = if (needsAuth) VPNGATE_USERNAME else null,
            password = if (needsAuth) VPNGATE_PASSWORD else null,
            source = ServerSource.VPNGATE,
            protocol = TunnelProtocol.OPENVPN,
            endpointHost = remote?.host ?: ip,
            endpointPort = remote?.port ?: 1194,
            endpointUdp = remote?.proto?.startsWith("tcp") != true,
        )
    }

    fun decodeConfig(base64: String): String? {
        val cleaned = base64.filter { !it.isWhitespace() }
        if (cleaned.isEmpty()) return null
        val bytes = runCatching { Base64.getMimeDecoder().decode(cleaned) }.getOrNull()
            ?: runCatching { Base64.getDecoder().decode(cleaned) }.getOrNull()
            ?: return null
        val text = bytes.toString(Charsets.UTF_8)
        return text.takeIf { it.contains("remote", ignoreCase = true) }
    }

    /** True when the profile asks for username/password auth. */
    fun configNeedsAuth(configText: String): Boolean =
        configText.lineSequence().any { raw ->
            val line = raw.trim()
            line.startsWith("auth-user-pass", ignoreCase = true) &&
                !line.contains("<") // inline <auth-user-pass> block carries creds
        }

    /** First `remote host port [proto]` + `proto` directive, if present. */
    fun parseRemote(configText: String): OvpnRemote? {
        var proto = "udp"
        var remote: OvpnRemote? = null
        for (raw in configText.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            val parts = line.split(Regex("\\s+"))
            when (parts[0].lowercase()) {
                "proto" -> if (parts.size >= 2) proto = parts[1].lowercase()
                "remote" -> if (remote == null && parts.size >= 2) {
                    val port = parts.getOrNull(2)?.toIntOrNull() ?: 1194
                    val p = parts.getOrNull(3)?.lowercase() ?: proto
                    remote = OvpnRemote(parts[1], port, p)
                }
            }
        }
        return remote
    }

    /**
     * RFC-4180-ish single-line CSV splitter: quoted fields, doubled
     * quotes, commas inside quotes. VPN Gate rows are single-line.
     */
    fun splitCsvLine(line: String): List<String> {
        val out = ArrayList<String>()
        val sb = StringBuilder()
        var inQuotes = false
        var i = 0
        while (i < line.length) {
            val c = line[i]
            when {
                inQuotes && c == '"' -> {
                    if (i + 1 < line.length && line[i + 1] == '"') {
                        sb.append('"'); i += 2
                    } else {
                        inQuotes = false; i++
                    }
                }
                !inQuotes && c == '"' && sb.isEmpty() -> {
                    inQuotes = true; i++
                }
                !inQuotes && c == ',' -> {
                    out += sb.toString(); sb.setLength(0); i++
                }
                else -> {
                    sb.append(c); i++
                }
            }
        }
        out += sb.toString()
        return out
    }

    fun isIpLiteral(value: String): Boolean = isIpv4(value) || isIpv6(value)

    fun isIpv4(value: String): Boolean {
        val parts = value.split(".")
        if (parts.size != 4) return false
        return parts.all { p ->
            p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } &&
                (p.toIntOrNull() ?: -1) in 0..255 && (p.length == 1 || !p.startsWith("0"))
        }
    }

    fun isIpv6(value: String): Boolean {
        if (!value.contains(":")) return false
        val v = value.substringBefore("%")
        if (v.count { it == ':' } < 2) return false
        return runCatching { java.net.InetAddress.getByName(v) }.isSuccess &&
            v.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
    }
}
