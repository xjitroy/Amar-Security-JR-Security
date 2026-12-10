package com.appcontrol.pro.v2.feeds

/**
 * Pure IPv4 / IPv6 / CIDR / hostname helpers for the threat-feed engine.
 *
 * IPv4 addresses are unsigned 32-bit values in a [Long] (0 .. 4294967295).
 * IPv6 addresses are 128-bit values in a ([Long] hi, [Long] lo) pair,
 * compared with unsigned semantics ([Long.compareUnsigned]). Both forms
 * store cleanly in SQLite INTEGER columns and binary-search in memory.
 */
object IpMath {

    /** One inclusive IPv4 interval [start]..[end] (unsigned 32-bit in Longs). */
    data class IpRange(val start: Long, val end: Long) {
        init {
            require(start in 0..IPV4_MAX && end in start..IPV4_MAX) {
                "Invalid IPv4 range $start..$end"
            }
        }

        fun contains(ip: Long): Boolean = ip in start..end
    }

    /** One inclusive IPv6 interval (128-bit start/end as hi/lo pairs). */
    data class Ip6Range(
        val startHi: Long,
        val startLo: Long,
        val endHi: Long,
        val endLo: Long,
    ) {
        init {
            require(compare6(startHi, startLo, endHi, endLo) <= 0) {
                "Invalid IPv6 range"
            }
        }

        fun contains(hi: Long, lo: Long): Boolean =
            compare6(startHi, startLo, hi, lo) <= 0 && compare6(hi, lo, endHi, endLo) <= 0
    }

    const val IPV4_MAX: Long = 0xFFFF_FFFFL

    // -----------------------------------------------------------------------
    // IPv4
    // -----------------------------------------------------------------------

    /**
     * Parses a dotted-quad IPv4 literal to its unsigned 32-bit value.
     * Returns null for anything that is not a strict dotted quad
     * (each octet 0–255, decimal digits only, no leading zeros).
     */
    fun parseIpv4(text: String?): Long? {
        if (text.isNullOrBlank()) return null
        val parts = text.trim().split('.')
        if (parts.size != 4) return null
        var value = 0L
        for (part in parts) {
            if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) return null
            // Reject leading zeros ("010") — ambiguous (octal in some parsers).
            if (part.length > 1 && part[0] == '0') return null
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            value = (value shl 8) or octet.toLong()
        }
        return value
    }

    fun isIpv4(text: String?): Boolean = parseIpv4(text) != null

    /** Formats an unsigned 32-bit value back to dotted-quad text. */
    fun formatIpv4(value: Long): String {
        require(value in 0..IPV4_MAX) { "IPv4 value out of range: $value" }
        return "${(value shr 24) and 0xFF}.${(value shr 16) and 0xFF}." +
            "${(value shr 8) and 0xFF}.${value and 0xFF}"
    }

    /**
     * Parses `a.b.c.d/prefix` (prefix 0–32) or a bare IPv4 address (/32)
     * into an inclusive [IpRange]. Host bits are masked off, so
     * `10.0.0.5/24` yields 10.0.0.0–10.0.0.255. Null when unparseable.
     */
    fun parseCidr(text: String?): IpRange? {
        if (text.isNullOrBlank()) return null
        val trimmed = text.trim()
        val slash = trimmed.indexOf('/')
        val ipPart = if (slash >= 0) trimmed.substring(0, slash) else trimmed
        val ip = parseIpv4(ipPart) ?: return null
        val prefix = if (slash >= 0) {
            trimmed.substring(slash + 1).trim().toIntOrNull() ?: return null
        } else {
            32
        }
        if (prefix !in 0..32) return null
        val mask = if (prefix == 0) 0L else (IPV4_MAX shl (32 - prefix)) and IPV4_MAX
        val start = ip and mask
        val end = start or (IPV4_MAX xor mask)
        return IpRange(start, end)
    }

    // -----------------------------------------------------------------------
    // IPv6
    // -----------------------------------------------------------------------

    /** Unsigned 128-bit comparison of (hi, lo) pairs. */
    fun compare6(aHi: Long, aLo: Long, bHi: Long, bLo: Long): Int {
        val hi = java.lang.Long.compareUnsigned(aHi, bHi)
        return if (hi != 0) hi else java.lang.Long.compareUnsigned(aLo, bLo)
    }

    /**
     * Parses an IPv6 literal (full, `::`-compressed, or IPv4-embedded tail
     * such as `::ffff:1.2.3.4`) into a (hi, lo) pair. Null when invalid.
     * Zone ids (`fe80::1%eth0`) are rejected.
     */
    fun parseIpv6(text: String?): Pair<Long, Long>? {
        if (text.isNullOrBlank()) return null
        var input = text.trim().lowercase()
        if (input.startsWith("[") && input.endsWith("]")) {
            input = input.substring(1, input.length - 1)
        }
        if ('%' in input || ':' !in input) return null

        // IPv4-embedded tail: replace with two hex groups.
        if ('.' in input) {
            val lastColon = input.lastIndexOf(':')
            if (lastColon < 0) return null
            val v4 = parseIpv4(input.substring(lastColon + 1)) ?: return null
            val hiGroup = ((v4 shr 16) and 0xFFFF).toString(16)
            val loGroup = (v4 and 0xFFFF).toString(16)
            input = input.substring(0, lastColon + 1) + hiGroup + ":" + loGroup
        }

        val doubleColon = input.indexOf("::")
        val groups: List<Int> = if (doubleColon >= 0) {
            if (input.indexOf("::", doubleColon + 2) >= 0) return null
            val left = input.substring(0, doubleColon)
            val right = input.substring(doubleColon + 2)
            val leftGroups = if (left.isEmpty()) emptyList() else left.split(':').map { parseGroup(it) ?: return null }
            val rightGroups = if (right.isEmpty()) emptyList() else right.split(':').map { parseGroup(it) ?: return null }
            val missing = 8 - leftGroups.size - rightGroups.size
            if (missing < 1) return null
            leftGroups + List(missing) { 0 } + rightGroups
        } else {
            val parts = input.split(':')
            if (parts.size != 8) return null
            parts.map { parseGroup(it) ?: return null }
        }
        if (groups.size != 8) return null
        var hi = 0L
        var lo = 0L
        for (i in 0..3) hi = (hi shl 16) or groups[i].toLong()
        for (i in 4..7) lo = (lo shl 16) or groups[i].toLong()
        return hi to lo
    }

    private fun parseGroup(text: String): Int? {
        if (text.isEmpty() || text.length > 4) return null
        return text.toIntOrNull(16)
    }

    fun isIpv6(text: String?): Boolean = parseIpv6(text) != null

    /** Formats a (hi, lo) pair as a compressed IPv6 literal (RFC 5952 style). */
    fun formatIpv6(hi: Long, lo: Long): String {
        val groups = IntArray(8)
        for (i in 0..3) groups[i] = ((hi shr (48 - 16 * i)) and 0xFFFF).toInt()
        for (i in 0..3) groups[4 + i] = ((lo shr (48 - 16 * i)) and 0xFFFF).toInt()
        // Longest run of zero groups (length ≥2) compresses to "::".
        var bestStart = -1
        var bestLen = 0
        var runStart = -1
        var runLen = 0
        for (i in 0..8) {
            if (i < 8 && groups[i] == 0) {
                if (runStart < 0) runStart = i
                runLen++
            } else {
                if (runLen > bestLen) {
                    bestLen = runLen
                    bestStart = runStart
                }
                runStart = -1
                runLen = 0
            }
        }
        if (bestLen < 2) {
            return groups.joinToString(":") { it.toString(16) }
        }
        val left = groups.slice(0 until bestStart).joinToString(":") { it.toString(16) }
        val right = groups.slice(bestStart + bestLen until 8).joinToString(":") { it.toString(16) }
        return when {
            left.isEmpty() && right.isEmpty() -> "::"
            left.isEmpty() -> "::$right"
            right.isEmpty() -> "$left::"
            else -> "$left::$right"
        }
    }

    /**
     * Parses an IPv6 CIDR (`2001:db8::/32`) or bare IPv6 address (/128)
     * into an inclusive [Ip6Range]. Host bits are masked off.
     */
    fun parseCidr6(text: String?): Ip6Range? {
        if (text.isNullOrBlank()) return null
        val trimmed = text.trim()
        val slash = trimmed.indexOf('/')
        val ipPart = if (slash >= 0) trimmed.substring(0, slash) else trimmed
        val (hi, lo) = parseIpv6(ipPart) ?: return null
        val prefix = if (slash >= 0) {
            trimmed.substring(slash + 1).trim().toIntOrNull() ?: return null
        } else {
            128
        }
        if (prefix !in 0..128) return null
        val (maskHi, maskLo) = when {
            prefix == 0 -> 0L to 0L
            prefix < 64 -> ((-1L shl (64 - prefix))) to 0L
            prefix == 64 -> -1L to 0L
            else -> -1L to (-1L shl (128 - prefix))
        }
        val startHi = hi and maskHi
        val startLo = lo and maskLo
        val endHi = startHi or maskHi.inv()
        val endLo = startLo or maskLo.inv()
        return Ip6Range(startHi, startLo, endHi, endLo)
    }

    // -----------------------------------------------------------------------
    // Hostnames / URLs
    // -----------------------------------------------------------------------

    /**
     * Normalizes a hostname for matching: lowercase, trailing dot stripped,
     * port stripped, IPv6 brackets stripped. Returns null when the input
     * cannot be a hostname or IP literal (blank, spaces, URL leftovers).
     * IP literals pass through (IPv6 re-formatted canonically) so callers
     * can route them to IP matching.
     */
    fun normalizeHost(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        var host = raw.trim().lowercase()
        val schemeIdx = host.indexOf("://")
        if (schemeIdx >= 0) host = host.substring(schemeIdx + 3)
        host = host.substringBefore('/').substringBefore('?').substringBefore('#')
        if ('@' in host) host = host.substringAfterLast('@')
        if (host.startsWith("[")) {
            val close = host.indexOf(']')
            if (close < 0) return null
            val inside = host.substring(1, close)
            val parsed = parseIpv6(inside) ?: return null
            return formatIpv6(parsed.first, parsed.second)
        }
        val colonCount = host.count { it == ':' }
        if (colonCount == 1) {
            val portPart = host.substringAfter(':')
            if (portPart.isNotEmpty() && portPart.all { it.isDigit() }) {
                host = host.substringBefore(':')
            }
        }
        host = host.trimEnd('.')
        if (host.isEmpty() || host.any { it.isWhitespace() }) return null
        if (':' in host) {
            val parsed = parseIpv6(host) ?: return null
            return formatIpv6(parsed.first, parsed.second)
        }
        if (isIpv4(host)) return host
        val labels = host.split('.')
        if (labels.any { it.isEmpty() || it.length > 63 }) return null
        val labelOk = labels.all { label ->
            label.first().isLetterOrDigit() && label.last().isLetterOrDigit() &&
                label.all { it.isLetterOrDigit() || it == '-' || it == '_' }
        }
        return if (labelOk) host else null
    }

    /**
     * Extracts the host from a URL (`scheme://[user@]host[:port]/path`).
     * Pure string parsing; malformed feed URLs degrade to null.
     */
    fun hostFromUrl(url: String?): String? {
        if (url.isNullOrBlank()) return null
        var rest = url.trim()
        val schemeIdx = rest.indexOf("://")
        if (schemeIdx >= 0) rest = rest.substring(schemeIdx + 3)
        rest = rest.trimStart('/')
        return normalizeHost(rest)
    }

    /**
     * Parent-domain chain for [host], most specific first:
     * `a.b.evil.com` → [a.b.evil.com, b.evil.com, evil.com]. Stops at two
     * labels so a bare TLD is never matched. IP literals yield themselves.
     */
    fun hostChain(host: String): List<String> {
        val normalized = normalizeHost(host) ?: return emptyList()
        if (isIpv4(normalized) || ':' in normalized) return listOf(normalized)
        val labels = normalized.split('.')
        if (labels.size < 2) return listOf(normalized)
        return (0..labels.size - 2).map { i -> labels.drop(i).joinToString(".") }
    }
}
