package com.appcontrol.pro.v2.vpnmode

/**
 * "Never fake connected" (Jit 7 Dec 2026 21:52 IST refinement):
 * a VPN session counts as Connected ONLY when
 *  1. the tunnel transport reports established, AND
 *  2. a fresh HTTPS request explicitly through the encrypted
 *     tunnel's SOCKS5 path returns a public IP, AND
 *  3. the app's bundled offline GeoIP table places that exit IP in the
 *     SELECTED country.
 *
 * A GeoIP country mismatch means a mislabeled server: disconnect, mark
 * the server bad (long cooldown), try the next server in the SAME
 * country. GeoIP "unknown" is also a verification failure — connected
 * is never claimed on unknown.
 *
 * The verdict logic is pure and unit-tested; the network fetch lives in
 * [SocksIpVerifier].
 */
data class IpObservation(
    val ip: String?,
    /** ISO country from the bundled offline GeoIP table, when known. */
    val geoCountry: String?,
)

enum class VerificationVerdict {
    /** Exit IP seen and GeoIP confirms the selected country. */
    VERIFIED,

    /** GeoIP places the exit IP in a different country (mislabeled server). */
    COUNTRY_MISMATCH,

    /** GeoIP has no country for the exit IP: verification failure. */
    GEO_UNKNOWN,

    /** Exit IP equals the pre-connect public IP: traffic is not tunneled. */
    NOT_TUNNELED,

    /** IP-echo request failed: tunnel carries no usable traffic. */
    NO_TRAFFIC,
}

object IpVerification {

    fun evaluate(
        serverCountry: String,
        baselineIp: String?,
        observation: IpObservation,
    ): VerificationVerdict {
        val ip = observation.ip?.trim()?.takeIf { it.isNotEmpty() }
            ?: return VerificationVerdict.NO_TRAFFIC
        if (!VpnGateParser.isIpLiteral(ip)) return VerificationVerdict.NO_TRAFFIC
        if (baselineIp != null && sameIpLiteral(ip, baselineIp.trim())) {
            return VerificationVerdict.NOT_TUNNELED
        }
        val geo = observation.geoCountry?.uppercase()
            ?: return VerificationVerdict.GEO_UNKNOWN
        // Blank server country = WireGuard-import "discover" mode: the
        // config's country is whatever GeoIP verifies for the exit IP;
        // verification still requires a known GeoIP country and a
        // changed exit IP. Country lock then holds for reconnects
        // because the same config always exits in the same place.
        if (serverCountry.isBlank()) return VerificationVerdict.VERIFIED
        return if (geo == serverCountry.uppercase()) {
            VerificationVerdict.VERIFIED
        } else {
            VerificationVerdict.COUNTRY_MISMATCH
        }
    }

    fun isSuccess(verdict: VerificationVerdict): Boolean =
        verdict == VerificationVerdict.VERIFIED

    /** Reject non-routable, special-purpose and scoped addresses from live IP echoes. */
    internal fun isPublicExitLiteral(ip: String): Boolean {
        if ('%' in ip || !VpnGateParser.isIpLiteral(ip)) return false
        val bytes = java.net.InetAddress.getByName(ip).address.map { it.toInt() and 0xff }
        val a = bytes[0]
        val b = bytes[1]
        val c = bytes[2]
        if (bytes.size == 4) {
            return a !in setOf(0, 10, 127) && a < 224 &&
                !(a == 100 && b in 64..127) &&
                !(a == 169 && b == 254) &&
                !(a == 172 && b in 16..31) &&
                !(a == 192 && (b == 168 || (b == 0 && c in setOf(0, 2)) ||
                    (b == 88 && c == 99))) &&
                !(a == 198 && (b in 18..19 || (b == 51 && c == 100))) &&
                !(a == 203 && b == 0 && c == 113)
        }
        // Present IPv6 global unicast allocation is within 2000::/3.
        return a in 0x20..0x3f &&
            !(a == 0x20 && b == 0x01 && c == 0x0d && bytes[3] == 0xb8) &&
            !(a == 0x3f && b == 0xff && c < 0x10)
    }

    private fun sameIpLiteral(left: String, right: String): Boolean {
        if (left == right) return true
        if (!VpnGateParser.isIpLiteral(right)) return false
        return java.net.InetAddress.getByName(left.substringBefore('%')) ==
            java.net.InetAddress.getByName(right.substringBefore('%'))
    }

    /** Extract a bare IP literal from an IP-echo response body. */
    fun parseEchoResponse(body: String): String? {
        val trimmed = body.trim()
        // Plain-text endpoints return just the IP.
        if (VpnGateParser.isIpLiteral(trimmed)) return trimmed
        // JSON endpoints: {"ip":"203.0.113.7"} — extract without a JSON dep.
        val match = Regex(""""ip"\s*:\s*"([^"]+)"""").find(body) ?: return null
        val candidate = match.groupValues[1].trim()
        return candidate.takeIf { VpnGateParser.isIpLiteral(it) }
    }
}

/** Port used by the failover engine; faked in unit tests. */
interface IpVerifierPort {
    /** Observe the current public exit IP (through the tunnel, if up). */
    suspend fun observe(): IpObservation
}
