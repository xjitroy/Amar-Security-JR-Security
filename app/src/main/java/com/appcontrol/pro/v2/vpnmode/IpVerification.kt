package com.appcontrol.pro.v2.vpnmode

/**
 * "Never fake connected" (Jit 7 Dec 2026 21:52 IST refinement):
 * a VPN session counts as Connected ONLY when
 *  1. the tunnel transport reports established, AND
 *  2. a lightweight IP-echo HTTPS request — which necessarily travels
 *     through the tunnel because VPN Mode does not disallow Amar's own
 *     package — returns a public IP, AND
 *  3. the app's bundled offline GeoIP table places that exit IP in the
 *     SELECTED country.
 *
 * A GeoIP country mismatch means a mislabeled server: disconnect, mark
 * the server bad (long cooldown), try the next server in the SAME
 * country. GeoIP "unknown" is also a verification failure — connected
 * is never claimed on unknown.
 *
 * The verdict logic is pure and unit-tested; the network fetch lives in
 * [HttpIpVerifier].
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
        if (baselineIp != null && ip == baselineIp) {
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
