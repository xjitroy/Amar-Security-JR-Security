package com.appcontrol.pro.v2.vpnmode

import androidx.compose.runtime.Immutable

/**
 * Unified Security Engine egress model (v2.1, Jit 7 Dec 2026
 * 22:04–22:11 IST). ONE VpnService pipeline: routed app traffic →
 * Rust inspection engine (app detection, GeoIP, threat analysis,
 * firewall) → egress. Egress is either:
 *
 *  - [EgressSelection.Direct]: Network Monitoring only — traffic
 *    exits on the phone's own connection, IP unchanged, no server.
 *  - [EgressSelection.Country]: Global VPN — the same inspected
 *    traffic exits through an encrypted tunnel to a server in the
 *    selected country. Monitoring and threat detection keep running.
 *
 * There is no mode switch that turns monitoring off. Server sources
 * are free and signup-free only (VPN Gate + Riseup); connecting never
 * requires visiting a website or creating an account. An optional
 * user-imported config may join the pool but is never required.
 *
 * State classes live in this package (not V2State.kt) per the v2.1
 * file-ownership split; TrackingViewModel exposes them as StateFlows.
 */

/** What the user picked for egress. Inspection always runs. */
sealed interface EgressSelection {
    /** Network Monitoring only (local egress, IP unchanged). */
    data object Direct : EgressSelection

    /** Global VPN tunnel to [countryCode] (ISO 3166-1 alpha-2). */
    data class Country(val countryCode: String) : EgressSelection
}

enum class ServerSource {
    /** VPN Gate public relays (University of Tsukuba). Volunteer-run. */
    VPNGATE,

    /** Riseup VPN (LEAP EIP, donation-funded nonprofit). Known operator. */
    RISEUP,

    /** Optional config the user imported themselves. Never required. */
    IMPORTED,
}

/** Trust label shown per server; drives ranking preference + warnings. */
enum class TrustLabel {
    /** Operated by a known organization (Riseup). */
    KNOWN_OPERATOR,

    /** Volunteer-run relay (VPN Gate). Privacy warning applies. */
    VOLUNTEER,

    /** The user's own imported config. */
    USER_IMPORTED,
}

enum class TunnelProtocol { OPENVPN, WIREGUARD }

/**
 * One connectable server in the merged pool. [configText] is the
 * OpenVPN profile (VPN Gate / Riseup-built / imported .ovpn) or the
 * WireGuard .conf text (imported). Never logged.
 *
 * [configVariants] holds alternate OpenVPN profiles for the same
 * server (Riseup transports: udp/1194, udp/53, tcp/1194, tcp/80,
 * tcp/53) tried in order inside one attempt.
 */
data class VpnServer(
    val hostName: String,
    val ip: String,
    /** Source quality score (VPN Gate Score; 0 for Riseup/imports). */
    val score: Long,
    /** Source-measured ping in ms; null when unmeasured. */
    val pingMs: Int?,
    /** Advertised speed, bits/sec (0 when unknown). */
    val speedBps: Long,
    val countryLong: String,
    val countryShort: String,
    val sessions: Int,
    /** Operator name shown in UI (VPN Gate Operator / "Riseup"). */
    val operator: String,
    /** VPN Gate LogType (e.g. "2weeks"); empty for other sources. */
    val logType: String = "",
    val configText: String,
    val configVariants: List<String> = emptyList(),
    val username: String?,
    val password: String?,
    val source: ServerSource,
    val protocol: TunnelProtocol = TunnelProtocol.OPENVPN,
    /** Endpoint for probing (OpenVPN remote / WireGuard endpoint). */
    val endpointHost: String = ip,
    val endpointPort: Int = 1194,
    val endpointUdp: Boolean = true,
) {
    val id: String get() = "$source:$hostName:$ip"

    val trust: TrustLabel
        get() = when (source) {
            ServerSource.RISEUP -> TrustLabel.KNOWN_OPERATOR
            ServerSource.VPNGATE -> TrustLabel.VOLUNTEER
            ServerSource.IMPORTED -> TrustLabel.USER_IMPORTED
        }

    /** All OpenVPN profiles to try for this server, best first. */
    val openVpnProfiles: List<String>
        get() = if (configVariants.isEmpty()) listOf(configText) else configVariants
}

/** UI-safe server row (no config text). */
@Immutable
data class VpnServerUi(
    val id: String,
    val hostName: String,
    val ip: String,
    val pingMs: Int?,
    val speedLabel: String,
    val score: Long,
    val sessions: Int,
    val operator: String,
    val logType: String,
    val source: ServerSource,
    val trust: TrustLabel,
    val protocol: TunnelProtocol,
)

@Immutable
data class CountryServers(
    val code: String,
    /** English display name (Locale-derived at build time). */
    val name: String,
    val servers: List<VpnServerUi>,
) {
    val count: Int get() = servers.size
    val available: Boolean get() = servers.isNotEmpty()
    val bestPingMs: Int? get() = servers.mapNotNull { it.pingMs }.minOrNull()
    val hasKnownOperator: Boolean get() = servers.any { it.trust == TrustLabel.KNOWN_OPERATOR }
}

/**
 * Country list derivation for the picker: Canada, US, India pinned
 * first (Jit's original three — always shown, even at count 0 with an
 * honest "no server right now" state), then every other country in
 * the merged pool sorted by server count (popular first), then name.
 * Zero-server non-pinned countries are hidden (they are not in the
 * pool). Pure — unit-tested.
 */
object CountryList {
    val PINNED: List<String> = listOf("CA", "US", "IN")

    fun derive(
        poolByCountry: Map<String, List<VpnServerUi>>,
        nameOf: (String) -> String,
    ): List<CountryServers> {
        val pinned = PINNED.map { code ->
            CountryServers(
                code = code,
                name = nameOf(code),
                servers = poolByCountry[code].orEmpty(),
            )
        }
        val others = poolByCountry.entries
            .filter { (code, servers) -> code !in PINNED && servers.isNotEmpty() }
            .map { (code, servers) -> CountryServers(code, nameOf(code), servers) }
            .sortedWith(
                compareByDescending<CountryServers> { it.count }
                    .thenBy { it.name.lowercase() },
            )
        return pinned + others
    }

    /** Case-insensitive filter over code + display names (EN/BN). */
    fun filter(
        countries: List<CountryServers>,
        query: String,
        localizedNameOf: (String) -> String,
    ): List<CountryServers> {
        val q = query.trim().lowercase()
        if (q.isEmpty()) return countries
        return countries.filter { country ->
            country.code.lowercase().contains(q) ||
                country.name.lowercase().contains(q) ||
                localizedNameOf(country.code).lowercase().contains(q)
        }
    }
}

/** Why the retry loop is waiting between rounds. */
enum class WaitingReason {
    /** The locked country currently has no servers (locked search). */
    NO_SERVERS,

    /** Every server in the country is in failure cooldown. */
    ALL_COOLING_DOWN,

    /** Backoff between full failover rounds. */
    ROUND_BACKOFF,
}

/**
 * Live egress session state. "Connected" is only ever set after the
 * tunnel exit IP geolocates to the locked country (DB-IP GeoIP).
 */
sealed interface VpnSessionState {
    /** Monitoring-only egress (or engine off). No tunnel attempt runs. */
    data object Idle : VpnSessionState

    data class Connecting(
        val countryCode: String,
        val countryName: String,
        val serverHost: String,
        /** 1-based attempt number within the current round; 0 = probing. */
        val attempt: Int,
        val total: Int,
        /** 0-based failover round (0 = first pass through the list). */
        val round: Int,
        /** Best measured ping of the server being tried (v2.1.1). */
        val bestPingMs: Int? = null,
    ) : VpnSessionState

    data class Verifying(
        val countryCode: String,
        val countryName: String,
        val serverHost: String,
        val attempt: Int,
        val total: Int,
    ) : VpnSessionState

    data class Connected(
        val countryCode: String,
        val countryName: String,
        val serverHost: String,
        val publicIp: String,
        /** GeoIP-confirmed exit country (equals [countryCode]). */
        val verifiedCountry: String,
        val sinceMs: Long,
        val txBytes: Long,
        val rxBytes: Long,
        val source: ServerSource,
        /** Measured ping of the connected server (v2.1.1). */
        val pingMs: Int? = null,
    ) : VpnSessionState

    data class Reconnecting(
        val countryCode: String,
        val countryName: String,
        val attempt: Int,
        val total: Int,
        val round: Int,
    ) : VpnSessionState

    data class Waiting(
        val countryCode: String,
        val countryName: String,
        val reason: WaitingReason,
        val retryInMs: Long,
        val round: Int,
    ) : VpnSessionState

    data class Failed(val message: String) : VpnSessionState
}

/** Everything the Network Intelligence screen needs for egress. */
@Immutable
data class EgressUiState(
    val selection: EgressSelection = EgressSelection.Direct,
    val session: VpnSessionState = VpnSessionState.Idle,
    /** Pinned CA/US/IN first, then all pool countries (see [CountryList]). */
    val countries: List<CountryServers> = emptyList(),
    val searchQuery: String = "",
    val poolLoading: Boolean = false,
    val poolFetchedAtMs: Long? = null,
    val poolFromCache: Boolean = false,
    val poolHttpFallback: Boolean = false,
    val poolError: String? = null,
    /** Per-source live counts for the sources card. */
    val vpnGateCount: Int = 0,
    val riseupCount: Int = 0,
    /** Optional imported configs (silent extra; never required). */
    val importedCount: Int = 0,
    val importError: String? = null,
    /** True when the tunnel core libraries loaded (arm64 native). */
    val tunnelCoreAvailable: Boolean = true,
) {
    val isBusy: Boolean
        get() = session is VpnSessionState.Connecting ||
            session is VpnSessionState.Verifying ||
            session is VpnSessionState.Reconnecting ||
            session is VpnSessionState.Waiting

    val isConnected: Boolean get() = session is VpnSessionState.Connected

    val selectedCountryCode: String?
        get() = (selection as? EgressSelection.Country)?.countryCode

    fun country(code: String): CountryServers? = countries.firstOrNull { it.code == code }
}

/** Country flag emoji from an ISO alpha-2 code (regional indicators). */
fun countryFlagEmoji(code: String): String {
    val cc = code.uppercase()
    if (cc.length != 2 || cc.any { it !in 'A'..'Z' }) return "🌐"
    return String(
        intArrayOf(
            0x1F1E6 + (cc[0] - 'A'),
            0x1F1E6 + (cc[1] - 'A'),
        ),
        0,
        2,
    )
}
