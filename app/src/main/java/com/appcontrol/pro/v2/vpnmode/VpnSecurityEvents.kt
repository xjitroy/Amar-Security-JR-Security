package com.appcontrol.pro.v2.vpnmode

/**
 * Wrong-country SECURITY ALERT hook (Jit 7 Dec 2026 22:20 IST).
 *
 * When post-connect verification finds the tunnel exit in a different
 * country than the locked selection (or GeoIP-unknown), the engine
 * disconnects and fails over to the next server in the locked country
 * — and a high-priority security alert fires at that moment.
 *
 * Dedupe rule: one alert per failure episode. The first wrong-country
 * failure alerts; further consecutive failures stay silent until the
 * episode ends — a successful verification, a new country selection,
 * or Stop. This keeps a run of mislabeled servers from spamming.
 *
 * The coordinator wires [sink] to the tiered DangerNotifier; until
 * then the service installs a direct-notification sink with the same
 * content (selected country, detected country/IP, server name,
 * "switching to another <country> server"), tapping through to the
 * Network Intelligence screen.
 */
object VpnSecurityEvents {

    fun interface WrongCountrySink {
        fun onWrongCountry(
            selectedCountryCode: String,
            selectedCountryName: String,
            detectedCountryCode: String?,
            publicIp: String?,
            serverHost: String,
        )
    }

    /** Replaced by the coordinator with the DangerNotifier bridge. */
    @Volatile
    var sink: WrongCountrySink? = null

    /** Coordinator hook: a verified connection resolves the alert. */
    @Volatile
    var correctedSink: (() -> Unit)? = null

    private val alerter = WrongCountryAlerter()

    /** Called by the egress runner on a verification failure. */
    fun reportVerificationFailure(
        verdict: VerificationVerdict,
        selectedCountryCode: String,
        selectedCountryName: String,
        detectedCountryCode: String?,
        publicIp: String?,
        serverHost: String,
    ) {
        if (verdict != VerificationVerdict.COUNTRY_MISMATCH &&
            verdict != VerificationVerdict.GEO_UNKNOWN
        ) {
            return
        }
        if (!alerter.shouldAlert()) return
        runCatching {
            sink?.onWrongCountry(
                selectedCountryCode,
                selectedCountryName,
                detectedCountryCode,
                publicIp,
                serverHost,
            )
        }
    }

    /** A verified connection ends the failure episode. */
    fun onVerified() {
        alerter.reset()
        runCatching { correctedSink?.invoke() }
    }

    /** Selection change / Stop ends the failure episode. */
    fun onSelectionChanged() = alerter.reset()
}

/** Pure episode dedupe: alert once, then stay silent until reset. */
class WrongCountryAlerter {
    private var alertedInEpisode: Boolean = false

    @Synchronized
    fun shouldAlert(): Boolean {
        if (alertedInEpisode) return false
        alertedInEpisode = true
        return true
    }

    @Synchronized
    fun reset() {
        alertedInEpisode = false
    }
}
