package com.appcontrol.pro.v2.vpnmode

import androidx.compose.runtime.Immutable

/**
 * Live Network Intelligence dashboard row models (screenshot 13).
 * Kept in the vpnmode package so V2State.kt stays untouched; the
 * TrackingViewModel builds these from drained flows + firewall state.
 */

/** Per-destination safety status shown as a chip on dashboard rows. */
enum class DestinationStatus {
    /** No threat-list match and no flagged-country concern. */
    NO_KNOWN_THREAT,

    /** Flagged-country destination — worth a review. */
    REVIEW,

    /** Destination matches a threat feed / offline indicator. */
    THREAT_MATCH,

    /** Amar's firewall blocked this destination (never silent). */
    BLOCKED,

    /** The user explicitly allowed this destination. */
    ALLOWED_BY_USER,
}

@Immutable
data class DashboardDestination(
    val host: String?,
    val ip: String,
    val countryCode: String?,
    val status: DestinationStatus,
    val bytesLabel: String,
    val lastSeenLabel: String,
    /** True when this flow egressed through the Global VPN tunnel. */
    val viaTunnel: Boolean,
    /** The user's stored decision for this destination. */
    val decision: DestinationDecision,
) {
    /**
     * Threat = actually blocked (Jit, 9 Dec 2026). Only
     * BLOCKED destinations count as Threat alerts.
     */
    val isThreat: Boolean
        get() = status == DestinationStatus.BLOCKED

    /**
     * Review = flagged but not blocked, awaiting the user's
     * Allow/Block decision (flagged-country traffic that
     * passed, threat matches in monitor mode).
     */
    val isReview: Boolean
        get() = status == DestinationStatus.REVIEW ||
            status == DestinationStatus.THREAT_MATCH

    /** Needs the user's attention (Threat or Review). */
    val isAlert: Boolean
        get() = isThreat || isReview
}

@Immutable
data class DashboardAppRow(
    val packageName: String,
    val appName: String,
    val destinations: List<DashboardDestination>,
) {
    val alertCount: Int get() = destinations.count { it.isAlert }
    val threatCount: Int get() = destinations.count { it.isThreat }
    val reviewCount: Int get() = destinations.count { it.isReview }
    val worstStatus: DestinationStatus
        get() = when {
            destinations.any { it.status == DestinationStatus.BLOCKED } ->
                DestinationStatus.BLOCKED
            destinations.any { it.status == DestinationStatus.THREAT_MATCH } ->
                DestinationStatus.THREAT_MATCH
            destinations.any { it.status == DestinationStatus.REVIEW } ->
                DestinationStatus.REVIEW
            destinations.any { it.status == DestinationStatus.ALLOWED_BY_USER } ->
                DestinationStatus.ALLOWED_BY_USER
            else -> DestinationStatus.NO_KNOWN_THREAT
        }
}

/**
 * Stat row: Active apps / Connections / Threat alerts /
 * Review. Threat alerts count blocked destinations only;
 * Review counts flagged-not-blocked destinations awaiting a
 * decision (Jit, 9 Dec 2026).
 */
@Immutable
data class DashboardStats(
    val activeApps: Int = 0,
    val connections: Int = 0,
    val threatAlerts: Int = 0,
    val reviewAlerts: Int = 0,
)
