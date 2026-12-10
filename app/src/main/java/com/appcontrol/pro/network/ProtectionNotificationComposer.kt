package com.appcontrol.pro.network

/**
 * Pure composition for the persistent protection notification
 * (Jit, 9 Dec 2026): short structured lines, no checkmark spam,
 * and the bulky detail block settles back to the compact live
 * line by itself about a minute after monitoring starts. The
 * live line itself (latest app + flag + IP/domain + status)
 * stays and keeps updating while monitoring runs; unresolved
 * counts and a nonzero blocked-threat count always show.
 */
internal object ProtectionNotificationComposer {

    /** Verbose detail shows for this long after monitoring starts. */
    const val SETTLE_MS: Long = 60_000L

    fun isSettled(monitoringStartedAtMs: Long, nowMs: Long): Boolean =
        monitoringStartedAtMs > 0L && nowMs - monitoringStartedAtMs >= SETTLE_MS

    /**
     * Expanded (BigText) lines. Verbose (first minute): latest,
     * mode, protections, island status, unresolved, threats.
     * Settled: latest, mode, unresolved (when present), and the
     * threats line only when threats were actually blocked —
     * "No threats blocked yet" is clutter once settled.
     */
    fun composeBigText(
        settled: Boolean,
        latestLine: String?,
        modeLine: String,
        protectionsLine: String,
        islandStatusLine: String?,
        unresolvedLine: String?,
        threatsLine: String,
        threatCount: Int,
    ): String = if (settled) {
        listOfNotNull(
            latestLine,
            modeLine,
            unresolvedLine,
            threatsLine.takeIf { threatCount > 0 },
        ).joinToString("\n")
    } else {
        listOfNotNull(
            latestLine,
            modeLine,
            protectionsLine,
            islandStatusLine,
            unresolvedLine,
            threatsLine,
        ).joinToString("\n")
    }
}
