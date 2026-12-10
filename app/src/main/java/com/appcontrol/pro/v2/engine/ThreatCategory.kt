package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity

/**
 * Threat-category redesign (Jit, 8 Dec 2026 01:24): every danger
 * belongs to exactly one user-facing category, derived from the
 * detection kind + evidence — never from severity alone.
 *
 *  - [MALWARE]: a database/rule match against the app itself (hash,
 *    indicator, YARA rule) or a strong known-bad-destination match.
 *    Extreme presentation: dedicated high-importance alert channel
 *    (warning sound + vibration), heads-up notification, Dynamic
 *    Island at the highest priority, its own top group in the
 *    threats section, heavy score deduction.
 *  - [WARNING]: risky permissions/behavior — sensitive permission
 *    combinations, excessive background activity/data/battery/
 *    notifications, user apps with device admin, accessibility,
 *    hidden apps, flagged-country connections, device posture and
 *    behavior anomalies. Calm presentation: standard Security/
 *    Warning-tier notifications, no extreme alarm treatment,
 *    moderate score deductions. A genuine protection-database
 *    failure warning also lands here (moderate, fixable by
 *    retrying the update).
 *
 * [ThreatCategoryClassifier] is the single source of truth used by
 * threats-section grouping, notification routing (malware channel
 * vs standard channels), Dynamic Island eligibility/priority, the
 * system-app threat policy and [ScoreEngine] weighting. Pure: no
 * Android, no I/O, fully unit-tested.
 */
enum class ThreatCategory { MALWARE, WARNING }

object ThreatCategoryClassifier {

    fun categoryFor(danger: Danger): ThreatCategory =
        categoryFor(danger.kind, danger.id, danger.severity)

    fun categoryFor(
        kind: DangerKind,
        dangerId: String,
        severity: DangerSeverity,
    ): ThreatCategory {
        return when (kind) {
            // Database/rule matches against the app itself: hash,
            // indicator (spyware/stalkerware databases) or YARA rule.
            // Any severity is still a rule match (a MEDIUM YARA rule
            // is weaker evidence, not a different category).
            DangerKind.OFFLINE_MALWARE,
            DangerKind.KNOWN_SPYWARE,
            DangerKind.KNOWN_STALKERWARE,
            -> ThreatCategory.MALWARE

            // Destination indicator matches: a strong feed hit
            // (HIGH/CRITICAL) is known-malicious infrastructure the
            // app actively talks to → MALWARE. A weak single-feed
            // MEDIUM/LOW hit is not confirmed malware → WARNING
            // (calm; it keeps its THREAT-tier title at default
            // importance, as before). The suspicion rules sharing
            // this kind (DoH bypass, rare destination, odd-hour
            // upload, banking-app destination) are behavior →
            // WARNING.
            DangerKind.NETWORK_THREAT_FEED ->
                if (dangerId.startsWith("feedmatch-") &&
                    (severity == DangerSeverity.CRITICAL ||
                        severity == DangerSeverity.HIGH)
                ) {
                    ThreatCategory.MALWARE
                } else {
                    ThreatCategory.WARNING
                }

            // A local threat-list (hash) match is a malware
            // fingerprint; plain sideloading, cert drift, debuggable
            // builds, exported components and old SDKs are risks.
            DangerKind.SIDELOADED_RISK ->
                if (dangerId.startsWith("threat-")) {
                    ThreatCategory.MALWARE
                } else {
                    ThreatCategory.WARNING
                }

            // Everything else is risky permissions/behavior or
            // device posture: SENSITIVE_COMBO, HIDDEN_APP,
            // EXCESS_*, ACCESSIBILITY_ACTIVE, DEVICE_ADMIN_ACTIVE,
            // FLAGGED_COUNTRY, BEHAVIOR_ANOMALY, DEVICE_POSTURE.
            else -> ThreatCategory.WARNING
        }
    }

    fun isMalware(danger: Danger): Boolean =
        categoryFor(danger) == ThreatCategory.MALWARE

    /**
     * Groups [dangers] for the threats section: malware first,
     * then permission/behavior warnings. Within a group, most
     * severe first (then app label, then id — stable, matching
     * the notification sort).
     */
    fun group(dangers: List<Danger>): ThreatGroups {
        val byCategory = dangers.groupBy { categoryFor(it) }
        fun sorted(category: ThreatCategory): List<Danger> =
            byCategory[category].orEmpty().sortedWith(
                compareBy<Danger>({ it.severity.ordinal }, { it.app?.label ?: "" }, { it.id }),
            )
        return ThreatGroups(
            malware = sorted(ThreatCategory.MALWARE),
            warnings = sorted(ThreatCategory.WARNING),
        )
    }
}

/**
 * Structural severity cap for permission findings (v2.1.3, Jit
 * 8 Dec 2026 07:51): red/CRITICAL presentation is reserved for
 * malware-database matches. A permission anomaly — however
 * dangerous the combination — is a yellow WARNING and can never
 * exceed HIGH, no matter which producer emitted it. Producers
 * calibrate severity at source ([PermissionRiskModel]); this cap
 * is the guarantee applied again at the policy boundary
 * ([ThreatPolicy], [TrustedPolicy]) so no path can render a
 * permission finding red by accident.
 */
object PermissionSeverityCap {

    /** Kinds that are permission/special-access findings. */
    val PERMISSION_KINDS: Set<DangerKind> = setOf(
        DangerKind.SENSITIVE_COMBO,
        DangerKind.ACCESSIBILITY_ACTIVE,
        DangerKind.DEVICE_ADMIN_ACTIVE,
    )

    /**
     * Capped severity for [kind]/[dangerId]: WARNING-category
     * permission findings cap at HIGH; malware-category findings
     * (database matches) are untouched.
     */
    fun cappedSeverity(
        kind: DangerKind,
        dangerId: String,
        severity: DangerSeverity,
    ): DangerSeverity {
        if (severity != DangerSeverity.CRITICAL) return severity
        if (kind !in PERMISSION_KINDS && kind != DangerKind.FLAGGED_COUNTRY) return severity
        return if (ThreatCategoryClassifier.categoryFor(kind, dangerId, severity) ==
            ThreatCategory.WARNING
        ) {
            DangerSeverity.HIGH
        } else {
            severity
        }
    }

    /** [danger] with its severity capped (unchanged when already within bounds). */
    fun capped(danger: Danger): Danger {
        val capped = cappedSeverity(danger.kind, danger.id, danger.severity)
        return if (capped == danger.severity) danger else danger.copy(severity = capped)
    }

    fun cappedAll(dangers: List<Danger>): List<Danger> = dangers.map { capped(it) }
}

/** Threats-section groups in display order (malware on top). */
data class ThreatGroups(
    val malware: List<Danger>,
    val warnings: List<Danger>,
) {
    val isEmpty: Boolean get() = malware.isEmpty() && warnings.isEmpty()
}

/** In-app malware-alert toggles (both default ON, Jit 8 Dec 2026). */
data class MalwareAlertPrefs(
    val soundEnabled: Boolean = true,
    val vibrationEnabled: Boolean = true,
) {
    companion object {
        val DEFAULT = MalwareAlertPrefs()
    }
}

/**
 * Which physical notification channel a malware alert posts on.
 * Android freezes a channel's sound/vibration at creation time (the
 * user owns them afterwards), so the in-app toggles route between
 * channel variants instead of mutating one channel. Every variant
 * is IMPORTANCE_HIGH: heads-up presentation survives both toggles
 * being off. No variant bypasses Do Not Disturb.
 */
enum class MalwareChannelVariant {
    SOUND_AND_VIBRATION,
    SOUND_ONLY,
    VIBRATION_ONLY,
    SILENT,
}

/**
 * Pure malware-alert routing decisions (unit-tested). The Android
 * layer (SmartRunNotifications / IslandAlerts) turns these into
 * channels, builders and promoted notifications.
 */
object MalwareAlertPolicy {

    fun variantFor(prefs: MalwareAlertPrefs): MalwareChannelVariant = when {
        prefs.soundEnabled && prefs.vibrationEnabled ->
            MalwareChannelVariant.SOUND_AND_VIBRATION
        prefs.soundEnabled -> MalwareChannelVariant.SOUND_ONLY
        prefs.vibrationEnabled -> MalwareChannelVariant.VIBRATION_ONLY
        else -> MalwareChannelVariant.SILENT
    }

    /** Only MALWARE-category dangers use the extreme malware channel. */
    fun usesMalwareChannel(category: ThreatCategory): Boolean =
        category == ThreatCategory.MALWARE

    fun usesMalwareChannel(danger: Danger): Boolean =
        usesMalwareChannel(ThreatCategoryClassifier.categoryFor(danger))

    /**
     * Heads-up (peek) presentation: malware always peeks — the
     * malware channel is high-importance in every toggle variant,
     * so turning sound/vibration off never demotes the alert to a
     * silent tray entry. Other categories peek per their existing
     * tier importance ([standardHighImportance]).
     */
    fun headsUp(category: ThreatCategory, standardHighImportance: Boolean): Boolean =
        category == ThreatCategory.MALWARE || standardHighImportance

    /** The group-summary header rides the malware channel when any active danger is malware. */
    fun summaryUsesMalwareChannel(dangers: List<Danger>): Boolean =
        dangers.any { ThreatCategoryClassifier.isMalware(it) }
}
