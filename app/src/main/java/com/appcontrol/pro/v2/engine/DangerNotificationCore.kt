package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import java.security.MessageDigest

/**
 * Pure core of the immediate danger-notification system (Jit 7 Dec 2026
 * 22:13–22:14): every threat detection notifies at detection time, from
 * every source, without re-notifying unchanged dangers.
 *
 * This file has NO Android dependencies: dedupe/escalation decisions,
 * burst composition, deep-link specs, notification content building and
 * background-security gating are all unit-tested on the JVM. The Android
 * facade lives in `v2/platform/DangerNotifier.kt`.
 */

/** Where a danger event came from (for audit + composition rules). */
enum class DangerSource {
    /** Runtime PACKAGE_ADDED/REPLACED single-package background check. */
    INSTALL_SCAN,

    /** Package-diff poll catch-up (installs while Amar's process was dead). */
    DIFF_CATCH_UP,

    /** Streaming detection during a full scan (heuristic/offline/behavior). */
    SCAN_STREAM,

    /** Full-scan completion (Smart Run / manual / app-open). */
    SCAN_COMPLETE,

    /** Periodic behavior collection + analysis (6 h worker). */
    BEHAVIOR_WORKER,

    /** Live network-tracking flagged destination / threat-feed match. */
    LIVE_TRAFFIC,
}

/**
 * How much of the notified-state an event may resolve (clear) when dangers
 * are absent from it. Resolution clearing is what lets a future recurrence
 * notify again.
 */
sealed interface ResolveScope {
    /** Streaming/partial event: absence proves nothing. */
    data object None : ResolveScope

    /** A full scan report: any notified danger absent from it is resolved. */
    data object FullReport : ResolveScope

    /** A single-package check: that package's absent dangers are resolved. */
    data class Package(val packageName: String) : ResolveScope

    /** A kind-scoped analysis (behavior worker): absent dangers of these kinds resolve. */
    data class Kinds(val kinds: Set<DangerKind>) : ResolveScope

    /** Explicit package removals (uninstall): their dangers resolve. */
    data class PackagesRemoved(val packageNames: Set<String>) : ResolveScope

    /** Specific danger ids resolve when absent (e.g. VPN country corrected). */
    data class DangerIds(val ids: Set<String>) : ResolveScope
}

/**
 * Alert tiers (Jit 7 Dec 2026 22:20 taxonomy, design ref 17). The tier —
 * not raw severity — drives channel importance, color and title:
 * THREAT (red, high) for known-harmful matches, SECURITY (red/orange,
 * high) for active abuse surfaces and VPN country failure, WARNING
 * (orange, normal) for risky-but-not-known-harmful findings.
 */
enum class AlertTier { THREAT, SECURITY, WARNING }

/**
 * Kind → tier mapping. Every [DangerKind] is covered; sub-cases that
 * share a kind (DEVICE_POSTURE ids, NETWORK_THREAT_FEED rule ids)
 * discriminate by danger id / severity.
 */
object DangerTierMapping {

    fun tierFor(danger: Danger): AlertTier = when (danger.kind) {
        // Known malware fingerprint (hash/indicator) + YARA pattern.
        // Watchware (KNOWN_STALKERWARE HIGH) stays THREAT: it is a
        // stalkerware-database match; the consent framing lives in the
        // guidance text, not the tier.
        DangerKind.OFFLINE_MALWARE,
        DangerKind.KNOWN_SPYWARE,
        DangerKind.KNOWN_STALKERWARE,
        -> AlertTier.THREAT

        // Threat-feed matches are known-harmful destinations → THREAT
        // (weak MEDIUM hits post at default importance). The suspicion
        // rules sharing this kind split by id: DoH-bypass is an active
        // evasion surface → SECURITY; rare-destination / odd-hour warn.
        DangerKind.NETWORK_THREAT_FEED -> when {
            // Banking app → suspicious destination (v2.1.1): active
            // financial-risk surface → SECURITY alert.
            danger.id.startsWith("banking-") -> AlertTier.SECURITY
            danger.id.startsWith("feedmatch-") -> AlertTier.THREAT
            danger.id.startsWith("doh-") -> AlertTier.SECURITY
            else -> AlertTier.WARNING
        }

        // Active abuse surfaces: an app that can read the screen, tap,
        // lock the phone or block uninstall is a live security problem.
        // A hidden app is active concealment → SECURITY.
        DangerKind.ACCESSIBILITY_ACTIVE,
        DangerKind.DEVICE_ADMIN_ACTIVE,
        DangerKind.HIDDEN_APP,
        -> AlertTier.SECURITY

        // Wrong-country connections. CRITICAL (flagged + sensitive
        // combo) and HIGH (user app) → SECURITY at high importance;
        // MEDIUM (system apps — often CDN-registered addresses) warns.
        DangerKind.FLAGGED_COUNTRY ->
            if (danger.severity == DangerSeverity.MEDIUM || danger.severity == DangerSeverity.LOW) {
                AlertTier.WARNING
            } else {
                AlertTier.SECURITY
            }

        // SIDELOADED_RISK splits by Rust sub-case: a local threat-list
        // match is a known-harmful fingerprint (THREAT); a changed
        // signing certificate means the installed build may have been
        // replaced (SECURITY); plain sideloading, debuggable builds,
        // exported components and old SDKs warn.
        DangerKind.SIDELOADED_RISK -> when {
            danger.id.startsWith("threat-") -> AlertTier.THREAT
            danger.id.startsWith("certdrift-") -> AlertTier.SECURITY
            else -> AlertTier.WARNING
        }

        // Behavior anomalies warn, except permission-change activity —
        // an app gaining sensitive access in the background is an
        // active abuse surface → SECURITY.
        DangerKind.BEHAVIOR_ANOMALY ->
            if (danger.id.contains("permission-change-activity")) {
                AlertTier.SECURITY
            } else {
                AlertTier.WARNING
            }

        DangerKind.DEVICE_POSTURE -> postureTier(danger)

        // Risky permission combos (WARNING per Jit's taxonomy even at
        // HIGH — the combo is potential, the accessibility/admin
        // dangers above cover the active surface), abnormal
        // data/battery/notification use: WARNING.
        DangerKind.SENSITIVE_COMBO,
        DangerKind.EXCESS_BG_DATA,
        DangerKind.EXCESS_BG_BATTERY,
        DangerKind.EXCESS_NOTIFICATIONS,
        -> AlertTier.WARNING
    }

    private fun postureTier(danger: Danger): AlertTier = when (danger.id) {
        // VPN connected to a wrong-country IP (GeoIP verification
        // failure): SECURITY ALERT per taxonomy; the VPN engine
        // auto-switches servers, this alert tells the user.
        VPN_WRONG_COUNTRY_ID -> AlertTier.SECURITY
        // Live interception/attack surfaces: debugging left on, a system
        // proxy, another VPN routing traffic, unencrypted DNS, or a
        // test-keys build weakening verified boot.
        "posture-adb", "posture-proxy", "posture-other-vpn",
        "posture-dns-off", "posture-testkeys",
        -> AlertTier.SECURITY
        // Protection-database failure (v2.1.2): a plain warning —
        // calm WARNING tier; the fix is one tap (Retry update).
        "posture-db-unverified" -> AlertTier.WARNING
        // Old patch + no screen lock are WARNING per taxonomy; unknown
        // posture ids default to WARNING until classified.
        else -> AlertTier.WARNING
    }

    /**
     * Channel importance: MALWARE-category dangers always post at
     * high importance on the extreme malware channel (Jit, 8 Dec
     * 2026 — a database/rule match alarms at any severity).
     * Otherwise SECURITY always high; THREAT high only at
     * CRITICAL/HIGH severity (weak feed evidence keeps the THREAT
     * tier and title but posts at default importance); WARNING default.
     */
    fun highImportanceFor(danger: Danger): Boolean {
        if (ThreatCategoryClassifier.isMalware(danger)) return true
        return when (tierFor(danger)) {
            AlertTier.SECURITY -> true
            AlertTier.THREAT -> danger.severity == DangerSeverity.CRITICAL ||
                danger.severity == DangerSeverity.HIGH
            AlertTier.WARNING -> false
        }
    }

    /** Danger id of the VPN wrong-country event (emitted via DangerNotifier). */
    const val VPN_WRONG_COUNTRY_ID = "vpn-wrong-country"
}

/** Persisted "already notified" record for one danger identity. */
data class NotifiedRecord(
    val key: String,
    val dangerId: String,
    val packageName: String?,
    val kind: DangerKind,
    val severity: DangerSeverity,
    val evidenceFingerprint: String,
    val lastNotifiedMs: Long,
    val notificationId: Int,
)

/**
 * Danger identity + change detection.
 *
 * Identity is (package, kind, discriminator): the same threat produced by
 * different paths must map to one identity or the user gets duplicate
 * alerts. Producer ids embed the package (and sometimes a hash suffix),
 * so the discriminator strips those volatile parts.
 *
 * "Worsens" (re-notify) = severity escalated OR evidence fingerprint
 * changed (new evidence).
 */
object DangerDedupe {

    fun keyFor(danger: Danger): String {
        val pkg = danger.app?.packageName ?: DEVICE_PACKAGE
        return "$pkg|${danger.kind.name}|${discriminator(danger)}"
    }

    fun discriminator(danger: Danger): String {
        val pkg = danger.app?.packageName
        var disc = danger.id
        if (pkg != null) disc = disc.replace(pkg, "")
        disc = disc.replace(Regex("-[0-9a-f]{12}$"), "")
        disc = disc.trim('-', ':', '_', ' ')
        // Offline ids look like "offline:KIND:pkg" → after stripping the
        // package the remainder still names the kind; one danger per
        // (package, kind) is the offline contract, so collapse it.
        if (disc.startsWith("offline")) return "offline"
        return disc.ifBlank { danger.kind.name.lowercase() }
    }

    fun evidenceFingerprint(danger: Danger): String {
        val material = danger.title + "\n" + danger.evidence
        val digest = MessageDigest.getInstance("SHA-256").digest(material.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(16)
    }

    /** True when [danger] must notify against the stored [record] (null = never notified). */
    fun shouldNotify(record: NotifiedRecord?, danger: Danger): Boolean {
        if (record == null) return true
        if (danger.severity.ordinal < record.severity.ordinal) return true // escalated
        return evidenceFingerprint(danger) != record.evidenceFingerprint // new evidence
    }

    data class Decision(
        /** Dangers to notify now (new, escalated, or new evidence), severity-sorted. */
        val toNotify: List<Danger>,
        /** Dangers already notified and unchanged. */
        val unchanged: List<Danger>,
        /** Stored keys resolved by this event (danger gone in scope) — clear + cancel. */
        val resolvedKeys: List<String>,
    )

    /**
     * Decides notifications for one event. [dangers] is the event's danger
     * set (streaming batch, single verdict, or full report); [scope] says
     * which stored records absence may resolve.
     */
    fun decide(
        stored: Map<String, NotifiedRecord>,
        dangers: List<Danger>,
        scope: ResolveScope,
    ): Decision {
        val byKey = dangers.associateBy { keyFor(it) }
        val toNotify = mutableListOf<Danger>()
        val unchanged = mutableListOf<Danger>()
        for ((key, danger) in byKey) {
            if (shouldNotify(stored[key], danger)) toNotify += danger else unchanged += danger
        }
        val resolved = stored.values.filter { record ->
            record.key !in byKey && inScope(record, scope)
        }.map { it.key }
        return Decision(
            toNotify = toNotify.sortedWith(
                compareBy<Danger>({ it.severity.ordinal }, { it.app?.label ?: "" }, { it.id }),
            ),
            unchanged = unchanged,
            resolvedKeys = resolved,
        )
    }

    private fun inScope(record: NotifiedRecord, scope: ResolveScope): Boolean = when (scope) {
        ResolveScope.None -> false
        ResolveScope.FullReport -> true
        is ResolveScope.Package -> record.packageName == scope.packageName
        is ResolveScope.Kinds -> record.kind in scope.kinds
        is ResolveScope.PackagesRemoved -> record.packageName in scope.packageNames
        is ResolveScope.DangerIds -> record.dangerId in scope.ids
    }

    const val DEVICE_PACKAGE = "device"
}

/** Persistence seam for notified-state (Android impl: SharedPreferences JSON). */
interface NotifiedStore {
    fun load(): MutableMap<String, NotifiedRecord>
    fun save(records: Map<String, NotifiedRecord>)
}

/** Notification posting seam (Android impl: SmartRunNotifications). */
interface DangerNotificationPoster {
    /** Posts one threat notification; returns its notification id. */
    fun postThreat(danger: Danger): Int

    /** Posts/updates the multi-threat summary; returns its notification id. */
    fun postSummary(dangers: List<Danger>): Int

    fun cancel(notificationId: Int)
}

/**
 * Stateful notification coordinator (pure; clock/store/poster injected).
 *
 * Composition rule (taxonomy 22:20): every notifiable danger posts its
 * OWN alert immediately — per-app details, individually tappable to its
 * Threat Details. When two or more alerts are active they share one
 * Android notification group: a summary header (count + per-app lines)
 * above the individual child alerts, never a vague merged alert instead
 * of them. Resolving a danger cancels its child; when fewer than two
 * children remain the summary header is cancelled too. Dedupe is checked
 * before posting, so a danger notified mid-scan never re-notifies at
 * scan completion, and an unchanged problem never repeats.
 */
class DangerNotifierCore(
    private val store: NotifiedStore,
    private val poster: DangerNotificationPoster,
    private val clock: () -> Long,
    private val masterSwitchOn: () -> Boolean,
    /**
     * v2.1.1 threat history: every detection is recorded and every
     * pipeline resolution marked solved, so a tapped notification can
     * always be found again (Jit, 23:52). Null in pure tests that do
     * not exercise history.
     */
    private val history: DangerHistoryRecorder? = null,
    /**
     * v2.1.4 Live Island seam: danger ids resolved by an event
     * (absent in scope), so the island clears their entries at
     * once. Null in pure tests.
     */
    private val onResolved: ((List<String>) -> Unit)? = null,
) {
    /** Dangers with a live child notification (process-lifetime view for the group header). */
    private val activeDangers = linkedMapOf<String, Danger>()
    private var summaryActive: Boolean = false

    /**
     * Handles one danger event. Returns the dangers actually notified
     * (empty when the master switch is off or everything was unchanged).
     * Resolved dangers are cleared (and their notifications cancelled)
     * even when the master switch is off — state hygiene is not alerting.
     */
    @Synchronized
    fun onDangers(
        dangers: List<Danger>,
        source: DangerSource,
        scope: ResolveScope = ResolveScope.None,
    ): List<Danger> {
        val records = store.load()
        val decision = DangerDedupe.decide(records, dangers, scope)

        // History (v2.1.1): record every detection, even when the
        // master switch mutes alerting — history is not alerting.
        history?.record(dangers, clock())

        // Resolution: clear dedupe entries so a recurrence notifies again.
        var dirty = false
        val solvedIds = mutableListOf<String>()
        for (key in decision.resolvedKeys) {
            records.remove(key)?.let {
                poster.cancel(it.notificationId)
                solvedIds += it.dangerId
            }
            activeDangers.remove(key)
            dirty = true
        }
        if (solvedIds.isNotEmpty()) {
            history?.markSolved(solvedIds, clock())
            onResolved?.invoke(solvedIds)
        }
        if (dirty) refreshSummary()

        if (!masterSwitchOn() || decision.toNotify.isEmpty()) {
            if (dirty) store.save(records)
            return emptyList()
        }

        val now = clock()
        val notified = decision.toNotify
        // Each danger gets its own alert with its own details (taxonomy).
        for (danger in notified) {
            val key = DangerDedupe.keyFor(danger)
            val notificationId = poster.postThreat(danger)
            activeDangers[key] = danger
            records[key] = NotifiedRecord(
                key = key,
                dangerId = danger.id,
                packageName = danger.app?.packageName,
                kind = danger.kind,
                severity = danger.severity,
                evidenceFingerprint = DangerDedupe.evidenceFingerprint(danger),
                lastNotifiedMs = now,
                notificationId = notificationId,
            )
        }
        refreshSummary()
        store.save(records)
        return notified
    }

    /**
     * Cancels one danger's live notification and clears its dedupe
     * record (v2.1.1 non-threat marking: the alert goes away now;
     * a recurrence after unmarking notifies again).
     */
    @Synchronized
    fun cancelByDangerId(dangerId: String) {
        val records = store.load()
        val key = records.values.firstOrNull { it.dangerId == dangerId }?.key ?: return
        records.remove(key)?.let { poster.cancel(it.notificationId) }
        activeDangers.remove(key)
        store.save(records)
        refreshSummary()
    }

    /** Clears notified-state for uninstalled packages (recurrence after reinstall notifies). */
    @Synchronized
    fun onPackagesRemoved(packageNames: Set<String>) {
        if (packageNames.isEmpty()) return
        onDangers(emptyList(), DangerSource.DIFF_CATCH_UP, ResolveScope.PackagesRemoved(packageNames))
    }

    /**
     * Group header: posted/updated while ≥2 child alerts are active,
     * cancelled when fewer remain. The header lists each active danger;
     * children stay individually tappable underneath it.
     */
    private fun refreshSummary() {
        if (activeDangers.size >= 2) {
            poster.postSummary(activeDangers.values.toList())
            summaryActive = true
        } else if (summaryActive) {
            poster.cancel(SUMMARY_NOTIFICATION_ID)
            summaryActive = false
        }
    }

    companion object {
        /** Fixed id of the notification-group summary header. */
        const val SUMMARY_NOTIFICATION_ID = 6100

        /** Base id for per-danger alert notifications (key-hashed offsets above it). */
        const val THREAT_NOTIFICATION_BASE = 6200

        fun threatNotificationId(key: String): Int =
            THREAT_NOTIFICATION_BASE + (key.hashCode() and 0x1FFF)
    }
}

// ---------------------------------------------------------------------------
// Deep-link + content specs (pure; Android layer turns these into Intents)
// ---------------------------------------------------------------------------

/**
 * Notification tap target: open the dashboard with this danger's detail
 * sheet selected. The Android layer writes these as intent extras
 * (see SmartRunNotifications.EXTRA_DANGER_ID etc.).
 */
data class ThreatDeepLink(
    val dangerId: String,
    val packageName: String?,
    val kind: DangerKind,
    val openDangers: Boolean = true,
) {
    fun extras(): Map<String, String> = buildMap {
        put(EXTRA_DANGER_ID, dangerId)
        packageName?.let { put(EXTRA_PACKAGE, it) }
        put(EXTRA_DANGER_KIND, kind.name)
    }

    companion object {
        const val EXTRA_DANGER_ID = "com.appcontrol.pro.extra.DANGER_ID"
        const val EXTRA_DANGER_KIND = "com.appcontrol.pro.extra.DANGER_KIND"

        /** Reuses RemovalActions' package extra so existing handlers keep working. */
        const val EXTRA_PACKAGE = "com.appcontrol.pro.extra.PACKAGE"

        fun forDanger(danger: Danger): ThreatDeepLink = ThreatDeepLink(
            dangerId = danger.id,
            packageName = danger.app?.packageName,
            kind = danger.kind,
        )

        /** Summary tap: dashboard dangers list, pre-selecting the most severe danger. */
        fun forSummary(dangers: List<Danger>): ThreatDeepLink? =
            dangers.minByOrNull { it.severity.ordinal }?.let { forDanger(it) }
    }
}

/** System App-info target for the "App Details" notification action. */
data class AppDetailsTarget(val packageName: String) {
    /** ACTION_APPLICATION_DETAILS_SETTINGS data URI. */
    val dataUri: String get() = "package:$packageName"

    companion object {
        const val ACTION = "android.settings.APPLICATION_DETAILS_SETTINGS"

        fun forDanger(danger: Danger): AppDetailsTarget? =
            danger.app?.packageName?.let { AppDetailsTarget(it) }
    }
}

/** Localized templates for threat notifications (Android layer reads strings.xml). */
data class ThreatStrings(
    val threatDetectedTitle: String,
    val securityAlertTitle: String,
    val warningTitle: String,
    /** Extreme MALWARE-category title; blank falls back to [threatDetectedTitle]. */
    val malwareTitle: String = "",
    /** Group-summary title when malware is active; blank falls back to [summaryTitle]. */
    val malwareSummaryTitle: String = "",
    /** Malware channel names (Android layer); blank = reuse [channelHighName]. */
    val channelMalwareName: String = "",
    val channelMalwareNoSoundName: String = "",
    val channelMalwareNoVibrationName: String = "",
    val channelMalwareSilentName: String = "",
    val channelMalwareDescription: String = "",
    val suspiciousAppHeadline: String,
    val deviceIssueHeadline: String,
    val appLine: String,
    val deviceLine: String,
    val detectionLine: String,
    val evidenceLine: String,
    val actionLine: String,
    val reviewImmediately: String,
    val reviewSoon: String,
    val checkInApp: String,
    val reviewThreatAction: String,
    val appDetailsAction: String,
    val summaryTitle: String,
    val summaryLine: String,
    val channelHighName: String,
    val channelDefaultName: String,
    val channelDescription: String,
    val detectionByKind: Map<DangerKind, String>,
)

/** Fully-built notification text for one danger (layout per design ref 15). */
data class ThreatNotificationContent(
    val title: String,
    val tier: AlertTier,
    /** Threat category (v2.1.2): MALWARE routes to the extreme malware channel. */
    val category: ThreatCategory,
    val headline: String,
    val bodyLines: List<String>,
    val detectionText: String,
    val recommendedAction: String,
    /** MALWARE/THREAT/SECURITY post at high importance; WARNING on default. */
    val highImportance: Boolean,
    val deepLink: ThreatDeepLink,
    val appDetails: AppDetailsTarget?,
) {
    val bigText: String get() = (listOf(headline) + bodyLines).joinToString("\n")
    val collapsedText: String get() = bodyLines.firstOrNull() ?: headline
}

object ThreatNotificationContentBuilder {

    fun build(danger: Danger, strings: ThreatStrings): ThreatNotificationContent {
        val detection = detectionText(danger, strings)
        val tier = DangerTierMapping.tierFor(danger)
        val category = ThreatCategoryClassifier.categoryFor(danger)
        val recommended = when {
            // Malware: remove immediately, whatever the tier says.
            category == ThreatCategory.MALWARE -> strings.reviewImmediately
            tier == AlertTier.THREAT || tier == AlertTier.SECURITY ->
                strings.reviewImmediately
            else -> when (danger.severity) {
                DangerSeverity.CRITICAL, DangerSeverity.HIGH -> strings.reviewImmediately
                DangerSeverity.MEDIUM -> strings.reviewSoon
                DangerSeverity.LOW -> strings.checkInApp
            }
        }
        val body = mutableListOf<String>()
        body += if (danger.app != null) {
            strings.appLine.format(danger.app.label)
        } else {
            strings.deviceLine
        }
        body += strings.detectionLine.format(detection)
        if (danger.evidence.isNotBlank()) {
            body += strings.evidenceLine.format(danger.evidence)
        }
        body += strings.actionLine.format(recommended)
        return ThreatNotificationContent(
            title = when {
                category == ThreatCategory.MALWARE ->
                    strings.malwareTitle.ifBlank { strings.threatDetectedTitle }
                tier == AlertTier.THREAT -> strings.threatDetectedTitle
                tier == AlertTier.SECURITY -> strings.securityAlertTitle
                else -> strings.warningTitle
            },
            tier = tier,
            category = category,
            headline = if (danger.app != null) strings.suspiciousAppHeadline else strings.deviceIssueHeadline,
            bodyLines = body,
            detectionText = detection,
            recommendedAction = recommended,
            highImportance = DangerTierMapping.highImportanceFor(danger),
            deepLink = ThreatDeepLink.forDanger(danger),
            appDetails = AppDetailsTarget.forDanger(danger),
        )
    }

    /**
     * Plain-language "what matched" line: kind template first, then the
     * producer's own title when it adds information (e.g. the matched
     * YARA rule / threat family rides in evidence, shown on its own line).
     */
    fun detectionText(danger: Danger, strings: ThreatStrings): String {
        val template = strings.detectionByKind[danger.kind]
        return when {
            template != null && danger.title.isNotBlank() &&
                !template.contains(danger.title, ignoreCase = true) ->
                "$template — ${danger.title}"
            template != null -> template
            else -> danger.title
        }
    }

    fun summaryTitle(count: Int, strings: ThreatStrings): String =
        strings.summaryTitle.format(count)

    /** Group-summary title: the extreme malware title when any active danger is malware. */
    fun summaryTitleFor(dangers: List<Danger>, strings: ThreatStrings): String =
        if (MalwareAlertPolicy.summaryUsesMalwareChannel(dangers)) {
            strings.malwareSummaryTitle.ifBlank { strings.summaryTitle }
                .format(dangers.size)
        } else {
            summaryTitle(dangers.size, strings)
        }

    fun summaryLines(dangers: List<Danger>, strings: ThreatStrings): List<String> =
        dangers.sortedBy { it.severity.ordinal }.map { danger ->
            strings.summaryLine.format(
                danger.app?.label ?: strings.deviceLine,
                detectionText(danger, strings),
            )
        }
}

// ---------------------------------------------------------------------------
// Malware alarm (Jit, 8 Dec 2026 07:30): island + ~10 s vibration +
// alarm sound on every DB-matched malware detection, foreground or
// background, on every detection path. Permission/behavior warnings
// never get the extreme alarm.
// ---------------------------------------------------------------------------

/**
 * The malware vibration pattern: strong pulses with short gaps,
 * ≈10 seconds in total, played by the malware notification
 * channel together with the alarm sound. Channel vibration is
 * governed by the system (ringer mode + Do Not Disturb), so DND
 * is never bypassed. Pure data; SmartRunNotifications applies it
 * to the malware channels.
 */
object MalwareAlarmPattern {

    /** [delay, vibrate, pause, …] in ms; sums to [TOTAL_MS] (≈10 s). */
    val VIBRATION_PATTERN_MS: LongArray = longArrayOf(
        0,
        600, 400, 600, 400, 600, 400, 600, 400, 600, 400,
        600, 400, 600, 400, 600, 400, 600, 400, 600,
    )

    /** Total pattern duration (≈10 s per Jit's spec). */
    fun totalDurationMs(pattern: LongArray = VIBRATION_PATTERN_MS): Long = pattern.sum()

    const val TOTAL_MS: Long = 9_600L
}

/**
 * Pure malware-alarm decision (unit-tested): given a danger and
 * the user's alert settings, decides whether the extreme alarm
 * (island + vibration + sound + heads-up) fires. The decision is
 * deliberately source-independent — manual scans, install checks,
 * scheduled scans, download checks, behavior analysis and live
 * traffic all route through DangerNotifier, so a DB-matched
 * malware danger alarms identically on every path, foreground or
 * background.
 */
object MalwareAlarmPolicy {

    data class AlarmDecision(
        /** Extreme malware alarm applies (malware category + alerts on). */
        val alarm: Boolean,
        /** Alarm sound plays (alarm + sound toggle on). */
        val sound: Boolean,
        /** ~10 s vibration plays (alarm + vibration toggle on). */
        val vibration: Boolean,
        /** Dynamic Island shows for ~10 s, then the notification carries on. */
        val island: Boolean,
        /** Heads-up presentation (malware always; others per tier importance). */
        val headsUp: Boolean,
    )

    fun decide(
        danger: Danger,
        source: DangerSource,
        prefs: MalwareAlertPrefs,
        masterNotifyOn: Boolean,
        islandEnabled: Boolean,
        islandSupported: Boolean,
    ): AlarmDecision {
        // `source` is accepted for audit symmetry: the alarm must
        // not depend on which path detected the malware.
        @Suppress("UNUSED_PARAMETER") val auditSource = source
        if (!masterNotifyOn) {
            return AlarmDecision(
                alarm = false, sound = false, vibration = false,
                island = false, headsUp = false,
            )
        }
        val alarm = ThreatCategoryClassifier.isMalware(danger)
        return AlarmDecision(
            alarm = alarm,
            sound = alarm && prefs.soundEnabled,
            vibration = alarm && prefs.vibrationEnabled,
            island = alarm && islandEnabled && islandSupported,
            headsUp = alarm || DangerTierMapping.highImportanceFor(danger),
        )
    }

    /** True only for DB-matched malware-category dangers (never permission/behavior warnings). */
    fun isAlarmEligible(danger: Danger): Boolean =
        ThreatCategoryClassifier.isMalware(danger)
}

// ---------------------------------------------------------------------------
// Deep-link resolution (v2.1.3 history-tap fix)
// ---------------------------------------------------------------------------

/**
 * Pure deep-link resolution for threat taps (notification, island,
 * history): decides where a tapped danger id lands. The class of
 * bug this prevents: a tap resolving against live scan state only,
 * so a danger resolved between notification and tap (or a cold
 * start with no report loaded yet) landed on a blank dashboard.
 * Resolution order: live finding → recorded history details →
 * one rescan → history fallback. A tap never lands nowhere.
 */
object DangerDeepLinkResolver {

    sealed interface Resolution {
        /** Danger is in the live findings (or the latest report): open its live details. */
        data class OpenLive(val dangerId: String) : Resolution

        /** Danger is only in recorded history: open recorded details with its outcome. */
        data class OpenRecorded(val entry: DangerHistoryEntry) : Resolution

        /** Unknown everywhere: rescan once, then resolve again with [rescanAlreadyTried]. */
        data class RescanThenResolve(val dangerId: String) : Resolution

        /**
         * Still unknown after a rescan (history pruned, app gone):
         * land on Threat History — an honest destination, never a
         * blank screen.
         */
        data class OpenHistoryFallback(val dangerId: String) : Resolution
    }

    fun resolve(
        dangerId: String,
        liveIds: Set<String>,
        reportIds: Set<String>,
        historyEntry: DangerHistoryEntry?,
        rescanAlreadyTried: Boolean,
    ): Resolution = when {
        dangerId in liveIds || dangerId in reportIds ->
            Resolution.OpenLive(dangerId)
        historyEntry != null ->
            Resolution.OpenRecorded(historyEntry)
        !rescanAlreadyTried ->
            Resolution.RescanThenResolve(dangerId)
        else ->
            Resolution.OpenHistoryFallback(dangerId)
    }
}

// ---------------------------------------------------------------------------
// Background-security gating (pure)
// ---------------------------------------------------------------------------

/**
 * Gating rules for background security (Jit 7 Dec 2026 22:12): an install
 * check runs whenever scan-on-new-app is on, independent of the Smart Run
 * schedule being enabled. notifyOnDanger gates only the notification,
 * never the scan.
 */
object BackgroundSecurityGating {

    /** Install/update checks (receiver + PackageScanWorker) may run. */
    fun installChecksActive(settings: SmartRunSettings): Boolean = settings.scanOnNewApp

    /** The 15-min package-diff poll (process-death fallback) must be armed. */
    fun diffPollArmed(settings: SmartRunSettings): Boolean = settings.scanOnNewApp

    /**
     * Automatic full scans are governed by the unified schedule
     * (ScanSchedule 7/14/30 days), never by a Smart Run toggle.
     * Retained for gating compatibility: automatic protection is
     * always on in the unified system.
     */
    fun scheduledScanActive(settings: SmartRunSettings): Boolean = settings.enabled

    /** Danger notifications may post (master switch; never gates scanning). */
    fun notificationsActive(settings: SmartRunSettings): Boolean = settings.notifyOnDanger

    /** One diff-poll decision: which packages to check + removed-package hygiene. */
    data class DiffPlan(
        val packagesToScan: List<String>,
        /**
         * Always false in the unified system (v2.1.3): a package
         * change triggers targeted checks only; full scans run
         * when the 7/14/30-day schedule is due. Retained so
         * existing callers/tests keep compiling.
         */
        val runFullSmartRun: Boolean,
        val removedPackages: List<String>,
    )

    /**
     * Catch-up plan for a package diff. Changed packages always get an
     * individual background check when install checks are active.
     * Removed packages are reported for dedupe clearing regardless
     * (state hygiene, not a scan). A diff never triggers a full
     * scan — the unified schedule owns full scans.
     */
    fun diffPlan(
        newPackages: List<String>,
        updatedPackages: List<String>,
        removedPackages: List<String>,
        settings: SmartRunSettings,
    ): DiffPlan {
        val changed = (newPackages + updatedPackages).distinct().sorted()
        return DiffPlan(
            packagesToScan = if (installChecksActive(settings)) changed else emptyList(),
            runFullSmartRun = false,
            removedPackages = removedPackages,
        )
    }
}
