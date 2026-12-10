package com.appcontrol.pro.v2.platform

import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.engine.InstallOutcome
import com.appcontrol.pro.v2.engine.InstallScanIslandEvent
import com.appcontrol.pro.v2.engine.ThreatCategory
import com.appcontrol.pro.v2.vpnmode.DestinationDecision
import com.appcontrol.pro.v2.vpnmode.countryFlagEmoji

/**
 * Live Monitoring Island — pure engine (v2.1.4 Worker K).
 *
 * Implements hidden_files/v2/live-island-spec.md (Jit's
 * authoritative spec 10:23–10:29 IST + reference image): a
 * one-line live capsule of monitoring destinations stepping
 * sequentially, a 10 s red warning window on new risky/danger
 * findings, then the live line resumes while a separate danger
 * badge persists for unresolved findings. Entries resolve only by
 * user decision (Allow once / Always allow / Keep blocked /
 * Block / Allow) or pipeline resolution — viewing never resolves.
 *
 * Completely separate from the threat island alerts
 * ([IslandStateMachine]): separate controls, separate state
 * machine. The only composition is visual priority during a
 * threat alert's 10 s window (handled by the arbiter).
 *
 * Android-free and unit-tested; [LiveIsland] renders the state
 * through the presentation arbiter (native / custom overlay /
 * enhanced notification).
 */

// ---------------------------------------------------------------------------
// Verdicts and observations
// ---------------------------------------------------------------------------

/** Per-destination verdict for island purposes (spec §4). */
enum class LiveVerdict {
    /** No known threat: live line, status Safe. */
    NORMAL,

    /** Threat-listed but the user allowed it: status Allowed by you. */
    USER_ALLOWED,

    /** Blocked by the user's own decision: status Blocked by you. */
    USER_BLOCKED,

    /** Threat-listed and blocked by policy: risky entry + warning. */
    RISKY_BLOCKED,

    /** Threat-listed but not blocked (enforce off): danger entry. */
    RISKY_UNBLOCKED,

    /**
     * Destination country is user-flagged and policy blocked it:
     * flagged-country entry + warning, awaiting the user's
     * Allow once / Always allow / Keep blocked decision.
     */
    FLAGGED_BLOCKED,
}

object LiveIslandVerdict {

    /**
     * Pure verdict from the flow's firewall flags and the user's
     * destination decision. The user's ALLOW always wins; the
     * user's BLOCK is their own decision. "Blocked" is the
     * engine's own flag — the island never claims a block the
     * engine did not make.
     */
    fun of(
        threatMatch: Boolean,
        blocked: Boolean,
        decision: DestinationDecision,
        flaggedBlocked: Boolean = false,
    ): LiveVerdict = when {
        decision == DestinationDecision.ALLOW ->
            if (threatMatch) LiveVerdict.USER_ALLOWED else LiveVerdict.NORMAL
        decision == DestinationDecision.BLOCK -> LiveVerdict.USER_BLOCKED
        threatMatch && blocked -> LiveVerdict.RISKY_BLOCKED
        threatMatch -> LiveVerdict.RISKY_UNBLOCKED
        // Flagged-country block (engine flag + actual block —
        // never claim a block the engine did not make).
        flaggedBlocked && blocked -> LiveVerdict.FLAGGED_BLOCKED
        blocked -> LiveVerdict.USER_BLOCKED
        else -> LiveVerdict.NORMAL
    }
}

/** Stable destination key: normalized host + IP. */
fun liveDestKey(host: String?, ip: String): String {
    val normalizedHost = host?.lowercase()?.trim()?.removeSuffix(".").orEmpty()
    return "$normalizedHost|$ip"
}

/** One observed destination from a monitoring drain batch. */
data class DestObservation(
    val destKey: String,
    val host: String?,
    val ip: String,
    val countryCode: String?,
    val appLabel: String?,
    val packageName: String?,
    val verdict: LiveVerdict,
    val protocol: String = "OTHER",
    val txBytes: Long = 0L,
    val rxBytes: Long = 0L,
    val firstSeenMs: Long = 0L,
    val lastSeenMs: Long = 0L,
) {
    /** Domain when known, else the IP (Jit's "IP or domain"). */
    val destinationLabel: String get() = host ?: ip
}

/**
 * One row of the Network Monitoring live feed: a recent
 * destination with its current verdict. [entryKey] links the
 * row to its unresolved island entry (decision panel target)
 * when one exists.
 */
data class LiveFeedEntry(
    val destKey: String,
    val appLabel: String?,
    val packageName: String?,
    val host: String?,
    val ip: String,
    val countryCode: String?,
    val verdict: LiveVerdict,
    val lastSeenMs: Long,
    val entryKey: String?,
)

/** A live-traffic danger event feeding the island (spec §4). */
data class LiveDangerEvent(
    val dangerId: String,
    val kind: DangerKind,
    val category: ThreatCategory,
    val packageName: String?,
    val appLabel: String?,
    val destKey: String?,
    val host: String?,
    val ip: String?,
    val countryCode: String?,
    val atMs: Long,
)

// ---------------------------------------------------------------------------
// Entries and UI state
// ---------------------------------------------------------------------------

/** Why a Danger entry exists (drives classification + panel copy). */
enum class LiveDangerFlavor { MALWARE, FLAGGED_COUNTRY, BANKING, RISKY, INSTALL }

/** One visible install-scan finding fed to the island (Worker M → K). */
data class InstallDangerFact(
    val dangerId: String,
    val kind: DangerKind,
    val category: ThreatCategory,
    val packageName: String?,
    val appLabel: String?,
)

/**
 * Threat vs Review class of a network entry (Jit, 9 Dec 2026):
 * only actually-blocked items are Threats; flagged-but-not-
 * blocked items awaiting a decision are Reviews. An item
 * lives in exactly one class; Block moves Review → Threat,
 * Allow clears it.
 */
enum class LiveEntryClass { THREAT, REVIEW, SCAN }

/** One unresolved risky/danger finding (spec §5). */
sealed interface LiveIslandEntry {
    val key: String
    val createdAtMs: Long
    val destKey: String?
    val host: String?
    val ip: String?
    val countryCode: String?
    val appLabel: String?
    val packageName: String?
    val dangerId: String?

    /**
     * The user already decided to keep this blocked: it stays
     * in the Threat list (Allow can still undo) but no longer
     * demands island attention.
     */
    val acknowledged: Boolean

    /** Display rank: malware Danger > Risky > warning Danger. */
    val rank: Int

    val destinationLabel: String get() = host ?: ip ?: ""

    /** True when the engine actually blocked this destination. */
    val blocked: Boolean

    /** Threat / Review / Scan class (one-state-truth). */
    val entryClass: LiveEntryClass
        get() = when {
            this is Danger && installCheck -> LiveEntryClass.SCAN
            blocked -> LiveEntryClass.THREAT
            else -> LiveEntryClass.REVIEW
        }

    /** Still waiting for the user's decision. */
    val actionable: Boolean get() = !acknowledged

    data class Risky(
        override val destKey: String,
        override val host: String?,
        override val ip: String,
        override val countryCode: String?,
        override val appLabel: String?,
        override val packageName: String?,
        override val dangerId: String?,
        override val createdAtMs: Long,
        val protocol: String = "OTHER",
        val txBytes: Long = 0L,
        val rxBytes: Long = 0L,
        val firstSeenMs: Long = 0L,
        val lastSeenMs: Long = 0L,
        override val acknowledged: Boolean = false,
    ) : LiveIslandEntry {
        override val key: String get() = "risky:$destKey"
        override val rank: Int get() = RANK_RISKY

        /** A Risky entry exists only for blocked destinations. */
        override val blocked: Boolean get() = true
    }

    data class Danger(
        override val dangerId: String,
        val kind: DangerKind,
        val flavor: LiveDangerFlavor,
        override val destKey: String?,
        override val host: String?,
        override val ip: String?,
        override val countryCode: String?,
        override val appLabel: String?,
        override val packageName: String?,
        override val createdAtMs: Long,
        /** True when the engine actually blocked this destination. */
        override val blocked: Boolean = false,
        override val acknowledged: Boolean = false,
        /** Engine-synthesized entry without a pipeline danger yet. */
        val synthetic: Boolean = false,
        /** Install-scan finding (Worker M): tap opens Threat Details. */
        val installCheck: Boolean = false,
        /** Findings in the install check that produced this entry. */
        val installThreatsFound: Int = 0,
        val protocol: String = "OTHER",
        val txBytes: Long = 0L,
        val rxBytes: Long = 0L,
        val firstSeenMs: Long = 0L,
        val lastSeenMs: Long = 0L,
    ) : LiveIslandEntry {
        override val key: String
            get() = if (installCheck) "install:$dangerId" else "danger:$dangerId"
        override val rank: Int
            get() = if (flavor == LiveDangerFlavor.MALWARE) RANK_DANGER_MALWARE else RANK_DANGER_WARNING
    }

    companion object {
        const val RANK_DANGER_MALWARE = 3
        const val RANK_RISKY = 2
        const val RANK_DANGER_WARNING = 1
    }
}

/** Persistent danger badge: unresolved count + tap target entry. */
data class LiveBadgeState(
    val count: Int,
    val topEntryKey: String,
    /** Top entry is actually blocked (decision actions apply). */
    val topEntryBlocked: Boolean = false,
)

/** What the island shows right now (spec §5). */
sealed interface LiveIslandUiState {
    /** Monitoring inactive or presentation Off: nothing anywhere. */
    data object Hidden : LiveIslandUiState

    /**
     * Normal live line. [displayed] null = placeholder until the
     * first destination. [badge] persists while findings are
     * unresolved, after the warning window.
     */
    data class Live(
        val displayed: DestObservation?,
        val idle: Boolean,
        val badge: LiveBadgeState?,
        val blockedCount: Int,
        /**
         * #12: active scan threats (Threats list, scan kinds
         * only) — shown as the separate shield count, never
         * mixed into the network review badge.
         */
        val scanThreatCount: Int = 0,
    ) : LiveIslandUiState

    /** Initial red warning window for a new finding (10 s). */
    data class Warning(
        val entry: LiveIslandEntry,
        val totalEntries: Int,
        val blockedCount: Int,
        val untilMs: Long,
        /** #12: active scan threats (separate shield count). */
        val scanThreatCount: Int = 0,
        /** Pending Review destinations (the ⚠ badge count). */
        val reviewCount: Int = 0,
        /** Top Review entry (badge tap target), when any. */
        val reviewTopEntryKey: String? = null,
    ) : LiveIslandUiState

    /** ✓ confirmation after an allow (2.5 s). */
    data class AllowedTransient(
        val destinationLabel: String,
        val expiresAtMs: Long,
        val badge: LiveBadgeState?,
        /** Island identity (app + flag; the island shows no address). */
        val appLabel: String? = null,
        val countryCode: String? = null,
        /** Requesting app's package (v2.1.9: its icon rides the pill). */
        val packageName: String? = null,
    ) : LiveIslandUiState

    /**
     * Brief calm install-check result ("App · Safe", ~4 s).
     * Low priority: dropped while any danger is unresolved and
     * preempted at once by a new danger. [displayed] carries
     * the live destination so the fallback notification's
     * Latest line stays a real destination, never the install
     * result (fallback = notification only, unchanged).
     */
    data class InstallSafe(
        val packageName: String,
        val appLabel: String,
        val expiresAtMs: Long,
        val displayed: DestObservation?,
    ) : LiveIslandUiState

    /**
     * Danger Mode running (Jit, 9 Dec 2026): compact island
     * progress — current app + percent. Outranked by warnings
     * and blocked decisions, outranks the live line.
     */
    data class DangerModeProgressState(
        val progress: DangerModeIslandProgress,
        val badge: LiveBadgeState?,
        val scanThreatCount: Int = 0,
    ) : LiveIslandUiState

    /** Danger Mode finished: brief completion summary. */
    data class DangerModeDoneState(
        val summary: DangerModeIslandSummary,
        val expiresAtMs: Long,
        val badge: LiveBadgeState?,
        val scanThreatCount: Int = 0,
    ) : LiveIslandUiState
}

/** Danger Mode progress as the island shows it (app + %). */
data class DangerModeIslandProgress(
    val percent: Int,
    val currentAppLabel: String,
    val currentPackage: String?,
    val done: Int,
    val total: Int,
    /** True while the pre-run check (scan + plan) runs. */
    val preparing: Boolean = false,
    val restoring: Boolean = false,
)

/** Danger Mode completion counts (agree with the report). */
data class DangerModeIslandSummary(
    val done: Int,
    val skipped: Int,
    val deleted: Int,
    val cancelled: Boolean = false,
    val restoring: Boolean = false,
)

/**
 * Engine output per event: the state to render, when to render it
 * (null = unchanged), and the next timer deadline (display step /
 * warning expiry / idle / transient) for the Android layer's
 * single scheduled wakeup — no polling loops.
 */
data class LiveEngineResult(
    val state: LiveIslandUiState,
    val renderAtMs: Long?,
    val nextTimerAtMs: Long?,
)

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

/**
 * The live-island state machine (spec §4–§6, §9). Event-driven;
 * the Android layer confirms each post via [confirmRendered] so
 * the render throttle reflects real posts. Priority transitions
 * (warning enter/leave, entry add/remove, visibility flips,
 * transient) render immediately; live-line steps pace at the
 * user's update speed.
 */
class LiveIslandEngine {

    private var monitoringActive = false
    private var islandEnabled = true
    private var speedMs: Long = DEFAULT_SPEED_MS

    /** Currently displayed destination (queue head shown). */
    private var displayed: DestObservation? = null
    private val displayQueue = ArrayDeque<DestObservation>()
    private var lastDisplayStepMs: Long = 0L
    private var lastNewDestinationMs: Long = 0L

    private var blockedCount = 0

    /** Unresolved findings keyed by [LiveIslandEntry.key]. */
    private val entries = LinkedHashMap<String, LiveIslandEntry>()

    private var warningEntryKey: String? = null
    private var warningUntilMs: Long = 0L

    private var allowedTransientLabel: String? = null
    private var allowedTransientApp: String? = null
    private var allowedTransientPackage: String? = null
    private var allowedTransientCountry: String? = null
    private var allowedTransientExpiresMs: Long = 0L

    /** Active/queued install-check Safe transient (low priority). */
    private var installSafeActive: InstallSafeSlot? = null

    /** Danger Mode run progress (Jit, 9 Dec 2026). */
    private var dangerModeProgress: DangerModeIslandProgress? = null
    private var dangerModeDone: DangerModeIslandSummary? = null
    private var dangerModeDoneUntilMs: Long = 0L

    fun onDangerModeProgress(
        progress: DangerModeIslandProgress?,
        nowMs: Long,
    ): LiveEngineResult {
        dangerModeProgress = progress
        if (progress != null) dangerModeDone = null
        return result(nowMs)
    }

    fun onDangerModeDone(
        summary: DangerModeIslandSummary,
        nowMs: Long,
    ): LiveEngineResult {
        dangerModeProgress = null
        dangerModeDone = summary
        dangerModeDoneUntilMs = nowMs + DANGER_MODE_DONE_MS
        return result(nowMs)
    }
    private var installSafeQueued: InstallSafeSlot? = null

    private data class InstallSafeSlot(
        val packageName: String,
        val appLabel: String,
        /** Display expiry (active) or queue deadline (queued). */
        val untilMs: Long,
    )

    /** Recent observations per destination (danger enrichment). */
    private val observationByDest = LinkedHashMap<String, DestObservation>()

    // Throttle bookkeeping (last CONFIRMED render).
    private var lastRenderMs: Long = Long.MIN_VALUE / 4
    private var renderedKey: String? = null
    private var renderedKind: String? = null
    private var renderedEntryKeys: Set<String> = emptySet()

    val hasEntries: Boolean get() = entries.isNotEmpty()

    /**
     * #12: unresolved NETWORK decisions only (pending reviews
     * + risky destinations). Scan findings never inflate this
     * count — they carry their own shield count below.
     */
    /**
     * Network destinations still waiting for the user's
     * decision (unacknowledged). Acknowledged blocked items
     * are decided Threats, not unresolved (Jit, 9 Dec 2026).
     */
    val unresolvedCount: Int
        get() = entries.values.count { isNetworkEntry(it) && it.actionable }

    /** #12: active scan-threat ids, synced from the stored report. */
    private var scanThreatIds: Set<String> = emptySet()

    /** #12: active scan threats (== scan findings in Threats). */
    val scanThreatCount: Int
        get() = (
            scanThreatIds + entries.values
                .filterIsInstance<LiveIslandEntry.Danger>()
                .filter { it.installCheck }
                .map { it.dangerId }
            ).size

    /** Network-system entry (review/risky) vs scan-system entry. */
    fun isNetworkEntry(entry: LiveIslandEntry): Boolean = when (entry) {
        is LiveIslandEntry.Risky -> true
        is LiveIslandEntry.Danger -> !entry.installCheck
    }

    /**
     * #12: replaces the active scan-threat set (one state
     * truth: the stored report's scan-kind dangers). The
     * shield count re-renders at once when it changes.
     */
    fun onScanThreatsSynced(
        ids: Set<String>,
        nowMs: Long,
    ): LiveEngineResult {
        scanThreatIds = ids
        return result(nowMs)
    }

    fun entryByKey(key: String): LiveIslandEntry? = entries[key]
    fun topEntry(): LiveIslandEntry? = entries.values.maxWithOrNull(
        compareBy<LiveIslandEntry> { it.rank }.thenBy { it.createdAtMs },
    )

    fun displayedObservation(): DestObservation? = displayed
    fun observationFor(destKey: String): DestObservation? = observationByDest[destKey]

    /**
     * Live feed for the Network Monitoring "Live now" box
     * (Jit, 9 Dec 2026): recent destinations newest-first, one
     * row per destination, bounded. A re-observed destination
     * moves to the top with fresh facts; a destination with an
     * unresolved island entry carries its entry key so the row
     * opens the decision panel.
     */
    fun feed(): List<LiveFeedEntry> {
        if (!monitoringActive) return emptyList()
        val entryKeyByDest = HashMap<String, String>()
        for (entry in entries.values) {
            val dest = entry.destKey ?: continue
            // Highest-ranked entry wins the row's tap target.
            val current = entryKeyByDest[dest]
            if (current == null ||
                (entries[current]?.rank ?: -1) < entry.rank
            ) {
                entryKeyByDest[dest] = entry.key
            }
        }
        return observationByDest.values
            .sortedWith(
                compareByDescending<DestObservation> { it.lastSeenMs }
                    .thenByDescending { it.firstSeenMs },
            )
            .take(MAX_FEED_ENTRIES)
            .map { obs ->
                LiveFeedEntry(
                    destKey = obs.destKey,
                    appLabel = obs.appLabel,
                    packageName = obs.packageName,
                    host = obs.host,
                    ip = obs.ip,
                    countryCode = obs.countryCode,
                    verdict = obs.verdict,
                    lastSeenMs = obs.lastSeenMs,
                    entryKey = entryKeyByDest[obs.destKey],
                )
            }
    }

    // -- Events -------------------------------------------------------------

    fun onMonitoringActive(active: Boolean, nowMs: Long): LiveEngineResult {
        if (active == monitoringActive) return result(nowMs)
        monitoringActive = active
        if (!active) {
            // Network findings belong to monitoring and clear
            // with it; install-check findings/transients are
            // independent of network monitoring and survive a
            // monitoring stop/start (their warning/safe window
            // still completes; the badge resumes with the line).
            val iterator = entries.entries.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next().value
                if (!(entry is LiveIslandEntry.Danger && entry.installCheck)) {
                    iterator.remove()
                }
            }
            displayQueue.clear()
            displayed = null
            allowedTransientLabel = null
            allowedTransientPackage = null
            if (warningEntryKey != null && entries[warningEntryKey] == null) {
                warningEntryKey = null
            }
        }
        return result(nowMs)
    }

    /** Presentation Off ↔ on (arbiter modes map onto this). */
    fun onIslandEnabled(enabled: Boolean, nowMs: Long): LiveEngineResult {
        if (enabled == islandEnabled) return result(nowMs)
        islandEnabled = enabled
        if (!enabled) {
            // A Safe transient never resurrects after an off/on
            // toggle; unresolved entries stay for the badge.
            installSafeActive = null
            installSafeQueued = null
        }
        return result(nowMs)
    }

    fun onSpeedChanged(speedMs: Long, nowMs: Long): LiveEngineResult {
        this.speedMs = speedMs.coerceIn(MIN_SPEED_MS, MAX_SPEED_MS)
        return result(nowMs)
    }

    fun onObservations(
        batch: List<DestObservation>,
        blockedCount: Int,
        nowMs: Long,
    ): LiveEngineResult {
        this.blockedCount = blockedCount
        for (raw in batch.sortedBy { it.lastSeenMs }) {
            val obs = mergeAttribution(raw)
            rememberObservation(obs)
            applyVerdict(obs, nowMs)
            enqueueForDisplay(obs, nowMs)
        }
        // Step at once when the pace interval has elapsed (or
        // nothing is displayed yet): a fresh batch must reflect
        // on the island promptly, not wait for a timer that may
        // already be past due (Jit, 9 Dec 2026). An attributed
        // pending also steps at once over an unattributed
        // display (v2.1.9: the island identifies the app).
        val upgradeAttribution = displayed?.packageName == null &&
            displayQueue.any { it.packageName != null }
        if (displayQueue.isNotEmpty() &&
            (displayed == null || upgradeAttribution ||
                nowMs - lastDisplayStepMs >= speedMs)
        ) {
            stepToNewestPending(nowMs)
        }
        return result(nowMs)
    }

    fun onDanger(event: LiveDangerEvent, nowMs: Long): LiveEngineResult {
        applyDanger(event, nowMs)
        return result(nowMs)
    }

    /**
     * Install-scan completion (Worker M → K, Jit 11:04): the
     * result shows on the island in addition to its
     * notification. Safe = brief calm transient (only with the
     * island enabled; dropped behind any active danger).
     * Danger = red warning preempting the live line like other
     * dangers, then the badge persists while unresolved;
     * malware keeps the threat system's extreme path (the
     * arbiter demotes this surface during its window).
     */
    fun onInstallScanResult(
        event: InstallScanIslandEvent,
        dangers: List<InstallDangerFact>,
        nowMs: Long,
    ): LiveEngineResult {
        // This check resolves the package's earlier install
        // findings that are no longer present.
        val presentIds = event.dangerIds.toSet()
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next().value
            if (entry is LiveIslandEntry.Danger && entry.installCheck &&
                entry.packageName == event.packageName &&
                entry.dangerId !in presentIds
            ) {
                iterator.remove()
                clearWarningIf(entry.key)
            }
        }
        when (event.outcome) {
            InstallOutcome.SAFE -> {
                // Low priority: never shown over an unresolved
                // danger (the Safe notification still stands).
                if (entries.isEmpty() && warningEntryKey == null) {
                    val slot = InstallSafeSlot(
                        packageName = event.packageName,
                        appLabel = event.appLabel,
                        untilMs = nowMs + INSTALL_SAFE_MS,
                    )
                    if (allowedTransientLabel != null &&
                        nowMs < allowedTransientExpiresMs
                    ) {
                        // Queued behind the allow confirmation;
                        // promoted by onTimer if still fresh.
                        installSafeQueued = slot.copy(
                            untilMs = nowMs + INSTALL_SAFE_QUEUE_MS,
                        )
                    } else {
                        installSafeActive = slot
                        installSafeQueued = null
                    }
                }
            }
            InstallOutcome.RISKY_WARNING, InstallOutcome.MALWARE -> {
                installSafeActive = null
                installSafeQueued = null
                for (fact in dangers) {
                    val existing = entries["install:${fact.dangerId}"]
                        as? LiveIslandEntry.Danger
                    val entry = LiveIslandEntry.Danger(
                        dangerId = fact.dangerId,
                        kind = fact.kind,
                        flavor = if (fact.category == ThreatCategory.MALWARE) {
                            LiveDangerFlavor.MALWARE
                        } else {
                            LiveDangerFlavor.INSTALL
                        },
                        destKey = null,
                        host = null,
                        ip = null,
                        countryCode = null,
                        appLabel = fact.appLabel ?: event.appLabel,
                        packageName = fact.packageName ?: event.packageName,
                        createdAtMs = existing?.createdAtMs ?: event.checkedAtMs,
                        blocked = false,
                        synthetic = false,
                        installCheck = true,
                        installThreatsFound = event.threatsFound,
                        firstSeenMs = event.checkedAtMs,
                        lastSeenMs = event.checkedAtMs,
                    )
                    entries[entry.key] = entry
                }
                // The completion result warns even when the
                // finding was already known (still-needs-
                // attention): restart the warning window on the
                // primary finding.
                val primaryKey = event.primaryDangerId?.let { "install:$it" }
                if (primaryKey != null && entries.containsKey(primaryKey)) {
                    startWarning(primaryKey, nowMs)
                }
            }
        }
        return result(nowMs)
    }

    /** Threat island took the surface: Safe transient yields at once. */
    fun onInstallSafeDismissed(nowMs: Long): LiveEngineResult {
        installSafeActive = null
        installSafeQueued = null
        return result(nowMs)
    }

    /** Startup reconcile: unresolved live-traffic dangers re-enter. */
    fun onReconcileAdd(events: List<LiveDangerEvent>, nowMs: Long): LiveEngineResult {
        for (event in events) applyDanger(event, nowMs)
        return result(nowMs)
    }

    /**
     * Backstop reconcile: pipeline dangers absent from the stored
     * report are resolved. Synthetic entries are exempt (they
     * clear via observations/decisions).
     */
    fun onReconcileRemove(activeDangerIds: Set<String>, nowMs: Long): LiveEngineResult {
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next().value
            when (entry) {
                is LiveIslandEntry.Danger ->
                    // Install-check entries reconcile through
                    // install results / pipeline resolutions,
                    // never the network backstop.
                    if (!entry.synthetic && !entry.installCheck &&
                        entry.dangerId !in activeDangerIds
                    ) {
                        iterator.remove()
                        clearWarningIf(entry.key)
                    }
                is LiveIslandEntry.Risky ->
                    if (entry.dangerId != null && entry.dangerId !in activeDangerIds) {
                        entries[entry.key] = entry.copy(dangerId = null)
                    }
            }
        }
        return result(nowMs)
    }

    fun onDangersResolved(ids: Collection<String>, nowMs: Long): LiveEngineResult {
        if (ids.isEmpty()) return result(nowMs)
        val idSet = ids.toSet()
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next().value
            val resolved = when (entry) {
                is LiveIslandEntry.Danger -> entry.dangerId in idSet
                is LiveIslandEntry.Risky -> entry.dangerId != null && entry.dangerId in idSet
            }
            if (resolved) {
                iterator.remove()
                clearWarningIf(entry.key)
            }
        }
        return result(nowMs)
    }

    // -- Decisions (panel / notification actions) -----------------------------

    /** Allow once (session exception written by the Android layer). */
    fun onAllowOnce(destKey: String, nowMs: Long): LiveEngineResult =
        resolveByAllow(destKey, nowMs)

    /** Always allow (persistent decision written by the Android layer). */
    fun onAlwaysAllow(destKey: String, nowMs: Long): LiveEngineResult =
        resolveByAllow(destKey, nowMs)

    /** Allow a flagged/banking destination (persistent ALLOW written). */
    fun onAllowAddress(destKey: String, nowMs: Long): LiveEngineResult =
        resolveByAllow(destKey, nowMs)

    private fun resolveByAllow(destKey: String, nowMs: Long): LiveEngineResult {
        val removed = removeEntriesForDest(destKey)
        val observed = observationByDest[destKey]
        val label = removed?.destinationLabel
            ?: observed?.destinationLabel
            ?: destKey.substringAfter('|')
        allowedTransientLabel = label
        allowedTransientApp = removed?.appLabel ?: observed?.appLabel
        allowedTransientPackage = removed?.packageName ?: observed?.packageName
        allowedTransientCountry = removed?.countryCode ?: observed?.countryCode
        allowedTransientExpiresMs = nowMs + ALLOWED_TRANSIENT_MS
        markDisplayedVerdict(destKey, LiveVerdict.USER_ALLOWED)
        return result(nowMs)
    }

    /**
     * Keep blocked: the user confirmed the block. The entry
     * stays as an acknowledged Threat (it is actually blocked;
     * Allow can still undo from the Threat list) and stops
     * demanding island attention (Jit, 9 Dec 2026).
     */
    fun onKeepBlocked(destKey: String, nowMs: Long): LiveEngineResult {
        acknowledgeBlocked(destKey, nowMs)
        markDisplayedVerdict(destKey, LiveVerdict.USER_BLOCKED)
        return result(nowMs)
    }

    /**
     * Block this address: a Review item moves to Threat
     * (acknowledged — the user just decided) and stops
     * demanding island attention.
     */
    fun onBlockDestination(destKey: String, nowMs: Long): LiveEngineResult {
        acknowledgeBlocked(destKey, nowMs)
        markDisplayedVerdict(destKey, LiveVerdict.USER_BLOCKED)
        return result(nowMs)
    }

    /**
     * Marks every entry for [destKey] blocked + acknowledged.
     * When the decided entry held the warning window, the
     * window advances to the next actionable entry so the
     * next decision presents without waiting for new traffic.
     */
    private fun acknowledgeBlocked(destKey: String, nowMs: Long) {
        var decidedHeldWarning = false
        for ((key, entry) in entries.toMap()) {
            if (entry.destKey != destKey) continue
            entries[key] = when (entry) {
                is LiveIslandEntry.Risky -> entry.copy(acknowledged = true)
                is LiveIslandEntry.Danger ->
                    entry.copy(blocked = true, acknowledged = true)
            }
            if (warningEntryKey == key) decidedHeldWarning = true
        }
        if (decidedHeldWarning) {
            val next = topActionableEntry()
            if (next != null) {
                startWarning(next.key, nowMs)
            } else {
                warningEntryKey = null
            }
        }
    }

    /** Single timer wakeup: display step / warning / transient / idle. */
    fun onTimer(nowMs: Long): LiveEngineResult {
        if (warningEntryKey != null && nowMs >= warningUntilMs) {
            warningEntryKey = null
        }
        if (allowedTransientLabel != null && nowMs >= allowedTransientExpiresMs) {
            allowedTransientLabel = null
            allowedTransientPackage = null
        }
        if (installSafeActive != null && nowMs >= installSafeActive!!.untilMs) {
            installSafeActive = null
        }
        val queued = installSafeQueued
        if (queued != null) {
            when {
                entries.isNotEmpty() || warningEntryKey != null ->
                    installSafeQueued = null // danger active: dropped
                nowMs >= queued.untilMs -> installSafeQueued = null
                allowedTransientLabel == null && installSafeActive == null -> {
                    installSafeActive = queued.copy(untilMs = nowMs + INSTALL_SAFE_MS)
                    installSafeQueued = null
                }
            }
        }
        if (displayQueue.isNotEmpty() && nowMs - lastDisplayStepMs >= speedMs) {
            stepToNewestPending(nowMs)
        }
        return result(nowMs)
    }

    // -- Render ---------------------------------------------------------------

    fun currentState(nowMs: Long): LiveIslandUiState {
        if (!islandEnabled) return LiveIslandUiState.Hidden
        val warning = warningEntryKey?.let { entries[it] }
        if (warning != null && nowMs < warningUntilMs) {
            // Install-check warnings show even with network
            // monitoring off (the check is independent); network
            // warnings belong to monitoring.
            val installWarning = warning is LiveIslandEntry.Danger && warning.installCheck
            if (monitoringActive || installWarning) {
                return LiveIslandUiState.Warning(
                    entry = warning,
                    // The warning count stays inside its own
                    // system: network warnings count decisions
                    // still waiting (blocked-unacknowledged +
                    // reviews); scan warnings count scan entries.
                    totalEntries = if (isNetworkEntry(warning)) {
                        actionableEntries().size
                    } else {
                        entries.values.count { !isNetworkEntry(it) }
                    },
                    blockedCount = blockedCount,
                    untilMs = warningUntilMs,
                    scanThreatCount = scanThreatCount,
                    reviewCount = reviewCount,
                    reviewTopEntryKey = reviewEntries().firstOrNull()?.key,
                )
            }
        }
        // Danger Mode (Jit, 9 Dec 2026): completion summary,
        // then running progress — both outrank the live line,
        // never a warning (handled above).
        val doneSummary = dangerModeDone
        if (doneSummary != null && nowMs < dangerModeDoneUntilMs) {
            return LiveIslandUiState.DangerModeDoneState(
                summary = doneSummary,
                expiresAtMs = dangerModeDoneUntilMs,
                badge = badge(),
                scanThreatCount = scanThreatCount,
            )
        }
        val dmProgress = dangerModeProgress
        if (dmProgress != null) {
            return LiveIslandUiState.DangerModeProgressState(
                progress = dmProgress,
                badge = badge(),
                scanThreatCount = scanThreatCount,
            )
        }
        if (monitoringActive &&
            allowedTransientLabel != null && nowMs < allowedTransientExpiresMs
        ) {
            return LiveIslandUiState.AllowedTransient(
                destinationLabel = allowedTransientLabel!!,
                expiresAtMs = allowedTransientExpiresMs,
                badge = badge(),
                appLabel = allowedTransientApp,
                countryCode = allowedTransientCountry,
                packageName = allowedTransientPackage,
            )
        }
        val safe = installSafeActive
        if (safe != null && nowMs < safe.untilMs && entries.isEmpty()) {
            return LiveIslandUiState.InstallSafe(
                packageName = safe.packageName,
                appLabel = safe.appLabel,
                expiresAtMs = safe.untilMs,
                displayed = displayed,
            )
        }
        if (!monitoringActive) return LiveIslandUiState.Hidden
        val idle = displayed != null && displayQueue.isEmpty() &&
            nowMs - lastNewDestinationMs >= IDLE_AFTER_MS
        return LiveIslandUiState.Live(
            displayed = displayed,
            idle = idle,
            badge = badge(),
            blockedCount = blockedCount,
            scanThreatCount = scanThreatCount,
        )
    }

    /** The Android layer confirms a post so the throttle clock is real. */
    fun confirmRendered(nowMs: Long) {
        val state = currentState(nowMs)
        lastRenderMs = nowMs
        renderedKey = stateKey(state)
        renderedKind = kindOf(state)
        renderedEntryKeys = entries.keys.toSet()
    }

    private fun badge(): LiveBadgeState? {
        // The ⚠ badge counts pending REVIEW items only
        // (flagged, not blocked, awaiting a decision — Jit,
        // 9 Dec 2026). Blocked items surface as Threats, scan
        // findings as the shield count; neither inflates ⚠.
        val reviews = reviewEntries()
        val top = reviews.firstOrNull() ?: return null
        return LiveBadgeState(
            count = reviews.mapNotNull { it.destKey }.distinct().size
                .coerceAtLeast(1),
            topEntryKey = top.key,
            topEntryBlocked = false,
        )
    }

    // -- Threat / Review classification (one-state-truth) -------------------

    /** Blocked network entries (Threats), highest rank first. */
    fun threatEntries(): List<LiveIslandEntry> =
        entries.values
            .filter { it.entryClass == LiveEntryClass.THREAT }
            .sortedWith(ENTRY_ORDER)

    /** Flagged-not-blocked network entries (Reviews), highest rank first. */
    fun reviewEntries(): List<LiveIslandEntry> =
        entries.values
            .filter { it.entryClass == LiveEntryClass.REVIEW }
            .sortedWith(ENTRY_ORDER)

    /** Distinct blocked destinations (Threat count). */
    val threatCount: Int
        get() = threatEntries().mapNotNull { it.destKey }.distinct().size

    /** Distinct pending-review destinations (Review count / ⚠ badge). */
    val reviewCount: Int
        get() = reviewEntries().mapNotNull { it.destKey }.distinct().size

    /** Network entries still waiting for the user's decision. */
    fun actionableEntries(): List<LiveIslandEntry> =
        entries.values
            .filter { isNetworkEntry(it) && it.actionable }
            .sortedWith(ENTRY_ORDER)

    /** Top entry waiting for a decision (panel / island target). */
    fun topActionableEntry(): LiveIslandEntry? = actionableEntries().firstOrNull()

    /**
     * A blocked/danger decision is waiting: the custom island
     * presents (decision buttons on the island) instead of the
     * native pill (Jit, 9 Dec 2026). Install warnings count
     * while their warning window runs.
     */
    fun decisionPending(nowMs: Long): Boolean {
        if (actionableEntries().isNotEmpty()) return true
        val warning = warningEntryKey?.let { entries[it] }
        return warning != null && nowMs < warningUntilMs &&
            warning.entryClass == LiveEntryClass.SCAN
    }

    /** Package + country for a destination (per-app exceptions). */
    fun packageAndCountryFor(destKey: String): Pair<String?, String?> {
        val entry = entries.values.firstOrNull { it.destKey == destKey }
        val obs = observationByDest[destKey]
        return (entry?.packageName ?: obs?.packageName) to
            (entry?.countryCode ?: obs?.countryCode)
    }

    private fun result(nowMs: Long): LiveEngineResult {
        val state = currentState(nowMs)
        val key = stateKey(state)
        // Unchanged state: no render now; a pending display step
        // is scheduled through nextTimerAtMs (the caller arms
        // the timer, onTimer steps the queue and renders then).
        val renderAt = when {
            key == renderedKey -> null
            isPriority(state) -> nowMs
            else -> maxOf(nowMs, lastRenderMs + speedMs)
        }
        return LiveEngineResult(state, renderAt, nextTimerAtMs(nowMs))
    }

    private fun isPriority(state: LiveIslandUiState): Boolean =
        renderedKey == null ||
            kindOf(state) != renderedKind ||
            entries.keys.toSet() != renderedEntryKeys

    private fun nextTimerAtMs(nowMs: Long): Long? {
        if (!islandEnabled) return null
        var next: Long? = null
        fun consider(atMs: Long) {
            if (atMs > nowMs && (next == null || atMs < next!!)) next = atMs
        }
        if (warningEntryKey != null) consider(warningUntilMs)
        if (dangerModeDone != null) consider(dangerModeDoneUntilMs)
        if (installSafeActive != null) consider(installSafeActive!!.untilMs)
        if (installSafeQueued != null) {
            // Promotion happens when the allow confirmation
            // ends; the queue deadline drops a stale result.
            consider(allowedTransientExpiresMs)
            consider(installSafeQueued!!.untilMs)
        }
        if (!monitoringActive) return next
        if (displayQueue.isNotEmpty()) {
            // A due-or-overdue step wakes immediately. Dropping
            // a past deadline here stalled the island forever:
            // queue non-empty, no timer armed, state key
            // unchanged so no render scheduled — the displayed
            // destination never advanced again (Jit, 9 Dec 2026).
            consider(maxOf(lastDisplayStepMs + speedMs, nowMs + 1))
        }
        if (allowedTransientLabel != null) consider(allowedTransientExpiresMs)
        if (displayed != null && displayQueue.isEmpty()) {
            consider(lastNewDestinationMs + IDLE_AFTER_MS)
        }
        return next
    }

    private fun kindOf(state: LiveIslandUiState): String = when (state) {
        LiveIslandUiState.Hidden -> "hidden"
        is LiveIslandUiState.Live -> "live"
        is LiveIslandUiState.Warning -> "warning"
        is LiveIslandUiState.AllowedTransient -> "allowed"
        is LiveIslandUiState.InstallSafe -> "install-safe"
        is LiveIslandUiState.DangerModeProgressState -> "danger-progress"
        is LiveIslandUiState.DangerModeDoneState -> "danger-done"
    }

    private fun stateKey(state: LiveIslandUiState): String = when (state) {
        LiveIslandUiState.Hidden -> "hidden"
        is LiveIslandUiState.Live ->
            "live:${state.displayed?.destKey}:${state.displayed?.verdict}:" +
                "${state.idle}:${state.badge?.count}:${state.blockedCount}:" +
                "${state.scanThreatCount}"
        is LiveIslandUiState.Warning ->
            "warning:${state.entry.key}:${state.totalEntries}:${state.blockedCount}:" +
                "${state.scanThreatCount}:${state.reviewCount}:${state.entry.acknowledged}"
        is LiveIslandUiState.AllowedTransient ->
            "allowed:${state.destinationLabel}:${state.badge?.count}"
        is LiveIslandUiState.InstallSafe ->
            "install-safe:${state.packageName}:${state.displayed?.destKey}"
        is LiveIslandUiState.DangerModeProgressState ->
            "danger-progress:${state.progress.percent}:" +
                "${state.progress.currentPackage}:${state.progress.done}:" +
                "${state.progress.preparing}:${state.badge?.count}:" +
                "${state.scanThreatCount}"
        is LiveIslandUiState.DangerModeDoneState ->
            "danger-done:${state.summary.done}:${state.summary.skipped}:" +
                "${state.summary.deleted}:${state.summary.cancelled}:" +
                "${state.badge?.count}:${state.scanThreatCount}"
    }

    // -- Display queue ----------------------------------------------------------

    /**
     * Advances the displayed destination to the NEWEST pending
     * observation (latest lastSeenMs; ties → latest enqueued)
     * and discards older pending ones. The island is a live
     * line: it converges on the destination the user is on
     * NOW within one pace interval instead of playing back a
     * stale parade while the current site never appears (Jit,
     * 9 Dec 2026). Discarded pendings remain in FlowStore and
     * History — nothing leaves the record. Destinations
     * arriving in separate batches (drain cadence ≥ pace)
     * still display in order, one per batch.
     */
    private fun stepToNewestPending(nowMs: Long) {
        if (displayQueue.isEmpty()) return
        // v2.1.9: the island identifies the requesting app —
        // an attributed destination heads the line over an
        // unattributed one, so the pill never sits on a
        // logo-only line while the foreground app's flow
        // waits in the queue.
        val attributed = displayQueue.filter { it.packageName != null }
        val candidates: List<DestObservation> =
            attributed.ifEmpty { displayQueue.toList() }
        val newest = candidates.withIndex()
            .maxWithOrNull(
                compareBy<IndexedValue<DestObservation>> { it.value.lastSeenMs }
                    .thenBy { it.index },
            )?.value ?: return
        displayQueue.clear()
        displayed = newest
        lastDisplayStepMs = nowMs
    }

    private fun enqueueForDisplay(obs: DestObservation, nowMs: Long) {
        val isNew = displayed?.destKey != obs.destKey &&
            displayQueue.none { it.destKey == obs.destKey }
        if (displayed?.destKey == obs.destKey) {
            // Refresh the displayed row's facts (verdict/bytes).
            displayed = obs
            return
        }
        if (!isNew) {
            // Already queued: refresh its facts in place.
            val index = displayQueue.indexOfFirst { it.destKey == obs.destKey }
            if (index >= 0) displayQueue[index] = obs
            return
        }
        if (displayQueue.size >= MAX_DISPLAY_QUEUE) displayQueue.removeFirst()
        displayQueue.addLast(obs)
        lastNewDestinationMs = nowMs
    }

    private fun markDisplayedVerdict(destKey: String, verdict: LiveVerdict) {
        if (displayed?.destKey == destKey) {
            displayed = displayed!!.copy(verdict = verdict)
        }
    }

    // -- Entry bookkeeping ------------------------------------------------------

    /**
     * Seeds a stored destination (dashboard Review/Blocked
     * card) into the live memory so its decision panel can
     * open even when recent drains no longer hold it.
     */
    fun seedObservation(obs: DestObservation) {
        rememberObservation(obs)
    }

    /**
     * Attribution never downgrades (v2.1.9): one destination
     * drains as separate attributed + unattributed rows
     * (aggregation keys by uid), and an unattributed row must
     * not erase the app identity an earlier row established
     * for the same destination.
     */
    private fun mergeAttribution(obs: DestObservation): DestObservation {
        if (obs.packageName != null && obs.appLabel != null) return obs
        val known = observationByDest[obs.destKey] ?: return obs
        return obs.copy(
            packageName = obs.packageName ?: known.packageName,
            appLabel = obs.appLabel ?: known.appLabel,
        )
    }

    private fun rememberObservation(obs: DestObservation) {
        val merged = mergeAttribution(obs)
        if (observationByDest.size >= MAX_OBSERVATION_MEMORY &&
            !observationByDest.containsKey(merged.destKey)
        ) {
            observationByDest.keys.firstOrNull()?.let { observationByDest.remove(it) }
        }
        observationByDest[merged.destKey] = merged
    }

    private fun startWarning(entryKey: String, nowMs: Long) {
        warningEntryKey = entryKey
        warningUntilMs = nowMs + WARNING_MS
        // Any danger preempts/drops a Safe install transient.
        installSafeActive = null
        installSafeQueued = null
    }

    private fun clearWarningIf(entryKey: String) {
        if (warningEntryKey == entryKey) warningEntryKey = null
    }

    private fun removeEntriesForDest(destKey: String): LiveIslandEntry? {
        var removed: LiveIslandEntry? = null
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next().value
            if (entry.destKey == destKey) {
                removed = entry
                iterator.remove()
                clearWarningIf(entry.key)
            }
        }
        return removed
    }

    private fun applyVerdict(obs: DestObservation, nowMs: Long) {
        when (obs.verdict) {
            LiveVerdict.RISKY_BLOCKED -> upsertRisky(obs, nowMs)
            LiveVerdict.FLAGGED_BLOCKED -> upsertFlagged(obs, nowMs)
            LiveVerdict.RISKY_UNBLOCKED -> {
                val realDanger = entries.values
                    .filterIsInstance<LiveIslandEntry.Danger>()
                    .firstOrNull { !it.synthetic && it.destKey == obs.destKey }
                val risky = entries["risky:${obs.destKey}"]
                    as? LiveIslandEntry.Risky
                if (realDanger != null) {
                    // A pipeline danger already represents this
                    // destination; only its blocked fact updates —
                    // it must never keep claiming a block that is
                    // no longer happening. Unblocked again means
                    // Review again: actionable, never acknowledged.
                    if (risky != null) {
                        entries.remove(risky.key)
                        clearWarningIf(risky.key)
                    }
                    if (realDanger.blocked || realDanger.acknowledged) {
                        entries[realDanger.key] = realDanger.copy(
                            blocked = false, acknowledged = false,
                        )
                    }
                } else {
                    // Convert a previously blocked Risky entry:
                    // unblocked means Danger presentation, never a
                    // blocked claim (spec §4).
                    if (risky != null) {
                        entries.remove(risky.key)
                        clearWarningIf(risky.key)
                    }
                    val realId = risky?.dangerId
                    val id = realId ?: syntheticId(obs.destKey)
                    val existing = entries["danger:$id"]
                        as? LiveIslandEntry.Danger
                    val isNew = existing == null
                    entries["danger:$id"] = LiveIslandEntry.Danger(
                        dangerId = id,
                        kind = DangerKind.NETWORK_THREAT_FEED,
                        flavor = LiveDangerFlavor.RISKY,
                        destKey = obs.destKey,
                        host = obs.host,
                        ip = obs.ip,
                        countryCode = obs.countryCode,
                        appLabel = obs.appLabel,
                        packageName = obs.packageName,
                        createdAtMs = existing?.createdAtMs
                            ?: risky?.createdAtMs ?: nowMs,
                        blocked = false,
                        synthetic = realId == null,
                        protocol = obs.protocol,
                        txBytes = obs.txBytes,
                        rxBytes = obs.rxBytes,
                        firstSeenMs = obs.firstSeenMs,
                        lastSeenMs = obs.lastSeenMs,
                    )
                    if (isNew) startWarning("danger:$id", nowMs)
                }
            }
            LiveVerdict.USER_BLOCKED -> {
                // The user already decided to block this
                // destination: it is a Threat (actually blocked)
                // and stays listed as acknowledged — never a
                // pending Review, never island-nagging.
                acknowledgeBlocked(obs.destKey, nowMs)
            }
            LiveVerdict.NORMAL, LiveVerdict.USER_ALLOWED -> {
                // Verdict cleared (allowed / no longer
                // threat-listed / country unblocked): entries
                // for this destination resolve completely.
                removeEntriesForDest(obs.destKey)
            }
        }
    }

    /**
     * Flagged-country block (Jit, 9 Dec 2026): the destination is
     * already blocked at packet time; surface the decision on
     * the island at once — red warning, then badge until the
     * user decides. A threat entry for the same destination
     * outranks the flagged entry (its decision surface covers
     * the destination; resolving removes every entry for it).
     */
    private fun upsertFlagged(obs: DestObservation, nowMs: Long) {
        val danger = entries.values.filterIsInstance<LiveIslandEntry.Danger>()
            .firstOrNull { it.destKey == obs.destKey }
        if (danger != null) {
            if (!danger.blocked) {
                entries[danger.key] = danger.copy(blocked = true)
            }
            return
        }
        if (entries["risky:${obs.destKey}"] != null) return
        val id = "flagged-live-${obs.destKey}"
        val existing = entries["danger:$id"] as? LiveIslandEntry.Danger
        entries["danger:$id"] = LiveIslandEntry.Danger(
            dangerId = id,
            kind = DangerKind.FLAGGED_COUNTRY,
            flavor = LiveDangerFlavor.FLAGGED_COUNTRY,
            destKey = obs.destKey,
            host = obs.host,
            ip = obs.ip,
            countryCode = obs.countryCode,
            appLabel = obs.appLabel,
            packageName = obs.packageName,
            createdAtMs = existing?.createdAtMs ?: nowMs,
            blocked = true,
            acknowledged = existing?.acknowledged ?: false,
            synthetic = true,
            protocol = obs.protocol,
            txBytes = obs.txBytes,
            rxBytes = obs.rxBytes,
            firstSeenMs = obs.firstSeenMs,
            lastSeenMs = obs.lastSeenMs,
        )
        if (existing == null) startWarning("danger:$id", nowMs)
    }

    private fun upsertRisky(obs: DestObservation, nowMs: Long) {
        var dangerId: String? = null
        val danger = entries.values.filterIsInstance<LiveIslandEntry.Danger>()
            .firstOrNull { it.destKey == obs.destKey }
        if (danger != null && danger.flavor != LiveDangerFlavor.RISKY) {
            // Malware / flagged-country / banking dangers keep
            // their flavor and rank; a blocked observation only
            // updates their blocked fact, never downgrades them
            // to a plain Risky entry.
            if (!danger.blocked) {
                entries[danger.key] = danger.copy(blocked = true)
            }
            return
        }
        var warningTransfers = false
        if (danger != null) {
            entries.remove(danger.key)
            if (warningEntryKey == danger.key) {
                // The warning window is live on the converting
                // entry: transfer it to the Risky entry below
                // (same expiry) instead of clearing it — the red
                // warning must not vanish mid-window just because
                // the destination became blocked.
                warningEntryKey = null
                warningTransfers = nowMs < warningUntilMs
            }
            if (!danger.synthetic) dangerId = danger.dangerId
        }
        val existing = entries["risky:${obs.destKey}"] as? LiveIslandEntry.Risky
        val entry = LiveIslandEntry.Risky(
            destKey = obs.destKey,
            host = obs.host,
            ip = obs.ip,
            countryCode = obs.countryCode,
            appLabel = obs.appLabel,
            packageName = obs.packageName,
            dangerId = dangerId ?: existing?.dangerId,
            createdAtMs = existing?.createdAtMs ?: nowMs,
            protocol = obs.protocol,
            txBytes = obs.txBytes,
            rxBytes = obs.rxBytes,
            firstSeenMs = obs.firstSeenMs,
            lastSeenMs = obs.lastSeenMs,
            // A block the user already confirmed stays
            // acknowledged across refreshes (no re-warning).
            acknowledged = existing?.acknowledged ?: false,
        )
        entries[entry.key] = entry
        if (warningTransfers) {
            // Transferred warning: same window, new entry key.
            warningEntryKey = entry.key
        } else if (existing == null && !entry.acknowledged) {
            // A new Risky entry warns — including conversion
            // from a Danger entry (synthetic unblocked or real)
            // whose warning had already expired: the destination
            // is now actually blocked, a material change the
            // user must see as a warning, not a silent drop back
            // to the live line. Refreshes of an existing Risky
            // entry never re-warn.
            startWarning(entry.key, nowMs)
        }
    }

    private fun applyDanger(event: LiveDangerEvent, nowMs: Long) {
        if (event.kind != DangerKind.NETWORK_THREAT_FEED &&
            event.kind != DangerKind.FLAGGED_COUNTRY
        ) {
            return // live island is network-only
        }
        val observed = event.destKey?.let { observationByDest[it] }
        val host = event.host ?: observed?.host
        val ip = event.ip ?: observed?.ip
        val countryCode = event.countryCode ?: observed?.countryCode
        val appLabel = event.appLabel ?: observed?.appLabel
        val packageName = event.packageName ?: observed?.packageName
        val destKey = event.destKey
        val malware = event.category == ThreatCategory.MALWARE
        // Threat-matched (malware) destinations are blocked by
        // the firewall threat list at packet time — Threat,
        // never Review (Jit, 9 Dec 2026).
        val blocked = malware ||
            observed?.verdict == LiveVerdict.RISKY_BLOCKED ||
            observed?.verdict == LiveVerdict.FLAGGED_BLOCKED
        val banking = event.dangerId.startsWith("banking-")
        when {
            malware -> {
                if (destKey != null) {
                    entries.remove("risky:$destKey")
                    clearWarningIf("risky:$destKey")
                }
                putDanger(event, LiveDangerFlavor.MALWARE, destKey, host, ip, countryCode, appLabel, packageName, blocked, observed, nowMs)
            }
            event.kind == DangerKind.FLAGGED_COUNTRY -> {
                // The real pipeline danger replaces the synthetic
                // live entry for this destination (one entry per
                // destination; the warning transfers, never drops).
                if (destKey != null) {
                    val syntheticKey = "danger:flagged-live-$destKey"
                    val synthetic = entries[syntheticKey]
                        as? LiveIslandEntry.Danger
                    if (synthetic != null && synthetic.synthetic) {
                        entries.remove(syntheticKey)
                        if (warningEntryKey == syntheticKey &&
                            nowMs < warningUntilMs
                        ) {
                            warningEntryKey = "danger:${event.dangerId}"
                        } else {
                            clearWarningIf(syntheticKey)
                        }
                    }
                }
                putDanger(event, LiveDangerFlavor.FLAGGED_COUNTRY, destKey, host, ip, countryCode, appLabel, packageName, blocked, observed, nowMs)
            }
            banking ->
                putDanger(event, LiveDangerFlavor.BANKING, destKey, host, ip, countryCode, appLabel, packageName, blocked, observed, nowMs)
            else -> {
                val risky = destKey?.let { entries["risky:$it"] as? LiveIslandEntry.Risky }
                if (risky != null && destKey != null) {
                    entries[risky.key] = risky.copy(dangerId = event.dangerId)
                } else {
                    if (destKey != null) {
                        entries.remove("danger:${syntheticId(destKey)}")
                        clearWarningIf("danger:${syntheticId(destKey)}")
                    }
                    putDanger(event, LiveDangerFlavor.RISKY, destKey, host, ip, countryCode, appLabel, packageName, blocked, observed, nowMs)
                }
            }
        }
    }

    private fun putDanger(
        event: LiveDangerEvent,
        flavor: LiveDangerFlavor,
        destKey: String?,
        host: String?,
        ip: String?,
        countryCode: String?,
        appLabel: String?,
        packageName: String?,
        blocked: Boolean,
        observed: DestObservation?,
        nowMs: Long,
    ) {
        val existing = (entries["danger:${event.dangerId}"]
            ?: entries["install:${event.dangerId}"]) as? LiveIslandEntry.Danger
        val entry = LiveIslandEntry.Danger(
            dangerId = event.dangerId,
            kind = event.kind,
            flavor = flavor,
            destKey = destKey,
            host = host,
            ip = ip,
            countryCode = countryCode,
            appLabel = appLabel,
            packageName = packageName,
            createdAtMs = existing?.createdAtMs ?: nowMs,
            blocked = blocked,
            // Acknowledgement survives pipeline refreshes only
            // while the destination stays blocked.
            acknowledged = blocked && (existing?.acknowledged ?: false),
            synthetic = false,
            installCheck = existing?.installCheck ?: false,
            installThreatsFound = existing?.installThreatsFound ?: 0,
            protocol = observed?.protocol ?: "OTHER",
            txBytes = observed?.txBytes ?: 0L,
            rxBytes = observed?.rxBytes ?: 0L,
            firstSeenMs = observed?.firstSeenMs ?: 0L,
            lastSeenMs = observed?.lastSeenMs ?: 0L,
        )
        entries[entry.key] = entry
        if (existing == null) startWarning(entry.key, nowMs)
    }

    private fun syntheticId(destKey: String) = "live-risky-$destKey"

    companion object {
        /** Initial red warning window per new finding. */
        const val WARNING_MS: Long = 10_000L

        /** ✓ confirmation duration after an allow. */
        const val ALLOWED_TRANSIENT_MS: Long = 2_500L

        /** Calm install-check Safe island duration. */
        const val INSTALL_SAFE_MS: Long = 4_000L

        /** How long a queued Safe result stays fresh. */
        const val INSTALL_SAFE_QUEUE_MS: Long = 10_000L

        /** Quiet period before the idle live state. */
        const val IDLE_AFTER_MS: Long = 45_000L

        /** Danger Mode completion summary duration. */
        const val DANGER_MODE_DONE_MS: Long = 10_000L

        const val MAX_DISPLAY_QUEUE: Int = 8
        const val MAX_OBSERVATION_MEMORY: Int = 256

        /** Live-feed rows kept for the Network Monitoring box. */
        const val MAX_FEED_ENTRIES: Int = 30

        const val DEFAULT_SPEED_MS: Long = 1_000L
        const val MIN_SPEED_MS: Long = 500L
        const val MAX_SPEED_MS: Long = 2_000L

        /**
         * Entry presentation order: rank first, blocked before
         * pending on a tie (a blocked item outranks a review),
         * then oldest first.
         */
        val ENTRY_ORDER: Comparator<LiveIslandEntry> =
            compareByDescending<LiveIslandEntry> { it.rank }
                .thenByDescending { it.blocked }
                .thenBy { it.createdAtMs }
    }
}

// ---------------------------------------------------------------------------
// Display options + content building (pure; Android supplies strings)
// ---------------------------------------------------------------------------

/** Address visibility customization (spec §10). */
enum class AddressVisibility { FULL, DOMAIN_ONLY, HIDDEN }

/** User customization applied to island content (spec §10). */
data class LiveDisplayOptions(
    val showFlags: Boolean = true,
    val addressVisibility: AddressVisibility = AddressVisibility.FULL,
    val hideAppNames: Boolean = false,
    val showStatusWord: Boolean = true,
    val showBlockedCount: Boolean = true,
)

/** Localized templates for island content (Android reads strings.xml). */
interface LiveIslandStrings {
    fun placeholderTitle(): String
    fun placeholderText(): String
    fun unknownCountry(): String
    fun unknownApp(): String
    fun hiddenAddress(): String
    fun countryName(code: String?): String

    fun statusSafe(): String
    fun statusBlockedByYou(): String
    fun statusAllowedByYou(): String
    fun statusBlocked(): String
    fun statusNotBlocked(): String
    fun statusMalicious(): String

    /** Short island status words (Safe/Risky/Danger set, Jit 9 Dec 2026). */
    fun statusRisky(): String
    fun statusDanger(): String
    fun statusAllowed(): String

    /** "Review": flagged, not blocked, awaiting the user's decision. */
    fun statusReview(): String

    /** "App · 🇺🇸 142.250.xx.xx · Safe" (parts pre-filtered by options). */
    fun liveLine(parts: List<String>): String
    fun appText(app: String): String
    fun tapHint(): String
    fun idleText(): String
    fun appLine(app: String): String
    fun addressLine(address: String): String

    /** "Country: United Kingdom" (address hidden/unknown). */
    fun countryLine(country: String): String

    /** Danger Mode island/notification lines (Jit, 9 Dec 2026). */
    fun dangerModeTitle(percent: Int): String
    fun dangerModePreparingTitle(): String
    fun dangerModeRestoringTitle(percent: Int): String
    fun dangerModeProgressLine(app: String, done: Int, total: Int): String
    fun dangerModeDoneTitle(): String
    fun dangerModeDoneLine(done: Int, skipped: Int, deleted: Int): String
    fun dangerModeCancelledTitle(): String
    fun blockedLine(count: Int): String
    fun unresolvedLine(unresolved: Int, blocked: Int): String
    fun latestLine(line: String): String

    fun warningRiskyLine(flag: String, destination: String): String
    fun warningDangerLine(flag: String, destination: String, blocked: Boolean): String
    fun riskyText(app: String, destination: String, country: String): String
    fun riskyWhy(): String
    fun dangerBadge(count: Int): String
    fun dangerTitle(): String
    fun dangerMalwareText(app: String, destination: String): String
    fun dangerFlaggedText(app: String, country: String, destination: String): String
    fun dangerBankingText(app: String, destination: String): String
    fun dangerRiskyText(app: String, destination: String, country: String): String
    fun allowedTitle(destination: String): String
    fun allowedText(): String

    /** "App · Safe" install-check result (app hidden by privacy option). */
    fun installSafeTitle(app: String): String
    fun installSafeGenericTitle(): String
    fun installSafeText(): String

    /** Red install-check warning title/text (tap opens details). */
    fun installDangerTitle(app: String, malware: Boolean): String
    fun installDangerText(app: String, threatsFound: Int, malware: Boolean): String

    fun actionAllowOnce(): String
    fun actionAlwaysAllow(): String
    fun actionKeepBlocked(): String
    fun actionBlock(): String
    fun actionAllowAddress(): String
    fun actionViewDetails(): String
    fun actionOpen(): String

    /** #12: "🛡 3 scan threats" — the scan system's own line. */
    fun scanThreatsLine(count: Int): String

    /** #12: opens the Threats list (scan system). */
    fun actionViewThreats(): String
}

enum class LiveIslandAction {
    ALLOW_ONCE, ALLOW_ALWAYS, KEEP_BLOCKED, BLOCK, ALLOW_ADDRESS, VIEW_DETAILS,
    VIEW_THREATS,
}

/** Island tap target: the expanded panel for an entry or the latest. */
data class LiveIslandTapTarget(
    /** Entry key to open, or null for the latest destination. */
    val entryKey: String? = null,
    /** Panel opens straight into this action's confirmation. */
    val pendingAction: LiveIslandAction? = null,
    /** Install-check Safe tap: opens the app's check record. */
    val installPackageName: String? = null,
)

/**
 * Fully-built island content for one state. [fallbackLine] is the
 * protection-notification Latest line — identical to the island
 * title by construction (fallback parity, spec §8).
 *
 * [chipText] is the island compact line (native
 * shortCriticalText / Origin Island pill / custom capsule):
 * app + flag + status only (Jit, 9 Dec 2026 15:19–15:21) —
 * no IP/domain, no "Address hidden" placeholder, never long
 * enough to scroll. [cardTitle] is the native notification
 * card title: flag + destination + status fitted so it never
 * truncates in the shade (app + flag + status when the
 * address is hidden); [title]/[text]/[bigText] carry the
 * full details for the notification.
 */
data class LiveIslandContent(
    val chipText: String,
    val cardTitle: String,
    val title: String,
    val text: String,
    val bigText: String,
    val colorArgb: Int?,
    val actions: List<LiveIslandAction>,
    val fallbackActions: List<LiveIslandAction>,
    val tapTarget: LiveIslandTapTarget,
    val fallbackLine: String,
    val badgeText: String?,
    val badgeEntryKey: String?,
    /** #12: active scan threats (shield count; 0 = none). */
    val scanThreatCount: Int = 0,
    /**
     * Ultra-short island text for the promoted pill's
     * short-critical slot (Jit, 9 Dec 2026 design fix):
     * flag + status (+ ⚠N / 🛡N), grapheme-capped so OEM
     * islands (Vivo Origin Island) never clip it into a
     * logo-only side. The app identity rides the icon.
     */
    val shortText: String = "",
    /**
     * Expanded island/notification title: app + flag +
     * country + status, fitted — balanced, never a bare
     * logo with pushed-out text.
     */
    val expandedTitle: String = "",
    /** Determinate progress for the notification bar (0..100). */
    val progressPercent: Int? = null,
)

object LiveIslandContentBuilder {

    const val COLOR_DANGER: Int = 0xFFB71C1C.toInt()
    const val COLOR_SAFE: Int = 0xFF2E7D32.toInt()
    const val COLOR_ALLOWED: Int = 0xFF2E7D32.toInt()

    fun build(
        state: LiveIslandUiState,
        strings: LiveIslandStrings,
        options: LiveDisplayOptions = LiveDisplayOptions(),
    ): LiveIslandContent? = when (state) {
        LiveIslandUiState.Hidden -> null
        is LiveIslandUiState.Live -> live(state, strings, options)
        is LiveIslandUiState.Warning -> warning(state, strings, options)
        is LiveIslandUiState.AllowedTransient -> allowed(state, strings, options)
        is LiveIslandUiState.InstallSafe -> installSafe(state, strings, options)
        is LiveIslandUiState.DangerModeProgressState ->
            dangerModeProgress(state, strings)
        is LiveIslandUiState.DangerModeDoneState ->
            dangerModeDone(state, strings)
    }

    private fun dangerModeProgress(
        state: LiveIslandUiState.DangerModeProgressState,
        strings: LiveIslandStrings,
    ): LiveIslandContent {
        val p = state.progress
        val badge = state.badge
        val scan = state.scanThreatCount
        val title = when {
            p.preparing -> strings.dangerModePreparingTitle()
            p.restoring -> strings.dangerModeRestoringTitle(p.percent)
            else -> strings.dangerModeTitle(p.percent)
        }
        val line = if (p.currentAppLabel.isNotBlank()) {
            strings.dangerModeProgressLine(p.currentAppLabel, p.done, p.total)
        } else {
            title
        }
        val badgeSegment = badge?.let { "⚠${it.count}" }.orEmpty()
        val chip = listOf(
            badgeSegment,
            "🛡",
            ellipsizeEnd(p.currentAppLabel, APP_PILL_GRAPHEMES),
            "${p.percent}%",
        ).filter { it.isNotBlank() }.joinToString(" · ") + scanSegment(scan)
        val short = shortCriticalTextOf(
            flag = "",
            statusWord = "${p.percent}%",
            reviewCount = badge?.count ?: 0,
            scanThreatCount = scan,
            app = p.currentAppLabel.ifBlank { null },
        )
        val bigLines = mutableListOf(line)
        if (badge != null) bigLines += strings.unresolvedLine(badge.count, 0)
        if (scan > 0) bigLines += strings.scanThreatsLine(scan)
        return LiveIslandContent(
            chipText = chip,
            cardTitle = title,
            title = title,
            text = line,
            bigText = bigLines.joinToString("\n"),
            colorArgb = if (badge != null) COLOR_DANGER else null,
            actions = listOf(LiveIslandAction.VIEW_DETAILS),
            fallbackActions = listOf(LiveIslandAction.VIEW_DETAILS),
            tapTarget = LiveIslandTapTarget(entryKey = badge?.topEntryKey),
            fallbackLine = title,
            badgeText = badge?.let { strings.unresolvedLine(it.count, 0) },
            badgeEntryKey = badge?.topEntryKey,
            scanThreatCount = scan,
            shortText = short,
            expandedTitle = title,
            progressPercent = p.percent,
        )
    }

    private fun dangerModeDone(
        state: LiveIslandUiState.DangerModeDoneState,
        strings: LiveIslandStrings,
    ): LiveIslandContent {
        val s = state.summary
        val badge = state.badge
        val scan = state.scanThreatCount
        val title = if (s.cancelled) {
            strings.dangerModeCancelledTitle()
        } else {
            strings.dangerModeDoneTitle()
        }
        val line = strings.dangerModeDoneLine(s.done, s.skipped, s.deleted)
        val badgeSegment = badge?.let { "⚠${it.count}" }.orEmpty()
        val chip = listOf(badgeSegment, "🛡", "100%")
            .filter { it.isNotBlank() }.joinToString(" · ") + scanSegment(scan)
        val bigLines = mutableListOf(line)
        if (badge != null) bigLines += strings.unresolvedLine(badge.count, 0)
        if (scan > 0) bigLines += strings.scanThreatsLine(scan)
        return LiveIslandContent(
            chipText = chip,
            cardTitle = title,
            title = title,
            text = line,
            bigText = bigLines.joinToString("\n"),
            colorArgb = if (badge != null) COLOR_DANGER else null,
            actions = listOf(LiveIslandAction.VIEW_DETAILS),
            fallbackActions = listOf(LiveIslandAction.VIEW_DETAILS),
            tapTarget = LiveIslandTapTarget(entryKey = badge?.topEntryKey),
            fallbackLine = title,
            badgeText = badge?.let { strings.unresolvedLine(it.count, 0) },
            badgeEntryKey = badge?.topEntryKey,
            scanThreatCount = scan,
            shortText = shortCriticalTextOf(
                flag = "",
                statusWord = "100%",
                reviewCount = badge?.count ?: 0,
                scanThreatCount = scan,
            ),
            expandedTitle = title,
            progressPercent = 100,
        )
    }

    private fun live(
        state: LiveIslandUiState.Live,
        strings: LiveIslandStrings,
        options: LiveDisplayOptions,
    ): LiveIslandContent {
        val badge = state.badge
        val scan = state.scanThreatCount
        val displayed = state.displayed ?: return LiveIslandContent(
            chipText = (badge?.let { "⚠${it.count}" } ?: strings.placeholderTitle()) +
                scanSegment(scan),
            cardTitle = strings.placeholderTitle(),
            title = strings.placeholderTitle(),
            text = strings.placeholderText(),
            bigText = if (scan > 0) {
                strings.placeholderText() + "\n" + strings.scanThreatsLine(scan)
            } else {
                strings.placeholderText()
            },
            colorArgb = if (badge != null) COLOR_DANGER else null,
            actions = badgeActions(badge) + viewThreatsAction(scan),
            fallbackActions = badgeFallbackActions(badge) + viewThreatsAction(scan),
            tapTarget = LiveIslandTapTarget(entryKey = badge?.topEntryKey),
            fallbackLine = strings.placeholderTitle(),
            badgeText = badge?.let { strings.dangerBadge(it.count) },
            badgeEntryKey = badge?.topEntryKey,
            scanThreatCount = scan,
            shortText = shortCriticalTextOf(
                flag = "",
                statusWord = ellipsizeEnd(
                    strings.placeholderTitle(), SHORT_TEXT_MAX_GRAPHEMES,
                ),
                reviewCount = badge?.count ?: 0,
                scanThreatCount = scan,
            ),
            expandedTitle = strings.placeholderTitle(),
        )
        val title = liveTitle(displayed, strings, options)
        val flag = flagOf(displayed.countryCode, options)
        val pillDest = pillDestinationOf(displayed.host, displayed.ip, options, strings)
        val statusWord = if (options.showStatusWord) {
            statusWordOf(displayed.verdict, strings)
        } else {
            null
        }
        val bigLines = mutableListOf<String>()
        if (badge != null) {
            bigLines += strings.unresolvedLine(badge.count, state.blockedCount)
        }
        if (!options.hideAppNames) {
            bigLines += strings.appLine(
                displayAppName(displayed.appLabel, displayed.packageName, strings),
            )
        }
        // Address line only with a real address; hidden or
        // unknown addresses show the country instead — never
        // placeholder text (Jit, 9 Dec 2026).
        val address = addressOf(displayed.host, displayed.ip, options, strings)
        if (address != strings.hiddenAddress()) {
            bigLines += strings.addressLine(address)
        } else {
            bigLines += strings.countryLine(strings.countryName(displayed.countryCode))
        }
        if (options.showBlockedCount && state.blockedCount > 0 && badge == null) {
            bigLines += strings.blockedLine(state.blockedCount)
        }
        // #12: scan threats ride as their own shield line —
        // visibly separate from network reviews.
        if (scan > 0) bigLines += strings.scanThreatsLine(scan)
        val pillApp = if (options.hideAppNames) {
            null
        } else {
            displayAppName(displayed.appLabel, displayed.packageName, strings)
        }
        return LiveIslandContent(
            // Island line (Jit, 9 Dec 2026): app + flag + status
            // only — no IP/domain, no "Address hidden"
            // placeholder, short enough never to scroll. The
            // notification below keeps the full details.
            chipText = (if (badge != null) "⚠${badge.count} " else "") +
                islandLine(
                    pillApp,
                    flag,
                    if (options.showStatusWord) {
                        islandStatusOf(displayed.verdict, strings)
                    } else {
                        null
                    },
                ) + scanSegment(scan),
            cardTitle = cardTitleOf(pillApp, flag, pillDest, statusWord, strings),
            title = title,
            text = when {
                // Pending Reviews: the count is the headline
                // (expanded island shows it, Jit 9 Dec 2026).
                badge != null -> strings.unresolvedLine(badge.count, state.blockedCount)
                state.idle -> strings.idleText()
                pillApp != null -> strings.appText(pillApp)
                else -> strings.tapHint()
            },
            bigText = bigLines.joinToString("\n"),
            colorArgb = if (badge != null) COLOR_DANGER else COLOR_SAFE,
            actions = liveActions(badge, displayed) + viewThreatsAction(scan),
            fallbackActions = liveFallbackActions(badge, displayed) +
                viewThreatsAction(scan),
            tapTarget = LiveIslandTapTarget(entryKey = badge?.topEntryKey),
            fallbackLine = title,
            badgeText = badge?.let { strings.dangerBadge(it.count) },
            badgeEntryKey = badge?.topEntryKey,
            scanThreatCount = scan,
            shortText = shortCriticalTextOf(
                flag = flag,
                statusWord = if (options.showStatusWord) {
                    islandStatusOf(displayed.verdict, strings)
                } else {
                    ""
                },
                reviewCount = badge?.count ?: 0,
                scanThreatCount = scan,
                app = pillApp,
            ),
            expandedTitle = expandedTitleOf(
                app = pillApp,
                flag = flag,
                country = strings.countryName(displayed.countryCode),
                statusWord = islandStatusOf(displayed.verdict, strings),
            ),
        )
    }

    /** #12: " 🛡N" pill segment for scan threats (empty when none). */
    private fun scanSegment(scanThreatCount: Int): String =
        if (scanThreatCount > 0) " 🛡$scanThreatCount" else ""

    /** #12: View-threats action while scan threats are active. */
    private fun viewThreatsAction(scanThreatCount: Int): List<LiveIslandAction> =
        if (scanThreatCount > 0) {
            listOf(LiveIslandAction.VIEW_THREATS)
        } else {
            emptyList()
        }

    /**
     * Native-card actions for the Live state. With a badge, the
     * top entry decides (plus View details). Without one, the
     * displayed destination itself is actionable — the card is
     * interactive, never a dead end (Jit, 9 Dec 2026): Safe →
     * Block + View details; blocked by you → Allow once / Keep
     * blocked + View details (panel parity, spec §6).
     */
    private fun liveActions(
        badge: LiveBadgeState?,
        displayed: DestObservation,
    ): List<LiveIslandAction> = when {
        badge != null -> badgeActions(badge) + LiveIslandAction.VIEW_DETAILS
        displayed.verdict == LiveVerdict.NORMAL ||
            displayed.verdict == LiveVerdict.USER_ALLOWED ->
            listOf(LiveIslandAction.BLOCK, LiveIslandAction.VIEW_DETAILS)
        displayed.verdict == LiveVerdict.USER_BLOCKED -> listOf(
            LiveIslandAction.ALLOW_ONCE,
            LiveIslandAction.KEEP_BLOCKED,
            LiveIslandAction.VIEW_DETAILS,
        )
        displayed.verdict == LiveVerdict.FLAGGED_BLOCKED -> listOf(
            LiveIslandAction.ALLOW_ONCE,
            LiveIslandAction.KEEP_BLOCKED,
            LiveIslandAction.VIEW_DETAILS,
        )
        else -> listOf(LiveIslandAction.VIEW_DETAILS)
    }

    private fun liveFallbackActions(
        badge: LiveBadgeState?,
        displayed: DestObservation,
    ): List<LiveIslandAction> = when {
        badge != null -> badgeFallbackActions(badge)
        displayed.verdict == LiveVerdict.NORMAL ||
            displayed.verdict == LiveVerdict.USER_ALLOWED ->
            listOf(LiveIslandAction.BLOCK, LiveIslandAction.VIEW_DETAILS)
        displayed.verdict == LiveVerdict.USER_BLOCKED -> listOf(
            LiveIslandAction.ALLOW_ONCE,
            LiveIslandAction.ALLOW_ALWAYS,
            LiveIslandAction.KEEP_BLOCKED,
            LiveIslandAction.VIEW_DETAILS,
        )
        displayed.verdict == LiveVerdict.FLAGGED_BLOCKED -> listOf(
            LiveIslandAction.ALLOW_ONCE,
            LiveIslandAction.ALLOW_ADDRESS,
            LiveIslandAction.KEEP_BLOCKED,
            LiveIslandAction.VIEW_DETAILS,
        )
        else -> listOf(LiveIslandAction.VIEW_DETAILS)
    }

    private fun statusWordOf(verdict: LiveVerdict, strings: LiveIslandStrings): String =
        when (verdict) {
            LiveVerdict.NORMAL -> strings.statusSafe()
            LiveVerdict.USER_ALLOWED -> strings.statusAllowedByYou()
            LiveVerdict.USER_BLOCKED -> strings.statusBlockedByYou()
            LiveVerdict.RISKY_BLOCKED -> strings.statusBlocked()
            // Flagged but not blocked = Review (Jit, 9 Dec 2026).
            LiveVerdict.RISKY_UNBLOCKED -> strings.statusReview()
            LiveVerdict.FLAGGED_BLOCKED -> strings.statusBlocked()
        }

    /**
     * "Chrome · 🇷🇺 37.9.64.225 · Blocked" — the current app's
     * name leads the pill (Jit, 9 Dec 2026: the island identity
     * changes live with the requesting app), then flag +
     * destination + status. App name ellipsized, never dropped
     * (unless the user hid app names).
     */
    private fun pillLine(
        app: String?,
        flag: String,
        destination: String,
        statusWord: String?,
    ): String {
        val head = if (flag.isEmpty()) destination else "$flag $destination"
        val withStatus =
            if (statusWord.isNullOrBlank()) head else "$head · $statusWord"
        return if (app.isNullOrBlank()) {
            withStatus
        } else {
            "${ellipsizeEnd(app, APP_PILL_GRAPHEMES)} · $withStatus"
        }
    }

    /** Card-title line (no app name — it lives in the card text). */
    private fun pillLine(flag: String, destination: String, statusWord: String?): String =
        pillLine(null, flag, destination, statusWord)

    /**
     * The island compact line (Jit, 9 Dec 2026 15:19–15:21):
     * app + flag + status only. No IP/domain and no
     * "Address hidden" placeholder — island space is small and
     * must never scroll; the freed space goes to the fuller
     * app name and a clear status. Full details (IP/host,
     * country, counts) live in the notification and panel.
     * Parts the user hid (app names / flags / status word)
     * drop out; if everything is hidden the status word alone
     * keeps the line meaningful.
     */
    /**
     * Display name for the requesting app (v2.1.9): the real
     * label when known, else a short package-derived name,
     * else "Unknown app" — the island line always names the
     * app whose connection it shows, never a bare logo.
     */
    private fun displayAppName(
        appLabel: String?,
        packageName: String?,
        strings: LiveIslandStrings,
    ): String = appLabel?.takeIf { it.isNotBlank() }
        ?: packageName?.takeIf { it.isNotBlank() }?.let { shortPackageLabel(it) }
        ?: strings.unknownApp()

    /** "com.android.chrome" → "Chrome" (label-miss fallback). */
    private fun shortPackageLabel(packageName: String): String {
        val last = packageName.substringAfterLast('.').trim()
        if (last.isEmpty()) return packageName
        return last.replaceFirstChar { it.uppercaseChar() }
    }

    private fun islandLine(app: String?, flag: String, statusWord: String?): String {
        val parts = mutableListOf<String>()
        if (!app.isNullOrBlank()) parts += ellipsizeEnd(app, APP_PILL_GRAPHEMES)
        if (flag.isNotEmpty()) parts += flag
        if (!statusWord.isNullOrBlank()) parts += statusWord
        return parts.joinToString(" · ")
    }

    /**
     * Short island status per verdict (Jit, 9 Dec 2026):
     * actually-blocked destinations say "Blocked"; flagged
     * but not blocked say "Review" — the island never calls
     * an unblocked item a threat.
     */
    private fun islandStatusOf(verdict: LiveVerdict, strings: LiveIslandStrings): String =
        when (verdict) {
            LiveVerdict.NORMAL -> strings.statusSafe()
            LiveVerdict.USER_ALLOWED -> strings.statusAllowed()
            LiveVerdict.USER_BLOCKED -> strings.statusBlocked()
            LiveVerdict.RISKY_BLOCKED -> strings.statusBlocked()
            LiveVerdict.RISKY_UNBLOCKED -> strings.statusReview()
            LiveVerdict.FLAGGED_BLOCKED -> strings.statusBlocked()
        }

    /**
     * Ultra-short pill text (Jit, 9 Dec 2026 design fix):
     * flag + status, with ⚠N (pending Reviews) and 🛡N
     * (scan threats) segments, capped at
     * [SHORT_TEXT_MAX_GRAPHEMES]. Segments drop in order
     * 🛡N → ⚠ count (⚠ stays); the status word never drops,
     * so the pill always shows readable content beside the
     * icon — never a logo-only side.
     *
     * v2.1.9: the requesting app's short name rides the
     * pill too ("Chrome 🇦🇺 Safe") so the native island
     * identifies whose connection it is; the name
     * ellipsizes to fit before any segment drops.
     */
    private fun shortCriticalTextOf(
        flag: String,
        statusWord: String,
        reviewCount: Int = 0,
        scanThreatCount: Int = 0,
        warning: Boolean = false,
        app: String? = null,
    ): String {
        fun compose(withShield: Boolean, withCount: Boolean, appText: String?): String {
            val parts = mutableListOf<String>()
            if (reviewCount > 0) {
                parts += if (withCount) "⚠$reviewCount" else "⚠"
            } else if (warning) {
                parts += "⚠"
            }
            if (!appText.isNullOrBlank()) parts += appText
            if (flag.isNotEmpty()) parts += flag
            if (statusWord.isNotBlank()) parts += statusWord
            var text = parts.joinToString(" ")
            if (withShield && scanThreatCount > 0) text += " 🛡$scanThreatCount"
            return text
        }
        val appShort = app?.takeIf { it.isNotBlank() }
            ?.let { ellipsizeEnd(it, APP_SHORT_GRAPHEMES) }
        val full = compose(withShield = true, withCount = true, appShort)
        if (graphemeCount(full) <= SHORT_TEXT_MAX_GRAPHEMES) return full
        val noShield = compose(withShield = false, withCount = true, appShort)
        if (graphemeCount(noShield) <= SHORT_TEXT_MAX_GRAPHEMES) return noShield
        if (appShort != null) {
            val base = compose(withShield = false, withCount = true, null)
            val budget = (SHORT_TEXT_MAX_GRAPHEMES - graphemeCount(base) - 1)
                .coerceAtLeast(3)
            val fitted = compose(
                withShield = false, withCount = true,
                ellipsizeEnd(appShort, budget),
            )
            if (graphemeCount(fitted) <= SHORT_TEXT_MAX_GRAPHEMES) return fitted
            return compose(
                withShield = false, withCount = false,
                ellipsizeEnd(appShort, 3),
            )
        }
        return compose(withShield = false, withCount = false, null)
    }

    /**
     * Expanded title: app + flag + country + status within
     * [CARD_TITLE_MAX_GRAPHEMES]; the app name ellipsizes
     * first, then the country — flag and status never drop.
     */
    private fun expandedTitleOf(
        app: String?,
        flag: String,
        country: String,
        statusWord: String,
        prefix: String = "",
    ): String {
        fun compose(appText: String?, countryText: String): String {
            val parts = mutableListOf<String>()
            if (!appText.isNullOrBlank()) parts += appText
            val countryPart = listOf(flag, countryText)
                .filter { it.isNotBlank() }.joinToString(" ")
            if (countryPart.isNotBlank()) parts += countryPart
            parts += statusWord
            return prefix + parts.joinToString(" · ")
        }
        val full = compose(app, country)
        if (graphemeCount(full) <= EXPANDED_TITLE_MAX_GRAPHEMES) return full
        val overhead = graphemeCount(full) - graphemeCount(app.orEmpty())
        val appBudget = (EXPANDED_TITLE_MAX_GRAPHEMES - overhead).coerceAtLeast(4)
        val fittedApp = compose(app?.let { ellipsizeEnd(it, appBudget) }, country)
        if (graphemeCount(fittedApp) <= EXPANDED_TITLE_MAX_GRAPHEMES) return fittedApp
        val countryOverhead = graphemeCount(fittedApp) - graphemeCount(country)
        val countryBudget = (EXPANDED_TITLE_MAX_GRAPHEMES - countryOverhead).coerceAtLeast(4)
        return compose(
            app?.let { ellipsizeEnd(it, appBudget) },
            ellipsizeEnd(country, countryBudget),
        )
    }

    /**
     * Site-level malware (v2.1.9): a feed-matched malicious
     * destination (connection-level), as opposed to an
     * app-level malware-DB detection. Site malware is
     * blocked + warned with an island Allow (confirmation
     * required); app malware keeps its extreme rules.
     */
    internal fun isSiteMalware(entry: LiveIslandEntry): Boolean =
        entry is LiveIslandEntry.Danger &&
            entry.flavor == LiveDangerFlavor.MALWARE &&
            entry.destKey != null &&
            !entry.installCheck

    /** Island status for a warning entry (safety info — always shown). */
    private fun warningIslandStatus(
        entry: LiveIslandEntry,
        strings: LiveIslandStrings,
    ): String = when (entry) {
        is LiveIslandEntry.Risky -> strings.statusBlocked()
        is LiveIslandEntry.Danger -> when (entry.flavor) {
            LiveDangerFlavor.MALWARE -> strings.statusDanger()
            LiveDangerFlavor.FLAGGED_COUNTRY, LiveDangerFlavor.BANKING,
            LiveDangerFlavor.RISKY, LiveDangerFlavor.INSTALL ->
                if (entry.blocked) strings.statusBlocked() else strings.statusReview()
        }
    }

    /**
     * Notification card title: flag + destination + status,
     * fitted. When the destination would render as the
     * "Address hidden" placeholder (address hidden by the
     * user's option, or domain-only with no host), the title
     * carries app + flag + status instead — placeholder text
     * never occupies a title (Jit, 9 Dec 2026); the address
     * state stays in the expanded lines.
     */
    private fun cardTitleOf(
        app: String?,
        flag: String,
        destination: String,
        statusWord: String?,
        strings: LiveIslandStrings,
    ): String {
        if (destination != strings.hiddenAddress()) {
            return fitCardTitle(flag, destination, statusWord)
        }
        val full = islandLine(app, flag, statusWord)
        if (graphemeCount(full) <= CARD_TITLE_MAX_GRAPHEMES) return full
        val overhead = graphemeCount(full) - graphemeCount(app.orEmpty())
        val budget = (CARD_TITLE_MAX_GRAPHEMES - overhead).coerceAtLeast(6)
        return islandLine(
            app?.let { ellipsizeEnd(it, budget) }, flag, statusWord,
        )
    }

    /**
     * Card title fitted to the shade: flag + destination + status
     * within [CARD_TITLE_MAX_GRAPHEMES]; the destination is
     * ellipsized (never the flag or status) so the title never
     * truncates with "…".
     */
    private fun fitCardTitle(flag: String, destination: String, statusWord: String?): String {
        val full = pillLine(flag, destination, statusWord)
        if (graphemeCount(full) <= CARD_TITLE_MAX_GRAPHEMES) return full
        val overhead = graphemeCount(full) - graphemeCount(destination)
        val budget = (CARD_TITLE_MAX_GRAPHEMES - overhead).coerceAtLeast(6)
        val fitted = if (destination.contains(':')) {
            ellipsizeMiddle(destination, budget)
        } else {
            ellipsizeEnd(destination, budget)
        }
        return pillLine(flag, fitted, statusWord)
    }

    private fun warning(
        state: LiveIslandUiState.Warning,
        strings: LiveIslandStrings,
        options: LiveDisplayOptions,
    ): LiveIslandContent {
        val entry = state.entry
        val flag = flagOf(entry.countryCode, options)
        // Sentences never carry the "Address hidden"
        // placeholder: unknown/hidden addresses read as the
        // country (Jit, 9 Dec 2026).
        val destination = textDestinationOf(entry.host, entry.ip, entry.countryCode, options, strings)
        val installEntry = (entry as? LiveIslandEntry.Danger)?.takeIf { it.installCheck }
        val title = when {
            installEntry != null -> strings.installDangerTitle(
                installEntry.appLabel ?: strings.unknownApp(),
                installEntry.flavor == LiveDangerFlavor.MALWARE,
            )
            entry is LiveIslandEntry.Risky -> strings.warningRiskyLine(flag, destination)
            entry is LiveIslandEntry.Danger ->
                strings.warningDangerLine(flag, destination, entry.blocked)
            else -> strings.warningDangerLine(flag, destination, false)
        }
        val app = displayAppName(entry.appLabel, entry.packageName, strings)
        val text = when {
            installEntry != null -> strings.installDangerText(
                app,
                installEntry.installThreatsFound.coerceAtLeast(1),
                installEntry.flavor == LiveDangerFlavor.MALWARE,
            )
            entry is LiveIslandEntry.Risky -> strings.riskyText(
                app, destination, strings.countryName(entry.countryCode),
            )
            entry is LiveIslandEntry.Danger -> when (entry.flavor) {
                LiveDangerFlavor.MALWARE -> strings.dangerMalwareText(app, destination)
                LiveDangerFlavor.FLAGGED_COUNTRY -> strings.dangerFlaggedText(
                    app, strings.countryName(entry.countryCode), destination,
                )
                LiveDangerFlavor.BANKING -> strings.dangerBankingText(app, destination)
                LiveDangerFlavor.RISKY, LiveDangerFlavor.INSTALL -> strings.dangerRiskyText(
                    app, destination, strings.countryName(entry.countryCode),
                )
            }
            else -> strings.riskyWhy()
        }
        val bigLines = mutableListOf(text)
        if (entry is LiveIslandEntry.Risky) bigLines += strings.riskyWhy()
        if (state.totalEntries > 1) {
            bigLines += strings.unresolvedLine(state.totalEntries, state.blockedCount)
        }
        // #12: scan threats stay a separate shield line (an
        // install warning already IS the scan system speaking).
        if (state.scanThreatCount > 0 && installEntry == null) {
            bigLines += strings.scanThreatsLine(state.scanThreatCount)
        }
        // Direct (no-confirmation) actions for the native card;
        // the fallback notification mirrors the panel set
        // (spec §6 parity): Block acts directly, Always
        // allow / Allow this address open the panel confirmation,
        // View details opens the panel. Site malware offers
        // Allow only through the panel confirmation (v2.1.9);
        // app malware never offers Allow. The native card
        // always carries View details so it stays interactive
        // (Jit, 9 Dec 2026).
        val actions = when (entry) {
            is LiveIslandEntry.Risky -> listOf(
                LiveIslandAction.ALLOW_ONCE,
                LiveIslandAction.KEEP_BLOCKED,
                LiveIslandAction.VIEW_DETAILS,
            )
            is LiveIslandEntry.Danger -> when (entry.flavor) {
                LiveDangerFlavor.FLAGGED_COUNTRY -> if (entry.blocked) {
                    // Blocked at packet time: the card carries
                    // the decision (Jit, 9 Dec 2026).
                    listOf(
                        LiveIslandAction.ALLOW_ONCE,
                        LiveIslandAction.KEEP_BLOCKED,
                        LiveIslandAction.VIEW_DETAILS,
                    )
                } else if (entry.destKey != null && !entry.installCheck) {
                    listOf(LiveIslandAction.BLOCK, LiveIslandAction.VIEW_DETAILS)
                } else {
                    listOf(LiveIslandAction.VIEW_DETAILS)
                }
                LiveDangerFlavor.RISKY,
                LiveDangerFlavor.BANKING,
                -> if (entry.destKey != null && !entry.installCheck) {
                    listOf(LiveIslandAction.BLOCK, LiveIslandAction.VIEW_DETAILS)
                } else {
                    listOf(LiveIslandAction.VIEW_DETAILS)
                }
                LiveDangerFlavor.MALWARE -> if (isSiteMalware(entry)) {
                    // v2.1.9 (Jit, 10 Dec 2026): a malicious
                    // site/connection blocked by the feeds
                    // carries its decision on the island —
                    // Allow (confirmation in the expanded
                    // island) or Keep blocked. App-level
                    // malware keeps View details only.
                    listOf(
                        LiveIslandAction.ALLOW_ONCE,
                        LiveIslandAction.KEEP_BLOCKED,
                        LiveIslandAction.VIEW_DETAILS,
                    )
                } else {
                    listOf(LiveIslandAction.VIEW_DETAILS)
                }
                LiveDangerFlavor.INSTALL ->
                    listOf(LiveIslandAction.VIEW_DETAILS)
            }
        }
        val fallbackActions = when (entry) {
            is LiveIslandEntry.Risky -> listOf(
                LiveIslandAction.ALLOW_ONCE,
                LiveIslandAction.ALLOW_ALWAYS,
                LiveIslandAction.KEEP_BLOCKED,
                LiveIslandAction.VIEW_DETAILS,
            )
            is LiveIslandEntry.Danger -> when (entry.flavor) {
                LiveDangerFlavor.RISKY -> listOf(
                    LiveIslandAction.BLOCK,
                    LiveIslandAction.ALLOW_ALWAYS,
                    LiveIslandAction.VIEW_DETAILS,
                )
                LiveDangerFlavor.FLAGGED_COUNTRY -> if (entry.blocked) {
                    listOf(
                        LiveIslandAction.ALLOW_ONCE,
                        LiveIslandAction.ALLOW_ADDRESS,
                        LiveIslandAction.KEEP_BLOCKED,
                        LiveIslandAction.VIEW_DETAILS,
                    )
                } else {
                    listOf(
                        LiveIslandAction.BLOCK,
                        LiveIslandAction.ALLOW_ADDRESS,
                        LiveIslandAction.VIEW_DETAILS,
                    )
                }
                LiveDangerFlavor.BANKING -> listOf(
                    LiveIslandAction.BLOCK,
                    LiveIslandAction.ALLOW_ADDRESS,
                    LiveIslandAction.VIEW_DETAILS,
                )
                LiveDangerFlavor.MALWARE -> if (isSiteMalware(entry)) {
                    // Shade card carries the same decision
                    // (v2.1.9): Allow routes to the panel
                    // confirmation, Keep blocked acts at once.
                    listOf(
                        LiveIslandAction.ALLOW_ONCE,
                        LiveIslandAction.ALLOW_ALWAYS,
                        LiveIslandAction.KEEP_BLOCKED,
                        LiveIslandAction.VIEW_DETAILS,
                    )
                } else {
                    listOf(LiveIslandAction.VIEW_DETAILS)
                }
                LiveDangerFlavor.INSTALL ->
                    listOf(LiveIslandAction.VIEW_DETAILS)
            }
        }
        // Card title carries flag + destination + status
        // (Blocked / Review / Danger — Jit, 9 Dec 2026); the
        // status word is safety information and stays even
        // when the status-word option is off. Install findings
        // have no destination: the app name takes its place.
        val blockedWord = warningIslandStatus(entry, strings)
        val pillDest = pillDestinationOf(entry.host, entry.ip ?: "", options, strings)
        val warningPillApp = if (options.hideAppNames) {
            null
        } else {
            displayAppName(entry.appLabel, entry.packageName, strings)
        }
        // ⚠N always means pending Reviews (one-state-truth);
        // the warning entry itself is named by the line.
        val warningMark = if (state.reviewCount > 0) "⚠${state.reviewCount}" else "⚠"
        // Island warning line: ⚠ + app + flag + status only
        // (Jit, 9 Dec 2026) — the address lives in the
        // notification and the expanded panel.
        val warningPill = if (installEntry != null) {
            "$warningMark " + ellipsizeEnd(app, 18) +
                if (installEntry.flavor == LiveDangerFlavor.MALWARE) {
                    " · " + strings.statusDanger()
                } else {
                    ""
                }
        } else {
            "$warningMark " + islandLine(
                warningPillApp, flag, warningIslandStatus(entry, strings),
            )
        }
        val warningCardTitle = if (installEntry != null) {
            val dangerWord = strings.dangerTitle().removePrefix("⚠ ").trim()
            "⚠ " + fitCardTitle("", ellipsizeEnd(app, 18), dangerWord)
        } else {
            "⚠ " + cardTitleOf(warningPillApp, flag, pillDest, blockedWord, strings)
        }
        val scanActions = if (installEntry == null) {
            viewThreatsAction(state.scanThreatCount)
        } else {
            emptyList()
        }
        return LiveIslandContent(
            chipText = warningPill +
                if (installEntry == null) scanSegment(state.scanThreatCount) else "",
            cardTitle = warningCardTitle,
            title = title,
            text = text,
            bigText = bigLines.joinToString("\n"),
            colorArgb = COLOR_DANGER,
            actions = actions + scanActions,
            fallbackActions = fallbackActions + scanActions,
            tapTarget = LiveIslandTapTarget(entryKey = entry.key),
            fallbackLine = title,
            // Badge = pending Reviews (tap opens the top one);
            // with none pending the badge targets this entry.
            badgeText = if (state.reviewCount > 0) {
                strings.dangerBadge(state.reviewCount)
            } else {
                null
            },
            badgeEntryKey = state.reviewTopEntryKey ?: entry.key,
            scanThreatCount = state.scanThreatCount,
            shortText = shortCriticalTextOf(
                flag = flag,
                statusWord = warningIslandStatus(entry, strings),
                reviewCount = state.reviewCount,
                warning = true,
                scanThreatCount = if (installEntry == null) {
                    state.scanThreatCount
                } else {
                    0
                },
                app = warningPillApp,
            ),
            expandedTitle = expandedTitleOf(
                app = warningPillApp,
                flag = flag,
                country = strings.countryName(entry.countryCode),
                statusWord = warningIslandStatus(entry, strings),
                prefix = "⚠ ",
            ),
        )
    }

    private fun installSafe(
        state: LiveIslandUiState.InstallSafe,
        strings: LiveIslandStrings,
        options: LiveDisplayOptions,
    ): LiveIslandContent {
        val title = if (options.hideAppNames) {
            strings.installSafeGenericTitle()
        } else {
            strings.installSafeTitle(state.appLabel)
        }
        // Fallback parity: the monitoring notification's Latest
        // line stays the real destination line (or placeholder),
        // never the install result — fallback is notification
        // only, unchanged; the Safe notification stands alone.
        val fallbackLine = state.displayed?.let { liveTitle(it, strings, options) }
            ?: strings.placeholderTitle()
        return LiveIslandContent(
            chipText = "✓ $title",
            cardTitle = title,
            title = title,
            text = strings.installSafeText(),
            bigText = strings.installSafeText(),
            colorArgb = COLOR_SAFE,
            actions = emptyList(),
            fallbackActions = emptyList(),
            tapTarget = LiveIslandTapTarget(installPackageName = state.packageName),
            fallbackLine = fallbackLine,
            badgeText = null,
            badgeEntryKey = null,
            shortText = shortCriticalTextOf(
                flag = "",
                statusWord = strings.statusSafe(),
                app = if (options.hideAppNames) null else state.appLabel,
            ),
            expandedTitle = title,
        )
    }

    private fun allowed(
        state: LiveIslandUiState.AllowedTransient,
        strings: LiveIslandStrings,
        options: LiveDisplayOptions,
    ): LiveIslandContent {
        val title = strings.allowedTitle(state.destinationLabel)
        val allowedApp = if (options.hideAppNames) {
            null
        } else {
            displayAppName(state.appLabel, state.packageName, strings)
        }
        return LiveIslandContent(
            // Island line: ✓ + app + flag + Allowed — never the
            // raw address (Jit, 9 Dec 2026).
            chipText = state.badge?.let { "⚠${it.count}" }
                ?: "✓ " + islandLine(
                    allowedApp,
                    flagOf(state.countryCode, options),
                    strings.statusAllowed(),
                ),
            cardTitle = title,
            title = title,
            text = strings.allowedText(),
            bigText = strings.allowedText(),
            colorArgb = COLOR_ALLOWED,
            actions = badgeActions(state.badge),
            fallbackActions = badgeFallbackActions(state.badge),
            tapTarget = LiveIslandTapTarget(entryKey = state.badge?.topEntryKey),
            fallbackLine = title,
            badgeText = state.badge?.let { strings.dangerBadge(it.count) },
            badgeEntryKey = state.badge?.topEntryKey,
            shortText = shortCriticalTextOf(
                flag = flagOf(state.countryCode, options),
                statusWord = strings.statusAllowed(),
                reviewCount = state.badge?.count ?: 0,
                app = allowedApp,
            ),
            expandedTitle = expandedTitleOf(
                app = allowedApp,
                flag = flagOf(state.countryCode, options),
                country = strings.countryName(state.countryCode),
                statusWord = strings.statusAllowed(),
                prefix = "✓ ",
            ),
        )
    }

    /**
     * Native-card actions while a badge is active. The badge
     * counts Review items only (flagged, not blocked — Jit,
     * 9 Dec 2026), so its direct action is Block; Allow
     * choices live in the panel (confirmation rules).
     */
    private fun badgeActions(badge: LiveBadgeState?): List<LiveIslandAction> =
        if (badge == null) {
            emptyList()
        } else {
            listOf(LiveIslandAction.BLOCK)
        }

    /**
     * Fallback (notification) actions for the badge top. The
     * badge is Review-only: Block acts directly; Always
     * allow / Allow this address open the panel confirmation
     * (flagged-country Allow creates the per-app exception).
     */
    private fun badgeFallbackActions(badge: LiveBadgeState?): List<LiveIslandAction> =
        if (badge == null) {
            emptyList()
        } else if (badge.topEntryKey.startsWith("danger:flagged-") ||
            badge.topEntryKey.startsWith("danger:banking-")
        ) {
            listOf(
                LiveIslandAction.BLOCK,
                LiveIslandAction.ALLOW_ADDRESS,
                LiveIslandAction.VIEW_DETAILS,
            )
        } else {
            listOf(
                LiveIslandAction.BLOCK,
                LiveIslandAction.ALLOW_ALWAYS,
                LiveIslandAction.VIEW_DETAILS,
            )
        }

    /**
     * "App · 🇺🇸 172.217.112.4 · Safe" with option-filtered
     * parts. When the address is hidden or genuinely unknown
     * the country name takes its place — placeholder text
     * never appears (Jit, 9 Dec 2026).
     */
    fun liveTitle(
        obs: DestObservation,
        strings: LiveIslandStrings,
        options: LiveDisplayOptions,
    ): String {
        val parts = mutableListOf<String>()
        if (!options.hideAppNames) {
            parts += displayAppName(obs.appLabel, obs.packageName, strings)
        }
        val flag = flagOf(obs.countryCode, options)
        val destination = textDestinationOf(obs.host, obs.ip, obs.countryCode, options, strings)
        parts += if (flag.isEmpty()) destination else "$flag $destination"
        if (options.showStatusWord) {
            parts += statusWordOf(obs.verdict, strings)
        }
        return strings.liveLine(parts)
    }

    /**
     * Destination for notification sentences: the real
     * host/IP when known and visible; otherwise the country
     * name (never the "Address hidden" placeholder).
     */
    fun textDestinationOf(
        host: String?,
        ip: String?,
        countryCode: String?,
        options: LiveDisplayOptions,
        strings: LiveIslandStrings,
    ): String {
        val destination = destinationOf(host, ip, options, strings)
        return if (destination == strings.hiddenAddress()) {
            strings.countryName(countryCode)
        } else {
            destination
        }
    }

    fun flagOf(code: String?, options: LiveDisplayOptions): String {
        if (!options.showFlags) return ""
        return if (code.isNullOrBlank()) "🌐" else countryFlagEmoji(code)
    }

    /**
     * Destination for titles: the IP address first (Jit,
     * 9 Dec 2026 — the IP must always show), the domain when no
     * IP is known. The domain stays visible in the expanded
     * address line and panel. DOMAIN_ONLY / HIDDEN options are
     * honored exactly as before.
     */
    fun destinationOf(
        host: String?,
        ip: String?,
        options: LiveDisplayOptions,
        strings: LiveIslandStrings,
    ): String = when (options.addressVisibility) {
        AddressVisibility.FULL -> ip?.takeIf { it.isNotBlank() } ?: host
            ?: strings.hiddenAddress()
        AddressVisibility.DOMAIN_ONLY -> host ?: strings.hiddenAddress()
        AddressVisibility.HIDDEN -> strings.hiddenAddress()
    }

    /**
     * Destination for the pill / card title: IP-first like
     * [destinationOf], but bounded so the whole line fits —
     * IPv6 ellipsized in the middle, long domains at the end
     * (spec §4: full text remains in the expanded panel).
     */
    fun pillDestinationOf(
        host: String?,
        ip: String,
        options: LiveDisplayOptions,
        strings: LiveIslandStrings,
    ): String = when (options.addressVisibility) {
        AddressVisibility.FULL -> when {
            ip.isNotBlank() ->
                if (ip.contains(':')) ellipsizeMiddle(ip, IPV6_PILL_GRAPHEMES) else ip
            host != null -> ellipsizeEnd(host, HOST_PILL_GRAPHEMES)
            else -> strings.hiddenAddress()
        }
        AddressVisibility.DOMAIN_ONLY ->
            host?.let { ellipsizeEnd(it, HOST_PILL_GRAPHEMES) } ?: strings.hiddenAddress()
        AddressVisibility.HIDDEN -> strings.hiddenAddress()
    }

    private fun addressOf(
        host: String?,
        ip: String,
        options: LiveDisplayOptions,
        strings: LiveIslandStrings,
    ): String = when (options.addressVisibility) {
        AddressVisibility.FULL -> when {
            host != null && ip.isNotBlank() -> "$host ($ip)"
            host != null -> host
            ip.isNotBlank() -> ip
            // Genuinely unknown address: country line instead
            // of placeholder text (Jit, 9 Dec 2026).
            else -> strings.hiddenAddress()
        }
        AddressVisibility.DOMAIN_ONLY -> host ?: strings.hiddenAddress()
        AddressVisibility.HIDDEN -> strings.hiddenAddress()
    }

    /** Grapheme-cluster count (flags and emoji count as one). */
    internal fun graphemeCount(text: String): Int {
        val iterator = java.text.BreakIterator.getCharacterInstance()
        iterator.setText(text)
        var count = 0
        while (iterator.next() != java.text.BreakIterator.DONE) count++
        return count
    }

    /** First [maxGraphemes] grapheme clusters of [text]. */
    private fun graphemePrefix(text: String, maxGraphemes: Int): String {
        val iterator = java.text.BreakIterator.getCharacterInstance()
        iterator.setText(text)
        var count = 0
        var end = 0
        while (count < maxGraphemes) {
            val next = iterator.next()
            if (next == java.text.BreakIterator.DONE) break
            end = next
            count++
        }
        return text.substring(0, end)
    }

    /** Last [maxGraphemes] grapheme clusters of [text]. */
    private fun graphemeSuffix(text: String, maxGraphemes: Int): String {
        val iterator = java.text.BreakIterator.getCharacterInstance()
        iterator.setText(text)
        val boundaries = mutableListOf<Int>()
        var boundary = iterator.first()
        while (boundary != java.text.BreakIterator.DONE) {
            boundaries += boundary
            boundary = iterator.next()
        }
        if (boundaries.size - 1 <= maxGraphemes) return text
        return text.substring(boundaries[boundaries.size - 1 - maxGraphemes])
    }

    /** "verylonghost…" — end-ellipsized to [maxGraphemes] total. */
    internal fun ellipsizeEnd(text: String, maxGraphemes: Int): String =
        if (graphemeCount(text) <= maxGraphemes) {
            text
        } else {
            graphemePrefix(text, (maxGraphemes - 1).coerceAtLeast(1)) + "…"
        }

    /** "2001:db8:…:7334" — middle-ellipsized to [maxGraphemes] total. */
    internal fun ellipsizeMiddle(text: String, maxGraphemes: Int): String {
        if (graphemeCount(text) <= maxGraphemes) return text
        val keep = (maxGraphemes - 1).coerceAtLeast(2)
        val head = keep / 2
        val tail = keep - head
        return graphemePrefix(text, head) + "…" + graphemeSuffix(text, tail)
    }

    /** Shade card titles stay within this many graphemes. */
    const val CARD_TITLE_MAX_GRAPHEMES: Int = 30

    /** Grapheme cap for the pill's short-critical text. */
    const val SHORT_TEXT_MAX_GRAPHEMES: Int = 16

    /** Grapheme cap for the expanded island title. */
    const val EXPANDED_TITLE_MAX_GRAPHEMES: Int = 36

    private const val IPV6_PILL_GRAPHEMES: Int = 17
    private const val HOST_PILL_GRAPHEMES: Int = 20
    /** Island app-name budget (freed space: no address on the island). */
    private const val APP_PILL_GRAPHEMES: Int = 16

    /** Native pill app-name budget before fit-ellipsizing (v2.1.9). */
    private const val APP_SHORT_GRAPHEMES: Int = 8
}

// ---------------------------------------------------------------------------
// Expanded panel model (pure; Android layer adds evidence + icons)
// ---------------------------------------------------------------------------

enum class PanelClassification {
    SAFE, ALLOWED_BY_YOU, BLOCKED_BY_YOU,
    RISKY_BLOCKED, RISKY_UNBLOCKED,
    MALICIOUS, FLAGGED_COUNTRY, BANKING_SUSPICIOUS,
    INSTALL_DANGER, INSTALL_MALICIOUS,
}

data class PanelActionSpec(
    val action: LiveIslandAction,
    /** Explicit confirmation required before executing. */
    val requiresConfirmation: Boolean = false,
    /** Confirmation uses the stronger malicious-override copy. */
    val maliciousConfirmation: Boolean = false,
)

/** Everything the expanded panel renders for one target. */
data class IslandPanelData(
    /** Entry key, or null for the latest destination. */
    val entryKey: String?,
    val appLabel: String?,
    val packageName: String?,
    val host: String?,
    val ip: String,
    val countryCode: String?,
    val classification: PanelClassification,
    val blocked: Boolean,
    val detectionTimeMs: Long?,
    val firstSeenMs: Long,
    val lastSeenMs: Long,
    val protocol: String,
    val txBytes: Long,
    val rxBytes: Long,
    val dangerId: String?,
    val kind: DangerKind?,
    val destKey: String,
    val actions: List<PanelActionSpec>,
    /** Install-check finding: network rows/actions do not apply. */
    val installCheck: Boolean = false,
    /** Findings in the install check (install panels only). */
    val threatsFound: Int = 0,
)

object IslandPanelBuilder {

    /**
     * Builds panel data for [entry] (badge/warning tap) or the
     * [latest] destination (capsule tap). Returns null when there
     * is nothing to show yet.
     */
    fun build(entry: LiveIslandEntry?, latest: DestObservation?): IslandPanelData? {
        if (entry != null) {
            val installEntry = (entry as? LiveIslandEntry.Danger)?.takeIf { it.installCheck }
            val classification = when {
                installEntry != null ->
                    if (installEntry.flavor == LiveDangerFlavor.MALWARE) {
                        PanelClassification.INSTALL_MALICIOUS
                    } else {
                        PanelClassification.INSTALL_DANGER
                    }
                entry is LiveIslandEntry.Risky -> PanelClassification.RISKY_BLOCKED
                entry is LiveIslandEntry.Danger -> when (entry.flavor) {
                    LiveDangerFlavor.MALWARE -> PanelClassification.MALICIOUS
                    LiveDangerFlavor.FLAGGED_COUNTRY -> PanelClassification.FLAGGED_COUNTRY
                    LiveDangerFlavor.BANKING -> PanelClassification.BANKING_SUSPICIOUS
                    LiveDangerFlavor.RISKY, LiveDangerFlavor.INSTALL ->
                        if (entry.blocked) PanelClassification.RISKY_BLOCKED
                        else PanelClassification.RISKY_UNBLOCKED
                }
                else -> PanelClassification.RISKY_UNBLOCKED
            }
            val blocked = when (entry) {
                is LiveIslandEntry.Risky -> true
                is LiveIslandEntry.Danger -> entry.blocked
            }
            val (protocol, tx, rx, first, last) = when (entry) {
                is LiveIslandEntry.Risky ->
                    Details(entry.protocol, entry.txBytes, entry.rxBytes, entry.firstSeenMs, entry.lastSeenMs)
                is LiveIslandEntry.Danger ->
                    Details(entry.protocol, entry.txBytes, entry.rxBytes, entry.firstSeenMs, entry.lastSeenMs)
            }
            return IslandPanelData(
                entryKey = entry.key,
                appLabel = entry.appLabel,
                packageName = entry.packageName,
                host = entry.host,
                ip = entry.ip ?: "",
                countryCode = entry.countryCode,
                classification = classification,
                blocked = blocked,
                detectionTimeMs = entry.createdAtMs,
                firstSeenMs = first,
                lastSeenMs = last,
                protocol = protocol,
                txBytes = tx,
                rxBytes = rx,
                dangerId = entry.dangerId,
                kind = (entry as? LiveIslandEntry.Danger)?.kind
                    ?: DangerKind.NETWORK_THREAT_FEED,
                destKey = entry.destKey ?: liveDestKey(entry.host, entry.ip ?: ""),
                actions = actionsFor(classification, blocked),
                installCheck = installEntry != null,
                threatsFound = installEntry?.installThreatsFound ?: 0,
            )
        }
        val obs = latest ?: return null
        val classification = when (obs.verdict) {
            LiveVerdict.NORMAL -> PanelClassification.SAFE
            LiveVerdict.USER_ALLOWED -> PanelClassification.ALLOWED_BY_YOU
            LiveVerdict.USER_BLOCKED -> PanelClassification.BLOCKED_BY_YOU
            LiveVerdict.RISKY_BLOCKED -> PanelClassification.RISKY_BLOCKED
            LiveVerdict.RISKY_UNBLOCKED -> PanelClassification.RISKY_UNBLOCKED
            LiveVerdict.FLAGGED_BLOCKED -> PanelClassification.FLAGGED_COUNTRY
        }
        val obsBlocked = obs.verdict == LiveVerdict.RISKY_BLOCKED ||
            obs.verdict == LiveVerdict.USER_BLOCKED ||
            obs.verdict == LiveVerdict.FLAGGED_BLOCKED
        return IslandPanelData(
            entryKey = null,
            appLabel = obs.appLabel,
            packageName = obs.packageName,
            host = obs.host,
            ip = obs.ip,
            countryCode = obs.countryCode,
            classification = classification,
            blocked = obsBlocked,
            detectionTimeMs = null,
            firstSeenMs = obs.firstSeenMs,
            lastSeenMs = obs.lastSeenMs,
            protocol = obs.protocol,
            txBytes = obs.txBytes,
            rxBytes = obs.rxBytes,
            dangerId = null,
            kind = null,
            destKey = obs.destKey,
            actions = actionsFor(classification, obsBlocked),
        )
    }

    /**
     * Applicable actions per classification (spec §6 table).
     * [blocked] matters for flagged-country: a blocked flagged
     * destination awaits Allow once / Always allow (this
     * address) / Keep blocked; an unblocked one offers Block.
     */
    fun actionsFor(
        classification: PanelClassification,
        blocked: Boolean = false,
    ): List<PanelActionSpec> {
        val malicious = classification == PanelClassification.MALICIOUS
        fun spec(action: LiveIslandAction, permanent: Boolean = false) = PanelActionSpec(
            action = action,
            requiresConfirmation = IslandAllowPolicy.requiresConfirmation(
                malicious = malicious && action != LiveIslandAction.KEEP_BLOCKED &&
                    action != LiveIslandAction.VIEW_DETAILS,
                permanent = permanent,
            ),
            // Only the override actions (Allow once / Always
            // allow) carry the malicious confirmation; Keep
            // blocked and View details never confirm.
            maliciousConfirmation = malicious &&
                (action == LiveIslandAction.ALLOW_ONCE ||
                    action == LiveIslandAction.ALLOW_ALWAYS) &&
                IslandAllowPolicy.requiresConfirmation(malicious = true, permanent = permanent),
        )
        return when (classification) {
            PanelClassification.SAFE, PanelClassification.ALLOWED_BY_YOU -> listOf(
                spec(LiveIslandAction.BLOCK),
            )
            PanelClassification.BLOCKED_BY_YOU -> listOf(
                spec(LiveIslandAction.ALLOW_ONCE),
                spec(LiveIslandAction.ALLOW_ALWAYS, permanent = true),
                spec(LiveIslandAction.KEEP_BLOCKED),
            )
            PanelClassification.RISKY_BLOCKED -> listOf(
                spec(LiveIslandAction.ALLOW_ONCE),
                spec(LiveIslandAction.ALLOW_ALWAYS, permanent = true),
                spec(LiveIslandAction.KEEP_BLOCKED),
                spec(LiveIslandAction.VIEW_DETAILS),
            )
            PanelClassification.RISKY_UNBLOCKED -> listOf(
                spec(LiveIslandAction.BLOCK),
                spec(LiveIslandAction.ALLOW_ALWAYS, permanent = true),
                spec(LiveIslandAction.VIEW_DETAILS),
            )
            PanelClassification.MALICIOUS -> listOf(
                spec(LiveIslandAction.ALLOW_ONCE),
                spec(LiveIslandAction.ALLOW_ALWAYS, permanent = true),
                spec(LiveIslandAction.KEEP_BLOCKED),
                spec(LiveIslandAction.VIEW_DETAILS),
            )
            PanelClassification.FLAGGED_COUNTRY -> if (blocked) {
                // Blocked at packet time (Jit, 9 Dec 2026): the
                // decision set — temporary allow, permanent
                // address exception (confirmed), or keep blocked.
                listOf(
                    spec(LiveIslandAction.ALLOW_ONCE),
                    spec(LiveIslandAction.ALLOW_ADDRESS, permanent = true),
                    spec(LiveIslandAction.KEEP_BLOCKED),
                    spec(LiveIslandAction.VIEW_DETAILS),
                )
            } else {
                listOf(
                    spec(LiveIslandAction.BLOCK),
                    spec(LiveIslandAction.ALLOW_ADDRESS, permanent = true),
                    spec(LiveIslandAction.VIEW_DETAILS),
                )
            }
            PanelClassification.BANKING_SUSPICIOUS -> listOf(
                spec(LiveIslandAction.BLOCK),
                spec(LiveIslandAction.ALLOW_ADDRESS, permanent = true),
                spec(LiveIslandAction.VIEW_DETAILS),
            )
            // Install-check findings are fixed in Threat
            // Details (disable/uninstall/fix permissions) —
            // network allow/block actions never apply.
            PanelClassification.INSTALL_DANGER,
            PanelClassification.INSTALL_MALICIOUS,
            -> listOf(
                spec(LiveIslandAction.VIEW_DETAILS),
            )
        }
    }

    private data class Details(
        val protocol: String,
        val tx: Long,
        val rx: Long,
        val first: Long,
        val last: Long,
    )
}

/**
 * Render-ready expanded-panel view (spec §6): every field the
 * panel shows, pre-localized. Built by [LiveIslandPanelBuilder]
 * from an island state; the Compose panel renders the same data
 * through [IslandPanelData].
 */
data class ExpandedPanelView(
    val appLabel: String?,
    val ip: String,
    val host: String?,
    val countryName: String,
    val countryCode: String?,
    val classification: String,
    val reason: String,
    val status: String,
    val detectionTimeMs: Long?,
    val actions: List<LiveIslandAction>,
    val confirmationRequired: Boolean,
)

object LiveIslandPanelBuilder {

    /**
     * Builds the expanded panel for [state]: the warning entry's
     * panel during a warning, otherwise the latest destination's
     * panel. Null when there is nothing to show yet.
     */
    fun buildPanel(state: LiveIslandUiState, strings: LiveIslandStrings): ExpandedPanelView? {
        val data = when (state) {
            is LiveIslandUiState.Warning -> IslandPanelBuilder.build(state.entry, null)
            is LiveIslandUiState.Live -> IslandPanelBuilder.build(null, state.displayed)
            else -> null
        } ?: return null
        return ExpandedPanelView(
            appLabel = data.appLabel,
            ip = data.ip,
            host = data.host,
            countryName = strings.countryName(data.countryCode),
            countryCode = data.countryCode,
            classification = data.classification.name,
            reason = when (data.classification) {
                PanelClassification.RISKY_BLOCKED,
                PanelClassification.RISKY_UNBLOCKED,
                -> strings.riskyWhy()
                PanelClassification.MALICIOUS -> strings.dangerMalwareText(
                    data.appLabel ?: strings.unknownApp(), data.host ?: data.ip,
                )
                PanelClassification.FLAGGED_COUNTRY -> strings.dangerFlaggedText(
                    data.appLabel ?: strings.unknownApp(),
                    strings.countryName(data.countryCode),
                    data.host ?: data.ip,
                )
                PanelClassification.BANKING_SUSPICIOUS -> strings.dangerBankingText(
                    data.appLabel ?: strings.unknownApp(), data.host ?: data.ip,
                )
                PanelClassification.INSTALL_DANGER,
                PanelClassification.INSTALL_MALICIOUS,
                -> strings.installDangerText(
                    data.appLabel ?: strings.unknownApp(),
                    data.threatsFound.coerceAtLeast(1),
                    data.classification == PanelClassification.INSTALL_MALICIOUS,
                )
                else -> strings.tapHint()
            },
            status = when {
                data.blocked -> strings.statusBlocked()
                data.classification == PanelClassification.INSTALL_MALICIOUS ->
                    strings.statusMalicious()
                data.classification == PanelClassification.INSTALL_DANGER ->
                    strings.dangerTitle()
                else -> strings.statusSafe()
            },
            detectionTimeMs = data.detectionTimeMs,
            actions = data.actions.map { it.action },
            confirmationRequired = data.actions.any { it.requiresConfirmation },
        )
    }
}
