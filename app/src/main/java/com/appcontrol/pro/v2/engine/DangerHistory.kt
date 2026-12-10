package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.json.JSONArray
import org.json.JSONObject

/**
 * Lifecycle outcome of one recorded detection (v2.1.1 threat
 * history; lifecycle made explicit v2.1.4 Worker I).
 *
 * Record lifecycle — one entry per detection, transitions
 * only through [DangerHistoryLogic]:
 *
 * ```
 *                record(danger)
 *     (new) ───────────────────▶ ACTIVE
 *                                  │
 *     ┌────────────────────────────┼─────────────────────────────┐
 *     │ fix succeeded / pipeline   │ Danger Mode deleted app     │ user marked
 *     │ resolved                   │                             │ non-threat
 *     ▼                            ▼                             ▼
 *   SOLVED                       DELETED                     NON_THREAT
 *     │                            │                             │
 *     │ re-detected                │ app re-detected             │ unmark / re-detected
 *     └──────────────┬─────────────┴──────────────┬──────────────┘
 *                    ▼                            │
 *                 ACTIVE ◀────────────────────────┘
 *
 *   ACTIVE ── user ignored app ──────────────▶ IGNORED   (sticky)
 *   ACTIVE ── Danger Mode contained ─────────▶ CONTAINED (sticky until Restore)
 *   ACTIVE ── user allowed destination ──────▶ ALLOWED   (revoke → ACTIVE)
 *   ACTIVE ── app safe-listed (info note) ───▶ KEPT_SAFE (re-detected → ACTIVE)
 *   (new)  ── safe-list info note ───────────▶ KEPT_SAFE
 *   (new)  ── clean install/update check ────▶ CHECKED_SAFE (one per package,
 *   CHECKED_SAFE ── danger / kept-safe ──────▶ superseded (record removed)
 * ```
 *
 * Sticky outcomes (IGNORED, CONTAINED) survive re-detection:
 * the condition that produced them still holds. Every other
 * outcome returns to ACTIVE when the danger is detected
 * again — a recurrence is a live threat. KEPT_SAFE and
 * ALLOWED are user decisions recorded honestly: KEPT_SAFE
 * never was a danger (no deduction, no alert); ALLOWED was
 * a danger the user chose to permit (deduction ends with
 * the decision, revoke restores blocking + ACTIVE).
 */
enum class DangerOutcome {
    ACTIVE, SOLVED, IGNORED, NON_THREAT,

    /** v2.1.4 Danger Mode: the malware app was deleted (uninstalled). */
    DELETED,

    /**
     * v2.1.4 Danger Mode: system malware that cannot be removed
     * was disabled + network-blocked. Sticky across rescans
     * (the app is still present); Restore reactivates it.
     */
    CONTAINED,

    /**
     * v2.1.4 Safe List (Worker J): a permission finding on a
     * safe-listed app, recorded as information only — no
     * danger status, no score deduction, no alert. Shown in
     * History as a calm "Kept safe" info record. If the app
     * leaves the safe list and the finding is detected as a
     * danger again, the record reactivates to ACTIVE.
     */
    KEPT_SAFE,

    /**
     * v2.1.4 Live Island / firewall allow-decision (Worker K
     * decision store): the user allowed this blocked risky
     * destination. The connection stays allowed until the
     * user revokes it (History "Block again" / network
     * screen), which returns the record to ACTIVE.
     */
    ALLOWED,

    /**
     * v2.1.4 install/update targeted scan (Worker M): the
     * app was checked on install/update and nothing risky
     * was found. An info record like KEPT_SAFE — no danger
     * status, no deduction — rendered as "New app checked ·
     * Safe" / "App update checked · Safe". One record per
     * package, refreshed on each clean check; superseded
     * (removed) when a danger or a safe-list kept-safe
     * record for the package takes its place.
     */
    CHECKED_SAFE,
}

/**
 * One persisted detection (v2.1.1, Jit 23:52): every danger the
 * notification pipeline sees is recorded so a tapped notification can
 * ALWAYS be found again — active threats list + full history with
 * outcome. Carries the full danger payload so Threat Details can be
 * rebuilt even after the danger itself has resolved.
 */
data class DangerHistoryEntry(
    val id: String,
    val kind: DangerKind,
    val severity: DangerSeverity,
    val packageName: String?,
    val appName: String?,
    val isSystemApp: Boolean,
    val title: String,
    val reason: String,
    val evidence: String,
    val destinationHost: String?,
    val destinationIp: String?,
    val firstSeenMs: Long,
    val lastSeenMs: Long,
    val outcome: DangerOutcome,
    val resolvedMs: Long? = null,
    /** v2.1.2 OEM handling: origin class + revocable permissions. */
    val systemClass: com.appcontrol.pro.v2.domain.SystemAppClass =
        com.appcontrol.pro.v2.domain.SystemAppClass.USER,
    val targetPermissions: List<String> = emptyList(),
    /**
     * v2.1.4: structured permission-risk facts, so recorded
     * Threat Details rebuild the same plain-language explanation
     * as the live card. Null for pre-v2.1.4 records (the UI then
     * uses its per-kind plain fallback).
     */
    val permissionRisk: com.appcontrol.pro.v2.domain.PermissionRiskInfo? = null,
    /** v2.1.4 install-check records: checked version + install-vs-update. */
    val installCheckVersion: Long = 0L,
    val installCheckUpdate: Boolean = false,
    /**
     * D-7 residual round 2: structured technical-evidence
     * facts, so recorded Threat Details rebuilt via
     * [toDanger] keep localized Technical details instead of
     * rendering the recorded English [evidence] in BN. Null
     * for pre-fix records (English fallback, as before).
     */
    val evidenceFacts: com.appcontrol.pro.v2.domain.EvidenceFacts? = null,
) {
    /** Rebuilds the domain danger for Threat Details. */
    fun toDanger(): Danger = Danger(
        id = id,
        app = packageName?.let { pkg ->
            AppRef(
                packageName = pkg,
                label = appName ?: pkg,
                uid = 0,
                isSystem = isSystemApp,
                versionCode = 0L,
                installer = null,
                firstInstallMs = 0L,
                lastUpdateMs = 0L,
                hasLauncher = true,
            )
        },
        kind = kind,
        severity = severity,
        title = title,
        reason = reason,
        evidence = evidence,
        action = null,
        destinationHost = destinationHost,
        destinationIp = destinationIp,
        systemClass = systemClass,
        targetPermissions = targetPermissions,
        permissionRisk = permissionRisk,
        evidenceFacts = evidenceFacts,
    )

    companion object {
        fun from(danger: Danger, nowMs: Long): DangerHistoryEntry = DangerHistoryEntry(
            id = danger.id,
            kind = danger.kind,
            severity = danger.severity,
            packageName = danger.app?.packageName,
            appName = danger.app?.label,
            isSystemApp = danger.app?.isSystem ?: false,
            title = danger.title,
            reason = danger.reason,
            evidence = danger.evidence,
            destinationHost = danger.destinationHost,
            destinationIp = danger.destinationIp,
            firstSeenMs = nowMs,
            lastSeenMs = nowMs,
            outcome = DangerOutcome.ACTIVE,
            systemClass = danger.systemClass,
            targetPermissions = danger.targetPermissions,
            permissionRisk = danger.permissionRisk,
            evidenceFacts = danger.evidenceFacts,
        )
    }
}

/** Persistence seam for the threat history (injected into the core). */
interface DangerHistoryRecorder {
    /** Records/refreshes detections (new → ACTIVE, known → lastSeen). */
    fun record(dangers: List<Danger>, nowMs: Long)

    /** Marks dangers solved (action succeeded / pipeline resolved). */
    fun markSolved(dangerIds: Collection<String>, nowMs: Long)

    /** Marks one app's active dangers ignored (user chose Ignore). */
    fun markIgnored(packageName: String, nowMs: Long)

    /** Marks dangers the user declared non-threat (v2.1.1). */
    fun markNonThreat(dangerIds: Collection<String>, nowMs: Long)

    /** Returns non-threat entries to ACTIVE (user unmarked). */
    fun markReactivated(dangerIds: Collection<String>, nowMs: Long)

    /** Marks dangers whose app Danger Mode deleted (v2.1.4). */
    fun markDeleted(dangerIds: Collection<String>, nowMs: Long)

    /** Marks dangers whose system-malware app Danger Mode contained. */
    fun markContained(dangerIds: Collection<String>, nowMs: Long)

    /**
     * Records safe-list info notes as "Kept safe" history
     * records (v2.1.4, Worker J): permission findings on
     * safe-listed apps, information only — never dangers,
     * never deductions. Non-safe-list notes are ignored.
     */
    fun recordInfoNotes(
        notes: List<com.appcontrol.pro.v2.domain.InfoNote>,
        nowMs: Long,
    )

    /**
     * Marks active dangers kept safe (v2.1.4): e.g. a Danger
     * Mode run exempting a safe-listed app records the
     * exemption against its permission finding.
     */
    fun markKeptSafe(dangerIds: Collection<String>, nowMs: Long)

    /**
     * Records a user allow-decision for dangers (v2.1.4,
     * Live Island / threat-details Allow): ACTIVE → ALLOWED
     * with the decision timestamp.
     */
    fun markAllowed(dangerIds: Collection<String>, nowMs: Long)

    /**
     * Records a user allow-decision by destination (network
     * screen Allow, where no danger id is at hand): ACTIVE
     * entries recorded against [host]/[ip] → ALLOWED.
     */
    fun markAllowedDestination(host: String?, ip: String?, nowMs: Long)

    /**
     * Revokes an allow-decision by destination (block again /
     * clear decision): ALLOWED entries recorded against
     * [host]/[ip] → ACTIVE.
     */
    fun markReactivatedDestination(host: String?, ip: String?, nowMs: Long)

    /**
     * Records a clean install/update targeted check
     * (v2.1.4, Worker M): one CHECKED_SAFE info record per
     * package, refreshed on each clean check.
     */
    fun recordInstallCheck(
        packageName: String,
        appLabel: String,
        versionCode: Long,
        isUpdate: Boolean,
        nowMs: Long,
    )

    /** All entries, newest first. */
    fun load(): List<DangerHistoryEntry>

    fun byId(dangerId: String): DangerHistoryEntry?
}

/** Pure history transitions (unit-tested). */
object DangerHistoryLogic {

    const val MAX_ENTRIES: Int = 200

    /**
     * Merges a fresh danger batch: new ids append as ACTIVE; known
     * ids refresh lastSeen + payload and re-activate when they had
     * been solved (a recurrence is a live threat again) unless the
     * user ignored the app. Result newest-first, capped.
     */
    fun record(
        existing: List<DangerHistoryEntry>,
        dangers: List<Danger>,
        nowMs: Long,
    ): List<DangerHistoryEntry> {
        if (dangers.isEmpty()) return existing
        val byId = existing.associateBy { it.id }.toMutableMap()
        for (danger in dangers) {
            // A danger detected again supersedes its safe-list
            // info record (the app left the safe list): the
            // ACTIVE entry below is the one current truth.
            byId.remove(SafeListPolicy.INFO_ID_PREFIX + danger.id)
            // A danger for a package supersedes its clean
            // install-check record: "checked · Safe" is no
            // longer the current truth for that app.
            danger.app?.packageName?.let { pkg ->
                byId.remove(INSTALL_CHECK_ID_PREFIX + pkg)
            }
            val prev = byId[danger.id]
            byId[danger.id] = if (prev == null) {
                DangerHistoryEntry.from(danger, nowMs)
            } else {
                prev.copy(
                    kind = danger.kind,
                    severity = danger.severity,
                    appName = danger.app?.label ?: prev.appName,
                    title = danger.title,
                    reason = danger.reason,
                    evidence = danger.evidence,
                    destinationHost = danger.destinationHost,
                    destinationIp = danger.destinationIp,
                    permissionRisk = danger.permissionRisk ?: prev.permissionRisk,
                    evidenceFacts = danger.evidenceFacts ?: prev.evidenceFacts,
                    lastSeenMs = nowMs,
                    // IGNORED is sticky; NON_THREAT reactivates here
                    // and the pipeline re-marks it only while the
                    // non-threat suppression still holds (hash match).
                    // CONTAINED is sticky too (v2.1.4): the malware
                    // app is still installed, so every rescan
                    // re-detects it — reactivating would erase the
                    // containment truth. Danger Mode Restore
                    // reactivates explicitly. DELETED reactivates:
                    // a re-detection means the app came back.
                    outcome = when (prev.outcome) {
                        DangerOutcome.IGNORED -> DangerOutcome.IGNORED
                        DangerOutcome.CONTAINED -> DangerOutcome.CONTAINED
                        else -> DangerOutcome.ACTIVE
                    },
                    resolvedMs = if (prev.outcome == DangerOutcome.IGNORED ||
                        prev.outcome == DangerOutcome.CONTAINED
                    ) {
                        prev.resolvedMs
                    } else {
                        null
                    },
                )
            }
        }
        return byId.values
            .sortedByDescending { it.lastSeenMs }
            .take(MAX_ENTRIES)
    }

    fun solve(
        existing: List<DangerHistoryEntry>,
        dangerIds: Collection<String>,
        nowMs: Long,
    ): List<DangerHistoryEntry> {
        if (dangerIds.isEmpty()) return existing
        val ids = dangerIds.toSet()
        return existing.map { entry ->
            if (entry.id in ids && entry.outcome == DangerOutcome.ACTIVE) {
                entry.copy(outcome = DangerOutcome.SOLVED, resolvedMs = nowMs)
            } else {
                entry
            }
        }
    }

    fun ignore(
        existing: List<DangerHistoryEntry>,
        packageName: String,
        nowMs: Long,
    ): List<DangerHistoryEntry> = existing.map { entry ->
        if (entry.packageName == packageName &&
            entry.outcome == DangerOutcome.ACTIVE
        ) {
            entry.copy(outcome = DangerOutcome.IGNORED, resolvedMs = nowMs)
        } else {
            entry
        }
    }

    fun nonThreat(
        existing: List<DangerHistoryEntry>,
        dangerIds: Collection<String>,
        nowMs: Long,
    ): List<DangerHistoryEntry> {
        if (dangerIds.isEmpty()) return existing
        val ids = dangerIds.toSet()
        return existing.map { entry ->
            if (entry.id in ids && entry.outcome == DangerOutcome.ACTIVE) {
                entry.copy(outcome = DangerOutcome.NON_THREAT, resolvedMs = nowMs)
            } else {
                entry
            }
        }
    }

    fun reactivate(
        existing: List<DangerHistoryEntry>,
        dangerIds: Collection<String>,
        nowMs: Long,
    ): List<DangerHistoryEntry> {
        if (dangerIds.isEmpty()) return existing
        val ids = dangerIds.toSet()
        return existing.map { entry ->
            if (entry.id in ids &&
                (entry.outcome == DangerOutcome.NON_THREAT ||
                    entry.outcome == DangerOutcome.CONTAINED ||
                    // Revoking an allow-decision: the
                    // destination is blocked again, so the
                    // danger is live again (v2.1.4).
                    entry.outcome == DangerOutcome.ALLOWED)
            ) {
                entry.copy(
                    outcome = DangerOutcome.ACTIVE,
                    resolvedMs = null,
                    lastSeenMs = nowMs,
                )
            } else {
                entry
            }
        }
    }

    /**
     * Danger Mode deleted the app (v2.1.4): the entry stays in
     * History with its detection, a Deleted status and the
     * deletion timestamp ([DangerHistoryEntry.resolvedMs]).
     */
    fun delete(
        existing: List<DangerHistoryEntry>,
        dangerIds: Collection<String>,
        nowMs: Long,
    ): List<DangerHistoryEntry> {
        if (dangerIds.isEmpty()) return existing
        val ids = dangerIds.toSet()
        return existing.map { entry ->
            if (entry.id in ids &&
                (entry.outcome == DangerOutcome.ACTIVE ||
                    entry.outcome == DangerOutcome.CONTAINED)
            ) {
                entry.copy(outcome = DangerOutcome.DELETED, resolvedMs = nowMs)
            } else {
                entry
            }
        }
    }

    /**
     * Danger Mode contained system malware (disabled +
     * network-blocked, cannot be removed): the entry stays in
     * History as Contained with the containment timestamp.
     */
    fun contain(
        existing: List<DangerHistoryEntry>,
        dangerIds: Collection<String>,
        nowMs: Long,
    ): List<DangerHistoryEntry> {
        if (dangerIds.isEmpty()) return existing
        val ids = dangerIds.toSet()
        return existing.map { entry ->
            if (entry.id in ids && entry.outcome == DangerOutcome.ACTIVE) {
                entry.copy(outcome = DangerOutcome.CONTAINED, resolvedMs = nowMs)
            } else {
                entry
            }
        }
    }

    /**
     * Records safe-list info notes as KEPT_SAFE history
     * records (v2.1.4, Workers I+J). One record per finding,
     * refreshed on every scan — never one row per scan, so
     * info records cannot clutter History:
     *  - a finding with no history entry becomes a KEPT_SAFE
     *    info record (id = the note's `info-safelist-…` id);
     *  - a finding whose danger entry is ACTIVE (the user
     *    safe-listed the app after the warning) converts that
     *    entry to KEPT_SAFE — same single entry, kept-safe
     *    timestamp in [DangerHistoryEntry.resolvedMs];
     *  - an existing KEPT_SAFE entry refreshes its payload
     *    and lastSeen.
     * Notes without the safe-list prefix (trusted-app info)
     * are not history records and are ignored. KEPT_SAFE
     * entries never enter [active], never deduct score (the
     * score only counts dangers) and never alert.
     */
    fun recordInfoNotes(
        existing: List<DangerHistoryEntry>,
        notes: List<com.appcontrol.pro.v2.domain.InfoNote>,
        nowMs: Long,
    ): List<DangerHistoryEntry> {
        val safeNotes = notes.filter { it.id.startsWith(SafeListPolicy.INFO_ID_PREFIX) }
        if (safeNotes.isEmpty()) return existing
        val byId = existing.associateBy { it.id }.toMutableMap()
        for (note in safeNotes) {
            // A kept-safe record is the more specific truth
            // for its package (checked, permission finding
            // kept safe): it supersedes the clean-check row.
            if (note.packageName.isNotBlank()) {
                byId.remove(INSTALL_CHECK_ID_PREFIX + note.packageName)
            }
            val sourceId = note.id.removePrefix(SafeListPolicy.INFO_ID_PREFIX)
            val dangerEntry = byId[sourceId]
            when {
                dangerEntry != null &&
                    (dangerEntry.outcome == DangerOutcome.ACTIVE ||
                        dangerEntry.outcome == DangerOutcome.KEPT_SAFE) -> {
                    byId[sourceId] = dangerEntry.copy(
                        outcome = DangerOutcome.KEPT_SAFE,
                        appName = note.appLabel.ifBlank { dangerEntry.appName },
                        title = note.title,
                        reason = note.reason,
                        evidence = note.evidence,
                        evidenceFacts = note.evidenceFacts ?: dangerEntry.evidenceFacts,
                        lastSeenMs = nowMs,
                        resolvedMs = if (dangerEntry.outcome == DangerOutcome.ACTIVE) {
                            nowMs
                        } else {
                            dangerEntry.resolvedMs
                        },
                    )
                }
                byId.containsKey(note.id) -> {
                    val infoEntry = byId.getValue(note.id)
                    byId[note.id] = infoEntry.copy(
                        appName = note.appLabel.ifBlank { infoEntry.appName },
                        title = note.title,
                        reason = note.reason,
                        evidence = note.evidence,
                        evidenceFacts = note.evidenceFacts ?: infoEntry.evidenceFacts,
                        lastSeenMs = nowMs,
                    )
                }
                else -> {
                    byId[note.id] = DangerHistoryEntry(
                        id = note.id,
                        kind = note.sourceKind,
                        // Info-level record: LOW severity; the
                        // category classifier still files it as
                        // a permission WARNING finding.
                        severity = DangerSeverity.LOW,
                        packageName = note.packageName.ifBlank { null },
                        appName = note.appLabel.ifBlank { null },
                        isSystemApp = false,
                        title = note.title,
                        reason = note.reason,
                        evidence = note.evidence,
                        destinationHost = null,
                        destinationIp = null,
                        firstSeenMs = nowMs,
                        lastSeenMs = nowMs,
                        outcome = DangerOutcome.KEPT_SAFE,
                        evidenceFacts = note.evidenceFacts,
                    )
                }
            }
        }
        return byId.values
            .sortedByDescending { it.lastSeenMs }
            .take(MAX_ENTRIES)
    }

    /**
     * Marks active dangers KEPT_SAFE (v2.1.4): a Danger Mode
     * run exempting a safe-listed app records the exemption
     * against the app's permission finding, with the run's
     * timestamp. Malware is never kept safe this way — the
     * safe list does not exempt malware (SafeListPolicy), and
     * Danger Mode deletes/contains it instead.
     */
    fun keptSafe(
        existing: List<DangerHistoryEntry>,
        dangerIds: Collection<String>,
        nowMs: Long,
    ): List<DangerHistoryEntry> {
        if (dangerIds.isEmpty()) return existing
        val ids = dangerIds.toSet()
        return existing.map { entry ->
            if (entry.id in ids && entry.outcome == DangerOutcome.ACTIVE) {
                entry.copy(outcome = DangerOutcome.KEPT_SAFE, resolvedMs = nowMs)
            } else {
                entry
            }
        }
    }

    /**
     * The user allowed these dangers' risky destination
     * (v2.1.4 Live Island allow-decision): ACTIVE → ALLOWED
     * with the decision timestamp. The record stays in
     * History as "Allowed risky connection · <domain>" with
     * a revoke affordance; it deducts nothing while allowed
     * (the danger is suppressed by the user's own decision).
     */
    fun allow(
        existing: List<DangerHistoryEntry>,
        dangerIds: Collection<String>,
        nowMs: Long,
    ): List<DangerHistoryEntry> {
        if (dangerIds.isEmpty()) return existing
        val ids = dangerIds.toSet()
        return existing.map { entry ->
            if (entry.id in ids && entry.outcome == DangerOutcome.ACTIVE) {
                entry.copy(outcome = DangerOutcome.ALLOWED, resolvedMs = nowMs)
            } else {
                entry
            }
        }
    }

    /** True when [entry] was recorded against destination [host]/[ip]. */
    fun matchesDestination(
        entry: DangerHistoryEntry,
        host: String?,
        ip: String?,
    ): Boolean {
        val normalizedHost = host?.lowercase()?.trim()?.removeSuffix(".")
            ?.takeIf { it.isNotBlank() }
        val entryHost = entry.destinationHost?.lowercase()?.trim()
            ?.removeSuffix(".")?.takeIf { it.isNotBlank() }
        if (normalizedHost != null && entryHost == normalizedHost) return true
        val normalizedIp = ip?.trim()?.takeIf { it.isNotBlank() }
        return normalizedIp != null && entry.destinationIp == normalizedIp
    }

    /**
     * Allow-decision recorded by destination (network-screen
     * Allow): every ACTIVE entry recorded against [host]/[ip]
     * becomes ALLOWED. The firewall decision store allows by
     * domain and IP together, so the history match does too.
     */
    fun allowByDestination(
        existing: List<DangerHistoryEntry>,
        host: String?,
        ip: String?,
        nowMs: Long,
    ): List<DangerHistoryEntry> = existing.map { entry ->
        if (entry.outcome == DangerOutcome.ACTIVE &&
            matchesDestination(entry, host, ip)
        ) {
            entry.copy(outcome = DangerOutcome.ALLOWED, resolvedMs = nowMs)
        } else {
            entry
        }
    }

    /**
     * Allow-decision revoked by destination (block again /
     * clear decision): ALLOWED entries recorded against
     * [host]/[ip] return to ACTIVE — the destination is
     * blocked by policy again and the danger is live.
     */
    fun reactivateByDestination(
        existing: List<DangerHistoryEntry>,
        host: String?,
        ip: String?,
        nowMs: Long,
    ): List<DangerHistoryEntry> = existing.map { entry ->
        if (entry.outcome == DangerOutcome.ALLOWED &&
            matchesDestination(entry, host, ip)
        ) {
            entry.copy(
                outcome = DangerOutcome.ACTIVE,
                resolvedMs = null,
                lastSeenMs = nowMs,
            )
        } else {
            entry
        }
    }

    /** Id prefix of install-check info records (`installcheck-<package>`). */
    const val INSTALL_CHECK_ID_PREFIX: String = "installcheck-"

    /**
     * Records a clean install/update targeted check
     * (v2.1.4, Worker M): one CHECKED_SAFE info record per
     * package — created on the first clean check, refreshed
     * (timestamp, version, install-vs-update) on later ones,
     * so install checks can never clutter History with a row
     * per scan. A clean check also supersedes the package's
     * KEPT_SAFE record: the permission finding that was kept
     * safe is gone, and "checked · Safe" is the current
     * truth (if the finding persists, the safe-list note
     * re-records KEPT_SAFE and supersedes this row again —
     * the two converge on whichever fact is current).
     * Dangers found by the check never reach here: they
     * record as normal danger entries and supersede this
     * record via [record].
     */
    fun recordInstallCheck(
        existing: List<DangerHistoryEntry>,
        packageName: String,
        appLabel: String,
        versionCode: Long,
        isUpdate: Boolean,
        nowMs: Long,
    ): List<DangerHistoryEntry> {
        if (packageName.isBlank()) return existing
        val id = INSTALL_CHECK_ID_PREFIX + packageName
        val kept = existing.filterNot { entry ->
            entry.id == id ||
                (entry.packageName == packageName &&
                    entry.outcome == DangerOutcome.KEPT_SAFE)
        }
        val previous = existing.firstOrNull { it.id == id }
        val entry = DangerHistoryEntry(
            id = id,
            // Info record: the kind only anchors the entry in
            // the danger-shaped store; every user-facing word
            // for CHECKED_SAFE comes from the outcome, never
            // from kind-based plain language.
            kind = DangerKind.DEVICE_POSTURE,
            severity = DangerSeverity.LOW,
            packageName = packageName,
            appName = appLabel.ifBlank { previous?.appName },
            isSystemApp = previous?.isSystemApp ?: false,
            title = appLabel,
            reason = "",
            evidence = "",
            destinationHost = null,
            destinationIp = null,
            firstSeenMs = previous?.firstSeenMs ?: nowMs,
            lastSeenMs = nowMs,
            outcome = DangerOutcome.CHECKED_SAFE,
            // The latest clean check is the record's event.
            resolvedMs = nowMs,
            installCheckVersion = versionCode,
            installCheckUpdate = isUpdate,
        )
        return (kept + entry)
            .sortedByDescending { it.lastSeenMs }
            .take(MAX_ENTRIES)
    }

    /** Active (unsolved, unignored) entries for the threats section. */
    fun active(entries: List<DangerHistoryEntry>): List<DangerHistoryEntry> =
        entries.filter { it.outcome == DangerOutcome.ACTIVE }
            .sortedWith(
                compareBy<DangerHistoryEntry> { it.severity.ordinal }
                    .thenByDescending { it.lastSeenMs },
            )
}

/** JSON codec for the history (org.json — also present in unit tests via Robolectric-free stub? no: pure string codec below). */
object DangerHistoryCodec {

    fun encode(entries: List<DangerHistoryEntry>): String {
        val arr = JSONArray()
        for (e in entries) {
            arr.put(
                JSONObject()
                    .put("id", e.id)
                    .put("kind", e.kind.name)
                    .put("severity", e.severity.name)
                    .put("pkg", e.packageName ?: JSONObject.NULL)
                    .put("app", e.appName ?: JSONObject.NULL)
                    .put("sys", e.isSystemApp)
                    .put("title", e.title)
                    .put("reason", e.reason)
                    .put("evidence", e.evidence)
                    .put("host", e.destinationHost ?: JSONObject.NULL)
                    .put("ip", e.destinationIp ?: JSONObject.NULL)
                    .put("first", e.firstSeenMs)
                    .put("last", e.lastSeenMs)
                    .put("outcome", e.outcome.name)
                    .put("resolved", e.resolvedMs ?: JSONObject.NULL)
                    .put("icv", e.installCheckVersion)
                    .put("icu", e.installCheckUpdate)
                    .put("sysclass", e.systemClass.name)
                    .put("tperms", JSONArray(e.targetPermissions))
                    .put(
                        "prisk",
                        e.permissionRisk?.let { risk ->
                            JSONObject()
                                .put("purpose", risk.purposeKey)
                                .put("perms", JSONArray(risk.drivingPermissions))
                                .put("combos", JSONArray(risk.comboKeys))
                                .put("act", JSONArray(risk.actionablePermissions))
                                .put("best", risk.bestActionKey ?: JSONObject.NULL)
                                .put("acts", JSONArray(risk.availableActionKeys))
                                .put("inact", JSONArray(risk.inactivePermissions))
                        } ?: JSONObject.NULL,
                    )
                    // D-7 residual round 2: EvidenceFacts JSON
                    // (EvidenceFactsCodec) so recorded details
                    // keep localized evidence after a restart.
                    .put(
                        "efacts",
                        EvidenceFactsCodec.encode(e.evidenceFacts) ?: JSONObject.NULL,
                    ),
            )
        }
        return arr.toString()
    }

    fun decode(json: String?): List<DangerHistoryEntry> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(json)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val id = o.optString("id").takeIf { it.isNotBlank() } ?: continue
                    val kind = runCatching {
                        DangerKind.valueOf(o.optString("kind"))
                    }.getOrNull() ?: continue
                    val severity = runCatching {
                        DangerSeverity.valueOf(o.optString("severity"))
                    }.getOrNull() ?: DangerSeverity.MEDIUM
                    add(
                        DangerHistoryEntry(
                            id = id,
                            kind = kind,
                            severity = severity,
                            packageName = o.optString("pkg").takeIf { it.isNotBlank() },
                            appName = o.optString("app").takeIf { it.isNotBlank() },
                            isSystemApp = o.optBoolean("sys"),
                            title = o.optString("title"),
                            reason = o.optString("reason"),
                            evidence = o.optString("evidence"),
                            destinationHost = o.optString("host").takeIf { it.isNotBlank() },
                            destinationIp = o.optString("ip").takeIf { it.isNotBlank() },
                            firstSeenMs = o.optLong("first"),
                            lastSeenMs = o.optLong("last"),
                            outcome = runCatching {
                                DangerOutcome.valueOf(o.optString("outcome"))
                            }.getOrDefault(DangerOutcome.ACTIVE),
                            resolvedMs = o.optLong("resolved").takeIf { it > 0L },
                            installCheckVersion = o.optLong("icv"),
                            installCheckUpdate = o.optBoolean("icu"),
                            systemClass = runCatching {
                                com.appcontrol.pro.v2.domain.SystemAppClass
                                    .valueOf(o.optString("sysclass"))
                            }.getOrDefault(
                                com.appcontrol.pro.v2.domain.SystemAppClass.USER,
                            ),
                            targetPermissions = o.optJSONArray("tperms")?.let { arr ->
                                buildList {
                                    for (j in 0 until arr.length()) {
                                        arr.optString(j).takeIf { it.isNotBlank() }?.let(::add)
                                    }
                                }
                            } ?: emptyList(),
                            permissionRisk = o.optJSONObject("prisk")?.let { risk ->
                                fun strings(key: String): List<String> =
                                    risk.optJSONArray(key)?.let { arr ->
                                        buildList {
                                            for (j in 0 until arr.length()) {
                                                arr.optString(j)
                                                    .takeIf { it.isNotBlank() }?.let(::add)
                                            }
                                        }
                                    } ?: emptyList()
                                com.appcontrol.pro.v2.domain.PermissionRiskInfo(
                                    purposeKey = risk.optString("purpose"),
                                    drivingPermissions = strings("perms"),
                                    comboKeys = strings("combos"),
                                    actionablePermissions = strings("act"),
                                    bestActionKey = risk.optString("best")
                                        .takeIf { it.isNotBlank() },
                                    availableActionKeys = strings("acts"),
                                    inactivePermissions = strings("inact"),
                                )
                            },
                            // Absent on pre-fix records (and
                            // org.json renders NULL as "null"):
                            // decode tolerantly to null.
                            evidenceFacts = o.optString("efacts")
                                .takeIf { it.isNotBlank() && it != "null" }
                                ?.let { EvidenceFactsCodec.decode(it) },
                        ),
                    )
                }
            }
        }.getOrDefault(emptyList())
    }
}

// ---------------------------------------------------------------------------
// Run history (v2.1.3): every scan and auto-removal action, recorded
// ---------------------------------------------------------------------------

/** What kind of run a [RunHistoryEntry] records. */
enum class RunType {
    /** Full scan the user started (dashboard Smart Scan / Run scan now). */
    MANUAL_FULL,

    /** Full scan the schedule started (7/14/30-day due-check, first launch). */
    AUTOMATIC_FULL,

    /** Backfilled full scan whose trigger predates run recording. */
    FULL,

    /** Targeted single-item check (install, update, download, permission change). */
    TARGETED,

    /** One automatic malware-removal action. */
    AUTO_REMOVAL,

    /** One Danger Mode emergency lockdown (v2.1.4). */
    DANGER_MODE,

    /** One Danger Mode restore from its snapshot (v2.1.4). */
    DANGER_MODE_RESTORE,
}

/** How a recorded run ended. */
enum class RunOutcome {
    /** Completed, no threats found. */
    CLEAN,

    /** Completed, threats found. */
    THREATS_FOUND,

    /** Scan could not complete. */
    FAILED,

    /** User cancelled the scan. */
    CANCELLED,

    /** Auto-removal disabled the app. */
    REMOVED,

    /** Auto-removal contained the app (could not disable). */
    CONTAINED,

    /** Auto-removal needs the user's confirmation (no Shizuku). */
    NEEDS_CONFIRMATION,

    /** Auto-removal skipped a protected package. */
    SKIPPED,

    /** Auto-removal failed. */
    REMOVAL_FAILED,

    /** Danger Mode lockdown completed. */
    LOCKDOWN_DONE,

    /** Danger Mode lockdown partially applied (failures/cancel). */
    LOCKDOWN_PARTIAL,

    /** Danger Mode restore completed fully. */
    RESTORED,

    /** Danger Mode restore partially applied (manual steps remain). */
    RESTORE_PARTIAL,
}

/**
 * One recorded run (v2.1.3, Jit 8 Dec 2026): manual and automatic
 * full scans, targeted install/download/permission checks, and
 * auto-removal actions all land here with date/time, type, apps
 * checked, threats found and outcome. Before this, run history
 * read only full-scan reports at screen-load time, so targeted
 * checks and removals were invisible and in-session manual scans
 * never appeared ("No runs yet" after scans ran).
 */
data class RunHistoryEntry(
    /** Deterministic id: full-<reportMs>, tgt-<ms>-<pkg>, rem-<reportMs>-<pkg>, fail-<ms>. */
    val id: String,
    val type: RunType,
    /** When the run finished (epoch ms). */
    val finishedMs: Long,
    /** Full scans: the report's scannedAtMs (dedupe + backfill key). */
    val reportMs: Long? = null,
    val appsChecked: Int,
    val threatsFound: Int,
    /** Full scans: resulting security score. */
    val score: Int? = null,
    val outcome: RunOutcome,
    /** App label / file name / short note for targeted + removal entries. */
    val detail: String = "",
    val packageName: String? = null,
    /** Targeted install checks: fresh install vs update vs permission change. */
    val installKind: InstallKind = InstallKind.UNKNOWN,
    /** Auto-removal entries: Restore (re-enable) is currently offered. */
    val restorable: Boolean = false,
) {
    companion object {
        fun fullScan(
            type: RunType,
            reportMs: Long,
            finishedMs: Long,
            appsChecked: Int,
            threatsFound: Int,
            score: Int,
        ): RunHistoryEntry = RunHistoryEntry(
            id = "full-$reportMs",
            type = type,
            finishedMs = finishedMs,
            reportMs = reportMs,
            appsChecked = appsChecked,
            threatsFound = threatsFound,
            score = score,
            outcome = if (threatsFound > 0) RunOutcome.THREATS_FOUND else RunOutcome.CLEAN,
        )

        fun targeted(
            finishedMs: Long,
            packageName: String?,
            detail: String,
            threatsFound: Int,
            installKind: InstallKind = InstallKind.UNKNOWN,
        ): RunHistoryEntry = RunHistoryEntry(
            id = "tgt-$finishedMs-${packageName ?: detail}",
            type = RunType.TARGETED,
            finishedMs = finishedMs,
            appsChecked = 1,
            threatsFound = threatsFound,
            outcome = if (threatsFound > 0) RunOutcome.THREATS_FOUND else RunOutcome.CLEAN,
            detail = detail,
            packageName = packageName,
            installKind = installKind,
        )

        fun autoRemoval(
            reportMs: Long?,
            finishedMs: Long,
            packageName: String,
            appLabel: String,
            outcome: RunOutcome,
            restorable: Boolean,
        ): RunHistoryEntry = RunHistoryEntry(
            id = "rem-${reportMs ?: finishedMs}-$packageName",
            type = RunType.AUTO_REMOVAL,
            finishedMs = finishedMs,
            reportMs = reportMs,
            appsChecked = 1,
            threatsFound = 1,
            outcome = outcome,
            detail = appLabel,
            packageName = packageName,
            restorable = restorable,
        )

        /** One Danger Mode lockdown (v2.1.4): counts in [detail]. */
        fun dangerMode(
            finishedMs: Long,
            appsChecked: Int,
            malwareFound: Int,
            partial: Boolean,
            detail: String,
        ): RunHistoryEntry = RunHistoryEntry(
            id = "danger-mode-$finishedMs",
            type = RunType.DANGER_MODE,
            finishedMs = finishedMs,
            appsChecked = appsChecked,
            threatsFound = malwareFound,
            outcome = if (partial) {
                RunOutcome.LOCKDOWN_PARTIAL
            } else {
                RunOutcome.LOCKDOWN_DONE
            },
            detail = detail,
        )

        /** One Danger Mode restore (v2.1.4). */
        fun dangerModeRestore(
            finishedMs: Long,
            appsChecked: Int,
            fullyRestored: Boolean,
            detail: String,
        ): RunHistoryEntry = RunHistoryEntry(
            id = "danger-mode-restore-$finishedMs",
            type = RunType.DANGER_MODE_RESTORE,
            finishedMs = finishedMs,
            appsChecked = appsChecked,
            threatsFound = 0,
            outcome = if (fullyRestored) {
                RunOutcome.RESTORED
            } else {
                RunOutcome.RESTORE_PARTIAL
            },
            detail = detail,
        )

        fun failed(
            finishedMs: Long,
            cancelled: Boolean,
            detail: String,
        ): RunHistoryEntry = RunHistoryEntry(
            id = "fail-$finishedMs",
            type = RunType.MANUAL_FULL,
            finishedMs = finishedMs,
            appsChecked = 0,
            threatsFound = 0,
            outcome = if (cancelled) RunOutcome.CANCELLED else RunOutcome.FAILED,
            detail = detail,
        )
    }
}

/** Pure run-history transitions + backfill merge (unit-tested). */
object RunHistoryLogic {

    const val MAX_ENTRIES: Int = 100

    /**
     * Window around a targeted entry's finish time inside which a
     * persisted report row is treated as that targeted check's
     * report-merge artifact (DangerReportMerger rewrites the
     * latest report with a fresh timestamp), not a separate
     * full scan.
     */
    const val MERGE_WINDOW_MS: Long = 10_000L

    /**
     * Records [entry]: a full scan with an already-recorded
     * reportMs is a duplicate (worker + UI observer both record)
     * and is dropped; same-id entries replace. Newest first, capped.
     */
    fun record(
        existing: List<RunHistoryEntry>,
        entry: RunHistoryEntry,
    ): List<RunHistoryEntry> {
        if (entry.reportMs != null && entry.type != RunType.AUTO_REMOVAL) {
            val duplicate = existing.any {
                it.reportMs == entry.reportMs && it.type != RunType.AUTO_REMOVAL
            }
            if (duplicate) return existing
        }
        return (existing.filterNot { it.id == entry.id } + entry)
            .sortedByDescending { it.finishedMs }
            .take(MAX_ENTRIES)
    }

    /** True when an auto-removal for [packageName] was already recorded for [reportMs]. */
    fun hasAutoRemovalFor(
        entries: List<RunHistoryEntry>,
        reportMs: Long?,
        packageName: String,
    ): Boolean = entries.any {
        it.type == RunType.AUTO_REMOVAL &&
            it.packageName == packageName &&
            it.reportMs == reportMs
    }

    /**
     * Backfills run entries from persisted scan state so history
     * is never empty after scans ran: every stored full-scan
     * report becomes a run (type [RunType.FULL] — its trigger
     * predates run recording), and every removal record becomes
     * an auto-removal run. Explicit entries always win: a report
     * already represented by an explicit full entry (same
     * reportMs) or by a targeted entry inside [MERGE_WINDOW_MS]
     * (report-merge artifact) is not duplicated; a removal
     * already represented by an explicit entry (same package,
     * same minute) is not duplicated.
     */
    fun mergeWithBackfill(
        explicit: List<RunHistoryEntry>,
        reports: List<com.appcontrol.pro.v2.domain.ScanReport>,
        removals: List<com.appcontrol.pro.v2.domain.RemovalRecord>,
    ): List<RunHistoryEntry> {
        var merged = explicit
        val explicitFullReportMs = explicit
            .filter { it.type != RunType.AUTO_REMOVAL }
            .mapNotNull { it.reportMs }
            .toSet()
        val targetedTimes = explicit
            .filter { it.type == RunType.TARGETED }
            .map { it.finishedMs }
        for (report in reports) {
            if (report.scannedAtMs in explicitFullReportMs) continue
            val mergeArtifact = targetedTimes.any {
                kotlin.math.abs(it - report.scannedAtMs) <= MERGE_WINDOW_MS
            }
            if (mergeArtifact) continue
            merged = record(
                merged,
                RunHistoryEntry.fullScan(
                    type = RunType.FULL,
                    reportMs = report.scannedAtMs,
                    finishedMs = report.scannedAtMs,
                    appsChecked = report.appsScanned,
                    threatsFound = report.dangers.size,
                    score = report.score,
                ),
            )
        }
        for (removal in removals) {
            val represented = explicit.any {
                it.type == RunType.AUTO_REMOVAL &&
                    it.packageName == removal.packageName &&
                    kotlin.math.abs(it.finishedMs - removal.removedAtMs) <= 60_000L
            }
            if (represented) continue
            merged = record(
                merged,
                RunHistoryEntry.autoRemoval(
                    reportMs = null,
                    finishedMs = removal.removedAtMs,
                    packageName = removal.packageName,
                    appLabel = removal.label,
                    outcome = outcomeForRemovalKind(removal.kind),
                    restorable = removal.kind == "DISABLED" && !removal.reversed,
                ).copy(id = "rem-backfill-${removal.id}-${removal.packageName}"),
            )
        }
        return merged
    }

    /** RemovalRecord.kind → run outcome (RemovalActions KIND_* values). */
    fun outcomeForRemovalKind(kind: String): RunOutcome = when (kind) {
        "DISABLED", "UNINSTALLED" -> RunOutcome.REMOVED
        "CONTAINED" -> RunOutcome.CONTAINED
        "NEEDS_CONFIRMATION" -> RunOutcome.NEEDS_CONFIRMATION
        "SKIPPED" -> RunOutcome.SKIPPED
        else -> RunOutcome.REMOVAL_FAILED
    }
}

/** JSON codec for run history (same org.json approach as [DangerHistoryCodec]). */
object RunHistoryCodec {

    fun encode(entries: List<RunHistoryEntry>): String {
        val arr = JSONArray()
        for (e in entries) {
            arr.put(
                JSONObject()
                    .put("id", e.id)
                    .put("type", e.type.name)
                    .put("finished", e.finishedMs)
                    .put("report", e.reportMs ?: JSONObject.NULL)
                    .put("apps", e.appsChecked)
                    .put("threats", e.threatsFound)
                    .put("score", e.score ?: JSONObject.NULL)
                    .put("outcome", e.outcome.name)
                    .put("detail", e.detail)
                    .put("pkg", e.packageName ?: JSONObject.NULL)
                    .put("kind", e.installKind.name)
                    .put("restorable", e.restorable),
            )
        }
        return arr.toString()
    }

    fun decode(json: String?): List<RunHistoryEntry> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(json)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val id = o.optString("id").takeIf { it.isNotBlank() } ?: continue
                    add(
                        RunHistoryEntry(
                            id = id,
                            type = runCatching { RunType.valueOf(o.optString("type")) }
                                .getOrDefault(RunType.FULL),
                            finishedMs = o.optLong("finished"),
                            reportMs = o.optLong("report").takeIf { it > 0L },
                            appsChecked = o.optInt("apps"),
                            threatsFound = o.optInt("threats"),
                            score = if (o.isNull("score")) null else o.optInt("score"),
                            outcome = runCatching { RunOutcome.valueOf(o.optString("outcome")) }
                                .getOrDefault(RunOutcome.CLEAN),
                            detail = o.optString("detail"),
                            packageName = o.optString("pkg").takeIf { it.isNotBlank() },
                            installKind = InstallKind.fromStored(o.optString("kind")),
                            restorable = o.optBoolean("restorable"),
                        ),
                    )
                }
            }
        }.getOrDefault(emptyList())
    }
}

/**
 * How a history entry's Threat Details must present (v2.1.3
 * history-tap fix). Pure decision; the ViewModel turns it into a
 * finding + localized outcome line. Recorded details are never
 * dropped: a resolved detection shows its original evidence with
 * an honest outcome, and live actions appear only when they can
 * still act on a present danger.
 */
object HistoryDetailPolicy {

    enum class OutcomeLine {
        NONE, RESOLVED, IGNORED, NON_THREAT, RECORDED_ACTIVE,

        /** v2.1.4: Danger Mode deleted this malware app. */
        DELETED,

        /** v2.1.4: Danger Mode contained this system malware. */
        CONTAINED,

        /** v2.1.4: safe-listed app — permission finding kept as info only. */
        KEPT_SAFE,

        /** v2.1.4: the user allowed this risky destination. */
        ALLOWED,

        /** v2.1.4: install/update check found nothing risky. */
        CHECKED_SAFE,
    }

    data class Presentation(
        /** Open the live finding (danger present in the latest scan). */
        val useLiveFinding: Boolean,
        /** Show live fix actions in the recorded-details sheet. */
        val showLiveActions: Boolean,
        /** Outcome line to display above the recorded evidence. */
        val outcomeLine: OutcomeLine,
        /** The app is no longer installed; say so instead of offering actions. */
        val appGone: Boolean,
    )

    fun present(
        entry: DangerHistoryEntry,
        livePresent: Boolean,
        appInstalled: Boolean,
    ): Presentation {
        if (livePresent) {
            return Presentation(
                useLiveFinding = true,
                showLiveActions = true,
                outcomeLine = OutcomeLine.NONE,
                appGone = false,
            )
        }
        val appGone = entry.packageName != null && !appInstalled
        return when (entry.outcome) {
            DangerOutcome.SOLVED -> Presentation(
                useLiveFinding = false,
                showLiveActions = false,
                outcomeLine = OutcomeLine.RESOLVED,
                appGone = appGone,
            )
            DangerOutcome.IGNORED -> Presentation(
                useLiveFinding = false,
                showLiveActions = false,
                outcomeLine = OutcomeLine.IGNORED,
                appGone = appGone,
            )
            DangerOutcome.NON_THREAT -> Presentation(
                useLiveFinding = false,
                showLiveActions = false,
                outcomeLine = OutcomeLine.NON_THREAT,
                appGone = appGone,
            )
            // Danger Mode deleted the app: recorded detection +
            // Deleted status + timestamp, no actions (app gone).
            DangerOutcome.DELETED -> Presentation(
                useLiveFinding = false,
                showLiveActions = false,
                outcomeLine = OutcomeLine.DELETED,
                appGone = true,
            )
            // Danger Mode contained system malware: recorded
            // detection + containment status; the app is still
            // installed but disabled/blocked, so no live fix
            // actions are offered from history (Restore owns
            // re-enabling it).
            DangerOutcome.CONTAINED -> Presentation(
                useLiveFinding = false,
                showLiveActions = false,
                outcomeLine = OutcomeLine.CONTAINED,
                appGone = appGone,
            )
            // Safe-list info record: recorded finding + Kept
            // safe status, no live actions (it is not a danger;
            // removing the app from the safe list is what makes
            // it one again, via the next scan).
            DangerOutcome.KEPT_SAFE -> Presentation(
                useLiveFinding = false,
                showLiveActions = false,
                outcomeLine = OutcomeLine.KEPT_SAFE,
                appGone = appGone,
            )
            // User allowed this destination: recorded
            // detection + Allowed status; no live fix actions
            // (revoke lives on the History row / network
            // screen, where the decision store is at hand).
            DangerOutcome.ALLOWED -> Presentation(
                useLiveFinding = false,
                showLiveActions = false,
                outcomeLine = OutcomeLine.ALLOWED,
                appGone = appGone,
            )
            // Clean install/update check: recorded check +
            // Safe status, no actions (nothing to fix).
            DangerOutcome.CHECKED_SAFE -> Presentation(
                useLiveFinding = false,
                showLiveActions = false,
                outcomeLine = OutcomeLine.CHECKED_SAFE,
                appGone = appGone,
            )
            // Still active in history but absent from the latest
            // findings (report older than the detection, or the
            // sheet survived a report application): recorded
            // details stay, actions stay available while the app
            // is installed (action execution verifies live state).
            DangerOutcome.ACTIVE -> Presentation(
                useLiveFinding = false,
                showLiveActions = !appGone,
                outcomeLine = OutcomeLine.RECORDED_ACTIVE,
                appGone = appGone,
            )
        }
    }
}
