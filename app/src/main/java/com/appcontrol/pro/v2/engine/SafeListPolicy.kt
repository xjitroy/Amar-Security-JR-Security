package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.InfoNote

/**
 * Safe List policy (v2.1.4, Worker J's user safe list,
 * integrated by Worker E).
 *
 * Interaction contract:
 *  - A permission finding on a safe-listed app becomes an
 *    info-level record ([InfoNote]): visible in the Info
 *    section / details, never a danger, never a score
 *    deduction, never a removal-action prompt, never an
 *    alert. Safe-listed + anomalous permission = info note,
 *    never a danger.
 *  - Malware findings are unchanged and absolute: a database
 *    or rule malware match flags a safe-listed app exactly
 *    like any other (the safe list never suppresses malware).
 *  - Network/behavior findings are not permission findings
 *    and are unchanged by the safe list.
 *
 * The safe-list state enters through
 * [SmartScanEngine.Deps.safeListedPackages] (Worker J owns
 * the store/API behind that seam). Pure: no Android, no I/O.
 */
object SafeListPolicy {

    /** Id prefix of safe-list info records (Worker D/I badge key). */
    const val INFO_ID_PREFIX = "info-safelist-"

    /** Permission-finding kinds recorded as info for safe-listed apps. */
    val PERMISSION_INFO_KINDS: Set<DangerKind> = setOf(
        DangerKind.SENSITIVE_COMBO,
        DangerKind.ACCESSIBILITY_ACTIVE,
        DangerKind.DEVICE_ADMIN_ACTIVE,
    )

    /**
     * SIDELOADED_RISK sub-cases that are permission/quality
     * findings (recorded as info). Integrity signals
     * (`certdrift-`, `threat-`, `spoof-`) stay dangers: a
     * safe-listed app whose cert changed or that impersonates
     * another app is not the app the user safe-listed.
     */
    val PERMISSION_SIDELOAD_PREFIXES: List<String> = listOf(
        "sideload-", "debuggable-", "exported-", "oldsdk-",
    )

    data class Outcome(
        val dangers: List<Danger>,
        val infoNotes: List<InfoNote>,
    )

    fun apply(dangers: List<Danger>, safeListed: (String) -> Boolean): Outcome {
        val kept = mutableListOf<Danger>()
        val notes = mutableListOf<InfoNote>()
        for (danger in dangers) {
            val pkg = danger.app?.packageName
            if (pkg == null || !safeListed(pkg)) {
                kept += danger
                continue
            }
            // Malware is absolute: the safe list never hides it.
            if (ThreatCategoryClassifier.isMalware(danger)) {
                kept += danger
                continue
            }
            val permissionFinding = danger.kind in PERMISSION_INFO_KINDS ||
                (danger.kind == DangerKind.SIDELOADED_RISK &&
                    PERMISSION_SIDELOAD_PREFIXES.any { danger.id.startsWith(it) })
            if (permissionFinding) {
                notes += infoNoteFor(danger)
            } else {
                kept += danger
            }
        }
        return Outcome(kept, notes.distinctBy { it.id })
    }

    /** Permission danger → safe-list info record. */
    fun infoNoteFor(danger: Danger): InfoNote = InfoNote(
        id = "$INFO_ID_PREFIX${danger.id}",
        packageName = danger.app?.packageName ?: "",
        appLabel = danger.app?.label ?: "",
        title = danger.title,
        reason = danger.reason,
        evidence = danger.evidence,
        sourceKind = danger.kind,
        // Checker 1 D-1: carry the structured facts so the UI
        // renders a localized plain reason, not engine English.
        permissionRisk = danger.permissionRisk,
        targetPermissions = danger.targetPermissions,
        // D-7 residual round 2: keep localized Technical
        // details on the kept-safe history record.
        evidenceFacts = danger.evidenceFacts,
    )
}
