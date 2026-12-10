package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.Danger
import org.json.JSONArray
import org.json.JSONObject

// ---------------------------------------------------------------------------
// Safe List (v2.1.4, Jit 8 Dec 2026 10:09 IST): apps Jit keeps
// OUTSIDE the Danger Zone, managed from inside the Danger Mode
// area ("Keep these apps safe").
//
// Rules:
//  - Safe-listed apps are FULLY exempt from Danger Mode actions:
//    no background-data-off, no permission removal, no
//    special-access-off, no device-admin removal — the planner
//    exempts them before any surface is planned
//    ([DangerModeExemption.USER_SAFE_LIST]), so every current
//    and future Danger Mode surface skips them by construction.
//  - Security scanning still applies in FULL. A malware-database
//    match on a safe-listed app overrides the safe list exactly
//    like it overrides the Google exemption: extreme alert, and
//    deletion / containment in Danger Mode.
//  - Non-malware permission findings on safe-listed apps are
//    info only: no score deduction, no removal-action prompt
//    ([SafeListPolicy] converts them to info records at the
//    scan-policy boundary; Worker E's findings/score path).
//
// Identity is package-based: an app update keeps its safe-list
// place (unlike non-threat marks, which are hash-bound — the
// safe list is Jit's standing choice about the app, and malware
// scanning still guards updates). An uninstalled app's entry is
// kept and shown honestly as "no longer installed" until Jit
// removes it; it matches nothing while uninstalled.
//
// Semantics (explicit transitions; each is unit-tested):
//  - ADD: entry created. Re-adding refreshes the label snapshot
//    and keeps the original add time (one entry per package).
//    Amar Security itself and Shizuku are refused (functional
//    necessities are already exempt; listing them is meaningless).
//  - REMOVE: entry dropped (unknown package = no-op). The app's
//    findings re-derive from a rescan; Danger Mode plans it
//    normally again.
//  - UPDATE (same package, new build): entry persists; the
//    display label refreshes from inventory; malware scanning
//    applies to the new build in full; permission findings stay
//    info-only.
//  - UNINSTALL: entry persists in the "no longer installed"
//    state; it matches no app (planner/scan inputs are installed
//    apps), counts exclude it, and reinstalling the package
//    reactivates it automatically.
//  - MALWARE-OVERRIDE: a malware-category finding on a
//    safe-listed app gets full handling everywhere (danger +
//    extreme alert + score deduction; Danger Mode delete /
//    contain, reported with wasSafeListed). The entry itself is
//    not removed: a deleted app's entry becomes uninstalled-
//    state; a contained/restored app keeps its place, and a
//    still-matching build is contained again next run.
//  - PERMISSION finding on a safe-listed app: info record only
//    (no deduction, no card, no removal prompt, no alert).
//  - BEHAVIOR/NETWORK warning on a safe-listed app: stays a
//    danger (SafeListPolicy contract) — but Danger Mode still
//    exempts the app from every lockdown action.
//  - PRECEDENCE (exemption reason naming): SELF/SHIZUKU
//    functional > USER_SAFE_LIST > GOOGLE_PLAY_STORE. Malware
//    overrides USER_SAFE_LIST and GOOGLE_PLAY_STORE, never the
//    functional necessities (notice only there).
//  - RESTORE: driven by the snapshot alone; the safe list is
//    not consulted. Safe-listed apps never enter a snapshot,
//    and an app safe-listed after a lockdown is still restored
//    to its pre-lockdown state (Restore undoes; it is not a
//    lockdown action against the app).
//  - PERSISTENCE: synchronous commit; a corrupt store decodes
//    to an empty list (fail-safe toward lockdown/protection,
//    never toward exempting).
//
// Pure: no Android, no I/O. Persistence lives in
// `SafeListStore`; scan integration in [SafeListPolicy].
// ---------------------------------------------------------------------------

/** One safe-listed app (package-based identity). */
data class SafeListEntry(
    val packageName: String,
    /** Label when Jit added the app (shown if it is uninstalled). */
    val labelAtAdd: String,
    val isSystemApp: Boolean,
    val addedAtMs: Long,
)

/** Safe-list transitions + queries. Pure. */
object SafeListLogic {

    /** Packages that can never be safe-listed (functional necessities). */
    val NON_LISTABLE: Set<String> = setOf(
        DangerModePlanner.SELF_PACKAGE,
        DangerModePlanner.SHIZUKU_PACKAGE,
    )

    fun isListable(packageName: String): Boolean =
        packageName.isNotBlank() && packageName !in NON_LISTABLE

    /**
     * Adds [entry]; an existing entry for the package is replaced
     * (label refreshed, original add time kept so ordering is
     * stable). Non-listable packages are refused.
     */
    fun add(
        entries: List<SafeListEntry>,
        entry: SafeListEntry,
    ): List<SafeListEntry> {
        if (!isListable(entry.packageName)) return entries
        val existing = entries.firstOrNull { it.packageName == entry.packageName }
        val merged = if (existing != null) {
            entry.copy(addedAtMs = existing.addedAtMs)
        } else {
            entry
        }
        return (entries.filterNot { it.packageName == entry.packageName } + merged)
            .sortedWith(compareBy({ it.addedAtMs }, { it.labelAtAdd.lowercase() }))
    }

    fun remove(
        entries: List<SafeListEntry>,
        packageName: String,
    ): List<SafeListEntry> = entries.filterNot { it.packageName == packageName }

    fun isSafeListed(packageName: String, entries: List<SafeListEntry>): Boolean =
        entries.any { it.packageName == packageName }

    fun packagesOf(entries: List<SafeListEntry>): Set<String> =
        entries.mapTo(mutableSetOf()) { it.packageName }

    /**
     * Splits entries into still-installed vs no-longer-installed
     * against the live inventory. Uninstalled entries stay on the
     * list (shown as removed, one tap to clear) — they simply
     * match no app while uninstalled.
     */
    fun partitionInstalled(
        entries: List<SafeListEntry>,
        installedPackages: Set<String>,
    ): Pair<List<SafeListEntry>, List<SafeListEntry>> =
        entries.partition { it.packageName in installedPackages }

    /** Drops entries whose package is not installed (explicit cleanup). */
    fun pruneUninstalled(
        entries: List<SafeListEntry>,
        installedPackages: Set<String>,
    ): List<SafeListEntry> = entries.filter { it.packageName in installedPackages }
}

/**
 * How one finding on one app must be treated under the safe list.
 * The query API Worker D (threat cards) and Worker I (History)
 * consume alongside [SafeListPolicy]:
 *
 *  - [MALWARE_FULL]: malware-category finding — full handling
 *    (extreme alert; Danger Mode delete/contain). The safe list
 *    never softens malware.
 *  - [INFO_ONLY]: permission finding on a safe-listed app —
 *    recorded as an info record (`info-safelist-…` id), never a
 *    threat card, never a score deduction, never a removal
 *    prompt. Cards/History badge these "Kept safe by you".
 *  - [NORMAL]: everything else (non-safe-listed apps, device
 *    findings, and network/behavior findings, which stay
 *    dangers per the SafeListPolicy contract).
 */
enum class SafeListTreatment { MALWARE_FULL, INFO_ONLY, NORMAL }

/** Safe-list query API for card/history/score consumers. Pure. */
object SafeListQuery {

    fun isSafeListed(packageName: String?, safeList: Set<String>): Boolean =
        packageName != null && packageName in safeList

    /** Treatment of [danger] given the safe-listed [safeList] packages. */
    fun treatmentFor(danger: Danger, safeList: Set<String>): SafeListTreatment {
        if (ThreatCategoryClassifier.isMalware(danger)) {
            return SafeListTreatment.MALWARE_FULL
        }
        val pkg = danger.app?.packageName ?: return SafeListTreatment.NORMAL
        if (pkg !in safeList) return SafeListTreatment.NORMAL
        val permissionFinding = danger.kind in SafeListPolicy.PERMISSION_INFO_KINDS ||
            (danger.kind == com.appcontrol.pro.v2.domain.DangerKind.SIDELOADED_RISK &&
                SafeListPolicy.PERMISSION_SIDELOAD_PREFIXES.any { danger.id.startsWith(it) })
        return if (permissionFinding) {
            SafeListTreatment.INFO_ONLY
        } else {
            SafeListTreatment.NORMAL
        }
    }

    /** True when [infoNoteId] is a safe-list info record. */
    fun isSafeListInfoNote(infoNoteId: String): Boolean =
        infoNoteId.startsWith(SafeListPolicy.INFO_ID_PREFIX)

    /**
     * Dangers that may deduct score / prompt actions: [dangers]
     * minus safe-listed permission findings (the same set
     * [SafeListPolicy.apply] converts). Score consumers that
     * receive an unfiltered list can score this subset; the scan
     * engine already filters at the policy boundary, so this is
     * the documented equivalent for other paths (merger, UI
     * optimistic updates).
     */
    fun scorableDangers(dangers: List<Danger>, safeList: Set<String>): List<Danger> =
        if (safeList.isEmpty()) {
            dangers
        } else {
            SafeListPolicy.apply(dangers) { it in safeList }.dangers
        }
}

/** JSON codec for safe-list entries. */
object SafeListCodec {

    fun encode(entries: List<SafeListEntry>): String {
        val arr = JSONArray()
        for (e in entries) {
            arr.put(
                JSONObject()
                    .put("pkg", e.packageName)
                    .put("label", e.labelAtAdd)
                    .put("sys", e.isSystemApp)
                    .put("addedAt", e.addedAtMs),
            )
        }
        return arr.toString()
    }

    fun decode(json: String?): List<SafeListEntry> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(json)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val pkg = o.optString("pkg").takeIf { it.isNotBlank() } ?: continue
                    add(
                        SafeListEntry(
                            packageName = pkg,
                            labelAtAdd = o.optString("label").ifBlank { pkg },
                            isSystemApp = o.optBoolean("sys"),
                            addedAtMs = o.optLong("addedAt"),
                        ),
                    )
                }
            }.distinctBy { it.packageName }
        }.getOrDefault(emptyList())
    }
}
