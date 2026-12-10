package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.BulkAppState

/**
 * Action availability for the bulk controls (v2.1.4, Worker B).
 *
 * Intended behavior (Jit, 8 Dec 2026): a Background Data /
 * Notification Control row may only offer an action that can
 * actually take effect for that app. Selecting a row must never
 * be a silent no-op, and an already-applied row must offer the
 * reverse action (Restore) instead of pretending Apply can
 * change it again.
 *
 * Background-data rule mirrors Worker E's shared contract
 * ([com.appcontrol.pro.v2.engine.ActionAvailabilityResolver]):
 * background data can be restricted only for an app UID
 * (>= [FIRST_APPLICATION_UID]) that holds INTERNET, is not a
 * persistent core process, and is not already restricted.
 * Worker E's [com.appcontrol.pro.v2.engine.ActionKind] has no
 * notification-off action, so the notification rule is the
 * bulk-control counterpart: notifications can be turned off
 * only for an app UID that is not a persistent core process
 * and is not already off.
 *
 * - System UIDs (< [FIRST_APPLICATION_UID]): both controls act
 *   at UID level (netpolicy blacklist / uid app-op), and core
 *   system packages share those UIDs — no per-app change (in
 *   either direction) can take effect for that app alone.
 * - Persistent core processes (FLAG_PERSISTENT): restriction
 *   actions do not take effect on them, so Apply is not
 *   offered. Restore stays available when the app is already
 *   in the applied state: lifting a restriction on a unique
 *   app UID is a real, safe change.
 * - Already in the target state (notifications OFF, background
 *   data restricted): Apply is a no-op, so the row is not
 *   selectable for apply; it offers Restore instead (Shizuku:
 *   one tap with readback; Tier-0: the exact settings page).
 * - Background data without INTERNET: the app cannot use the
 *   network at all, so restricting changes nothing.
 * - A disabled app stays actionable: both policies (netpolicy
 *   blacklist, notification app-op) persist while the app is
 *   disabled and take effect the moment it is re-enabled, and
 *   the guided settings pages remain reachable. The row says
 *   the app is disabled instead of blocking the action.
 * - Unknown state stays actionable: the Shizuku path verifies
 *   by readback and reports failure honestly, and the guided
 *   path lands on the page where the real toggle state shows.
 */
enum class BulkUnavailableReason {
    ALREADY_APPLIED,
    /** Restore direction: the app is already back ON / allowed. */
    ALREADY_RESTORED,
    NO_INTERNET_PERMISSION,
    SYSTEM_UID,
    PERSISTENT_CORE,
}

/**
 * Which way a bulk selection will act (v2.1.4 reversible
 * selection): [APPLY] restricts background data / turns
 * notifications off; [RESTORE] allows background data back /
 * turns notifications back on. The screen's mode toggle picks
 * the direction, and only rows whose action in that direction
 * can take effect are selectable.
 */
enum class BulkDirection { APPLY, RESTORE }

/** Availability verdict for one bulk row. */
data class BulkAvailability(
    /** True when selecting the row for the bulk apply can change something. */
    val canApply: Boolean,
    /** True when the app is already in the applied state (OFF / restricted). */
    val alreadyApplied: Boolean,
    /** True when Restore (turn back on / unrestrict) can take effect. */
    val canRestore: Boolean,
    /** Why apply is unavailable, when [canApply] is false. */
    val reason: BulkUnavailableReason?,
    /** Why restore is unavailable, when [canRestore] is false. */
    val restoreReason: BulkUnavailableReason? = null,
)

/** android.os.Process.FIRST_APPLICATION_UID — UIDs below are shared system UIDs. */
const val FIRST_APPLICATION_UID: Int = 10_000

/**
 * Pure availability decision for one app under one bulk control.
 *
 * @param kind which control the row belongs to
 * @param state the app's currently read state for that control
 * @param uid the app's Linux UID
 * @param hasInternetPermission INTERNET permission granted
 *   (background-data rows only; ignored for notifications)
 * @param persistent FLAG_PERSISTENT core process
 */
fun bulkAvailability(
    kind: BulkKind,
    state: BulkAppState,
    uid: Int,
    hasInternetPermission: Boolean,
    persistent: Boolean,
): BulkAvailability {
    val alreadyApplied = when (kind) {
        BulkKind.NOTIFICATIONS -> state == BulkAppState.DISABLED
        BulkKind.BG_DATA -> state == BulkAppState.RESTRICTED
    }
    if (uid in 0 until FIRST_APPLICATION_UID) {
        return BulkAvailability(
            canApply = false,
            alreadyApplied = alreadyApplied,
            canRestore = false,
            reason = BulkUnavailableReason.SYSTEM_UID,
            restoreReason = BulkUnavailableReason.SYSTEM_UID,
        )
    }
    if (alreadyApplied) {
        return BulkAvailability(
            canApply = false,
            alreadyApplied = true,
            canRestore = true,
            reason = BulkUnavailableReason.ALREADY_APPLIED,
            restoreReason = null,
        )
    }
    // Not in the applied state. Restore can only change
    // something when the state is unread (a restriction may be
    // in place that the read could not see; the restore write
    // is verified by readback). A known ON / allowed state is
    // already restored.
    val restorePossible = state == BulkAppState.UNKNOWN
    val restoreBlockedReason = if (restorePossible) {
        null
    } else {
        BulkUnavailableReason.ALREADY_RESTORED
    }
    if (persistent) {
        return BulkAvailability(
            canApply = false,
            alreadyApplied = false,
            canRestore = false,
            reason = BulkUnavailableReason.PERSISTENT_CORE,
            restoreReason = if (restorePossible) {
                BulkUnavailableReason.PERSISTENT_CORE
            } else {
                restoreBlockedReason
            },
        )
    }
    if (kind == BulkKind.BG_DATA && !hasInternetPermission) {
        return BulkAvailability(
            canApply = false,
            alreadyApplied = false,
            // Removing a blacklist entry needs no INTERNET
            // permission; for an unread state it is a real,
            // readback-verified change.
            canRestore = restorePossible,
            reason = BulkUnavailableReason.NO_INTERNET_PERMISSION,
            restoreReason = restoreBlockedReason,
        )
    }
    return BulkAvailability(
        canApply = true,
        alreadyApplied = false,
        canRestore = restorePossible,
        reason = null,
        restoreReason = restoreBlockedReason,
    )
}
