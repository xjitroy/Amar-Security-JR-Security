package com.appcontrol.pro.v2.platform

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

/**
 * POST_NOTIFICATIONS permission flow (v2.1.2, Finding 1).
 *
 * The manifest always declared POST_NOTIFICATIONS, but no runtime
 * request existed, so on Android 13+ the app's notifications stayed
 * OFF and threat alerts could never reach the user. This file holds:
 *
 *  - [NotificationPermissionLogic]: the pure state machine (unit-tested).
 *  - [NotificationPermissionPrefs]: the persisted "we already asked" flag,
 *    so the first-launch explanation never nags on every launch.
 *  - [NotificationPermissionChecker]: the Android-side readings the
 *    state machine consumes.
 *
 * Flow: NOT_ASKED → in-app rationale → system dialog → GRANTED (done)
 * or DENIED (dashboard guidance card; the card is the only re-ask path).
 * Returning from system Settings re-resolves the state on resume, so a
 * grant given there clears the card immediately.
 */
object NotificationPermissionLogic {

    enum class State {
        /** Never asked on this install: show the rationale, then the system dialog. */
        NOT_ASKED,

        /** Notifications can reach the user: no card, no prompt. */
        GRANTED,

        /** Asked and refused, or notifications switched off: guidance card. */
        DENIED,
    }

    /** What the dashboard guidance card's primary action does. */
    enum class CardAction {
        /** The system permission dialog can still be shown: re-ask. */
        REQUEST_PERMISSION,

        /** Dialog unavailable (permanently denied / pre-33 / toggle off): settings. */
        OPEN_SETTINGS,
    }

    /** First Android version with the POST_NOTIFICATIONS runtime permission. */
    const val RUNTIME_PERMISSION_SDK = 33

    /**
     * Resolves the permission state from live readings.
     *
     * Pre-33 there is no runtime permission: the app-level notification
     * toggle ([notificationsEnabled]) alone decides, and the state is
     * never NOT_ASKED (nothing to ask). On 33+, a grant also needs the
     * toggle on — permission granted but notifications switched off in
     * Settings still cannot deliver alerts, so it resolves to DENIED.
     */
    fun resolve(
        sdkInt: Int,
        permissionGranted: Boolean,
        notificationsEnabled: Boolean,
        hasAsked: Boolean,
    ): State {
        if (sdkInt < RUNTIME_PERMISSION_SDK) {
            return if (notificationsEnabled) State.GRANTED else State.DENIED
        }
        return when {
            permissionGranted && notificationsEnabled -> State.GRANTED
            !permissionGranted && !hasAsked -> State.NOT_ASKED
            else -> State.DENIED
        }
    }

    /** The first-launch explanation (then system dialog) shows only here. */
    fun shouldShowFirstLaunchRationale(state: State): Boolean =
        state == State.NOT_ASKED

    /** The dashboard guidance card shows exactly while alerts cannot arrive. */
    fun shouldShowGuidanceCard(state: State): Boolean = state == State.DENIED

    /**
     * Guidance-card action: re-ask through the system dialog while
     * Android will still show it (never asked, or rationale-eligible
     * after a first denial); otherwise deep-link to the app's
     * notification settings, the only place a permanent denial or a
     * switched-off toggle can be undone.
     */
    fun cardAction(
        sdkInt: Int,
        permissionGranted: Boolean,
        shouldShowRationale: Boolean,
        hasAsked: Boolean,
    ): CardAction = when {
        sdkInt < RUNTIME_PERMISSION_SDK -> CardAction.OPEN_SETTINGS
        // Permission held but the master toggle is off: only Settings helps.
        permissionGranted -> CardAction.OPEN_SETTINGS
        !hasAsked -> CardAction.REQUEST_PERMISSION
        shouldShowRationale -> CardAction.REQUEST_PERMISSION
        else -> CardAction.OPEN_SETTINGS
    }
}

/**
 * Persisted "the permission was already requested (or the explanation
 * declined)" flag. Set the moment the system dialog is launched or the
 * rationale is dismissed, so later launches go straight to the quiet
 * guidance card instead of nagging.
 */
object NotificationPermissionPrefs {

    private const val PREFS_NAME = "notification_permission"
    private const val KEY_ASKED = "asked"

    fun hasAsked(context: Context): Boolean =
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_ASKED, false)

    fun markAsked(context: Context) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ASKED, true).apply()
    }
}

/** Live Android readings feeding [NotificationPermissionLogic]. */
object NotificationPermissionChecker {

    /**
     * True when POST_NOTIFICATIONS is held. Pre-33 the permission does
     * not exist as a runtime grant (checkSelfPermission would report
     * denied for the unknown permission), so it counts as granted and
     * the notification toggle decides.
     */
    fun isPermissionGranted(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < NotificationPermissionLogic.RUNTIME_PERMISSION_SDK) {
            return true
        }
        return ContextCompat.checkSelfPermission(
            context, Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
    }

    /** True when notifications can actually be delivered (permission + toggle). */
    fun notificationsEnabled(context: Context): Boolean =
        SmartRunNotifications.areNotificationsEnabled(context)

    /** The full current state (permission + toggle + asked flag). */
    fun currentState(context: Context): NotificationPermissionLogic.State =
        NotificationPermissionLogic.resolve(
            sdkInt = Build.VERSION.SDK_INT,
            permissionGranted = isPermissionGranted(context),
            notificationsEnabled = notificationsEnabled(context),
            hasAsked = NotificationPermissionPrefs.hasAsked(context),
        )
}
