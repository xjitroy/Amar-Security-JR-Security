package com.appcontrol.pro.v2.platform

import com.appcontrol.pro.v2.platform.NotificationPermissionLogic.CardAction
import com.appcontrol.pro.v2.platform.NotificationPermissionLogic.State
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * POST_NOTIFICATIONS state machine (v2.1.2, Finding 1): first launch
 * explains then asks, a grant shows nothing, a denial shows the
 * guidance card, and a later grant clears it. The card re-asks via
 * the system dialog only while Android will still show it.
 */
class NotificationPermissionLogicTest {

    @Test
    fun firstLaunchNotAskedShowsRationaleNotCard() {
        val state = NotificationPermissionLogic.resolve(
            sdkInt = 33,
            permissionGranted = false,
            notificationsEnabled = false,
            hasAsked = false,
        )
        assertEquals(State.NOT_ASKED, state)
        assertTrue(NotificationPermissionLogic.shouldShowFirstLaunchRationale(state))
        assertFalse(NotificationPermissionLogic.shouldShowGuidanceCard(state))
    }

    @Test
    fun grantedShowsNoRationaleNoCard() {
        val state = NotificationPermissionLogic.resolve(
            sdkInt = 36,
            permissionGranted = true,
            notificationsEnabled = true,
            hasAsked = true,
        )
        assertEquals(State.GRANTED, state)
        assertFalse(NotificationPermissionLogic.shouldShowFirstLaunchRationale(state))
        assertFalse(NotificationPermissionLogic.shouldShowGuidanceCard(state))
    }

    @Test
    fun deniedAfterAskShowsGuidanceCard() {
        val state = NotificationPermissionLogic.resolve(
            sdkInt = 33,
            permissionGranted = false,
            notificationsEnabled = false,
            hasAsked = true,
        )
        assertEquals(State.DENIED, state)
        assertFalse(NotificationPermissionLogic.shouldShowFirstLaunchRationale(state))
        assertTrue(NotificationPermissionLogic.shouldShowGuidanceCard(state))
    }

    @Test
    fun grantedLaterClearsTheCard() {
        // Denied first…
        val denied = NotificationPermissionLogic.resolve(
            sdkInt = 33,
            permissionGranted = false,
            notificationsEnabled = false,
            hasAsked = true,
        )
        assertTrue(NotificationPermissionLogic.shouldShowGuidanceCard(denied))
        // …then granted in system Settings and re-resolved on resume.
        val granted = NotificationPermissionLogic.resolve(
            sdkInt = 33,
            permissionGranted = true,
            notificationsEnabled = true,
            hasAsked = true,
        )
        assertEquals(State.GRANTED, granted)
        assertFalse(NotificationPermissionLogic.shouldShowGuidanceCard(granted))
    }

    @Test
    fun permissionHeldButToggleOffIsDenied() {
        // Granted once, then the master notification toggle switched
        // off in Settings: alerts still cannot arrive.
        val state = NotificationPermissionLogic.resolve(
            sdkInt = 34,
            permissionGranted = true,
            notificationsEnabled = false,
            hasAsked = true,
        )
        assertEquals(State.DENIED, state)
        assertTrue(NotificationPermissionLogic.shouldShowGuidanceCard(state))
    }

    @Test
    fun pre33ToggleAloneDecidesAndNeverAsks() {
        assertEquals(
            State.GRANTED,
            NotificationPermissionLogic.resolve(
                sdkInt = 32,
                permissionGranted = false,
                notificationsEnabled = true,
                hasAsked = false,
            ),
        )
        assertEquals(
            State.DENIED,
            NotificationPermissionLogic.resolve(
                sdkInt = 30,
                permissionGranted = false,
                notificationsEnabled = false,
                hasAsked = false,
            ),
        )
    }

    @Test
    fun cardReasksWhileSystemDialogCanStillShow() {
        // Never asked (defensive: card normally appears after asking).
        assertEquals(
            CardAction.REQUEST_PERMISSION,
            NotificationPermissionLogic.cardAction(
                sdkInt = 33,
                permissionGranted = false,
                shouldShowRationale = false,
                hasAsked = false,
            ),
        )
        // Denied once: Android still shows the dialog (rationale-eligible).
        assertEquals(
            CardAction.REQUEST_PERMISSION,
            NotificationPermissionLogic.cardAction(
                sdkInt = 33,
                permissionGranted = false,
                shouldShowRationale = true,
                hasAsked = true,
            ),
        )
    }

    @Test
    fun cardOpensSettingsWhenDialogCannotHelp() {
        // Permanently denied ("don't ask again").
        assertEquals(
            CardAction.OPEN_SETTINGS,
            NotificationPermissionLogic.cardAction(
                sdkInt = 33,
                permissionGranted = false,
                shouldShowRationale = false,
                hasAsked = true,
            ),
        )
        // Permission held, toggle off: only Settings can undo it.
        assertEquals(
            CardAction.OPEN_SETTINGS,
            NotificationPermissionLogic.cardAction(
                sdkInt = 33,
                permissionGranted = true,
                shouldShowRationale = false,
                hasAsked = true,
            ),
        )
        // Pre-33 has no runtime dialog at all.
        assertEquals(
            CardAction.OPEN_SETTINGS,
            NotificationPermissionLogic.cardAction(
                sdkInt = 32,
                permissionGranted = false,
                shouldShowRationale = false,
                hasAsked = false,
            ),
        )
    }
}
