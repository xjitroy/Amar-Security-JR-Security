package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.TierUiState
import com.appcontrol.pro.v2.platform.NotificationPermissionLogic
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Permission-banner visibility (v2.1.1, Jit 23:22): cards disappear
 * the moment the grant lands; Shizuku never gets a dashboard banner.
 */
class DashboardBannerLogicTest {

    @Test
    fun usageBannerShowsOnlyUntilGranted() {
        assertTrue(
            DashboardBannerLogic.showUsageAccessBanner(
                TierUiState(usageAccess = false, notificationAccess = true),
            ),
        )
        assertFalse(
            DashboardBannerLogic.showUsageAccessBanner(
                TierUiState(usageAccess = true, notificationAccess = true),
            ),
        )
    }

    @Test
    fun notificationBannerShowsOnlyUntilGranted() {
        assertTrue(
            DashboardBannerLogic.showNotificationAccessBanner(
                TierUiState(usageAccess = true, notificationAccess = false),
            ),
        )
        assertFalse(
            DashboardBannerLogic.showNotificationAccessBanner(
                TierUiState(usageAccess = true, notificationAccess = true),
            ),
        )
    }

    @Test
    fun fullyGrantedStateShowsNoBanners() {
        val tier = TierUiState(
            usageAccess = true,
            notificationAccess = true,
            vpnConsented = true,
        )
        assertFalse(DashboardBannerLogic.showUsageAccessBanner(tier))
        assertFalse(DashboardBannerLogic.showNotificationAccessBanner(tier))
    }

    @Test
    fun notificationPermissionCardShowsOnlyWhileDenied() {
        // v2.1.2 (Finding 1): DENIED shows the card; NOT_ASKED gets
        // the first-launch rationale instead; GRANTED shows neither,
        // so a grant given in Settings clears the card on resume.
        assertTrue(
            DashboardBannerLogic.showNotificationPermissionCard(
                NotificationPermissionLogic.State.DENIED,
            ),
        )
        assertFalse(
            DashboardBannerLogic.showNotificationPermissionCard(
                NotificationPermissionLogic.State.NOT_ASKED,
            ),
        )
        assertFalse(
            DashboardBannerLogic.showNotificationPermissionCard(
                NotificationPermissionLogic.State.GRANTED,
            ),
        )
    }

    @Test
    fun shizukuNeverGetsADashboardBanner() {
        assertFalse(DashboardBannerLogic.showShizukuBanner())
    }
}
