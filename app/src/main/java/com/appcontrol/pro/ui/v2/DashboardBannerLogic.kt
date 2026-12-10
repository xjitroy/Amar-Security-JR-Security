package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.TierUiState
import com.appcontrol.pro.v2.platform.NotificationPermissionLogic

/**
 * Which setup/prompt banners the dashboard shows (v2.1.1 stale-state
 * fix). Pure logic over the live [TierUiState]: the moment a grant is
 * given and the tier re-resolves on resume, the banner disappears.
 * Unit-tested so a granted permission can never leave a stale card.
 */
object DashboardBannerLogic {

    fun showUsageAccessBanner(tier: TierUiState): Boolean = !tier.usageAccess

    fun showNotificationAccessBanner(tier: TierUiState): Boolean = !tier.notificationAccess

    /**
     * POST_NOTIFICATIONS guidance card (v2.1.2, Finding 1): shows
     * exactly while threat alerts cannot reach the user (DENIED) and
     * clears the moment a grant lands and the state re-resolves on
     * resume. NOT_ASKED gets the first-launch rationale instead.
     */
    fun showNotificationPermissionCard(
        state: NotificationPermissionLogic.State,
    ): Boolean = NotificationPermissionLogic.shouldShowGuidanceCard(state)

    /**
     * Shizuku never gets a dashboard banner (Jit, 7 Dec 2026 23:22):
     * Amar Security is fully usable without it, so Shizuku lives in the
     * small top-corner button + sheet only.
     */
    fun showShizukuBanner(): Boolean = false
}
