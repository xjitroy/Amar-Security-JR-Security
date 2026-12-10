package com.appcontrol.pro.v2.data

import android.app.AppOpsManager
import android.content.Context
import android.net.VpnService
import android.os.Process
import androidx.core.app.NotificationManagerCompat

/**
 * Dual-path capability model (Jit, 7 Dec 2026 18:44 IST).
 *
 * Tier 0 = no Shizuku: normal Android APIs + user-granted special accesses
 * (Usage Access, Notification Listener, VPN consent). Tier 2 = Shizuku
 * privileged writes, used only where Tier 0 cannot achieve the same result.
 * (Tier 1 Device Admin was evaluated and intentionally not used: a regular
 * device admin cannot change other apps' notifications, appops, or data
 * policies, so it unlocks nothing for these features. Device Owner would
 * unlock more but needs provisioning Jit rejected for his daily phone.)
 */
data class TierState(
    val usageAccess: Boolean,
    val notificationAccess: Boolean,
    val shizukuConnected: Boolean,
    val vpnConsented: Boolean,
)

enum class MissingGrant { NONE, USAGE_ACCESS, NOTIFICATION_ACCESS, VPN_CONSENT, SHIZUKU }

enum class FeatureId { NOTIFICATIONS, BG_DATA, BATTERY, DNS, TRACKING, SCAN, REMOVAL }

data class FeaturePath(
    val feature: FeatureId,
    /** True when the feature can apply changes directly (Shizuku path). */
    val directControl: Boolean,
    /** Grant that would improve this feature's path, if any. */
    val missingGrant: MissingGrant,
)

object TierResolver {

    fun resolve(context: Context, shizukuConnected: Boolean): TierState = TierState(
        usageAccess = hasUsageAccess(context),
        notificationAccess = hasNotificationAccess(context),
        shizukuConnected = shizukuConnected,
        vpnConsented = runCatching { VpnService.prepare(context) == null }.getOrDefault(false),
    )

    fun hasUsageAccess(context: Context): Boolean {
        val appOps = context.getSystemService(AppOpsManager::class.java) ?: return false
        val mode = runCatching {
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        }.getOrDefault(AppOpsManager.MODE_ERRORED)
        return mode == AppOpsManager.MODE_ALLOWED
    }

    fun hasNotificationAccess(context: Context): Boolean =
        runCatching {
            NotificationManagerCompat.getEnabledListenerPackages(context)
                .contains(context.packageName)
        }.getOrDefault(false)

    /**
     * Active path per feature. Detection (SCAN, TRACKING) is fully Tier 0.
     * Direct writes (bulk notification/data/battery control, DNS auto-set,
     * silent removal) need Shizuku; without it the feature uses the guided
     * system-settings path and reports SHIZUKU as the improving grant.
     */
    fun pathFor(feature: FeatureId, tier: TierState): FeaturePath = when (feature) {
        FeatureId.SCAN -> FeaturePath(
            feature = feature,
            directControl = true,
            missingGrant = when {
                !tier.usageAccess -> MissingGrant.USAGE_ACCESS
                !tier.notificationAccess -> MissingGrant.NOTIFICATION_ACCESS
                else -> MissingGrant.NONE
            },
        )
        FeatureId.TRACKING -> FeaturePath(
            feature = feature,
            directControl = true,
            missingGrant = if (tier.vpnConsented) MissingGrant.NONE else MissingGrant.VPN_CONSENT,
        )
        FeatureId.NOTIFICATIONS -> FeaturePath(
            feature = feature,
            directControl = tier.shizukuConnected,
            missingGrant = when {
                tier.shizukuConnected && !tier.notificationAccess -> MissingGrant.NOTIFICATION_ACCESS
                !tier.shizukuConnected -> MissingGrant.SHIZUKU
                else -> MissingGrant.NONE
            },
        )
        FeatureId.BG_DATA -> FeaturePath(
            feature = feature,
            directControl = tier.shizukuConnected,
            missingGrant = when {
                tier.shizukuConnected && !tier.usageAccess -> MissingGrant.USAGE_ACCESS
                !tier.shizukuConnected -> MissingGrant.SHIZUKU
                else -> MissingGrant.NONE
            },
        )
        FeatureId.BATTERY -> FeaturePath(
            feature = feature,
            directControl = tier.shizukuConnected,
            missingGrant = when {
                tier.shizukuConnected && !tier.usageAccess -> MissingGrant.USAGE_ACCESS
                !tier.shizukuConnected -> MissingGrant.SHIZUKU
                else -> MissingGrant.NONE
            },
        )
        FeatureId.DNS -> FeaturePath(
            feature = feature,
            directControl = tier.shizukuConnected,
            missingGrant = if (tier.shizukuConnected) MissingGrant.NONE else MissingGrant.SHIZUKU,
        )
        FeatureId.REMOVAL -> FeaturePath(
            feature = feature,
            directControl = tier.shizukuConnected,
            missingGrant = if (tier.shizukuConnected) MissingGrant.NONE else MissingGrant.SHIZUKU,
        )
    }
}
