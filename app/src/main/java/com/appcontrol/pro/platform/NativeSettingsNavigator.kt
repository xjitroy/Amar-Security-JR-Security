package com.appcontrol.pro.platform

import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import com.appcontrol.pro.v2.data.DeepLinkTarget
import com.appcontrol.pro.v2.data.GENERIC_HOME_COMPONENTS
import com.appcontrol.pro.v2.data.ResolvedLanding
import com.appcontrol.pro.v2.data.SETTINGS_PACKAGES
import com.appcontrol.pro.v2.data.SettingsDeepLinks

/**
 * Native Android settings fallback routes (F016) when privileged
 * control is unavailable or unsupported.
 *
 * v2.1.4 (Worker M): every route delegates to the shared
 * [SettingsDeepLinks] resolver — OEM fallback chains, landing
 * verification, closest exact page last, Settings home never.
 * This object keeps only the two behaviours the resolver does
 * not own: copying the Private DNS hostname to the clipboard,
 * and the API 30+ notification-listener component extra that
 * lands on Amar's own listener toggle.
 */
object NativeSettingsNavigator {

    fun openAppDetails(context: Context, packageName: String): Boolean =
        SettingsDeepLinks.open(context, DeepLinkTarget.APP_DETAILS, packageName).launched

    fun openAppNotifications(context: Context, packageName: String): Boolean =
        SettingsDeepLinks.open(
            context, DeepLinkTarget.APP_NOTIFICATIONS, packageName,
        ).launched

    fun openBatteryOptimizationSettings(context: Context): Boolean =
        SettingsDeepLinks.open(context, DeepLinkTarget.BATTERY_OPTIMIZATIONS).launched

    /**
     * Private DNS guided route: [hostnameToCopy] is placed on
     * the clipboard so the user can paste it into the
     * provider-hostname field, then the resolver opens the
     * exact Private DNS entry screen (explicit Settings
     * activities first, AOSP action next, Network & internet
     * last — never Settings home).
     */
    fun openPrivateDnsSettings(context: Context, hostnameToCopy: String? = null): Boolean {
        if (!hostnameToCopy.isNullOrBlank()) {
            runCatching {
                val clipboard = context.getSystemService(ClipboardManager::class.java)
                clipboard?.setPrimaryClip(
                    ClipData.newPlainText("Private DNS hostname", hostnameToCopy),
                )
            }
        }
        return SettingsDeepLinks.open(context, DeepLinkTarget.PRIVATE_DNS).launched
    }

    /** Deep link to Amar's own notification-listener toggle (API 30+ component extra). */
    fun openNotificationListenerSettings(context: Context): Boolean {
        val intent = Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS).apply {
            putExtra(
                Settings.EXTRA_NOTIFICATION_LISTENER_COMPONENT_NAME,
                ComponentName(context, NotificationCountService::class.java)
                    .flattenToString(),
            )
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        // Launch the component-extra form only when it verifiably
        // lands in a Settings package (never generic home);
        // otherwise the resolver's listener list is the landing.
        val resolved = runCatching {
            context.packageManager.resolveActivity(
                intent, PackageManager.MATCH_DEFAULT_ONLY,
            )
        }.getOrNull()
        val landing = resolved?.activityInfo?.let {
            ResolvedLanding(it.packageName, it.name)
        }
        if (landing != null &&
            landing.packageName in SETTINGS_PACKAGES &&
            landing.className !in GENERIC_HOME_COMPONENTS &&
            launch(context, intent)
        ) {
            return true
        }
        return SettingsDeepLinks.open(
            context, DeepLinkTarget.SPECIAL_NOTIFICATION_ACCESS,
        ).launched
    }

    fun openSpecialAccess(
        context: Context,
        kind: String,
        packageName: String? = null,
    ): Boolean {
        val target = when (kind) {
            "OVERLAY" -> DeepLinkTarget.SPECIAL_OVERLAY
            "USAGE_ACCESS" -> DeepLinkTarget.SPECIAL_USAGE_ACCESS
            "UNKNOWN_SOURCES" -> DeepLinkTarget.SPECIAL_INSTALL_UNKNOWN
            "EXACT_ALARMS" -> DeepLinkTarget.SPECIAL_EXACT_ALARMS
            "ALL_FILES" -> DeepLinkTarget.SPECIAL_ALL_FILES
            "WRITE_SETTINGS" -> DeepLinkTarget.SPECIAL_WRITE_SETTINGS
            "ACCESSIBILITY" -> DeepLinkTarget.SPECIAL_ACCESSIBILITY
            "NOTIFICATION_LISTENER" -> DeepLinkTarget.SPECIAL_NOTIFICATION_ACCESS
            "DEVICE_ADMIN" -> DeepLinkTarget.SPECIAL_DEVICE_ADMIN
            "BATTERY_OPTIMIZATIONS" -> DeepLinkTarget.BATTERY_OPTIMIZATIONS
            "APP_BATTERY_OPTIMIZATION" -> DeepLinkTarget.APP_BATTERY_OPTIMIZATION
            "PROMOTED_NOTIFICATIONS" -> DeepLinkTarget.APP_PROMOTED_NOTIFICATIONS
            else -> if (packageName != null) {
                DeepLinkTarget.APP_DETAILS
            } else {
                return false
            }
        }
        return SettingsDeepLinks.open(
            context, target, packageName ?: "",
        ).launched
    }

    private fun launch(context: Context, intent: Intent): Boolean {
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return runCatching {
            context.startActivity(intent)
            true
        }.getOrDefault(false)
    }
}
