package com.appcontrol.pro.v2.data

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import com.appcontrol.pro.platform.NotificationCountService

/**
 * Tier-0 actions: system-settings deep links and user-confirmed operations
 * that need no privilege. Android gives no public API to switch another
 * app's notifications/background-data/battery mode directly, so the honest
 * Tier-0 write path is opening the exact system page where the user flips
 * the switch (guided walkthrough in the UI).
 */
object Tier0Actions {

    /** Per-app notification settings (resolver's exact first candidate). */
    fun notificationSettingsIntent(packageName: String): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.APP_NOTIFICATIONS, packageName)

    /**
     * Per-app battery page (single-intent form): the resolver's
     * exact battery candidate for this device family. Prefer
     * [openBatterySettings], which walks the full fallback
     * chain with landing verification.
     */
    fun batterySettingsIntent(packageName: String): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.APP_BATTERY, packageName)

    /** One step of the battery-settings fallback chain. */
    enum class BatterySettingsRoute {
        /** AOSP per-app battery detail (the mode radios page). */
        AOSP_BATTERY_DETAIL,

        /** Xiaomi HyperOS PowerKeeper per-app battery page. */
        XIAOMI_HOLD_DETAIL,

        /** Xiaomi MIUI PowerKeeper per-app battery-saver page. */
        XIAOMI_HIDDEN_APPS_CONFIG,

        /** App info — Battery entry is one tap inside (all OEMs). */
        APP_INFO,
    }

    /**
     * Ordered battery-settings routes for a manufacturer
     * (v2.1.4, unit-tested): closest exact per-app battery page
     * first, App info last, Settings home never. Xiaomi's
     * PowerKeeper page is its exact per-app battery page, so it
     * leads there; AOSP-derived Settings (Pixel, Samsung, Vivo,
     * Oppo forks that declare the AOSP action) use the AOSP
     * battery detail; anything that does not resolve falls
     * through to App info.
     */
    fun batterySettingsRouteOrder(manufacturer: String): List<BatterySettingsRoute> {
        val maker = manufacturer.lowercase()
        val xiaomi = maker.contains("xiaomi") || maker.contains("redmi") ||
            maker.contains("poco")
        return if (xiaomi) {
            listOf(
                BatterySettingsRoute.XIAOMI_HOLD_DETAIL,
                BatterySettingsRoute.XIAOMI_HIDDEN_APPS_CONFIG,
                BatterySettingsRoute.AOSP_BATTERY_DETAIL,
                BatterySettingsRoute.APP_INFO,
            )
        } else {
            listOf(
                BatterySettingsRoute.AOSP_BATTERY_DETAIL,
                BatterySettingsRoute.APP_INFO,
            )
        }
    }

    /** Candidate intents for [packageName], in route order. */
    fun batterySettingsIntents(
        packageName: String,
        appLabel: String? = null,
        manufacturer: String = Build.MANUFACTURER.orEmpty(),
    ): List<Intent> = batterySettingsRouteOrder(manufacturer).map { route ->
        when (route) {
            BatterySettingsRoute.AOSP_BATTERY_DETAIL ->
                // AOSP trampoline (AdvancedPowerUsageDetailActivity):
                // reads the package from the data URI and opens the
                // per-app battery page with the mode choices.
                Intent("android.settings.VIEW_ADVANCED_POWER_USAGE_DETAIL")
                    .setData(Uri.parse("package:$packageName"))
            BatterySettingsRoute.XIAOMI_HOLD_DETAIL ->
                Intent()
                    .setComponent(
                        ComponentName(
                            "com.miui.powerkeeper",
                            "com.miui.powerkeeper.ui.HoldApplicationsDetailActivity",
                        ),
                    )
                    .putExtra("package_name", packageName)
                    .putExtra("package_label", appLabel ?: packageName)
            BatterySettingsRoute.XIAOMI_HIDDEN_APPS_CONFIG ->
                Intent()
                    .setComponent(
                        ComponentName(
                            "com.miui.powerkeeper",
                            "com.miui.powerkeeper.ui.HiddenAppsConfigActivity",
                        ),
                    )
                    .putExtra("package_name", packageName)
                    .putExtra("package_label", appLabel ?: packageName)
            BatterySettingsRoute.APP_INFO -> appDetailsIntent(packageName)
        }.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    /**
     * Opens the closest exact battery page for [packageName]:
     * tries each candidate that resolves, falls through on any
     * launch failure, and never lands on Settings home. Returns
     * true when a page opened.
     */
    fun openBatterySettings(
        context: Context,
        packageName: String,
        appLabel: String? = null,
    ): Boolean = SettingsDeepLinks.open(
        context, DeepLinkTarget.APP_BATTERY, packageName, appLabel = appLabel,
    ).launched

    /**
     * Per-app data page (single-intent form): the standard
     * data-usage action carrying every package extra the
     * Settings forks read. Prefer [SettingsDeepLinks.open]
     * with APP_BG_DATA, which walks the full OEM fallback
     * chain (exact per-app network pages first) with landing
     * verification.
     */
    fun dataSettingsIntent(packageName: String): Intent =
        Intent(Settings.ACTION_DATA_USAGE_SETTINGS)
            .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
            .putExtra("package", packageName)
            .putExtra("android.intent.extra.PACKAGE_NAME", packageName)
            .putExtra(Intent.EXTRA_PACKAGE_NAME, packageName)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    /**
     * Opens the exact settings page for [target] via the shared
     * resolver (v2.1.4): OEM fallback chains, landing
     * verification, closest exact page last, Settings home
     * never. True when a page opened.
     */
    fun openExact(
        context: Context,
        target: DeepLinkTarget,
        packageName: String = "",
        permission: String? = null,
        appLabel: String? = null,
    ): Boolean = SettingsDeepLinks.open(
        context, target, packageName, permission, appLabel,
    ).launched

    /** Opens per-app notification settings via the resolver. */
    fun openAppNotifications(context: Context, packageName: String): Boolean =
        openExact(context, DeepLinkTarget.APP_NOTIFICATIONS, packageName)

    /** Opens the usage-access list via the resolver. */
    fun openUsageAccess(context: Context): Boolean =
        openExact(context, DeepLinkTarget.SPECIAL_USAGE_ACCESS)

    /** Opens the notification-listener list via the resolver. */
    fun openNotificationAccess(context: Context): Boolean =
        openExact(context, DeepLinkTarget.SPECIAL_NOTIFICATION_ACCESS)

    /** Opens the accessibility list via the resolver. */
    fun openAccessibility(context: Context): Boolean =
        openExact(context, DeepLinkTarget.SPECIAL_ACCESSIBILITY)

    /** Opens the device-admin list via the resolver. */
    fun openDeviceAdmin(context: Context): Boolean =
        openExact(context, DeepLinkTarget.SPECIAL_DEVICE_ADMIN)

    /** Opens Security settings via the resolver. */
    fun openSecurity(context: Context): Boolean =
        openExact(context, DeepLinkTarget.SECURITY)

    /** Opens exact-alarms settings (per-app when [packageName] given). */
    fun openExactAlarms(context: Context, packageName: String = ""): Boolean =
        openExact(context, DeepLinkTarget.SPECIAL_EXACT_ALARMS, packageName)

    /** Opens all-files access settings (per-app when [packageName] given). */
    fun openAllFilesAccess(context: Context, packageName: String = ""): Boolean =
        openExact(context, DeepLinkTarget.SPECIAL_ALL_FILES, packageName)

    /** Opens the battery-optimization exemption list via the resolver. */
    fun openBatteryOptimizations(context: Context): Boolean =
        openExact(context, DeepLinkTarget.BATTERY_OPTIMIZATIONS)

    /** Opens the per-app battery-optimization request/list entry. */
    fun openAppBatteryOptimization(context: Context, packageName: String): Boolean =
        openExact(context, DeepLinkTarget.APP_BATTERY_OPTIMIZATION, packageName)

    /** Opens per-app promoted-notification (Live Updates) settings. */
    fun openPromotedNotifications(context: Context, packageName: String): Boolean =
        openExact(context, DeepLinkTarget.APP_PROMOTED_NOTIFICATIONS, packageName)

    /** Opens the exact Private DNS entry screen via the resolver. */
    fun openPrivateDns(context: Context): Boolean =
        openExact(context, DeepLinkTarget.PRIVATE_DNS)

    /** App info — the Disable / Force stop / Mobile data & Wi-Fi page. */
    fun disableSettingsIntent(packageName: String): Intent =
        appDetailsIntent(packageName)

    fun appDetailsIntent(packageName: String): Intent =
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
            .setData(Uri.parse("package:$packageName"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    /** System uninstall confirmation (user taps Uninstall). */
    fun uninstallIntent(packageName: String): Intent =
        Intent(Intent.ACTION_DELETE)
            .setData(Uri.parse("package:$packageName"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    fun usageAccessSettingsIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.SPECIAL_USAGE_ACCESS)

    fun notificationAccessSettingsIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.SPECIAL_NOTIFICATION_ACCESS)

    fun accessibilitySettingsIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.SPECIAL_ACCESSIBILITY)

    fun deviceAdminSettingsIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.SPECIAL_DEVICE_ADMIN)

    /** Security settings (screen lock, device admin) — audit G7 target. */
    fun securitySettingsIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.SECURITY)

    // -- v2.1 danger-guidance settings targets -------------------------------
    // Each danger's OPEN_SETTINGS action must land on the exact screen
    // where the risky setting lives. Callers fall back to the closest
    // exact page (App info) when a target is missing on an OEM build —
    // Settings home is never a fallback.

    /**
     * Per-app permissions page. The action/extra are the platform's
     * (hidden-constant) values; OEMs that lack the screen throw
     * ActivityNotFoundException and the caller falls back to app details
     * (Permissions entry is one tap inside it).
     */
    fun appPermissionsIntent(packageName: String): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.APP_PERMISSIONS, packageName)

    /**
     * Per-app permission page focused on one permission (v2.1.2 OEM
     * "Remove permission" deep link). The permission-name extra is
     * honored by AOSP-derived Settings builds that support it and
     * ignored elsewhere — the app Permissions page is still the
     * landing screen, and the guidance names the permission to
     * turn off. Callers fall back to [appDetailsIntent] when the
     * permissions screen is missing.
     */
    fun appPermissionIntent(packageName: String, permission: String): Intent =
        SettingsDeepLinks.firstIntent(
            DeepLinkTarget.APP_PERMISSION_DETAIL, packageName, permission,
        )

    /** Developer options (USB / wireless debugging toggles). */
    fun developerOptionsIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.DEVELOPER_OPTIONS)

    /** System update screen. */
    fun systemUpdateIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.SYSTEM_UPDATE)

    /** Wi-Fi settings (per-network proxy lives in the network details). */
    fun wifiSettingsIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.WIFI)

    /** VPN settings. */
    fun vpnSettingsIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.VPN)

    /** Network & internet (Private DNS entry lives here). */
    fun networkSettingsIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.NETWORK)

    /** About phone (build info / security patch level). */
    fun aboutPhoneIntent(): Intent =
        SettingsDeepLinks.firstIntent(DeepLinkTarget.ABOUT_PHONE)

    /**
     * Tier-0 "clear now": dismisses the app's currently-posted notifications
     * through our Notification Listener. Returns false when the listener is
     * not running (access not granted).
     */
    fun dismissNotifications(packageName: String): Boolean =
        NotificationCountService.dismissForPackage(packageName)
}
