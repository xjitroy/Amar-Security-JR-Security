package com.appcontrol.pro.v2.data

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings

/**
 * Shared settings deep-link resolver (v2.1.4, Worker B seam for Worker E's
 * shared resolver contract).
 *
 * Guided (no-Shizuku) paths must land on the exact per-app settings page
 * where the toggle lives, on any Android phone — not only Vivo. Each
 * [DeepLinkTarget] resolves through an ordered candidate chain:
 *
 *  1. OEM per-app activity candidates for the detected manufacturer
 *     (Vivo/iQOO, Oppo/Realme/OnePlus, Xiaomi/Redmi/POCO, Samsung, Pixel),
 *     used only when [PackageManager] proves the component exists and the
 *     resolved component matches the request (landing verification where
 *     detectable);
 *  2. the standard Android action for the target (e.g.
 *     [Settings.ACTION_APP_NOTIFICATION_SETTINGS],
 *     [Settings.ACTION_DATA_USAGE_SETTINGS] with the package extra);
 *  3. the per-app App info page ([Settings.ACTION_APPLICATION_DETAILS_SETTINGS])
 *     — the closest exact page that always exists and contains the
 *     Mobile data & Wi-Fi / Notifications / Battery / Permissions entry.
 *
 * The chain NEVER falls back to the Settings home screen: when nothing
 * resolves, [open] reports failure so the UI can say so instead of
 * silently doing nothing.
 *
 * The candidate model and the pick logic are pure (no Android types) so
 * they are unit-testable; [open] is the thin Android adapter that turns
 * specs into intents, verifies resolution, and launches with a
 * try-next-candidate loop.
 */

/** Exact settings destinations guided paths may open. */
enum class DeepLinkTarget {
    /** Per-app notification settings (Allow notifications toggle). */
    APP_NOTIFICATIONS,

    /** Per-app Mobile data & Wi-Fi / Network management (Background data use). */
    APP_BG_DATA,

    /** Per-app Permissions page. */
    APP_PERMISSIONS,

    /** Per-app Permissions page focused on one permission (v2.1.4). */
    APP_PERMISSION_DETAIL,

    /** Per-app Battery page (background restriction / battery usage). */
    APP_BATTERY,

    /** Per-app App info (Disable / Force stop / storage). */
    APP_DETAILS,

    /** Special access: usage access list. */
    SPECIAL_USAGE_ACCESS,

    /** Special access: notification listener list. */
    SPECIAL_NOTIFICATION_ACCESS,

    /** Special access: accessibility list. */
    SPECIAL_ACCESSIBILITY,

    /** Special access: device admin list. */
    SPECIAL_DEVICE_ADMIN,

    /** Special access: display over other apps (per-app when package given). */
    SPECIAL_OVERLAY,

    /** Special access: modify system settings (per-app when package given). */
    SPECIAL_WRITE_SETTINGS,

    /** Special access: install unknown apps (per-app when package given). */
    SPECIAL_INSTALL_UNKNOWN,

    /** Special access: exact alarms (per-app when package given). */
    SPECIAL_EXACT_ALARMS,

    /** Special access: all-files access (per-app when package given). */
    SPECIAL_ALL_FILES,

    /** Battery optimization exemption list. */
    BATTERY_OPTIMIZATIONS,

    /** Per-app battery-optimization exemption request/list entry. */
    APP_BATTERY_OPTIMIZATION,

    /** Per-app promoted-notification (Live Updates) settings. */
    APP_PROMOTED_NOTIFICATIONS,

    /** Private DNS settings (DNS screen guided path). */
    PRIVATE_DNS,

    /** Network & internet (Private DNS entry). */
    NETWORK,

    /** VPN settings list. */
    VPN,

    /** Wi-Fi settings. */
    WIFI,

    /** Security settings (screen lock). */
    SECURITY,

    /** Developer options. */
    DEVELOPER_OPTIONS,

    /** System update. */
    SYSTEM_UPDATE,

    /** About phone. */
    ABOUT_PHONE,
}

/** Manufacturer families with distinct Settings forks. */
enum class OemFamily { VIVO, OPPO, XIAOMI, SAMSUNG, PIXEL, GENERIC }

/** Pure manufacturer classification (Build.MANUFACTURER / BRAND strings). */
fun oemFamilyOf(manufacturer: String, brand: String = ""): OemFamily {
    val m = (manufacturer + " " + brand).lowercase()
    return when {
        "vivo" in m || "iqoo" in m || "bbk" in m -> OemFamily.VIVO
        "oppo" in m || "realme" in m || "oneplus" in m || "oplus" in m -> OemFamily.OPPO
        "xiaomi" in m || "redmi" in m || "poco" in m -> OemFamily.XIAOMI
        "samsung" in m -> OemFamily.SAMSUNG
        "google" in m -> OemFamily.PIXEL
        else -> OemFamily.GENERIC
    }
}

/**
 * One launchable candidate, as pure data. Exactly one of [action] /
 * ([componentPackage] + [componentClass]) identifies the destination;
 * [dataUri] carries a `package:` URI where the target needs one and
 * [extras] carries package extras under the keys different Settings
 * forks read.
 */
data class DeepLinkCandidate(
    val label: String,
    val action: String? = null,
    val componentPackage: String? = null,
    val componentClass: String? = null,
    val dataUri: String? = null,
    val extras: Map<String, String> = emptyMap(),
    /** True when this candidate is the exact per-app page (vs. a list page). */
    val exactPerApp: Boolean = false,
)

/** What PackageManager reported for a candidate (pure mirror for tests). */
data class ResolvedLanding(
    val packageName: String,
    val className: String,
)

/** Settings packages whose activities count as a verified settings landing. */
val SETTINGS_PACKAGES: Set<String> = setOf(
    "com.android.settings",
    "com.coloros.settings",
    "com.oplus.settings",
    "com.samsung.android.settings",
    "com.miui.securitycenter",
    "com.miui.powerkeeper",
    "com.vivo.settings",
)

/** Package extras the various Settings forks read for per-app pages. */
private fun packageExtras(pkg: String): Map<String, String> = mapOf(
    Settings.EXTRA_APP_PACKAGE to pkg,
    "package" to pkg,
    "android.intent.extra.PACKAGE_NAME" to pkg,
    Intent.EXTRA_PACKAGE_NAME to pkg,
)

/**
 * Ordered candidates for [target] on [family]. [packageName] is the app
 * the page is about ("" for non-app targets). Pure: the same inputs
 * always produce the same chain, which the tests pin.
 */
fun deepLinkCandidates(
    target: DeepLinkTarget,
    packageName: String,
    family: OemFamily,
    permission: String? = null,
    appLabel: String? = null,
): List<DeepLinkCandidate> {
    val pkg = packageName
    val appInfo = DeepLinkCandidate(
        label = "app-info",
        action = Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
        dataUri = "package:$pkg",
        exactPerApp = false,
    )
    fun component(
        label: String,
        componentPackage: String,
        componentClass: String,
    ) = DeepLinkCandidate(
        label = label,
        componentPackage = componentPackage,
        componentClass = componentClass,
        extras = packageExtras(pkg),
        exactPerApp = true,
    )

    return when (target) {
        DeepLinkTarget.APP_NOTIFICATIONS -> buildList {
            add(
                DeepLinkCandidate(
                    label = "standard-app-notifications",
                    action = Settings.ACTION_APP_NOTIFICATION_SETTINGS,
                    extras = mapOf(Settings.EXTRA_APP_PACKAGE to pkg),
                    exactPerApp = true,
                ),
            )
            if (pkg.isNotBlank()) add(appInfo)
        }

        DeepLinkTarget.APP_BG_DATA -> buildList {
            // Per-app data-usage activities forked from AOSP Settings.
            // AOSP's AppDataUsageActivity is the page with the chart +
            // Background data toggle; Vivo's fork shows the same page
            // with its Network management section (Data network / Wi-Fi /
            // Background data use). Each candidate is resolve-checked
            // and component-verified before it can launch, so a fork
            // without the activity simply falls through.
            val settingsPkg = when (family) {
                OemFamily.OPPO -> "com.coloros.settings"
                else -> "com.android.settings"
            }
            add(
                component(
                    "oem-app-data-usage",
                    settingsPkg,
                    "com.android.settings.datausage.AppDataUsageActivity",
                ),
            )
            add(
                component(
                    "oem-app-data-usage-alias",
                    settingsPkg,
                    "com.android.settings.Settings\$AppDataUsageActivity",
                ),
            )
            if (family == OemFamily.VIVO) {
                add(
                    component(
                        "vivo-app-data-usage",
                        "com.android.settings",
                        "com.vivo.settings.datausage.AppDataUsageActivity",
                    ),
                )
            }
            if (family == OemFamily.OPPO) {
                add(
                    component(
                        "oppo-app-data-usage",
                        "com.android.settings",
                        "com.android.settings.datausage.AppDataUsageActivity",
                    ),
                )
            }
            add(
                DeepLinkCandidate(
                    label = "standard-data-usage",
                    action = Settings.ACTION_DATA_USAGE_SETTINGS,
                    extras = packageExtras(pkg),
                    exactPerApp = false,
                ),
            )
            if (pkg.isNotBlank()) add(appInfo)
        }

        DeepLinkTarget.APP_PERMISSIONS -> buildList {
            add(
                DeepLinkCandidate(
                    label = "standard-manage-permissions",
                    action = "android.intent.action.MANAGE_APP_PERMISSIONS",
                    extras = mapOf("android.intent.extra.PACKAGE_NAME" to pkg),
                    exactPerApp = true,
                ),
            )
            add(
                DeepLinkCandidate(
                    label = "standard-manage-permissions-data",
                    action = "android.intent.action.MANAGE_APP_PERMISSIONS",
                    dataUri = "package:$pkg",
                    exactPerApp = true,
                ),
            )
            if (family == OemFamily.XIAOMI) {
                add(
                    DeepLinkCandidate(
                        label = "miui-permission-editor",
                        componentPackage = "com.miui.securitycenter",
                        componentClass =
                            "com.miui.permcenter.permissions.AppPermissionsEditorActivity",
                        extras = mapOf("extra_pkgname" to pkg),
                        exactPerApp = true,
                    ),
                )
            }
            if (pkg.isNotBlank()) add(appInfo)
        }

        DeepLinkTarget.APP_PERMISSION_DETAIL -> buildList {
            if (permission != null) {
                add(
                    DeepLinkCandidate(
                        label = "standard-manage-permission",
                        action = "android.intent.action.MANAGE_APP_PERMISSIONS",
                        extras = mapOf(
                            "android.intent.extra.PACKAGE_NAME" to pkg,
                            "android.intent.extra.PERMISSION_NAME" to permission,
                        ),
                        exactPerApp = true,
                    ),
                )
            }
            addAll(deepLinkCandidates(DeepLinkTarget.APP_PERMISSIONS, pkg, family))
        }

        DeepLinkTarget.APP_BATTERY -> buildList {
            // Mirrors Worker A's battery chain in Tier0Actions
            // (openBatterySettings): Xiaomi PowerKeeper per-app pages
            // lead on Xiaomi, the AOSP advanced-power-usage trampoline
            // elsewhere, App info last. Each candidate is
            // resolve-checked (and component-verified when explicit)
            // before it can launch.
            if (family == OemFamily.XIAOMI) {
                add(
                    DeepLinkCandidate(
                        label = "xiaomi-hold-detail",
                        componentPackage = "com.miui.powerkeeper",
                        componentClass = "com.miui.powerkeeper.ui.HoldApplicationsDetailActivity",
                        extras = mapOf(
                            "package_name" to pkg,
                            "package_label" to (appLabel ?: pkg),
                        ),
                        exactPerApp = true,
                    ),
                )
                add(
                    DeepLinkCandidate(
                        label = "xiaomi-hidden-apps-config",
                        componentPackage = "com.miui.powerkeeper",
                        componentClass = "com.miui.powerkeeper.ui.HiddenAppsConfigActivity",
                        extras = mapOf(
                            "package_name" to pkg,
                            "package_label" to (appLabel ?: pkg),
                        ),
                        exactPerApp = true,
                    ),
                )
            }
            add(
                DeepLinkCandidate(
                    label = "aosp-advanced-power-usage-detail",
                    action = "android.settings.VIEW_ADVANCED_POWER_USAGE_DETAIL",
                    dataUri = "package:$pkg",
                    exactPerApp = true,
                ),
            )
            if (pkg.isNotBlank()) add(appInfo)
        }

        DeepLinkTarget.APP_DETAILS -> buildList {
            if (pkg.isNotBlank()) add(appInfo)
        }

        DeepLinkTarget.SPECIAL_USAGE_ACCESS -> listOf(
            DeepLinkCandidate("usage-access", action = Settings.ACTION_USAGE_ACCESS_SETTINGS),
        )

        DeepLinkTarget.SPECIAL_NOTIFICATION_ACCESS -> listOf(
            DeepLinkCandidate(
                "notification-access",
                action = Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS,
            ),
        )

        DeepLinkTarget.SPECIAL_ACCESSIBILITY -> listOf(
            DeepLinkCandidate("accessibility", action = Settings.ACTION_ACCESSIBILITY_SETTINGS),
        )

        DeepLinkTarget.SPECIAL_DEVICE_ADMIN -> listOf(
            DeepLinkCandidate(
                label = "device-admin-apps",
                componentPackage = "com.android.settings",
                componentClass =
                    "com.android.settings.Settings\$DeviceAdminSettingsActivity",
            ),
            DeepLinkCandidate("device-admin", action = Settings.ACTION_SECURITY_SETTINGS),
        )

        DeepLinkTarget.SPECIAL_OVERLAY -> buildList {
            if (pkg.isNotBlank()) {
                add(
                    DeepLinkCandidate(
                        "overlay-per-app",
                        action = Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                        dataUri = "package:$pkg",
                        exactPerApp = true,
                    ),
                )
            }
            add(DeepLinkCandidate("overlay-list", action = Settings.ACTION_MANAGE_OVERLAY_PERMISSION))
        }

        DeepLinkTarget.SPECIAL_WRITE_SETTINGS -> buildList {
            if (pkg.isNotBlank()) {
                add(
                    DeepLinkCandidate(
                        "write-settings-per-app",
                        action = Settings.ACTION_MANAGE_WRITE_SETTINGS,
                        dataUri = "package:$pkg",
                        exactPerApp = true,
                    ),
                )
            }
            add(DeepLinkCandidate("write-settings-list", action = Settings.ACTION_MANAGE_WRITE_SETTINGS))
        }

        DeepLinkTarget.SPECIAL_INSTALL_UNKNOWN -> buildList {
            if (pkg.isNotBlank()) {
                add(
                    DeepLinkCandidate(
                        "unknown-sources-per-app",
                        action = Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        dataUri = "package:$pkg",
                        exactPerApp = true,
                    ),
                )
            }
            add(
                DeepLinkCandidate(
                    "unknown-sources-list",
                    action = Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                ),
            )
        }

        DeepLinkTarget.SPECIAL_EXACT_ALARMS -> buildList {
            if (pkg.isNotBlank()) {
                add(
                    DeepLinkCandidate(
                        "exact-alarms-per-app",
                        action = Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM,
                        dataUri = "package:$pkg",
                        exactPerApp = true,
                    ),
                )
            }
            add(
                DeepLinkCandidate(
                    "exact-alarms-list",
                    action = Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM,
                ),
            )
            if (pkg.isNotBlank()) add(appInfo)
        }

        DeepLinkTarget.SPECIAL_ALL_FILES -> buildList {
            if (pkg.isNotBlank()) {
                add(
                    DeepLinkCandidate(
                        "all-files-per-app",
                        action = Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        dataUri = "package:$pkg",
                        exactPerApp = true,
                    ),
                )
            }
            add(
                DeepLinkCandidate(
                    "all-files-list",
                    action = Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION,
                ),
            )
            if (pkg.isNotBlank()) add(appInfo)
        }

        DeepLinkTarget.BATTERY_OPTIMIZATIONS -> listOf(
            DeepLinkCandidate(
                "battery-optimizations",
                action = Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS,
            ),
        )

        DeepLinkTarget.APP_BATTERY_OPTIMIZATION -> buildList {
            if (pkg.isNotBlank()) {
                add(
                    DeepLinkCandidate(
                        "app-battery-optimization-request",
                        action = Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        dataUri = "package:$pkg",
                        exactPerApp = true,
                    ),
                )
            }
            add(
                DeepLinkCandidate(
                    "battery-optimizations",
                    action = Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS,
                ),
            )
            if (pkg.isNotBlank()) add(appInfo)
        }

        DeepLinkTarget.APP_PROMOTED_NOTIFICATIONS -> buildList {
            if (pkg.isNotBlank()) {
                add(
                    DeepLinkCandidate(
                        "promoted-notifications-per-app",
                        action = "android.settings.MANAGE_APP_PROMOTED_NOTIFICATIONS",
                        extras = mapOf(Settings.EXTRA_APP_PACKAGE to pkg),
                        exactPerApp = true,
                    ),
                )
                addAll(deepLinkCandidates(DeepLinkTarget.APP_NOTIFICATIONS, pkg, family))
            } else {
                add(
                    DeepLinkCandidate(
                        "promoted-notifications",
                        action = "android.settings.MANAGE_APP_PROMOTED_NOTIFICATIONS",
                    ),
                )
            }
        }

        DeepLinkTarget.PRIVATE_DNS -> buildList {
            // Exact Private DNS entry screen first (Worker M):
            // explicit Settings activities are resolve-gated and
            // component-verified, so a fork without one simply
            // falls through. The AOSP action string follows, then
            // Network & internet (Private DNS lives there).
            // Settings home never.
            add(
                DeepLinkCandidate(
                    label = "private-dns-aosp-alias",
                    componentPackage = "com.android.settings",
                    componentClass =
                        "com.android.settings.Settings\$PrivateDnsSettingsActivity",
                ),
            )
            add(
                DeepLinkCandidate(
                    label = "private-dns-aosp-network",
                    componentPackage = "com.android.settings",
                    componentClass =
                        "com.android.settings.network.PrivateDnsSettingsActivity",
                ),
            )
            if (family == OemFamily.VIVO) {
                add(
                    DeepLinkCandidate(
                        label = "private-dns-vivo",
                        componentPackage = "com.android.settings",
                        componentClass =
                            "com.vivo.settings.network.PrivateDnsSettingsActivity",
                    ),
                )
                add(
                    DeepLinkCandidate(
                        label = "private-dns-vivo-package",
                        componentPackage = "com.vivo.settings",
                        componentClass =
                            "com.vivo.settings.network.PrivateDnsSettingsActivity",
                    ),
                )
            }
            if (family == OemFamily.SAMSUNG) {
                add(
                    DeepLinkCandidate(
                        label = "private-dns-samsung",
                        componentPackage = "com.samsung.android.settings",
                        componentClass =
                            "com.samsung.android.settings.connection.PrivateDnsSettingsActivity",
                    ),
                )
            }
            if (family == OemFamily.OPPO) {
                add(
                    DeepLinkCandidate(
                        label = "private-dns-coloros",
                        componentPackage = "com.coloros.settings",
                        componentClass =
                            "com.coloros.settings.network.PrivateDnsSettingsActivity",
                    ),
                )
                add(
                    DeepLinkCandidate(
                        label = "private-dns-oplus",
                        componentPackage = "com.oplus.settings",
                        componentClass =
                            "com.oplus.settings.network.PrivateDnsSettingsActivity",
                    ),
                )
            }
            add(
                DeepLinkCandidate(
                    "private-dns-settings",
                    action = "android.settings.PRIVATE_DNS_SETTINGS",
                ),
            )
            add(DeepLinkCandidate("network", action = Settings.ACTION_WIRELESS_SETTINGS))
        }

        DeepLinkTarget.NETWORK -> listOf(
            DeepLinkCandidate("network", action = Settings.ACTION_WIRELESS_SETTINGS),
        )

        DeepLinkTarget.VPN -> listOf(
            DeepLinkCandidate("vpn", action = Settings.ACTION_VPN_SETTINGS),
        )

        DeepLinkTarget.WIFI -> listOf(
            DeepLinkCandidate("wifi", action = Settings.ACTION_WIFI_SETTINGS),
        )

        DeepLinkTarget.SECURITY -> listOf(
            DeepLinkCandidate("security", action = Settings.ACTION_SECURITY_SETTINGS),
        )

        DeepLinkTarget.DEVELOPER_OPTIONS -> listOf(
            DeepLinkCandidate(
                "developer-options",
                action = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS,
            ),
        )

        DeepLinkTarget.SYSTEM_UPDATE -> listOf(
            DeepLinkCandidate("system-update", action = "android.settings.SYSTEM_UPDATE_SETTINGS"),
        )

        DeepLinkTarget.ABOUT_PHONE -> listOf(
            DeepLinkCandidate("about-phone", action = Settings.ACTION_DEVICE_INFO_SETTINGS),
        )
    }
}

/**
 * Landing verification where detectable: an explicit-component candidate
 * verifies only when the resolved component is exactly the requested
 * one; an action candidate verifies when it resolves into a known
 * Settings package. Unverifiable landings still launch (resolution
 * succeeded) but report [verified] = false.
 */
/** Generic settings-home components: never an acceptable landing (v2.1.4). */
val GENERIC_HOME_COMPONENTS: Set<String> = setOf(
    "com.android.settings.Settings",
    "com.android.settings.Settings\$SettingsActivity",
    "com.android.settings.homepage.SettingsHomepageActivity",
    "com.android.settings.dashboard.DashboardSummary",
)

fun verifyLanding(candidate: DeepLinkCandidate, resolved: ResolvedLanding?): Boolean {
    if (resolved == null) return false
    if (resolved.className in GENERIC_HOME_COMPONENTS) return false
    return if (candidate.componentPackage != null) {
        resolved.packageName == candidate.componentPackage &&
            resolved.className == candidate.componentClass
    } else {
        resolved.packageName in SETTINGS_PACKAGES
    }
}

/**
 * Pure pick: the first candidate whose [resolve] result is non-null.
 * Explicit-component candidates additionally require an exact component
 * match (a fork that rewrites the component is not the page we asked
 * for). Returns the candidate and whether its landing verified.
 */
fun pickCandidate(
    candidates: List<DeepLinkCandidate>,
    resolve: (DeepLinkCandidate) -> ResolvedLanding?,
): Pair<DeepLinkCandidate, Boolean>? {
    for (candidate in candidates) {
        val resolved = resolve(candidate) ?: continue
        // Never land on generic Settings home, even when the
        // action resolves there (some forks alias actions home).
        if (resolved.className in GENERIC_HOME_COMPONENTS) continue
        if (candidate.componentPackage != null && !verifyLanding(candidate, resolved)) continue
        return candidate to verifyLanding(candidate, resolved)
    }
    return null
}

/** Outcome of one resolver open attempt. */
data class DeepLinkOutcome(
    val launched: Boolean,
    val candidateLabel: String? = null,
    val landingVerified: Boolean = false,
    val exactPerApp: Boolean = false,
)

/**
 * Android adapter: resolves the chain against the device, launches the
 * first candidate that resolves (and component-verifies when explicit),
 * and falls through on [android.content.ActivityNotFoundException] /
 * [SecurityException]. Never opens the Settings home screen.
 */
object SettingsDeepLinks {

    fun open(
        context: Context,
        target: DeepLinkTarget,
        packageName: String = "",
        permission: String? = null,
        appLabel: String? = null,
    ): DeepLinkOutcome {
        val family = oemFamilyOf(Build.MANUFACTURER ?: "", Build.BRAND ?: "")
        val candidates = deepLinkCandidates(target, packageName, family, permission, appLabel)
        val pm = context.packageManager
        for (candidate in candidates) {
            val intent = candidate.toIntent()
            val resolved = runCatching {
                pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
            }.getOrNull()
            val landing = resolved?.activityInfo?.let {
                ResolvedLanding(it.packageName, it.name)
            } ?: continue
            if (landing.className in GENERIC_HOME_COMPONENTS) continue
            if (candidate.componentPackage != null &&
                !verifyLanding(candidate, landing)
            ) {
                continue
            }
            val launched = runCatching { context.startActivity(intent) }.isSuccess
            if (launched) {
                return DeepLinkOutcome(
                    launched = true,
                    candidateLabel = candidate.label,
                    landingVerified = verifyLanding(candidate, landing),
                    exactPerApp = candidate.exactPerApp,
                )
            }
        }
        return DeepLinkOutcome(launched = false)
    }

    /** True when some candidate for [target] resolves (verified) here. */
    fun resolves(
        context: Context,
        target: DeepLinkTarget,
        packageName: String = "",
    ): Boolean {
        val family = oemFamilyOf(Build.MANUFACTURER ?: "", Build.BRAND ?: "")
        val pm = context.packageManager
        return deepLinkCandidates(target, packageName, family).any { candidate ->
            val resolved = runCatching {
                pm.resolveActivity(candidate.toIntent(), PackageManager.MATCH_DEFAULT_ONLY)
            }.getOrNull()
            val landing = resolved?.activityInfo?.let {
                ResolvedLanding(it.packageName, it.name)
            } ?: return@any false
            landing.className !in GENERIC_HOME_COMPONENTS &&
                (candidate.componentPackage == null ||
                    verifyLanding(candidate, landing))
        }
    }

    /**
     * True when this device exposes per-app network toggles: a
     * network-management candidate other than plain App info
     * resolves. Probed with Amar's own package — the page
     * exists device-wide when it resolves for any app.
     */
    fun perAppNetworkTogglesAvailable(context: Context): Boolean {
        val family = oemFamilyOf(Build.MANUFACTURER ?: "", Build.BRAND ?: "")
        val pm = context.packageManager
        return deepLinkCandidates(
            DeepLinkTarget.APP_BG_DATA, context.packageName, family,
        ).filter { it.label != "app-info" }.any { candidate ->
            val resolved = runCatching {
                pm.resolveActivity(candidate.toIntent(), PackageManager.MATCH_DEFAULT_ONLY)
            }.getOrNull()
            val landing = resolved?.activityInfo?.let {
                ResolvedLanding(it.packageName, it.name)
            } ?: return@any false
            landing.className !in GENERIC_HOME_COMPONENTS &&
                (candidate.componentPackage == null ||
                    verifyLanding(candidate, landing))
        }
    }

    /** Device capabilities for the action-availability rules (Worker E). */
    fun deviceCapabilities(
        context: Context,
        shizukuConnected: Boolean,
        vpnProtectionRunning: Boolean,
    ): com.appcontrol.pro.v2.engine.DeviceCapabilities =
        com.appcontrol.pro.v2.engine.DeviceCapabilities(
            shizukuConnected = shizukuConnected,
            perAppNetworkToggles = runCatching {
                perAppNetworkTogglesAvailable(context)
            }.getOrDefault(false),
            vpnProtectionRunning = vpnProtectionRunning,
        )

    /** Intent for one candidate (shared with Tier0Actions delegates). */
    fun intentFor(candidate: DeepLinkCandidate): Intent = candidate.toIntent()

    /** First candidate intent for [target] on this device family. */
    fun firstIntent(
        target: DeepLinkTarget,
        packageName: String = "",
        permission: String? = null,
        appLabel: String? = null,
    ): Intent {
        val family = oemFamilyOf(Build.MANUFACTURER ?: "", Build.BRAND ?: "")
        val candidate = deepLinkCandidates(target, packageName, family, permission, appLabel)
            .firstOrNull()
            ?: DeepLinkCandidate(
                label = "app-info",
                action = Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                dataUri = "package:$packageName",
            )
        return candidate.toIntent()
    }

    private fun DeepLinkCandidate.toIntent(): Intent {
        val intent = when {
            componentPackage != null && componentClass != null ->
                Intent().setComponent(ComponentName(componentPackage, componentClass))
            action != null -> Intent(action)
            else -> Intent()
        }
        dataUri?.let { intent.data = Uri.parse(it) }
        extras.forEach { (key, value) -> intent.putExtra(key, value) }
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return intent
    }
}
