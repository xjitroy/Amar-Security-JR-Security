package com.appcontrol.pro.v2.data

import android.provider.Settings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Deep-link fallback chains (v2.1.4): exact per-app pages on any
 * Android phone, OEM-aware order, graceful degradation, and the
 * never-Settings-home invariant.
 */
class SettingsDeepLinksTest {

    private val pkg = "com.vivo.gallery"

    @Test
    fun oemFamilyClassification() {
        assertEquals(OemFamily.VIVO, oemFamilyOf("vivo", "vivo"))
        assertEquals(OemFamily.VIVO, oemFamilyOf("iQOO", ""))
        assertEquals(OemFamily.OPPO, oemFamilyOf("OPPO", "OPPO"))
        assertEquals(OemFamily.OPPO, oemFamilyOf("OnePlus", "OnePlus"))
        assertEquals(OemFamily.OPPO, oemFamilyOf("realme", ""))
        assertEquals(OemFamily.XIAOMI, oemFamilyOf("Xiaomi", "Redmi"))
        assertEquals(OemFamily.XIAOMI, oemFamilyOf("POCO", ""))
        assertEquals(OemFamily.SAMSUNG, oemFamilyOf("samsung", "samsung"))
        assertEquals(OemFamily.PIXEL, oemFamilyOf("Google", "google"))
        assertEquals(OemFamily.GENERIC, oemFamilyOf("HMD Global", "Nokia"))
    }

    @Test
    fun noChainEverOpensSettingsHome() {
        for (family in OemFamily.entries) {
            for (target in DeepLinkTarget.entries) {
                val chain = deepLinkCandidates(target, pkg, family, "android.permission.CAMERA")
                assertTrue(
                    "$target/$family must never contain ACTION_SETTINGS",
                    chain.none { it.action == Settings.ACTION_SETTINGS },
                )
            }
        }
    }

    @Test
    fun perAppChainsTerminateAtAppInfo() {
        val perApp = listOf(
            DeepLinkTarget.APP_PERMISSIONS,
            DeepLinkTarget.APP_PERMISSION_DETAIL,
            DeepLinkTarget.APP_BG_DATA,
            DeepLinkTarget.APP_BATTERY,
            DeepLinkTarget.APP_NOTIFICATIONS,
        )
        for (family in OemFamily.entries) {
            for (target in perApp) {
                val chain = deepLinkCandidates(target, pkg, family)
                assertEquals(
                    "$target/$family must end at App info",
                    "app-info", chain.last().label,
                )
                assertEquals(
                    Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    chain.last().action,
                )
                assertEquals("package:$pkg", chain.last().dataUri)
            }
        }
    }

    @Test
    fun networkChainTriesExactPagesBeforeAppInfo() {
        val chain = deepLinkCandidates(DeepLinkTarget.APP_BG_DATA, pkg, OemFamily.VIVO)
        val labels = chain.map { it.label }
        assertTrue(labels.indexOf("oem-app-data-usage") < labels.indexOf("app-info"))
        assertTrue(labels.contains("vivo-app-data-usage"))
        assertTrue(labels.contains("standard-data-usage"))
        // The standard data-usage candidate carries the package extra.
        val standard = chain.first { it.label == "standard-data-usage" }
        assertEquals(pkg, standard.extras[Settings.EXTRA_APP_PACKAGE])
    }

    @Test
    fun permissionsChainStandardFirstThenMiuiThenAppInfo() {
        val xiaomi = deepLinkCandidates(DeepLinkTarget.APP_PERMISSIONS, pkg, OemFamily.XIAOMI)
        val labels = xiaomi.map { it.label }
        assertEquals("standard-manage-permissions", labels.first())
        assertTrue(labels.indexOf("miui-permission-editor") > 0)
        assertTrue(labels.indexOf("miui-permission-editor") < labels.indexOf("app-info"))
        val vivo = deepLinkCandidates(DeepLinkTarget.APP_PERMISSIONS, pkg, OemFamily.VIVO)
        assertTrue(vivo.none { it.label == "miui-permission-editor" })
    }

    @Test
    fun permissionDetailFocusesThePermission() {
        val chain = deepLinkCandidates(
            DeepLinkTarget.APP_PERMISSION_DETAIL, pkg, OemFamily.PIXEL,
            permission = "android.permission.READ_SMS",
        )
        val first = chain.first()
        assertEquals("standard-manage-permission", first.label)
        assertEquals(
            "android.permission.READ_SMS",
            first.extras["android.intent.extra.PERMISSION_NAME"],
        )
        assertEquals(pkg, first.extras["android.intent.extra.PACKAGE_NAME"])
    }

    @Test
    fun specialAccessChainsArePerAppFirst() {
        val overlay = deepLinkCandidates(DeepLinkTarget.SPECIAL_OVERLAY, pkg, OemFamily.VIVO)
        assertEquals("overlay-per-app", overlay.first().label)
        assertEquals("package:$pkg", overlay.first().dataUri)
        val install = deepLinkCandidates(
            DeepLinkTarget.SPECIAL_INSTALL_UNKNOWN, pkg, OemFamily.SAMSUNG,
        )
        assertEquals("unknown-sources-per-app", install.first().label)
        val admin = deepLinkCandidates(
            DeepLinkTarget.SPECIAL_DEVICE_ADMIN, pkg, OemFamily.PIXEL,
        )
        assertEquals("device-admin-apps", admin.first().label)
    }

    @Test
    fun landingVerificationRejectsGenericHome() {
        val candidate = DeepLinkCandidate(
            label = "standard-data-usage",
            action = Settings.ACTION_DATA_USAGE_SETTINGS,
        )
        assertFalse(
            verifyLanding(
                candidate,
                ResolvedLanding("com.android.settings", "com.android.settings.Settings"),
            ),
        )
        assertFalse(
            verifyLanding(
                candidate,
                ResolvedLanding(
                    "com.android.settings",
                    "com.android.settings.homepage.SettingsHomepageActivity",
                ),
            ),
        )
        assertTrue(
            verifyLanding(
                candidate,
                ResolvedLanding(
                    "com.android.settings",
                    "com.android.settings.datausage.DataUsageSummary",
                ),
            ),
        )
        assertFalse(verifyLanding(candidate, null))
        assertFalse(
            verifyLanding(
                candidate,
                ResolvedLanding("com.example.other", "com.example.other.Main"),
            ),
        )
    }

    @Test
    fun explicitComponentMustMatchExactly() {
        val candidate = DeepLinkCandidate(
            label = "oem-app-data-usage",
            componentPackage = "com.android.settings",
            componentClass = "com.android.settings.datausage.AppDataUsageActivity",
        )
        assertTrue(
            verifyLanding(
                candidate,
                ResolvedLanding(
                    "com.android.settings",
                    "com.android.settings.datausage.AppDataUsageActivity",
                ),
            ),
        )
        assertFalse(
            verifyLanding(
                candidate,
                ResolvedLanding(
                    "com.android.settings",
                    "com.android.settings.datausage.DataUsageSummary",
                ),
            ),
        )
    }

    @Test
    fun pickFallsThroughMissingOemComponentToAppInfo() {
        val chain = deepLinkCandidates(DeepLinkTarget.APP_BG_DATA, pkg, OemFamily.VIVO)
        // Only App info resolves on this (hypothetical) build.
        val picked = pickCandidate(chain) { candidate ->
            if (candidate.label == "app-info") {
                ResolvedLanding(
                    "com.android.settings",
                    "com.android.settings.applications.InstalledAppDetailsTop",
                )
            } else {
                null
            }
        }
        assertNotNull(picked)
        assertEquals("app-info", picked!!.first.label)
    }

    @Test
    fun pickSkipsGenericHomeLanding() {
        val chain = deepLinkCandidates(DeepLinkTarget.APP_BG_DATA, pkg, OemFamily.PIXEL)
        val picked = pickCandidate(chain) { candidate ->
            when (candidate.label) {
                "standard-data-usage" ->
                    ResolvedLanding("com.android.settings", "com.android.settings.Settings")
                "app-info" ->
                    ResolvedLanding(
                        "com.android.settings",
                        "com.android.settings.applications.InstalledAppDetailsTop",
                    )
                else -> null
            }
        }
        assertNotNull(picked)
        assertEquals("app-info", picked!!.first.label)
    }

    @Test
    fun newSpecialAccessTargetsAreExactFirst() {
        val alarms = deepLinkCandidates(
            DeepLinkTarget.SPECIAL_EXACT_ALARMS, pkg, OemFamily.VIVO,
        )
        assertEquals("exact-alarms-per-app", alarms.first().label)
        assertEquals(
            Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM, alarms.first().action,
        )
        assertEquals("package:$pkg", alarms.first().dataUri)
        assertTrue(alarms.first().exactPerApp)
        assertEquals("app-info", alarms.last().label)

        val allFiles = deepLinkCandidates(
            DeepLinkTarget.SPECIAL_ALL_FILES, pkg, OemFamily.SAMSUNG,
        )
        assertEquals("all-files-per-app", allFiles.first().label)
        assertEquals(
            Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
            allFiles.first().action,
        )
        assertTrue(
            allFiles.any {
                it.action == Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION
            },
        )
        assertEquals("app-info", allFiles.last().label)

        val batteryOpt = deepLinkCandidates(
            DeepLinkTarget.APP_BATTERY_OPTIMIZATION, pkg, OemFamily.PIXEL,
        )
        assertEquals("app-battery-optimization-request", batteryOpt.first().label)
        assertEquals(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            batteryOpt.first().action,
        )
        assertEquals("package:$pkg", batteryOpt.first().dataUri)
        assertTrue(
            batteryOpt.any {
                it.action == Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS
            },
        )
        assertEquals("app-info", batteryOpt.last().label)

        val batteryList = deepLinkCandidates(
            DeepLinkTarget.BATTERY_OPTIMIZATIONS, "", OemFamily.GENERIC,
        )
        assertEquals(
            Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS,
            batteryList.single().action,
        )

        val promoted = deepLinkCandidates(
            DeepLinkTarget.APP_PROMOTED_NOTIFICATIONS, pkg, OemFamily.PIXEL,
        )
        assertEquals("promoted-notifications-per-app", promoted.first().label)
        assertEquals(
            "android.settings.MANAGE_APP_PROMOTED_NOTIFICATIONS",
            promoted.first().action,
        )
        assertEquals(pkg, promoted.first().extras[Settings.EXTRA_APP_PACKAGE])
        assertTrue(promoted.first().exactPerApp)
        assertEquals("standard-app-notifications", promoted[1].label)
        assertEquals("app-info", promoted.last().label)
    }

    @Test
    fun privateDnsChainIsExactFirstAndNeverHome() {
        for (family in OemFamily.entries) {
            val chain = deepLinkCandidates(DeepLinkTarget.PRIVATE_DNS, "", family)
            assertTrue(
                "$family must start on an exact Private DNS candidate: $chain",
                chain.first().label.startsWith("private-dns"),
            )
            assertTrue(
                chain.any {
                    it.label == "private-dns-settings" &&
                        it.action == "android.settings.PRIVATE_DNS_SETTINGS"
                },
            )
            assertEquals("network", chain.last().label)
            assertEquals(
                Settings.ACTION_WIRELESS_SETTINGS, chain.last().action,
            )
            assertTrue(chain.none { it.action == Settings.ACTION_SETTINGS })
        }
        assertTrue(
            deepLinkCandidates(DeepLinkTarget.PRIVATE_DNS, "", OemFamily.VIVO)
                .any { it.label == "private-dns-vivo" },
        )
        assertTrue(
            deepLinkCandidates(DeepLinkTarget.PRIVATE_DNS, "", OemFamily.SAMSUNG)
                .any { it.label == "private-dns-samsung" },
        )
        assertTrue(
            deepLinkCandidates(DeepLinkTarget.PRIVATE_DNS, "", OemFamily.OPPO)
                .any { it.label == "private-dns-coloros" },
        )

        // Explicit exact activity resolves → it wins and verifies.
        val chain = deepLinkCandidates(DeepLinkTarget.PRIVATE_DNS, "", OemFamily.PIXEL)
        val exact = pickCandidate(chain) { candidate ->
            if (candidate.label == "private-dns-aosp-alias") {
                ResolvedLanding(
                    "com.android.settings",
                    "com.android.settings.Settings\$PrivateDnsSettingsActivity",
                )
            } else {
                null
            }
        }
        assertEquals("private-dns-aosp-alias", exact?.first?.label)
        assertTrue(exact!!.second)

        // Only Network resolves → closest fallback, never home.
        val network = pickCandidate(chain) { candidate ->
            if (candidate.label == "network") {
                ResolvedLanding(
                    "com.android.settings",
                    "com.android.settings.network.NetworkDashboard",
                )
            } else {
                null
            }
        }
        assertEquals("network", network?.first?.label)
    }

    @Test
    fun appBatteryLabelPropagatesToXiaomiCandidates() {
        val chain = deepLinkCandidates(
            DeepLinkTarget.APP_BATTERY, pkg, OemFamily.XIAOMI,
            appLabel = "Gallery",
        )
        assertEquals("Gallery", chain.first().extras["package_label"])
        assertEquals(pkg, chain.first().extras["package_name"])
    }

    @Test
    fun pickPrefersVerifiedExactPage() {
        val chain = deepLinkCandidates(DeepLinkTarget.APP_BG_DATA, pkg, OemFamily.VIVO)
        val picked = pickCandidate(chain) { candidate ->
            when (candidate.label) {
                "vivo-app-data-usage" ->
                    ResolvedLanding(
                        "com.android.settings",
                        "com.vivo.settings.datausage.AppDataUsageActivity",
                    )
                "app-info" ->
                    ResolvedLanding(
                        "com.android.settings",
                        "com.android.settings.applications.InstalledAppDetailsTop",
                    )
                else -> null
            }
        }
        assertNotNull(picked)
        assertEquals("vivo-app-data-usage", picked!!.first.label)
        assertTrue(picked.second)
    }
}
