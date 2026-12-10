package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerSettingsTarget
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.engine.ThreatCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * v2.1.4 Worker D regression tests (Jit, 8 Dec 2026 09:27):
 * threat cards and Threat Details render ONLY actions that can
 * actually be taken for that app, with the best available one
 * suggested, and labels honest about the execution path
 * (Shizuku one-tap vs "Open settings to …").
 */
class ThreatActionOptionsTest {

    private fun resolve(
        kind: DangerKind = DangerKind.SENSITIVE_COMBO,
        category: ThreatCategory = ThreatCategory.WARNING,
        isSystemApp: Boolean = false,
        isOemApp: Boolean = false,
        shizukuConnected: Boolean = false,
        hasRemovablePermissions: Boolean = false,
        hasBlockableDestination: Boolean = false,
        primary: DangerAction = DangerAction.REMOVE_PERMISSION,
        secondary: DangerAction? = null,
        additional: List<DangerAction> = listOf(
            DangerAction.RESTRICT_DATA,
            DangerAction.DISABLE_APP,
            DangerAction.UNINSTALL,
        ),
        settingsTarget: DangerSettingsTarget = DangerSettingsTarget.APP_PERMISSIONS,
        hasVerifiedRisk: Boolean = false,
        eBestActionKey: String? = null,
        eAvailableActionKeys: List<String> = emptyList(),
        eActionablePermissions: List<String> = emptyList(),
        removablePermissions: List<String> = emptyList(),
        removablePhraseKeys: List<String> = emptyList(),
    ) = ThreatActionOptions.resolve(
        kind = kind,
        dangerId = "x-com.example.app",
        category = category,
        isSystemApp = isSystemApp,
        isOemApp = isOemApp,
        shizukuConnected = shizukuConnected,
        hasRemovablePermissions = hasRemovablePermissions,
        hasBlockableDestination = hasBlockableDestination,
        primary = primary,
        secondary = secondary,
        additional = additional,
        settingsTarget = settingsTarget,
        hasVerifiedRisk = hasVerifiedRisk,
        eBestActionKey = eBestActionKey,
        eAvailableActionKeys = eAvailableActionKeys,
        eActionablePermissions = eActionablePermissions,
        removablePermissions = removablePermissions,
        removablePhraseKeys = removablePhraseKeys,
    )

    private fun List<ThreatActionOption>.actions() = map { it.action }
    private fun List<ThreatActionOption>.suggested() = first { it.suggested }

    @Test
    fun systemAppNeverOffersUninstall() {
        val options = resolve(isSystemApp = true, hasRemovablePermissions = true)
        assertFalse(DangerAction.UNINSTALL in options.actions())
    }

    @Test
    fun userAppComboSuggestsRemovePermission() {
        val options = resolve(hasRemovablePermissions = false)
        // User-app combos live-resolve removable permissions, so
        // REMOVE_PERMISSION is available and suggested.
        assertEquals(DangerAction.REMOVE_PERMISSION, options.suggested().action)
        assertEquals(options.suggested(), options.first())
    }

    @Test
    fun oemAppWithUnchangeablePermissionsSuggestsBackgroundData() {
        // Jit's example: system/OEM app whose permissions cannot
        // be changed but background data can -> the card suggests
        // "Turn off background data", never a dead Remove.
        val options = resolve(
            isSystemApp = true,
            isOemApp = true,
            hasRemovablePermissions = false,
        )
        assertFalse(DangerAction.REMOVE_PERMISSION in options.actions())
        assertEquals(DangerAction.RESTRICT_DATA, options.suggested().action)
        assertEquals("v214_action_guided_turn_off_bg_data", options.suggested().labelKey)
    }

    @Test
    fun oemAppWithRemovablePermissionsSuggestsRemove() {
        val options = resolve(
            isSystemApp = true,
            isOemApp = true,
            hasRemovablePermissions = true,
        )
        assertEquals(DangerAction.REMOVE_PERMISSION, options.suggested().action)
    }

    @Test
    fun disableOnlyWhenItCanWork() {
        // User app without Shizuku: App info has no Disable for
        // user apps (Force stop only) -> never offered.
        val noShizuku = resolve(shizukuConnected = false)
        assertFalse(DangerAction.DISABLE_APP in noShizuku.actions())
        // With Shizuku it executes directly -> offered, DIRECT.
        val shizuku = resolve(shizukuConnected = true)
        val disable = shizuku.first { it.action == DangerAction.DISABLE_APP }
        assertEquals(ActionPath.DIRECT, disable.path)
        // System app without Shizuku: App info holds Disable -> guided.
        val system = resolve(isSystemApp = true, hasRemovablePermissions = true)
        val systemDisable = system.first { it.action == DangerAction.DISABLE_APP }
        assertEquals(ActionPath.GUIDED_SETTINGS, systemDisable.path)
        assertEquals("v214_action_guided_disable_app", systemDisable.labelKey)
    }

    @Test
    fun malwareUserAppKeepsDisableSuggestedAndUninstallListed() {
        val options = resolve(
            kind = DangerKind.OFFLINE_MALWARE,
            category = ThreatCategory.MALWARE,
            primary = DangerAction.DISABLE_APP,
            secondary = DangerAction.UNINSTALL,
            additional = listOf(
                DangerAction.BLOCK_DESTINATION,
                DangerAction.RESTRICT_DATA,
            ),
            shizukuConnected = true,
            hasBlockableDestination = true,
        )
        assertEquals(DangerAction.DISABLE_APP, options.suggested().action)
        assertTrue(DangerAction.UNINSTALL in options.actions())
        assertTrue(DangerAction.BLOCK_DESTINATION in options.actions())
    }

    @Test
    fun malwareSystemAppNoUninstallBlockNeedsIp() {
        val options = resolve(
            kind = DangerKind.OFFLINE_MALWARE,
            category = ThreatCategory.MALWARE,
            isSystemApp = true,
            primary = DangerAction.DISABLE_APP,
            secondary = DangerAction.UNINSTALL,
            additional = listOf(
                DangerAction.BLOCK_DESTINATION,
                DangerAction.RESTRICT_DATA,
            ),
            hasBlockableDestination = false,
        )
        assertFalse(DangerAction.UNINSTALL in options.actions())
        assertFalse(DangerAction.BLOCK_DESTINATION in options.actions())
        assertEquals(DangerAction.DISABLE_APP, options.suggested().action)
    }

    @Test
    fun postureOffersOnlyGuidedSettings() {
        val options = resolve(
            kind = DangerKind.DEVICE_POSTURE,
            primary = DangerAction.OPEN_SETTINGS,
            secondary = null,
            additional = listOf(
                DangerAction.RESTRICT_DATA,
                DangerAction.DISABLE_APP,
                DangerAction.UNINSTALL,
            ),
            settingsTarget = DangerSettingsTarget.DEVELOPER_OPTIONS,
        )
        assertEquals(listOf(DangerAction.OPEN_SETTINGS), options.actions())
        assertEquals(ActionPath.GUIDED_SETTINGS, options.suggested().path)
        assertEquals("v214_action_open_developer_options", options.suggested().labelKey)
    }

    @Test
    fun pathHonestyShizukuVsSettings() {
        val guided = resolve(shizukuConnected = false).suggested()
        assertEquals(ActionPath.GUIDED_SETTINGS, guided.path)
        assertEquals("v214_action_guided_remove_permission", guided.labelKey)

        val direct = resolve(shizukuConnected = true).suggested()
        assertEquals(ActionPath.DIRECT, direct.path)
        assertEquals("v214_action_remove_permission", direct.labelKey)

        // Uninstall lands on the system confirmation either way:
        // the direct label is the honest one.
        assertEquals(
            ActionPath.DIRECT,
            ThreatActionOptions.pathFor(DangerAction.UNINSTALL, shizukuConnected = false),
        )
        // In-app firewall actions are always direct.
        assertEquals(
            ActionPath.DIRECT,
            ThreatActionOptions.pathFor(DangerAction.BLOCK_DESTINATION, shizukuConnected = false),
        )
    }

    @Test
    fun openSettingsLabelsNameTheExactPage() {
        assertEquals(
            "v214_action_guided_accessibility_off",
            ThreatActionOptions.labelKeyFor(
                DangerAction.OPEN_SETTINGS,
                ActionPath.GUIDED_SETTINGS,
                DangerKind.ACCESSIBILITY_ACTIVE,
                DangerSettingsTarget.ACCESSIBILITY,
            ),
        )
        assertEquals(
            "v214_action_guided_device_admin_off",
            ThreatActionOptions.labelKeyFor(
                DangerAction.OPEN_SETTINGS,
                ActionPath.GUIDED_SETTINGS,
                DangerKind.DEVICE_ADMIN_ACTIVE,
                DangerSettingsTarget.DEVICE_ADMIN,
            ),
        )
        assertEquals(
            "v214_action_open_permission_settings",
            ThreatActionOptions.labelKeyFor(
                DangerAction.OPEN_SETTINGS,
                ActionPath.GUIDED_SETTINGS,
                DangerKind.SENSITIVE_COMBO,
                DangerSettingsTarget.APP_PERMISSIONS,
            ),
        )
    }

    @Test
    fun emptyWhenNothingCanBeTaken() {
        val options = resolve(
            primary = DangerAction.NONE,
            secondary = null,
            additional = emptyList(),
        )
        assertTrue(options.isEmpty())
    }

    @Test
    fun exactlyOneSuggestedAndItIsFirst() {
        val scenarios = listOf(
            resolve(),
            resolve(isSystemApp = true, isOemApp = true),
            resolve(shizukuConnected = true, hasBlockableDestination = true),
            resolve(
                kind = DangerKind.FLAGGED_COUNTRY,
                primary = DangerAction.RESTRICT_DATA,
                additional = listOf(
                    DangerAction.BLOCK_DESTINATION,
                    DangerAction.DISABLE_APP,
                    DangerAction.UNINSTALL,
                ),
                hasBlockableDestination = true,
            ),
        )
        for (options in scenarios) {
            assertEquals(1, options.count { it.suggested })
            assertTrue(options.first().suggested)
            assertEquals(options.actions().distinct(), options.actions())
        }
    }

    @Test
    fun everyLabelKeyExistsInEnglishAndBengali() {
        fun keys(localeDir: String): Set<String> {
            val dir = listOf(
                File("src/main/res/$localeDir"),
                File("app/src/main/res/$localeDir"),
            ).first { it.isDirectory }
            val pattern = Regex("""<string name="([^"]+)">""")
            return dir.listFiles { f -> f.name.startsWith("strings") && f.extension == "xml" }
                ?.flatMap { pattern.findAll(it.readText()).map { m -> m.groupValues[1] } }
                ?.toSet() ?: emptySet()
        }
        val en = keys("values")
        val bn = keys("values-bn")
        for (key in ThreatActionOptions.allLabelKeys()) {
            assertTrue("EN missing $key", key in en)
            assertTrue("BN missing $key", key in bn)
        }
    }
    // ------------------------------------------------------------------
    // Audit §B5/C + Worker E verdict consumption
    // ------------------------------------------------------------------

    @Test
    fun removeButtonNamesTheExactAccess() {
        val options = resolve(
            hasRemovablePermissions = true,
            removablePermissions = listOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES",
            ),
            removablePhraseKeys = listOf(
                "v214_btn_overlay",
                "v214_btn_install_apps",
            ),
        )
        val remove = options.first { it.action == DangerAction.REMOVE_PERMISSION }
        // Guided (no Shizuku): named guided label with the
        // access phrases as template args.
        assertEquals(
            "v214_action_remove_permission_named_guided_fmt",
            remove.labelKey,
        )
        val joined = remove.labelArgs.single()
            as PlainThreatLanguage.PlainArg.Joined
        assertEquals(
            listOf("v214_btn_overlay", "v214_btn_install_apps"),
            joined.keys,
        )
        // Direct (Shizuku): named direct label.
        val direct = resolve(
            shizukuConnected = true,
            hasRemovablePermissions = true,
            removablePermissions = listOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
            ),
            removablePhraseKeys = listOf("v214_btn_overlay"),
        ).first { it.action == DangerAction.REMOVE_PERMISSION }
        assertEquals(ActionPath.DIRECT, direct.path)
        assertEquals("v214_action_remove_permission_named_fmt", direct.labelKey)
    }

    @Test
    fun eVerdictGovernsAvailabilityAndSuggestion() {
        // Worker E verified: permissions unchangeable, best =
        // background data off. Even with stamped targets present
        // the UI must not offer Remove.
        val options = resolve(
            isSystemApp = true,
            isOemApp = true,
            hasRemovablePermissions = true,
            hasVerifiedRisk = true,
            eBestActionKey = "BACKGROUND_DATA_OFF",
            eAvailableActionKeys = listOf(
                "BACKGROUND_DATA_OFF",
                "DATA_NETWORK_OFF",
                "WIFI_OFF",
            ),
            eActionablePermissions = emptyList(),
        )
        assertFalse(DangerAction.REMOVE_PERMISSION in options.actions())
        assertEquals(DangerAction.RESTRICT_DATA, options.suggested().action)
        // E-verified network toggles are listed for details,
        // always on the guided path with honest labels.
        val dataNet = options.first {
            it.action == DangerAction.TURN_OFF_DATA_NETWORK
        }
        assertEquals(ActionPath.GUIDED_SETTINGS, dataNet.path)
        assertEquals(
            "v214_action_guided_turn_off_data_network",
            dataNet.labelKey,
        )
        val wifi = options.first { it.action == DangerAction.TURN_OFF_WIFI }
        assertEquals(ActionPath.GUIDED_SETTINGS, wifi.path)
    }

    @Test
    fun networkTogglesNeverInventedWithoutEVerdict() {
        val options = resolve(hasRemovablePermissions = true)
        assertFalse(DangerAction.TURN_OFF_DATA_NETWORK in options.actions())
        assertFalse(DangerAction.TURN_OFF_WIFI in options.actions())
    }

    @Test
    fun eBestActionWinsOverGuidancePrimary() {
        val options = resolve(
            hasVerifiedRisk = true,
            eBestActionKey = "DATA_NETWORK_OFF",
            eAvailableActionKeys = listOf(
                "DATA_NETWORK_OFF",
                "REVOKE_RUNTIME_PERMISSION",
            ),
            eActionablePermissions = listOf("android.permission.READ_SMS"),
            removablePermissions = listOf("android.permission.READ_SMS"),
            removablePhraseKeys = listOf("v214_btn_read_sms"),
        )
        assertEquals(
            DangerAction.TURN_OFF_DATA_NETWORK,
            options.suggested().action,
        )
        assertTrue(DangerAction.REMOVE_PERMISSION in options.actions())
    }

    @Test
    fun listenerToggleStaysGuidedEvenWithShizuku() {
        // Worker E ExecutionPath: accessibility / notification
        // listener toggles live on their exact Settings pages in
        // both tiers — the label must not promise one-tap.
        val options = resolve(
            shizukuConnected = true,
            hasRemovablePermissions = true,
            removablePermissions = listOf(
                "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
            ),
            removablePhraseKeys = listOf("v214_btn_notifications"),
        )
        val remove = options.first { it.action == DangerAction.REMOVE_PERMISSION }
        assertEquals(ActionPath.GUIDED_SETTINGS, remove.path)
        assertEquals(
            "v214_action_remove_permission_named_guided_fmt",
            remove.labelKey,
        )
    }


    @Test
    fun flaggedReviewCarriesDecisionTrio() {
        // Jit, 9 Dec 2026: pending flagged-country reviews
        // carry Allow once / Always allow / Keep blocked.
        val options = resolve(
            kind = DangerKind.FLAGGED_COUNTRY,
            hasBlockableDestination = true,
            primary = DangerAction.RESTRICT_DATA,
        )
        assertTrue(DangerAction.ALLOW_ONCE_DESTINATION in options.actions())
        assertTrue(DangerAction.ALLOW_DESTINATION in options.actions())
        assertTrue(DangerAction.BLOCK_DESTINATION in options.actions())
        val once = options.first {
            it.action == DangerAction.ALLOW_ONCE_DESTINATION
        }
        assertEquals("v214_action_allow_once_destination", once.labelKey)
    }

    @Test
    fun allowOnceNeverOfferedForThreatFeed() {
        val options = resolve(
            kind = DangerKind.NETWORK_THREAT_FEED,
            hasBlockableDestination = true,
            primary = DangerAction.BLOCK_DESTINATION,
        )
        assertFalse(DangerAction.ALLOW_ONCE_DESTINATION in options.actions())
    }
}
