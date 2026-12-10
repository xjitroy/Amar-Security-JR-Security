package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerSettingsTarget
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.DangerAction as DomainDangerAction
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * v2.1 danger-guidance contract coverage (Jit, 7 Dec 2026 refinement #4):
 * every [DangerKind] must map to EN+BN safety guidance and a working
 * primary action (or exact manual steps), with a valid secondary action.
 * Pure JVM: the registry is keyed by string-resource name, and EN/BN
 * parity is verified against the strings.xml files on disk.
 */
class DangerGuidanceTest {

    private fun spec(
        kind: DangerKind,
        id: String = "x-com.example.app",
        severity: DangerSeverity = DangerSeverity.MEDIUM,
        producerAction: DomainDangerAction? = null,
        isSystemApp: Boolean = false,
    ) = DangerGuidance.specFor(kind, id, severity, producerAction, isSystemApp)

    // -----------------------------------------------------------------------
    // Coverage: no kind ships without guidance + action
    // -----------------------------------------------------------------------

    @Test
    fun everyKindHasGuidanceAndActionCoverage() {
        for (kind in DangerKind.entries) {
            for (severity in DangerSeverity.entries) {
                for (isSystem in listOf(false, true)) {
                    val s = spec(kind, severity = severity, isSystemApp = isSystem)
                    assertTrue(
                        "$kind/$severity/system=$isSystem: guidance key blank",
                        s.guidanceKey.isNotBlank(),
                    )
                    assertTrue(
                        "$kind/$severity/system=$isSystem: guidance key must be v21_guidance_*",
                        s.guidanceKey.startsWith("v21_guidance_"),
                    )
                    assertTrue(
                        "$kind/$severity/system=$isSystem: primary action NONE without manual steps",
                        s.primaryAction != DangerAction.NONE || s.manualSteps,
                    )
                    val secondary = s.secondaryAction
                    assertTrue(
                        "$kind/$severity/system=$isSystem: secondary must be a real, distinct action",
                        secondary == null ||
                            (secondary != DangerAction.NONE && secondary != s.primaryAction),
                    )
                }
            }
        }
    }

    @Test
    fun everySpecInRegistryIsValid() {
        val specs = DangerGuidance.everySpec()
        assertTrue("registry enumeration must not be empty", specs.isNotEmpty())
        for (s in specs) {
            assertTrue(s.guidanceKey.startsWith("v21_guidance_"))
            assertTrue(s.primaryAction != DangerAction.NONE || s.manualSteps)
            val secondary = s.secondaryAction
            assertTrue(
                secondary == null ||
                    (secondary != DangerAction.NONE && secondary != s.primaryAction),
            )
        }
        // All 15 kinds are reachable through the enumeration
        // (VIRUSTOTAL removed in v2.1.1).
        assertEquals(15, DangerKind.entries.size)
    }

    // -----------------------------------------------------------------------
    // Contract action mapping (v2.1 spec §Danger guidance contract)
    // -----------------------------------------------------------------------

    @Test
    fun offlineAndMalwareKindsDisableFirstThenUninstall() {
        for (kind in listOf(
            DangerKind.OFFLINE_MALWARE,
            DangerKind.KNOWN_SPYWARE,
            DangerKind.KNOWN_STALKERWARE,
        )) {
            for (severity in DangerSeverity.entries) {
                // OFFLINE_MALWARE MEDIUM is the review-first exception
                // asserted separately below.
                if (kind == DangerKind.OFFLINE_MALWARE &&
                    severity == DangerSeverity.MEDIUM
                ) {
                    continue
                }
                val s = spec(kind, severity = severity)
                assertEquals("$kind primary", DangerAction.DISABLE_APP, s.primaryAction)
                assertEquals("$kind secondary", DangerAction.UNINSTALL, s.secondaryAction)
            }
        }
        // Offline-engine MEDIUM (single weak signal): review first,
        // disable as secondary; CRITICAL/HIGH: disable + uninstall.
        val offlineMedium = spec(DangerKind.OFFLINE_MALWARE, severity = DangerSeverity.MEDIUM)
        assertEquals(DangerAction.OPEN_SETTINGS, offlineMedium.primaryAction)
        assertEquals(DangerAction.DISABLE_APP, offlineMedium.secondaryAction)
        assertNotEquals(
            spec(DangerKind.OFFLINE_MALWARE, severity = DangerSeverity.CRITICAL).guidanceKey,
            offlineMedium.guidanceKey,
        )
        // Banking-app destination danger: verify the app first
        // (settings), disable as secondary.
        val banking = spec(
            DangerKind.NETWORK_THREAT_FEED, id = "banking-com.example.bank",
        )
        assertEquals(DangerAction.OPEN_SETTINGS, banking.primaryAction)
        assertEquals(DangerAction.DISABLE_APP, banking.secondaryAction)
        assertEquals(
            "v21_guidance_banking",
            banking.guidanceKey,
        )
        // System-app malware: notice guidance, disable + settings,
        // never uninstall.
        val systemMalware = spec(
            DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.CRITICAL,
            isSystemApp = true,
        )
        assertEquals("v21_guidance_system_malware", systemMalware.guidanceKey)
        assertEquals(DangerAction.DISABLE_APP, systemMalware.primaryAction)
        assertEquals(DangerAction.OPEN_SETTINGS, systemMalware.secondaryAction)
        // Protection-database warning (v2.1.2): primary action
        // retries the database update; guidance set. The removed
        // Self-Test danger id must not resolve to a Self-Test
        // action any more (unknown posture ids get generic
        // guidance + manual steps).
        val dbWarning = spec(DangerKind.DEVICE_POSTURE, id = "posture-db-unverified")
        assertEquals(DangerAction.RETRY_DB_UPDATE, dbWarning.primaryAction)
        assertEquals("v21_guidance_db_unverified", dbWarning.guidanceKey)
        assertEquals(false, dbWarning.manualSteps)
        val legacySelfTest = spec(DangerKind.DEVICE_POSTURE, id = "posture-selftest")
        assertNotEquals("v21_guidance_posture_selftest", legacySelfTest.guidanceKey)
        assertEquals("v21_guidance_posture_generic", legacySelfTest.guidanceKey)
        assertNotEquals(
            spec(DangerKind.OFFLINE_MALWARE, severity = DangerSeverity.CRITICAL).guidanceKey,
            spec(DangerKind.OFFLINE_MALWARE, severity = DangerSeverity.HIGH).guidanceKey,
        )
    }

    @Test
    fun excessKindsMapToTheirControls() {
        assertEquals(
            DangerAction.DISABLE_NOTIFICATIONS,
            spec(DangerKind.EXCESS_NOTIFICATIONS).primaryAction,
        )
        assertEquals(
            DangerAction.RESTRICT_DATA,
            spec(DangerKind.EXCESS_BG_DATA).primaryAction,
        )
        assertEquals(
            DangerAction.RESTRICT_BACKGROUND,
            spec(DangerKind.EXCESS_BG_BATTERY).primaryAction,
        )
        // Behavior rule-h estimate findings get estimate guidance.
        assertEquals(
            "v21_guidance_excess_bg_battery_estimate",
            spec(
                DangerKind.EXCESS_BG_BATTERY,
                id = "behavior-excess-bg-battery-est-com.example.app",
            ).guidanceKey,
        )
    }

    @Test
    fun networkKindsRestrictDataFirst() {
        val flagged = spec(DangerKind.FLAGGED_COUNTRY, severity = DangerSeverity.HIGH)
        assertEquals(DangerAction.RESTRICT_DATA, flagged.primaryAction)
        assertEquals(DangerAction.DISABLE_APP, flagged.secondaryAction)
        // Escalated flagged+combo CRITICAL: disable first.
        val flaggedCritical = spec(DangerKind.FLAGGED_COUNTRY, severity = DangerSeverity.CRITICAL)
        assertEquals(DangerAction.DISABLE_APP, flaggedCritical.primaryAction)
        assertEquals(DangerAction.UNINSTALL, flaggedCritical.secondaryAction)
        // System-app variant guidance differs.
        assertNotEquals(
            flagged.guidanceKey,
            spec(DangerKind.FLAGGED_COUNTRY, severity = DangerSeverity.MEDIUM, isSystemApp = true)
                .guidanceKey,
        )
        val feed = spec(DangerKind.NETWORK_THREAT_FEED, severity = DangerSeverity.HIGH)
        assertEquals(DangerAction.RESTRICT_DATA, feed.primaryAction)
        assertEquals(DangerAction.DISABLE_APP, feed.secondaryAction)
        assertEquals(
            DangerAction.DISABLE_APP,
            spec(DangerKind.NETWORK_THREAT_FEED, severity = DangerSeverity.CRITICAL).primaryAction,
        )
    }

    @Test
    fun settingsKindsOpenTheExactScreen() {
        // v2.1.3: the permission-combo action removes the risky
        // permissions (Shizuku revoke / exact Permissions page via
        // Tier-0 routing); background-data off is the alternative.
        val combo = spec(DangerKind.SENSITIVE_COMBO)
        assertEquals(DangerAction.REMOVE_PERMISSION, combo.primaryAction)
        assertEquals(DangerSettingsTarget.APP_PERMISSIONS, combo.settingsTarget)
        assertEquals(DangerAction.RESTRICT_DATA, combo.secondaryAction)

        val accessibility = spec(DangerKind.ACCESSIBILITY_ACTIVE)
        assertEquals(DangerAction.OPEN_SETTINGS, accessibility.primaryAction)
        assertEquals(DangerSettingsTarget.ACCESSIBILITY, accessibility.settingsTarget)
        assertEquals(DangerAction.DISABLE_APP, accessibility.secondaryAction)

        val admin = spec(DangerKind.DEVICE_ADMIN_ACTIVE)
        assertEquals(DangerAction.OPEN_SETTINGS, admin.primaryAction)
        assertEquals(DangerSettingsTarget.DEVICE_ADMIN, admin.settingsTarget)
        assertEquals(DangerAction.UNINSTALL, admin.secondaryAction)

        for (kind in listOf(DangerKind.HIDDEN_APP, DangerKind.SIDELOADED_RISK)) {
            val s = spec(kind)
            assertEquals("$kind primary", DangerAction.DISABLE_APP, s.primaryAction)
            assertEquals("$kind secondary", DangerAction.UNINSTALL, s.secondaryAction)
        }
    }

    @Test
    fun behaviorActionFollowsEvidenceType() {
        fun behavior(id: String, producer: DomainDangerAction? = null) =
            spec(DangerKind.BEHAVIOR_ANOMALY, id = id, producerAction = producer)

        assertEquals(
            DangerAction.RESTRICT_DATA,
            behavior("behavior-bg-upload-heavy-com.example.app").primaryAction,
        )
        assertEquals(
            DangerAction.RESTRICT_DATA,
            behavior("behavior-spike-vs-baseline-com.example.app").primaryAction,
        )
        assertEquals(
            DangerAction.RESTRICT_DATA,
            behavior("behavior-bg-active-unused-com.example.app").primaryAction,
        )
        assertEquals(
            DangerAction.RESTRICT_DATA,
            behavior("behavior-active-before-first-open-com.example.app").primaryAction,
        )
        assertEquals(
            DangerAction.RESTRICT_DATA,
            behavior("raredest-com.example.app").primaryAction,
        )
        assertEquals(
            DangerAction.RESTRICT_DATA,
            behavior("oddhour-com.example.app").primaryAction,
        )
        assertEquals(
            DangerAction.RESTRICT_BACKGROUND,
            behavior("behavior-frequent-wakeups-com.example.app").primaryAction,
        )
        assertEquals(
            DangerAction.DISABLE_NOTIFICATIONS,
            behavior("behavior-notif-burst-com.example.app").primaryAction,
        )
        assertEquals(
            DangerAction.DISABLE_APP,
            behavior("behavior-permission-change-activity-com.example.app").primaryAction,
        )
        assertEquals(
            DangerAction.DISABLE_APP,
            behavior("doh-com.example.app").primaryAction,
        )
        // Unrecognized id: producer action (evidence type) decides.
        assertEquals(
            DangerAction.RESTRICT_DATA,
            behavior("behavior-unknown-com.example.app", DomainDangerAction.RESTRICT_BG_DATA)
                .primaryAction,
        )
        assertEquals(
            DangerAction.RESTRICT_BACKGROUND,
            behavior("behavior-unknown-com.example.app", DomainDangerAction.DISABLE_BG_BATTERY)
                .primaryAction,
        )
        assertEquals(
            DangerAction.DISABLE_NOTIFICATIONS,
            behavior("behavior-unknown-com.example.app", DomainDangerAction.DISABLE_NOTIFICATIONS)
                .primaryAction,
        )
        assertEquals(
            DangerAction.DISABLE_APP,
            behavior("behavior-unknown-com.example.app", DomainDangerAction.OPEN_SETTINGS)
                .primaryAction,
        )
        assertEquals(
            DangerAction.DISABLE_APP,
            behavior("behavior-unknown-com.example.app", null).primaryAction,
        )
    }

    @Test
    fun postureSubcasesOpenExactScreensWithManualSteps() {
        val expected = mapOf(
            "posture-adb" to DangerSettingsTarget.DEVELOPER_OPTIONS,
            "posture-patch" to DangerSettingsTarget.SYSTEM_UPDATE,
            "posture-testkeys" to DangerSettingsTarget.ABOUT_PHONE,
            "posture-proxy" to DangerSettingsTarget.WIFI,
            "posture-other-vpn" to DangerSettingsTarget.VPN,
            "posture-dns-off" to DangerSettingsTarget.NETWORK,
            "posture-screen-lock" to DangerSettingsTarget.SECURITY,
            "vpn-wrong-country" to DangerSettingsTarget.VPN,
        )
        val keys = mutableSetOf<String>()
        for ((id, target) in expected) {
            val s = spec(DangerKind.DEVICE_POSTURE, id = id, severity = DangerSeverity.LOW)
            assertEquals("$id primary", DangerAction.OPEN_SETTINGS, s.primaryAction)
            assertEquals("$id target", target, s.settingsTarget)
            assertTrue("$id must carry manual steps", s.manualSteps)
            keys += s.guidanceKey
        }
        // Per-subcase guidance: no two sub-cases share a guidance string.
        assertEquals("posture sub-cases need distinct guidance", expected.size, keys.size)
        // Unknown posture ids still get guidance + manual steps.
        val unknown = spec(DangerKind.DEVICE_POSTURE, id = "posture-future", severity = DangerSeverity.LOW)
        assertTrue(unknown.manualSteps)
        assertEquals(DangerAction.OPEN_SETTINGS, unknown.primaryAction)
    }

    // -----------------------------------------------------------------------
    // Audit fixes G1/G2/G6: sub-case guidance variants
    // -----------------------------------------------------------------------

    @Test
    fun sideloadedSubcasesHaveDistinctGuidanceAndGentlerActions() {
        val strong = listOf("certdrift-com.example.app", "threat-com.example.app")
        val gentle = listOf(
            "debuggable-com.example.app", "exported-com.example.app", "oldsdk-com.example.app",
        )
        val keys = mutableSetOf<String>()
        for (id in strong) {
            val s = spec(DangerKind.SIDELOADED_RISK, id = id, severity = DangerSeverity.HIGH)
            assertEquals("$id primary", DangerAction.DISABLE_APP, s.primaryAction)
            assertEquals("$id secondary", DangerAction.UNINSTALL, s.secondaryAction)
            keys += s.guidanceKey
        }
        for (id in gentle) {
            val s = spec(DangerKind.SIDELOADED_RISK, id = id, severity = DangerSeverity.LOW)
            assertEquals("$id primary", DangerAction.OPEN_SETTINGS, s.primaryAction)
            assertEquals("$id secondary", DangerAction.DISABLE_APP, s.secondaryAction)
            assertEquals("$id target", DangerSettingsTarget.APP_DETAILS, s.settingsTarget)
            keys += s.guidanceKey
        }
        val plain = spec(DangerKind.SIDELOADED_RISK, id = "sideload-com.example.app")
        keys += plain.guidanceKey
        // All six sub-cases (5 Rust + plain sideload) have distinct text.
        assertEquals(6, keys.size)
        // Trusted-apps rule (v2.1.2): impostor sub-case — disable
        // first; uninstall only for user apps.
        val spoof = spec(
            DangerKind.SIDELOADED_RISK,
            id = "spoof-com.example.app",
            severity = DangerSeverity.HIGH,
        )
        assertEquals("v21_guidance_spoofed_app", spoof.guidanceKey)
        assertEquals(DangerAction.DISABLE_APP, spoof.primaryAction)
        assertEquals(DangerAction.UNINSTALL, spoof.secondaryAction)
        val spoofSystem = spec(
            DangerKind.SIDELOADED_RISK,
            id = "spoof-com.example.app",
            severity = DangerSeverity.HIGH,
            isSystemApp = true,
        )
        assertEquals("v21_guidance_spoofed_app", spoofSystem.guidanceKey)
        assertEquals(null, spoofSystem.secondaryAction)
        assertEquals("v21_guidance_sideloaded_certdrift",
            spec(DangerKind.SIDELOADED_RISK, id = "certdrift-com.example.app").guidanceKey)
    }

    @Test
    fun watchwareGetsConsentFramedGuidance() {
        val critical = spec(DangerKind.KNOWN_STALKERWARE, severity = DangerSeverity.CRITICAL)
        val watchware = spec(DangerKind.KNOWN_STALKERWARE, severity = DangerSeverity.HIGH)
        assertEquals("v21_guidance_known_stalkerware", critical.guidanceKey)
        assertEquals("v21_guidance_known_watchware", watchware.guidanceKey)
        assertNotEquals(critical.guidanceKey, watchware.guidanceKey)
        assertEquals(DangerAction.DISABLE_APP, watchware.primaryAction)
    }

    @Test
    fun feedmatchSpyAndBlockedVariants() {
        val spy = spec(
            DangerKind.NETWORK_THREAT_FEED, id = "feedmatch-spy-com.example.app",
            severity = DangerSeverity.HIGH,
        )
        assertEquals("v21_guidance_network_threat_feed_monitoring", spy.guidanceKey)
        assertEquals(DangerAction.RESTRICT_DATA, spy.primaryAction)

        val spyCritical = spec(
            DangerKind.NETWORK_THREAT_FEED, id = "feedmatch-spy-com.example.app",
            severity = DangerSeverity.CRITICAL,
        )
        assertEquals(DangerAction.DISABLE_APP, spyCritical.primaryAction)
        assertEquals(DangerAction.UNINSTALL, spyCritical.secondaryAction)

        val blocked = spec(
            DangerKind.NETWORK_THREAT_FEED, id = "feedmatch-blocked-com.example.app",
            severity = DangerSeverity.HIGH,
        )
        assertEquals("v21_guidance_network_threat_feed_blocked", blocked.guidanceKey)
        assertEquals(DangerAction.ALLOW_DESTINATION, blocked.primaryAction)
        assertEquals(DangerAction.DISABLE_APP, blocked.secondaryAction)
    }

    // -----------------------------------------------------------------------
    // EN/BN string parity (reads the real resource files)
    // -----------------------------------------------------------------------

    private fun stringsFile(localeDir: String): File {
        val candidates = listOf(
            File("src/main/res/$localeDir/strings.xml"),
            File("app/src/main/res/$localeDir/strings.xml"),
        )
        return candidates.firstOrNull { it.isFile }
            ?: error("strings.xml not found for $localeDir (cwd=${File(".").absolutePath})")
    }

    private fun stringKeys(file: File): Set<String> =
        Regex("""name="([^"]+)"""").findAll(file.readText()).map { it.groupValues[1] }.toSet()

    @Test
    fun guidanceKeysExistInEnglishAndBengali() {
        val en = stringKeys(stringsFile("values"))
        val bn = stringKeys(stringsFile("values-bn"))
        for (key in DangerGuidance.everyGuidanceKey()) {
            assertTrue("guidance key $key missing from values/strings.xml", key in en)
            assertTrue("guidance key $key missing from values-bn/strings.xml", key in bn)
        }
    }

    @Test
    fun allV21KeysHaveEnBnParity() {
        val en = stringKeys(stringsFile("values")).filter { it.startsWith("v21_") }.toSet()
        val bn = stringKeys(stringsFile("values-bn")).filter { it.startsWith("v21_") }.toSet()
        assertEquals("v21_ keys must match 1:1 between EN and BN", en, bn)
        assertTrue("expected v21_ guidance strings to exist", en.size >= 40)
    }

    // -----------------------------------------------------------------------
    // v2.1.3 containment / alternative action ladder
    // -----------------------------------------------------------------------

    private fun additional(
        kind: DangerKind,
        id: String = "x-com.example.app",
        category: com.appcontrol.pro.v2.engine.ThreatCategory,
        isSystemApp: Boolean = false,
        shizukuConnected: Boolean = false,
        hasRemovablePermissions: Boolean = false,
        hasDestination: Boolean = false,
        primary: DangerAction,
        secondary: DangerAction? = null,
    ): List<DangerAction> = DangerGuidance.additionalActionsFor(
        kind = kind,
        dangerId = id,
        category = category,
        isSystemApp = isSystemApp,
        shizukuConnected = shizukuConnected,
        hasRemovablePermissions = hasRemovablePermissions,
        hasDestination = hasDestination,
        primary = primary,
        secondary = secondary,
    )

    @Test
    fun malwareContainmentOffersRealRungsOnly() {
        // User-app malware, primary Disable + secondary Uninstall:
        // containment adds background-data off (+ block when a
        // destination is recorded), never duplicates.
        val userMalware = additional(
            DangerKind.OFFLINE_MALWARE,
            category = com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE,
            primary = DangerAction.DISABLE_APP,
            secondary = DangerAction.UNINSTALL,
        )
        assertEquals(listOf(DangerAction.RESTRICT_DATA), userMalware)

        val feedMalware = additional(
            DangerKind.NETWORK_THREAT_FEED,
            id = "feedmatch-com.example.app",
            category = com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE,
            hasDestination = true,
            primary = DangerAction.DISABLE_APP,
            secondary = DangerAction.UNINSTALL,
        )
        assertEquals(
            listOf(DangerAction.BLOCK_DESTINATION, DangerAction.RESTRICT_DATA),
            feedMalware,
        )

        // System-app malware: never Uninstall; disable only when
        // changeable (Shizuku or system App info path).
        val systemMalware = additional(
            DangerKind.OFFLINE_MALWARE,
            category = com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE,
            isSystemApp = true,
            primary = DangerAction.RESTRICT_DATA,
            secondary = DangerAction.OPEN_SETTINGS,
        )
        assertEquals(listOf(DangerAction.DISABLE_APP), systemMalware)
        assertTrue(DangerAction.UNINSTALL !in systemMalware)
    }

    @Test
    fun permissionWarningLadderRevokesThenRestrictsThenDisables() {
        // User combo: primary already REMOVE_PERMISSION; ladder
        // adds disable (Shizuku) + uninstall, deduped vs secondary.
        val combo = additional(
            DangerKind.SENSITIVE_COMBO,
            category = com.appcontrol.pro.v2.engine.ThreatCategory.WARNING,
            shizukuConnected = true,
            primary = DangerAction.REMOVE_PERMISSION,
            secondary = DangerAction.RESTRICT_DATA,
        )
        assertEquals(
            listOf(DangerAction.DISABLE_APP, DangerAction.UNINSTALL),
            combo,
        )

        // Without Shizuku a user app cannot be disabled: no
        // disable rung, uninstall remains.
        val comboTier0 = additional(
            DangerKind.SENSITIVE_COMBO,
            category = com.appcontrol.pro.v2.engine.ThreatCategory.WARNING,
            shizukuConnected = false,
            primary = DangerAction.REMOVE_PERMISSION,
            secondary = DangerAction.RESTRICT_DATA,
        )
        assertEquals(listOf(DangerAction.UNINSTALL), comboTier0)

        // Accessibility: settings primary stays; ladder adds
        // background-data off + disable (system app path).
        val accessibility = additional(
            DangerKind.ACCESSIBILITY_ACTIVE,
            category = com.appcontrol.pro.v2.engine.ThreatCategory.WARNING,
            isSystemApp = true,
            primary = DangerAction.OPEN_SETTINGS,
            secondary = DangerAction.DISABLE_APP,
        )
        assertEquals(listOf(DangerAction.RESTRICT_DATA), accessibility)
    }

    @Test
    fun blockedDestinationIsNotOfferedForReblocking() {
        val blocked = additional(
            DangerKind.NETWORK_THREAT_FEED,
            id = "feedmatch-blocked-com.example.app",
            category = com.appcontrol.pro.v2.engine.ThreatCategory.WARNING,
            hasDestination = true,
            primary = DangerAction.ALLOW_DESTINATION,
            secondary = DangerAction.DISABLE_APP,
        )
        assertTrue(DangerAction.BLOCK_DESTINATION !in blocked)
    }

    @Test
    fun postureFindingsHaveNoAdditionalActions() {
        val posture = additional(
            DangerKind.DEVICE_POSTURE,
            id = "posture-adb",
            category = com.appcontrol.pro.v2.engine.ThreatCategory.WARNING,
            primary = DangerAction.OPEN_SETTINGS,
        )
        assertTrue(posture.isEmpty())
    }

    // -- v2.1.4 availability-filtered guidance (Worker E) -------------------

    private fun availability(
        vararg options: com.appcontrol.pro.v2.engine.ActionOption,
    ): com.appcontrol.pro.v2.engine.AppActionAvailability =
        com.appcontrol.pro.v2.engine.AppActionAvailability(
            packageName = "com.example.app",
            options = options.toList(),
            permissionChangeability = emptyMap(),
        )

    private fun option(
        kind: com.appcontrol.pro.v2.engine.ActionKind,
        permission: String? = null,
        path: com.appcontrol.pro.v2.engine.ExecutionPath =
            com.appcontrol.pro.v2.engine.ExecutionPath.GUIDED_SETTINGS,
    ) = com.appcontrol.pro.v2.engine.ActionOption(kind, permission, path, "test")

    @Test
    fun nonDisableableSystemAppRendersNoDisableOrUninstall() {
        val availability = availability(
            option(com.appcontrol.pro.v2.engine.ActionKind.BACKGROUND_DATA_OFF),
            option(com.appcontrol.pro.v2.engine.ActionKind.OPEN_EXACT_SETTINGS),
        )
        val risk = com.appcontrol.pro.v2.domain.PermissionRiskInfo(
            purposeKey = "UNKNOWN",
            drivingPermissions = listOf("android.permission.READ_SMS"),
            comboKeys = emptyList(),
        )
        val spec = DangerGuidance.specFor(
            kind = DangerKind.SENSITIVE_COMBO,
            dangerId = "combo-com.example.app",
            severity = DangerSeverity.MEDIUM,
            producerAction = null,
            isSystemApp = true,
            systemClass = com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED,
            availability = availability,
            permissionRisk = risk,
        )
        assertEquals(DangerAction.RESTRICT_DATA, spec.primaryAction)
        assertTrue(spec.secondaryAction != DangerAction.DISABLE_APP)
        assertTrue(spec.secondaryAction != DangerAction.UNINSTALL)
        assertEquals(
            com.appcontrol.pro.ui.v2.state.DangerSettingsTarget.APP_NETWORK_MANAGEMENT,
            spec.settingsTarget,
        )
        val additional = DangerGuidance.additionalActionsFor(
            kind = DangerKind.SENSITIVE_COMBO,
            dangerId = "combo-com.example.app",
            category = com.appcontrol.pro.v2.engine.ThreatCategory.WARNING,
            isSystemApp = true,
            shizukuConnected = false,
            hasRemovablePermissions = false,
            hasDestination = false,
            primary = spec.primaryAction,
            secondary = spec.secondaryAction,
            availability = availability,
            severity = DangerSeverity.MEDIUM,
            permissionRisk = risk,
        )
        assertTrue(DangerAction.DISABLE_APP !in additional)
        assertTrue(DangerAction.UNINSTALL !in additional)
        assertTrue(DangerAction.REMOVE_PERMISSION !in additional)
    }

    @Test
    fun albumsLikeMitigationSuggestsNetworkManagement() {
        val availability = availability(
            option(com.appcontrol.pro.v2.engine.ActionKind.BACKGROUND_DATA_OFF),
            option(com.appcontrol.pro.v2.engine.ActionKind.DATA_NETWORK_OFF),
            option(com.appcontrol.pro.v2.engine.ActionKind.WIFI_OFF),
            option(com.appcontrol.pro.v2.engine.ActionKind.OPEN_EXACT_SETTINGS),
        )
        val risk = com.appcontrol.pro.v2.domain.PermissionRiskInfo(
            purposeKey = "PHOTOGRAPHY_MEDIA",
            drivingPermissions = listOf("android.permission.READ_SMS"),
            comboKeys = emptyList(),
        )
        val spec = DangerGuidance.specFor(
            kind = DangerKind.SENSITIVE_COMBO,
            dangerId = "combo-com.vivo.gallery",
            severity = DangerSeverity.MEDIUM,
            producerAction = null,
            isSystemApp = true,
            systemClass = com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED,
            availability = availability,
            permissionRisk = risk,
        )
        assertEquals(DangerAction.RESTRICT_DATA, spec.primaryAction)
        assertEquals(DangerAction.TURN_OFF_DATA_NETWORK, spec.secondaryAction)
    }

    @Test
    fun changeableSpecialAccessSuggestsRemovalWithExactTarget() {
        val availability = availability(
            option(
                com.appcontrol.pro.v2.engine.ActionKind.SPECIAL_ACCESS_TOGGLE,
                permission = "android.permission.SYSTEM_ALERT_WINDOW",
                path = com.appcontrol.pro.v2.engine.ExecutionPath.AUTO_SHIZUKU,
            ),
            option(com.appcontrol.pro.v2.engine.ActionKind.OPEN_EXACT_SETTINGS),
        )
        val risk = com.appcontrol.pro.v2.domain.PermissionRiskInfo(
            purposeKey = "UNKNOWN",
            drivingPermissions = listOf("android.permission.SYSTEM_ALERT_WINDOW"),
            comboKeys = emptyList(),
        )
        val spec = DangerGuidance.specFor(
            kind = DangerKind.SENSITIVE_COMBO,
            dangerId = "combo-com.example.app",
            severity = DangerSeverity.MEDIUM,
            producerAction = null,
            isSystemApp = true,
            systemClass = com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED,
            availability = availability,
            permissionRisk = risk,
        )
        assertEquals(DangerAction.REMOVE_PERMISSION, spec.primaryAction)
        assertEquals(
            com.appcontrol.pro.ui.v2.state.DangerSettingsTarget.OVERLAY_ACCESS,
            spec.settingsTarget,
        )
    }

    @Test
    fun legacyPathNeverOffersUnchangeableActions() {
        // Seam #6: availability null (legacy/rehydrated finding)
        // but the stamped verdict says nothing is changeable and
        // only background-data mitigation exists. Rendered
        // options must never offer Remove/Disable/Uninstall.
        val risk = com.appcontrol.pro.v2.domain.PermissionRiskInfo(
            purposeKey = "PHOTOGRAPHY_MEDIA",
            drivingPermissions = listOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES",
            ),
            comboKeys = emptyList(),
            actionablePermissions = emptyList(),
            bestActionKey = "BACKGROUND_DATA_OFF",
            availableActionKeys = listOf("BACKGROUND_DATA_OFF"),
        )
        val spec = DangerGuidance.specFor(
            kind = DangerKind.SENSITIVE_COMBO,
            dangerId = "combo-com.vivo.gallery",
            severity = DangerSeverity.MEDIUM,
            producerAction = null,
            isSystemApp = true,
            systemClass = com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED,
            availability = null,
            permissionRisk = risk,
        )
        assertTrue(spec.primaryAction != DangerAction.REMOVE_PERMISSION)
        assertTrue(spec.primaryAction != DangerAction.DISABLE_APP)
        assertTrue(spec.primaryAction != DangerAction.UNINSTALL)
        assertTrue(spec.secondaryAction != DangerAction.REMOVE_PERMISSION)
        assertTrue(spec.secondaryAction != DangerAction.DISABLE_APP)
        assertTrue(spec.secondaryAction != DangerAction.UNINSTALL)
        val additional = DangerGuidance.additionalActionsFor(
            kind = DangerKind.SENSITIVE_COMBO,
            dangerId = "combo-com.vivo.gallery",
            category = com.appcontrol.pro.v2.engine.ThreatCategory.WARNING,
            isSystemApp = true,
            shizukuConnected = false,
            hasRemovablePermissions = false,
            hasDestination = false,
            primary = spec.primaryAction,
            secondary = spec.secondaryAction,
            availability = null,
            severity = DangerSeverity.MEDIUM,
            permissionRisk = risk,
        )
        assertTrue(DangerAction.REMOVE_PERMISSION !in additional)
        assertTrue(DangerAction.DISABLE_APP !in additional)
        assertTrue(DangerAction.UNINSTALL !in additional)
        assertTrue(DangerAction.BLOCK_DESTINATION !in additional)
    }

    @Test
    fun categoryMappingDrivesBoxColors() {
        // The box color seam: permission kinds are WARNING
        // (yellow), database matches are MALWARE (red) — for any
        // app, system included.
        assertEquals(
            com.appcontrol.pro.v2.engine.ThreatCategory.WARNING,
            com.appcontrol.pro.v2.engine.ThreatCategoryClassifier.categoryFor(
                DangerKind.SENSITIVE_COMBO, "combo-x", DangerSeverity.HIGH,
            ),
        )
        assertEquals(
            com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE,
            com.appcontrol.pro.v2.engine.ThreatCategoryClassifier.categoryFor(
                DangerKind.OFFLINE_MALWARE, "offline-x", DangerSeverity.MEDIUM,
            ),
        )
    }
}
