package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.ui.v2.DangerFindingMapping
import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.SystemAppClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * v2.1.4 actionability + audit regression tests (Worker C).
 *
 * Replicates the scan engine's display pipeline
 * (comboDanger → OEM gate → excessive-permission generation →
 * merge → ThreatPolicy filter) for Jit's screenshot cases:
 * AlphaCamera / Albums / AI Captions must stay silent or be
 * handled with verified actions only; an OEM app with genuinely
 * revocable risky permissions warns with a working action;
 * info-band findings never enter the dangers list, the danger
 * count or the score; card sentences derive from effective
 * evidence flags only (audit §B.3/§B.4/§D/§G.3).
 */
@RunWith(RobolectricTestRunner::class)
class V214ActionabilityTest {

    private fun app(pkg: String, label: String, system: Boolean = true): AppRef = AppRef(
        packageName = pkg,
        label = label,
        uid = 10123,
        isSystem = system,
        versionCode = 1,
        installer = null,
        firstInstallMs = 0,
        lastUpdateMs = 0,
        hasLauncher = true,
    )

    private fun signals(
        pkg: String,
        granted: Set<String>,
        removable: Set<String> = emptySet(),
        fixed: Set<String> = emptySet(),
        overlay: Boolean = false,
        canInstall: Boolean = false,
        persistent: Boolean = false,
        updatedSystemApp: Boolean = false,
        signerSubject: String = "CN=Vivo, O=BBK Electronics",
        sourceDir: String = "/product/app/$pkg/base.apk",
    ): AppSignals = AppSignals(
        packageName = pkg,
        grantedPermissions = granted,
        requestedPermissions = granted,
        isAccessibilityEnabled = false,
        isDeviceAdminEnabled = false,
        isNotificationListenerEnabled = false,
        hasOverlayAccess = overlay,
        isDebuggable = false,
        targetSdk = 35,
        hasLauncher = true,
        signingDigest = "digest-$pkg",
        previousSigningDigest = null,
        sourceDir = sourceDir,
        splitCount = 0,
        isDefaultSms = false,
        isDefaultDialer = false,
        isDefaultLauncher = false,
        isActiveIme = false,
        signerSubject = signerSubject,
        isUpdatedSystemApp = updatedSystemApp,
        isPersistent = persistent,
        removablePermissions = removable,
        removablePermissionsKnown = true,
        fixedPermissions = fixed,
        canInstallPackages = canInstall,
        isEnabled = true,
    )

    private fun perms(vararg names: String): Set<String> =
        names.map { "android.permission.$it" }.toSet()

    private data class Case(
        val app: AppRef,
        val signals: AppSignals,
        val extra: AppContextSignals = AppContextSignals.EMPTY,
    ) {
        val context: PermissionContext get() = PermissionContext.of(app, signals, extra)
    }

    /** Engine display pipeline replica (SmartScanEngine.applyThreatPolicies). */
    private fun displayed(
        case: Case,
        bgDataAlreadyRestricted: Boolean = false,
        shizukuConnected: Boolean = false,
    ): List<Danger> {
        val device = DeviceCapabilities(shizukuConnected = shizukuConnected)
        val combo = ScanThresholds.comboDanger(case.app, case.signals, case.context, device)
        var dangers = listOfNotNull(combo)
        val systemClass = SystemAppClassifier.classOf(case.app, case.signals)
        fun oemInputs(danger: Danger?): OemWarningPolicy.OemInputs {
            val assessment = ScanThresholds.assessPermissionRisk(
                case.app, case.signals, case.context,
            )
            return OemWarningPolicy.OemInputs(
                app = case.app,
                signals = case.signals,
                actionability = OemWarningPolicy.actionabilityOf(case.app, case.signals)
                    .copy(bgDataAlreadyRestricted = bgDataAlreadyRestricted),
                availability = ActionAvailabilityResolver.resolve(
                    app = case.app,
                    signals = case.signals,
                    systemClass = SystemAppClass.OEM_PREINSTALLED,
                    device = device,
                    bgDataAlreadyRestricted = bgDataAlreadyRestricted,
                    hasRecordedDestination = danger?.let {
                        !it.destinationIp.isNullOrBlank() || !it.destinationHost.isNullOrBlank()
                    } ?: false,
                ),
                flaggedPermissions = ScanThresholds.flaggedPermissionsOf(assessment),
            assessmentSupplied = true,
                hasComboHit = assessment.comboHits.isNotEmpty(),
                hasAnomalousRuntime = ScanThresholds.hasAnomalousRuntime(assessment),
                device = device,
            )
        }
        if (systemClass == SystemAppClass.OEM_PREINSTALLED) {
            dangers = dangers.mapNotNull { danger ->
                when (val decision = OemWarningPolicy.decide(danger, oemInputs(danger))) {
                    is OemWarningPolicy.OemDecision.List -> decision.danger
                    is OemWarningPolicy.OemDecision.Suppress -> null
                }
            }
            if (dangers.none { it.kind == com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO }) {
                OemWarningPolicy.excessivePermissionsDanger(oemInputs(null))
                    ?.let { dangers = dangers + it }
            }
            dangers = OemWarningPolicy.mergeWarnings(dangers)
        } else {
            dangers = dangers.map { it.copy(systemClass = systemClass) }
        }
        val filtered = ThreatPolicy.filterWithOemDecisions(
            dangers,
            shizukuChangeable = shizukuConnected,
            systemClassOf = { it.systemClass },
            oemActionable = { true },
        )
        // SmartScanEngine mitigation stamping (audit C): verified
        // containment (background data already restricted) lists
        // the finding as mitigated, never resolved.
        val mitigatable = setOf(
            com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO,
            com.appcontrol.pro.v2.domain.DangerKind.SIDELOADED_RISK,
            com.appcontrol.pro.v2.domain.DangerKind.FLAGGED_COUNTRY,
            com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED,
            com.appcontrol.pro.v2.domain.DangerKind.BEHAVIOR_ANOMALY,
            com.appcontrol.pro.v2.domain.DangerKind.EXCESS_BG_DATA,
        )
        return if (bgDataAlreadyRestricted) {
            filtered.map { danger ->
                if (danger.kind in mitigatable) danger.copy(mitigated = true) else danger
            }
        } else {
            filtered
        }
    }

    private fun alphaCameraCase(): Case = Case(
        app("com.vivo.camera", "AlphaCamera"),
        signals(
            "com.vivo.camera",
            granted = perms("CAMERA", "RECORD_AUDIO", "INTERNET", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO"),
            removable = perms("CAMERA", "RECORD_AUDIO", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO"),
            overlay = true,
        ),
        extra = AppContextSignals(
            androidCategory = 3, // IMAGE
            intentHints = setOf(IntentHint.IMAGE_CAPTURE, IntentHint.VIDEO_CAPTURE),
        ),
    )

    private fun albumsCase(): Case = Case(
        app("com.vivo.gallery", "Albums"),
        signals(
            "com.vivo.gallery",
            granted = perms(
                "INTERNET", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO",
                "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
            ),
            removable = perms("READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO"),
            overlay = true,
            canInstall = true,
        ),
        extra = AppContextSignals(
            androidCategory = 3, // IMAGE
            intentHints = setOf(IntentHint.VIEW_IMAGE, IntentHint.APP_GALLERY_CATEGORY),
        ),
    )

    private fun aiCaptionsCase(): Case = Case(
        app("com.vivo.aicaptions", "AI Captions"),
        signals(
            "com.vivo.aicaptions",
            granted = perms("RECORD_AUDIO", "INTERNET"),
            removable = perms("RECORD_AUDIO"),
            overlay = true,
        ),
        extra = AppContextSignals(androidCategory = 8), // ACCESSIBILITY
    )

    private fun flashlightCase(): Case = Case(
        app("com.vivo.flashlight", "Flashlight"),
        signals(
            "com.vivo.flashlight",
            granted = perms("READ_SMS", "READ_CONTACTS", "ACCESS_FINE_LOCATION", "INTERNET"),
            removable = perms("READ_SMS", "READ_CONTACTS", "ACCESS_FINE_LOCATION"),
        ),
        extra = AppContextSignals(androidCategory = 7), // PRODUCTIVITY
    )

    @Test
    fun alphaCameraPurposeFitStaysSilent() {
        val case = alphaCameraCase()
        assertEquals(AppPurpose.PHOTOGRAPHY_MEDIA, case.context.purpose)
        val shown = displayed(case)
        assertTrue(
            "AlphaCamera camera/mic are purpose-fit and must not warn: $shown",
            shown.isEmpty(),
        )
        assertEquals(100, ScoreEngine.score(shown))
    }

    @Test
    fun aiCaptionsStaysSilent() {
        val shown = displayed(aiCaptionsCase())
        assertTrue("AI Captions must not appear as a danger: $shown", shown.isEmpty())
        assertEquals(100, ScoreEngine.score(shown))
    }

    @Test
    fun albumsOffersVerifiedBgDataMitigationOnly() {
        val shown = displayed(albumsCase())
        assertEquals("Albums must list exactly one mitigation warning: $shown", 1, shown.size)
        val danger = shown.single()
        assertEquals(
            com.appcontrol.pro.v2.domain.DangerAction.RESTRICT_BG_DATA,
            danger.action,
        )
        assertTrue(
            "Albums removal targets must be empty (special access locked): ${danger.targetPermissions}",
            danger.targetPermissions.isEmpty(),
        )
        val finding = DangerFindingMapping.toFinding(
            danger, RuntimeEnvironment.getApplication(), shizukuConnected = false,
        )
        assertEquals(DangerAction.RESTRICT_DATA, finding.action)
        assertTrue(finding.actionOptions.none { it.action == DangerAction.REMOVE_PERMISSION })
        assertTrue(finding.actionOptions.none { it.action == DangerAction.UNINSTALL })
    }

    @Test
    fun albumsAlreadyMitigatedListsAsMitigatedNotResolved() {
        val unmitigated = displayed(albumsCase())
        val shown = displayed(albumsCase(), bgDataAlreadyRestricted = true)
        assertEquals(
            "mitigated Albums must stay listed as mitigated (audit C), not vanish or resolve: $shown",
            1, shown.size,
        )
        val danger = shown.single()
        assertTrue("Albums must be stamped mitigated: $danger", danger.mitigated)
        assertTrue(
            "mitigated deduction must be halved, not erased: mitigated=" +
                "${ScoreEngine.score(shown)} unmitigated=${ScoreEngine.score(unmitigated)}",
            ScoreEngine.score(shown) > ScoreEngine.score(unmitigated) &&
                ScoreEngine.score(shown) < 100,
        )
        val finding = DangerFindingMapping.toFinding(
            danger, RuntimeEnvironment.getApplication(), shizukuConnected = false,
        )
        assertTrue("mapped finding must carry mitigated state", finding.mitigated)
        assertTrue(
            "mitigated Albums must not offer Remove permission: ${finding.actionOptions}",
            finding.actionOptions.none { it.action == DangerAction.REMOVE_PERMISSION },
        )
    }

    @Test
    fun albumsWithShizukuGetsChangeableSpecialAccessAction() {
        val shown = displayed(albumsCase(), shizukuConnected = true)
        assertEquals("Albums with Shizuku must list with a working action: $shown", 1, shown.size)
        val danger = shown.single()
        // #14 (Jit, 9 Dec 2026, Libra evidence): Vivo protects
        // its own apps' special-access app-ops — the Shizuku
        // write reads back DEFAULT and removal fails on-device.
        // The WORKING action leads: Disable (verified system-
        // level kill). Removal stays available after it, and
        // the special accesses stay stamped as targets.
        assertEquals(
            com.appcontrol.pro.v2.domain.DangerAction.DISABLE_APP,
            danger.action,
        )
        assertTrue(
            "Shizuku appops path must stamp the special accesses as targets: ${danger.targetPermissions}",
            danger.targetPermissions.contains("android.permission.SYSTEM_ALERT_WINDOW") &&
                danger.targetPermissions.contains("android.permission.REQUEST_INSTALL_PACKAGES"),
        )
        val finding = DangerFindingMapping.toFinding(
            danger, RuntimeEnvironment.getApplication(), shizukuConnected = true,
        )
        assertTrue(
            "removal remains offered after Disable: ${finding.actionOptions}",
            finding.actionOptions.any { it.action == DangerAction.REMOVE_PERMISSION },
        )
    }

    @Test
    fun oemRevocableRiskyPermissionsWarnWithWorkingAction() {
        val shown = displayed(flashlightCase())
        assertEquals("Flashlight must warn exactly once: $shown", 1, shown.size)
        val danger = shown.single()
        assertEquals(
            com.appcontrol.pro.v2.domain.DangerAction.REVOKE_PERMISSIONS,
            danger.action,
        )
        assertEquals(
            perms("READ_SMS", "READ_CONTACTS", "ACCESS_FINE_LOCATION"),
            danger.targetPermissions.toSet(),
        )
        assertEquals(ThreatCategory.WARNING, ThreatCategoryClassifier.categoryFor(danger))
        assertTrue(ScoreEngine.score(shown) < 100)
        val finding = DangerFindingMapping.toFinding(
            danger, RuntimeEnvironment.getApplication(), shizukuConnected = false,
        )
        assertEquals(DangerAction.REMOVE_PERMISSION, finding.action)
        assertTrue(finding.cardWhy.isNotBlank())
        assertFalse(finding.cardWhy.contains("READ_SMS"))
    }

    @Test
    fun infoBandFindingNeverEntersDangersCountOrScore() {
        // INFO band: contacts + location anomalous for an unknown-purpose
        // OEM tool (weights below the single-permission override).
        val case = Case(
            app("com.vivo.systemtool", "System Tool"),
            signals(
                "com.vivo.systemtool",
                granted = perms("READ_CONTACTS", "ACCESS_FINE_LOCATION", "INTERNET"),
                removable = perms("READ_CONTACTS", "ACCESS_FINE_LOCATION"),
            ),
        )
        val assessment = ScanThresholds.assessPermissionRisk(case.app, case.signals, case.context)
        assertEquals("fixture must sit in the INFO band (score=${assessment.score})", RiskBand.INFO, assessment.band)
        assertNull(
            "info-band assessment must not build a danger",
            ScanThresholds.comboDanger(case.app, case.signals, case.context),
        )
        val shown = displayed(case)
        assertTrue("info-band finding entered the dangers list: $shown", shown.isEmpty())
        assertEquals("info-band finding entered the danger count", 0, shown.size)
        assertEquals("info-band finding deducted score", 100, ScoreEngine.score(shown))
        // A calm info note is the honest surface for borderline access.
        assertNotNull(
            ScanThresholds.permissionInfoNote(case.app, case.signals, case.context),
        )
    }

    @Test
    fun score16OverlayOnlyOemAppIsNotADanger() {
        // Jit's AI Captions evidence shape: overlay anomalous +22,
        // OEM baseline -6 -> score 16. Lone unchangeable special
        // access has no addressing action: no danger, no deduction.
        val case = Case(
            app("com.vivo.systemtool", "System Tool"),
            signals(
                "com.vivo.systemtool",
                granted = perms("INTERNET", "SYSTEM_ALERT_WINDOW"),
                removable = emptySet(),
                overlay = true,
            ),
        )
        val assessment = ScanThresholds.assessPermissionRisk(case.app, case.signals, case.context)
        assertEquals(16, assessment.score)
        val shown = displayed(case)
        assertTrue("score-16 overlay-only OEM app listed as danger: $shown", shown.isEmpty())
        assertEquals(100, ScoreEngine.score(shown))
    }

    @Test
    fun ineffectiveSpecialAccessIsNeverScoredOrClaimed() {
        // Manifest flags granted, AppOps off (overlay=false): the
        // access does not exist and must not be scored or claimed.
        val case = Case(
            app("com.vivo.gallery", "Albums"),
            signals(
                "com.vivo.gallery",
                granted = perms(
                    "INTERNET", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO",
                    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
                ),
                removable = perms("READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO"),
                overlay = false,
                canInstall = false,
            ),
            extra = AppContextSignals(
                androidCategory = 3,
                intentHints = setOf(IntentHint.VIEW_IMAGE, IntentHint.APP_GALLERY_CATEGORY),
            ),
        )
        val assessment = ScanThresholds.assessPermissionRisk(case.app, case.signals, case.context)
        assertTrue(
            "ineffective special access was scored: ${assessment.scoredPermissions}",
            assessment.scoredPermissions.none { SpecialAccess.isSpecial(it.permission) },
        )
        val shown = displayed(case)
        assertTrue("ineffective special access produced a danger: $shown", shown.isEmpty())
        assertEquals(100, ScoreEngine.score(shown))
    }

    @Test
    fun appWithNoAvailableActionIsNotListed() {
        val case = Case(
            app("com.vivo.persistenttool", "Persistent Tool"),
            signals(
                "com.vivo.persistenttool",
                granted = perms("INTERNET", "SYSTEM_ALERT_WINDOW"),
                removable = emptySet(),
                overlay = true,
                persistent = true,
            ),
        )
        val availability = ActionAvailabilityResolver.resolve(
            case.app, case.signals, SystemAppClass.OEM_PREINSTALLED,
        )
        assertFalse(availability.has(ActionKind.BACKGROUND_DATA_OFF))
        assertFalse(availability.has(ActionKind.DISABLE_APP))
        assertFalse(availability.has(ActionKind.UNINSTALL_APP))
        val shown = displayed(case)
        assertTrue("no-action app listed as warning: $shown", shown.isEmpty())
        assertEquals(100, ScoreEngine.score(shown))
    }

    @Test
    fun availabilityPathsFollowShizukuState() {
        val flash = flashlightCase()
        val guided = ActionAvailabilityResolver.resolve(
            flash.app, flash.signals, SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(shizukuConnected = false),
        )
        assertEquals(
            ExecutionPath.GUIDED_SETTINGS,
            guided.optionForPermission("android.permission.READ_SMS")?.path,
        )
        val auto = ActionAvailabilityResolver.resolve(
            flash.app, flash.signals, SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(shizukuConnected = true),
        )
        assertEquals(
            ExecutionPath.AUTO_SHIZUKU,
            auto.optionForPermission("android.permission.READ_SMS")?.path,
        )

        val albums = albumsCase()
        val albumsGuided = ActionAvailabilityResolver.resolve(
            albums.app, albums.signals, SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(shizukuConnected = false),
        )
        assertEquals(
            ExecutionPath.GUIDED_SETTINGS,
            albumsGuided.option(ActionKind.BACKGROUND_DATA_OFF)?.path,
        )
        assertFalse(
            albumsGuided.permissionChangeability["android.permission.SYSTEM_ALERT_WINDOW"]
                ?.changeable ?: true,
        )
        val albumsAuto = ActionAvailabilityResolver.resolve(
            albums.app, albums.signals, SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities(shizukuConnected = true),
        )
        assertEquals(
            ExecutionPath.AUTO_SHIZUKU,
            albumsAuto.option(ActionKind.BACKGROUND_DATA_OFF)?.path,
        )
        assertTrue(
            albumsAuto.permissionChangeability["android.permission.SYSTEM_ALERT_WINDOW"]
                ?.changeable ?: false,
        )
        assertFalse(albumsAuto.has(ActionKind.UNINSTALL_APP))
    }

    @Test
    fun companionDeviceManagerStaysSilent() {
        // Jit, 9 Dec 2026: Companion Device Manager is an
        // AOSP platform component; its location grants are
        // system-fixed. It must never list as a threat.
        val trio = perms(
            "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
            "ACCESS_BACKGROUND_LOCATION",
        )
        val case = Case(
            app = app(
                "com.android.companiondevicemanager",
                "Companion Device Manager",
            ),
            signals = signals(
                pkg = "com.android.companiondevicemanager",
                granted = trio + perms("INTERNET"),
                removable = trio,
                fixed = trio,
                sourceDir =
                    "/system/priv-app/CompanionDeviceManager/base.apk",
            ),
        )
        assertEquals(
            SystemAppClass.AOSP_CORE,
            SystemAppClassifier.classOf(case.app, case.signals),
        )
        assertTrue(displayed(case).isEmpty())
        assertTrue(displayed(case, shizukuConnected = true).isEmpty())
    }

    @Test
    fun coreSystemAppsProduceZeroPermissionFindings() {
        // #13 (Jit, 9 Dec 2026): native system apps are not
        // tracked for permissions at all — only genuine
        // malware DB matches surface. The whole core class
        // (Phone Services, Fused Location, Print Spooler,
        // CtsShim, Companion) stays silent even when a
        // permission looks removable on paper.
        val trio = perms(
            "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
            "ACCESS_BACKGROUND_LOCATION",
        )
        val coreApps = listOf(
            "com.android.phone" to "Phone Services",
            "com.android.location.fused" to "Fused Location",
            "com.android.printspooler" to "Print Spooler",
            "com.android.cts.priv.ctsshim" to "CtsShim",
            "com.android.companiondevicemanager" to "Companion Device Manager",
        )
        for ((pkg, label) in coreApps) {
            val case = Case(
                app = app(pkg, label),
                signals = signals(
                    pkg = pkg,
                    granted = trio + perms("INTERNET", "READ_CONTACTS", "RECORD_AUDIO"),
                    removable = trio,
                    fixed = emptySet(),
                    sourceDir = "/system/priv-app/$label/base.apk",
                ),
            )
            assertEquals(
                "$pkg must classify as core",
                SystemAppClass.AOSP_CORE,
                SystemAppClassifier.classOf(case.app, case.signals),
            )
            assertTrue("$pkg must stay silent", displayed(case).isEmpty())
            assertTrue(
                "$pkg must stay silent with Shizuku",
                displayed(case, shizukuConnected = true).isEmpty(),
            )
        }
    }

    @Test
    fun systemAppMalwareHitStillAlarms() {
        // #13 malware exception: a DB malware match on a core
        // system app surfaces as the honest system notice.
        val malware = Danger(
            id = "offline-com.android.phone",
            app = app("com.android.phone", "Phone Services"),
            kind = com.appcontrol.pro.v2.domain.DangerKind.OFFLINE_MALWARE,
            severity = com.appcontrol.pro.v2.domain.DangerSeverity.CRITICAL,
            title = "Malicious app",
            reason = "r",
            evidence = "e",
            action = null,
            systemClass = SystemAppClass.AOSP_CORE,
        )
        assertEquals(
            ThreatDisposition.SYSTEM_NOTICE,
            ThreatPolicy.disposition(malware, shizukuChangeable = false),
        )
        assertTrue(
            ThreatPolicy.filter(listOf(malware), shizukuChangeable = false)
                .isNotEmpty(),
        )
    }

    @Test
    fun fixedGrantsOfferMitigationNeverRevoke() {
        // An OEM app whose location grant is system-fixed:
        // no revoke promise; background-data mitigation is
        // the honest action. Without INTERNET there is no
        // action at all, so nothing lists.
        val trio = perms(
            "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
            "ACCESS_BACKGROUND_LOCATION",
        )
        val withNet = Case(
            app = app("com.vivo.fixedloc", "FixedLoc"),
            signals = signals(
                pkg = "com.vivo.fixedloc",
                granted = trio + perms("INTERNET"),
                removable = trio,
                fixed = trio,
            ),
        )
        val dangers = displayed(withNet)
        assertEquals(1, dangers.size)
        val risk = dangers.single().permissionRisk
        assertTrue(
            "fixed location must not be actionable",
            risk?.actionablePermissions.orEmpty().none { it in trio },
        )
        assertEquals("BACKGROUND_DATA_OFF", risk?.bestActionKey)

        // Nothing can be done at all (persistent core
        // process: no disable, no background-data path, no
        // revoke) → never listed, no deduction (Jit).
        val unactionable = Case(
            app = app("com.vivo.fixedloc", "FixedLoc"),
            signals = signals(
                pkg = "com.vivo.fixedloc",
                granted = trio,
                removable = trio,
                fixed = trio,
                persistent = true,
            ),
        )
        assertTrue(displayed(unactionable).isEmpty())
    }
}
