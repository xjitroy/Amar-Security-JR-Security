package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.SystemAppClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Capped-dashboard core-system regression (v2.1.4 Worker C):
 * Jit's screenshot app set — Dialer, Phone Services, Contacts
 * Storage, Fused Location, Passpoint, Shell, Settings, Edge
 * Gallery, Files, Play Music — must never appear as dangers.
 * Core platform components hold telephony/contacts/location
 * access by design; permission findings on them are
 * structurally suppressed (even with Shizuku), and the
 * classifier keeps them AOSP_CORE / GOOGLE_SYSTEM.
 */
class CoreSystemRegressionTest {

    private data class ScreenshotApp(
        val label: String,
        val packageName: String,
        val expectedClass: SystemAppClass,
    )

    private val screenshotSet = listOf(
        ScreenshotApp("Dialer", "com.android.dialer", SystemAppClass.AOSP_CORE),
        ScreenshotApp("Phone Services", "com.android.phone", SystemAppClass.AOSP_CORE),
        ScreenshotApp(
            "Contacts Storage", "com.android.providers.contacts",
            SystemAppClass.AOSP_CORE,
        ),
        ScreenshotApp(
            "Fused Location", "com.android.location.fused",
            SystemAppClass.AOSP_CORE,
        ),
        ScreenshotApp("Passpoint", "com.android.passpoint", SystemAppClass.AOSP_CORE),
        ScreenshotApp("Shell", "com.android.shell", SystemAppClass.AOSP_CORE),
        ScreenshotApp("Settings", "com.android.settings", SystemAppClass.AOSP_CORE),
        ScreenshotApp(
            "Files", "com.google.android.documentsui",
            SystemAppClass.GOOGLE_SYSTEM,
        ),
        ScreenshotApp(
            "Play Music", "com.google.android.music",
            SystemAppClass.GOOGLE_SYSTEM,
        ),
    )

    private fun danger(app: ScreenshotApp, kind: DangerKind): Danger = Danger(
        id = "combo-${app.packageName}",
        app = AppRef(
            packageName = app.packageName,
            label = app.label,
            uid = 1000,
            isSystem = true,
            versionCode = 1,
            installer = null,
            firstInstallMs = 0,
            lastUpdateMs = 0,
            hasLauncher = true,
        ),
        kind = kind,
        severity = DangerSeverity.HIGH,
        title = app.label,
        reason = "Sensitive permission combination",
        evidence = "Test evidence",
        action = DangerAction.REVOKE_PERMISSIONS,
    )

    @Test
    fun screenshotSetClassifiesAsCoreOrGoogle() {
        for (app in screenshotSet) {
            val classification = SystemAppClassifier.classify(
                SystemAppEvidence(
                    packageName = app.packageName,
                    isSystem = true,
                    signerSubject = null,
                    sourceDir = "/system/app/${app.label}/base.apk",
                ),
            )
            assertEquals(
                "${app.label} must classify core/Google, was ${classification.reason}",
                app.expectedClass, classification.systemClass,
            )
        }
    }

    @Test
    fun corePermissionFindingsNeverListEvenWithShizuku() {
        val dangers = screenshotSet.map { danger(it, DangerKind.SENSITIVE_COMBO) }
        for (shizuku in listOf(false, true)) {
            val kept = ThreatPolicy.filterWithOemDecisions(
                dangers = dangers,
                shizukuChangeable = shizuku,
                systemClassOf = { d ->
                    screenshotSet.first { it!!.packageName == d.app!!.packageName }
                        .expectedClass
                },
                oemActionable = { true },
            )
            assertTrue(
                "core permission findings must stay suppressed " +
                    "(shizuku=$shizuku): ${kept.map { it.app?.label }}",
                kept.isEmpty(),
            )
        }
    }

    @Test
    fun coreMalwareStillSurfacesAsNotice() {
        // Suppression is permission-only: a malware match on a
        // core component still surfaces (system notice path).
        val malware = screenshotSet.take(3).map {
            danger(it, DangerKind.OFFLINE_MALWARE).copy(
                severity = DangerSeverity.CRITICAL,
            )
        }
        val kept = ThreatPolicy.filterWithOemDecisions(
            dangers = malware,
            shizukuChangeable = false,
            systemClassOf = { SystemAppClass.AOSP_CORE },
            oemActionable = { true },
        )
        assertEquals(
            "core malware matches must still surface",
            malware.size, kept.size,
        )
    }
}
