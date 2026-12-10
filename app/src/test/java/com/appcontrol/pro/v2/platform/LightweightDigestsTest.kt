package com.appcontrol.pro.v2.platform

import android.content.pm.PackageInfo
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.SnapshotDigests
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Lightweight diff-poll digests (v2.1.4 Worker M): the cheap
 * per-poll digest must be byte-identical to the full-signal
 * SnapshotDigests, or permission-change detection would drift
 * between the poll and full scans.
 */
class LightweightDigestsTest {

    private fun signals(
        granted: Set<String>,
        admin: Boolean,
        accessibility: Boolean,
        listener: Boolean,
        overlay: Boolean,
    ): AppSignals = AppSignals(
        packageName = "com.example.app",
        grantedPermissions = granted,
        requestedPermissions = granted,
        isAccessibilityEnabled = accessibility,
        isDeviceAdminEnabled = admin,
        isNotificationListenerEnabled = listener,
        hasOverlayAccess = overlay,
        isDebuggable = false,
        targetSdk = 36,
        hasLauncher = true,
        signingDigest = "digest",
        previousSigningDigest = null,
        sourceDir = "/data/app/com.example.app/base.apk",
        splitCount = 0,
        isDefaultSms = false,
        isDefaultDialer = false,
        isDefaultLauncher = false,
        isActiveIme = false,
    )

    @Test
    fun grantedFromReadsGrantFlags() {
        val grantedFlag = PackageInfo.REQUESTED_PERMISSION_GRANTED
        val granted = LightweightDigests.grantedFrom(
            listOf(
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.READ_SMS",
            ),
            intArrayOf(grantedFlag, 0, grantedFlag),
        )
        assertEquals(
            setOf("android.permission.CAMERA", "android.permission.READ_SMS"),
            granted,
        )
        assertTrue(
            LightweightDigests.grantedFrom(
                listOf("android.permission.CAMERA"), null,
            ).isEmpty(),
        )
        // Short flag arrays never grant beyond their length.
        assertEquals(
            setOf("android.permission.CAMERA"),
            LightweightDigests.grantedFrom(
                listOf(
                    "android.permission.CAMERA",
                    "android.permission.RECORD_AUDIO",
                ),
                intArrayOf(grantedFlag),
            ),
        )
    }

    @Test
    fun digestsMatchFullSignalDigests() {
        val granted = setOf(
            "android.permission.CAMERA",
            "android.permission.READ_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW",
        )
        val cases = listOf(
            listOf(false, false, false, false),
            listOf(true, false, true, false),
            listOf(false, true, false, true),
            listOf(true, true, true, true),
        )
        for ((admin, accessibility, listener, overlay) in cases) {
            val lightweight = LightweightDigests.digestsFor(
                grantedPermissions = granted,
                isDeviceAdminEnabled = admin,
                isAccessibilityEnabled = accessibility,
                isNotificationListenerEnabled = listener,
                hasOverlayAccess = overlay,
            )
            val full = signals(granted, admin, accessibility, listener, overlay)
            assertEquals(SnapshotDigests.permDigest(granted), lightweight.first)
            assertEquals(SnapshotDigests.flagsDigest(full), lightweight.second)
        }
    }

    @Test
    fun permDigestIsOrderInsensitiveAndChangeSensitive() {
        val a = LightweightDigests.digestsFor(
            setOf("b.perm", "a.perm"), false, false, false, false,
        ).first
        val b = LightweightDigests.digestsFor(
            setOf("a.perm", "b.perm"), false, false, false, false,
        ).first
        val changed = LightweightDigests.digestsFor(
            setOf("a.perm", "b.perm", "c.perm"), false, false, false, false,
        ).first
        assertEquals(a, b)
        assertTrue(a != changed)
    }
}
