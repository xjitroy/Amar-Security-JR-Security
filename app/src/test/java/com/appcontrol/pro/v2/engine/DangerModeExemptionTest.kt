package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Danger Mode exemption regression tests (v2.1.4 Worker C,
 * Worker H mass lockdown): only fully-official Google apps
 * obtained from the Play Store are exempt. Package-name or
 * label claims alone never exempt — an impostor signer, a
 * sideloaded Google-namespace app, a preinstalled Google
 * system app (installer null), or an empty trusted list must
 * all fail safe toward lockdown, never toward exempting.
 */
class DangerModeExemptionTest {

    private val googleCert = "a".repeat(64)
    private val impostorCert = "b".repeat(64)

    private val trustedList = TrustedList(
        entries = emptyList(),
        googleCertSha256s = setOf(googleCert),
        googlePrefixes = listOf("com.google", "com.android.vending"),
        listVersion = "test",
    )

    private fun app(
        pkg: String,
        installer: String?,
        isSystem: Boolean = false,
    ): AppRef = AppRef(
        packageName = pkg,
        label = pkg,
        uid = 10123,
        isSystem = isSystem,
        versionCode = 1,
        installer = installer,
        firstInstallMs = 0,
        lastUpdateMs = 0,
        hasLauncher = true,
    )

    private fun signals(pkg: String, certs: Set<String>): AppSignals = AppSignals(
        packageName = pkg,
        grantedPermissions = emptySet(),
        requestedPermissions = emptySet(),
        isAccessibilityEnabled = false,
        isDeviceAdminEnabled = false,
        isNotificationListenerEnabled = false,
        hasOverlayAccess = false,
        isDebuggable = false,
        targetSdk = 36,
        hasLauncher = true,
        signingDigest = certs.firstOrNull() ?: "",
        previousSigningDigest = null,
        sourceDir = "/data/app/$pkg/base.apk",
        splitCount = 0,
        isDefaultSms = false,
        isDefaultDialer = false,
        isDefaultLauncher = false,
        isActiveIme = false,
        signingCertSha256s = certs,
    )

    @Test
    fun googleVerifiedPlayStoreAppIsExempt() {
        val gmail = app("com.google.android.gm", LockdownExemption.PLAY_STORE_PACKAGE)
        assertTrue(
            LockdownExemption.isExempt(
                trustedList, gmail, signals(gmail.packageName, setOf(googleCert)),
            ),
        )
    }

    @Test
    fun googleNamespaceImpostorSignerIsNotExempt() {
        val impostor = app("com.google.android.gm", LockdownExemption.PLAY_STORE_PACKAGE)
        assertFalse(
            LockdownExemption.isGoogleVerified(
                trustedList, impostor, signals(impostor.packageName, setOf(impostorCert)),
            ),
        )
        assertFalse(
            LockdownExemption.isExempt(
                trustedList, impostor, signals(impostor.packageName, setOf(impostorCert)),
            ),
        )
    }

    @Test
    fun sideloadedGoogleAppIsNotExempt() {
        val sideloaded = app("com.google.android.gm", installer = null)
        assertTrue(
            LockdownExemption.isGoogleVerified(
                trustedList, sideloaded, signals(sideloaded.packageName, setOf(googleCert)),
            ),
        )
        assertFalse(
            "Play Store origin is required: a sideloaded Google app is not exempt",
            LockdownExemption.isExempt(
                trustedList, sideloaded, signals(sideloaded.packageName, setOf(googleCert)),
            ),
        )
    }

    @Test
    fun preinstalledGoogleSystemAppIsNotExemptByPredicate() {
        val gms = app("com.google.android.gms", installer = null, isSystem = true)
        assertFalse(
            "preinstalled Google system apps need an explicit caller decision, " +
                "not this predicate",
            LockdownExemption.isExempt(
                trustedList, gms, signals(gms.packageName, setOf(googleCert)),
            ),
        )
    }

    @Test
    fun nonGooglePlayStoreAppIsNotExempt() {
        val bank = app("com.example.bank", LockdownExemption.PLAY_STORE_PACKAGE)
        assertFalse(
            LockdownExemption.isExempt(
                trustedList, bank, signals(bank.packageName, setOf(googleCert)),
            ),
        )
    }

    @Test
    fun emptyTrustedListExemptsNothing() {
        val gmail = app("com.google.android.gm", LockdownExemption.PLAY_STORE_PACKAGE)
        assertFalse(
            LockdownExemption.isExempt(
                TrustedList.EMPTY, gmail, signals(gmail.packageName, setOf(googleCert)),
            ),
        )
    }

    @Test
    fun unreadableCertsNeverVerify() {
        val gmail = app("com.google.android.gm", LockdownExemption.PLAY_STORE_PACKAGE)
        assertFalse(
            LockdownExemption.isExempt(
                trustedList, gmail, signals(gmail.packageName, emptySet()),
            ),
        )
        assertFalse(
            LockdownExemption.isExempt(trustedList, gmail, null),
        )
    }
}
