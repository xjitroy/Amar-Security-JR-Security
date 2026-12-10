package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals

/**
 * Google + Play Store exemption predicates (v2.1.4, shared
 * infrastructure for Worker H's Danger Mode mass lockdown).
 *
 * Danger Mode exempts only fully-official Google apps obtained
 * from the Play Store. The exemption is decided from the same
 * verified signals the trusted-apps rule uses — never from
 * package-name or label claims alone:
 *
 *  - [isGoogleVerified]: the package sits under a Google
 *    namespace (dot-boundary prefix from the trusted list) AND
 *    one of its signing-certificate SHA-256s equals one of
 *    Google's official certs ([TrustedList.googleCertSha256s]).
 *    A Google-namespace package with a non-Google signer is
 *    never verified (it is an impostor or an AOSP fork).
 *  - [isPlayStoreInstalled]: the recorded installer is the
 *    Play Store (`com.android.vending`).
 *  - [isExempt]: both. Strict by design: preinstalled Google
 *    system apps (installer null) are NOT exempt under this
 *    predicate — a caller that wants to exempt them must say
 *    so explicitly on top of [isGoogleVerified].
 *
 * The [TrustedList] comes from the offline pack
 * (`TrustedAppsStore`); an EMPTY list verifies nothing
 * (fail-safe toward lockdown, never toward exempting).
 *
 * Companion entry points Worker H consumes:
 *  - Actionability: [ActionAvailabilityResolver.resolve] +
 *    [BestActionSelector] (what is revocable/changeable per
 *    app, dual Shizuku/guided path per option).
 *  - Execution + readback: `ExtendedPrivilegedGateway`
 *    (`revokePermissions`, `setSpecialAccess`,
 *    `setBgDataRestricted`/`setBgDataBulk`, `disableApp`,
 *    `setNotificationsBulk`, `setBatteryModesBulk`) — every
 *    write verifies by readback and reports [com.appcontrol.pro.v2.domain.OpResult]
 *    / [com.appcontrol.pro.v2.domain.BulkSummary] honestly.
 *  - Guided fallback: `SettingsDeepLinks.open` (exact per-app
 *    page, never Settings home).
 */
object LockdownExemption {

    const val PLAY_STORE_PACKAGE = "com.android.vending"

    /** Strict Google verification: namespace + official Google cert. */
    fun isGoogleVerified(
        trustedList: TrustedList,
        app: AppRef,
        signals: AppSignals?,
    ): Boolean {
        if (!trustedList.isGooglePackage(app.packageName)) return false
        val certs = signals?.signingCertSha256s.orEmpty()
            .mapNotNull { TrustedList.normalizeCert(it) }.toSet()
        if (certs.isEmpty()) return false
        return certs.any { it in trustedList.googleCertSha256s }
    }

    /** True when the Play Store installed this app. */
    fun isPlayStoreInstalled(app: AppRef): Boolean =
        app.installer == PLAY_STORE_PACKAGE

    /** Danger Mode exemption: Google-verified AND Play-Store-installed. */
    fun isExempt(
        trustedList: TrustedList,
        app: AppRef,
        signals: AppSignals?,
    ): Boolean = isGoogleVerified(trustedList, app, signals) &&
        isPlayStoreInstalled(app)
}
