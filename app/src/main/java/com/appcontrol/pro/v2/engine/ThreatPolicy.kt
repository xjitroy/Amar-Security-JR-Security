package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind

/**
 * System-app threat policy (Jit, 7 Dec 2026 23:59 + 8 Dec 00:00;
 * OEM split 8 Dec 2026 01:28):
 *  - Android core / Google system apps ([SystemAppClass.isCoreSilent])
 *    whose permissions cannot be removed must NOT be shown as
 *    threats for permission/behavior findings — the user cannot
 *    act on them. The one honest exception is a genuine malware
 *    fingerprint: preinstalled malware exists, so it surfaces as
 *    a distinct system notice (never a fake Uninstall). When
 *    Shizuku is connected the app IS changeable (pm disable), so
 *    core findings become actionable again and show normally.
 *  - OEM preinstalled apps (phone-maker apps, see
 *    [SystemAppClassifier]) ARE monitored and actionable without
 *    Shizuku too: permission removal and background-data control
 *    work through Shizuku one-tap or exact Settings deep links.
 *    [OemWarningPolicy] decides per danger whether an effective
 *    action exists; this policy lists OEM warnings only when it
 *    does (actionability gate), and OEM malware always lists in
 *    the MALWARE category.
 *
 * User-installed apps are never covered by this exclusion; a user
 * app holding device admin is threat behavior and warns (with the
 * legitimate-admin allowlist below).
 */
enum class ThreatDisposition {
    /** Normal threat listing. */
    SHOW,

    /** Never listed (non-actionable system-app finding). */
    SUPPRESS,

    /** Malware-grade finding on a non-removable system app: listed
     * as a distinct "System app — cannot be removed" notice. */
    SYSTEM_NOTICE,
}

object ThreatPolicy {

    /**
     * Kinds that can carry fingerprint-grade malware evidence.
     * Kept for compatibility; the disposition decision itself uses
     * [ThreatCategoryClassifier] (v2.1.2), which also discriminates
     * inside NETWORK_THREAT_FEED / SIDELOADED_RISK by danger id +
     * severity — a weak feed hit or a DoH-bypass behavior on a
     * system app is a suppressible warning, not a malware notice.
     */
    val MALWARE_KINDS: Set<DangerKind> = setOf(
        DangerKind.OFFLINE_MALWARE,
        DangerKind.KNOWN_SPYWARE,
        DangerKind.KNOWN_STALKERWARE,
        DangerKind.NETWORK_THREAT_FEED,
    )

    fun disposition(
        danger: Danger,
        shizukuChangeable: Boolean,
    ): ThreatDisposition = disposition(
        danger = danger,
        shizukuChangeable = shizukuChangeable,
        // Prefer the engine-stamped class (signer-aware); fall back
        // to AppRef-only classification for unstamped dangers
        // (USER is both the default stamp and a real class — a
        // system app stamped USER was never classified).
        systemClass = danger.app?.let { app ->
            if (app.isSystem &&
                danger.systemClass != com.appcontrol.pro.v2.domain.SystemAppClass.USER
            ) {
                danger.systemClass
            } else {
                SystemAppClassifier.classOf(app)
            }
        },
        // AppRef-only callers (streaming notifications) cannot run
        // the full OEM gate; they assume actionable and the scan
        // engine's final pass applies the gate with live evidence.
        oemActionable = true,
    )

    /**
     * Full disposition with classification + OEM actionability
     * (v2.1.2). [systemClass] null (no app) lists normally. OEM
     * malware is decided by the shared [ThreatCategoryClassifier]:
     * a weak feed hit stays a calm warning, a database match is
     * malware and always lists.
     */
    fun disposition(
        danger: Danger,
        shizukuChangeable: Boolean,
        systemClass: com.appcontrol.pro.v2.domain.SystemAppClass?,
        oemActionable: Boolean,
    ): ThreatDisposition {
        val app = danger.app ?: return ThreatDisposition.SHOW
        if (!app.isSystem) return ThreatDisposition.SHOW
        return when (systemClass) {
            com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED -> when {
                ThreatCategoryClassifier.isMalware(danger) -> ThreatDisposition.SHOW
                oemActionable -> ThreatDisposition.SHOW
                else -> ThreatDisposition.SUPPRESS
            }
            // Core / Google / unproven-origin system apps: the
            // original rule stands.
            else -> {
                // v2.1.3 (Jit): Android core components are NEVER
                // permission-flagged — Phone Services, Phone
                // management, dialer/contacts and other platform
                // parts hold telephony/contacts access by design.
                // Permission findings on core apps stay suppressed
                // even with Shizuku (producers no longer generate
                // them; this is the structural guarantee).
                // Behavior findings remain Shizuku-actionable.
                if (danger.kind in PermissionSeverityCap.PERMISSION_KINDS) {
                    return ThreatDisposition.SUPPRESS
                }
                // Shizuku connected → the system app can be disabled, so the
                // finding is actionable and lists normally.
                if (shizukuChangeable) return ThreatDisposition.SHOW
                if (ThreatCategoryClassifier.isMalware(danger)) {
                    ThreatDisposition.SYSTEM_NOTICE
                } else {
                    ThreatDisposition.SUPPRESS
                }
            }
        }
    }

    /**
     * Drops suppressed findings; notices stay (score counts them).
     * Kept dangers pass the permission severity cap (v2.1.3): a
     * permission finding can never leave this boundary at CRITICAL.
     */
    fun filter(
        dangers: List<Danger>,
        shizukuChangeable: Boolean,
    ): List<Danger> = PermissionSeverityCap.cappedAll(
        dangers.filter {
            disposition(it, shizukuChangeable) != ThreatDisposition.SUPPRESS
        },
    )

    /**
     * Filter with classification + per-danger OEM actionability
     * (v2.1.2 engine pass). Non-OEM dangers use the core rule.
     */
    fun filterWithOemDecisions(
        dangers: List<Danger>,
        shizukuChangeable: Boolean,
        systemClassOf: (Danger) -> com.appcontrol.pro.v2.domain.SystemAppClass?,
        oemActionable: (Danger) -> Boolean,
    ): List<Danger> = PermissionSeverityCap.cappedAll(
        dangers.filter { danger ->
            disposition(
                danger, shizukuChangeable, systemClassOf(danger), oemActionable(danger),
            ) != ThreatDisposition.SUPPRESS
        },
    )
}

/**
 * Legitimate device-admin allowlist (Jit, 8 Dec 2026 00:00): Google
 * Find My Device and similar must never be flagged for holding
 * admin. Verification is package + origin + signer:
 *  - the package must be in the curated list,
 *  - it must be a system app OR installed by Google Play (a
 *    sideloaded same-package impostor fails here),
 *  - the signing certificate subject must name the expected
 *    organization (spoof protection: right package, wrong signer
 *    → flagged).
 *
 * Relation to the trusted-apps rule (v2.1.2, [TrustedList]):
 * the Google entries here are subsumed by cert-SHA-256
 * verification — a TRUSTED verdict is stricter than the
 * subject-token check, and the scan engine accepts either.
 * The OEM find-my-phone entries remain allowlist-only (their
 * certs are not in the trusted list). No conflict: both
 * mechanisms only ever *suppress* a device-admin warning for
 * a verified legitimate admin holder.
 */
object AdminAllowlist {

    data class Entry(
        val packageName: String,
        /** Lowercase tokens expected in the signer certificate subject. */
        val signerTokens: List<String>,
    )

    val ENTRIES: List<Entry> = listOf(
        // Google Find My Device
        Entry("com.google.android.apps.adm", listOf("google")),
        // Google Play services (admin components: Find My Device, security)
        Entry("com.google.android.gms", listOf("google")),
        // Google Play Protect / Play Store device-admin components
        Entry("com.android.vending", listOf("google", "android")),
        // Vivo find-my-phone / anti-theft components
        Entry("com.vivo.findmyphone", listOf("vivo", "bbk")),
        Entry("com.vivo.vivotheft", listOf("vivo", "bbk")),
        Entry("com.bbk.findmyphone", listOf("vivo", "bbk")),
        // Xiaomi Find Device
        Entry("com.xiaomi.finddevice", listOf("xiaomi")),
        // Samsung Find My Mobile
        Entry("com.samsung.android.fmm", listOf("samsung")),
        // Oppo/OnePlus Find My Phone
        Entry("com.coloros.findmyphone", listOf("oppo", "coloros", "oneplus")),
        Entry("com.oneplus.findmyphone", listOf("oneplus", "oppo")),
    )

    private const val PLAY_INSTALLER = "com.android.vending"

    fun isAllowlisted(
        packageName: String,
        isSystemApp: Boolean,
        installer: String?,
        signerSubject: String?,
    ): Boolean {
        val entry = ENTRIES.firstOrNull { it.packageName == packageName }
            ?: return false
        // Origin: system apps and Play installs only. A sideloaded
        // same-package impostor is flagged.
        if (!isSystemApp && installer != PLAY_INSTALLER) return false
        // Signer: subject must name the expected organization. When
        // the subject is unreadable, only system apps pass (their
        // origin is the platform image itself). Token matching is
        // shared with the OEM classifier / trusted-apps checks
        // (SignerTokens) so a signer means the same everywhere.
        if (signerSubject.isNullOrBlank()) return isSystemApp
        return entry.signerTokens.any { token -> SignerTokens.matches(signerSubject, token) }
    }

    /** Convenience over scan signals. */
    fun isAllowlisted(app: AppRef, signals: AppSignals?): Boolean = isAllowlisted(
        packageName = app.packageName,
        isSystemApp = app.isSystem,
        installer = app.installer,
        signerSubject = signals?.signerSubject,
    )
}
