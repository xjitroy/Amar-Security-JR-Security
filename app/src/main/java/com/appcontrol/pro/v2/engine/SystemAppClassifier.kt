package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.SystemAppClass

/**
 * OEM-vs-AOSP system-app classification (v2.1.2, Jit 8 Dec 2026
 * 01:28): Android core apps stay silent for permission findings,
 * while phone-maker (OEM) preinstalled apps are monitored and
 * actionable. The two are distinguished by signer + install origin
 * evidence, never by `FLAG_SYSTEM` alone:
 *
 *  1. Signing-certificate subject — an OEM organization token
 *     (vivo/bbk, xiaomi, samsung, oppo/coloros, …) is the strongest
 *     OEM signal; a Google/Android subject marks Google/AOSP.
 *  2. Package namespace — OEM namespaces (`com.vivo.*`,
 *     `com.miui.*`, …) vs AOSP/Google namespaces (`com.android.*`,
 *     `com.google.*`, `android.*`).
 *  3. Install origin — the partition in `sourceDir`: `/apex/` is
 *     always AOSP/Google; `/product/` and `/odm/` preloads that
 *     are neither AOSP nor Google namespaces are OEM preloads.
 *  4. Anything unproven stays [SystemAppClass.UNKNOWN_SYSTEM] and
 *     is treated as core (silent): Amar never accuses a platform
 *     component it cannot distinguish from Android itself.
 *
 * [SignerTokens] is the shared signer-matching utility: the
 * trusted-apps exemption (package + signer) and the admin
 * allowlist match signers through the same token rules, so a
 * signer is interpreted identically everywhere.
 *
 * Pure: no Android, no I/O, fully unit-tested.
 */
object SignerTokens {

    /**
     * Lowercase organization tokens expected in an OEM signing
     * certificate subject. Matching is token-based (see [matches]):
     * "bbk" matches `O=BBK Electronics` but not a random substring
     * of an unrelated word.
     */
    val OEM_TOKENS: List<String> = listOf(
        "vivo", "bbk", "iqoo",
        "xiaomi", "miui", "redmi", "poco",
        "samsung",
        "oppo", "coloros", "oneplus", "realme", "oplus",
        "huawei", "honor",
        "motorola", "lenovo",
        "asus",
        "sony", "sonyericsson",
        "lge", "lg electronics",
        "htc",
        "nokia", "hmd",
        "transsion", "tecno", "infinix", "itel",
        "micromax", "lava", "karbonn", "intex",
        "coolpad", "zte", "nubia", "meizu", "flyme",
        "smartisan", "tcl", "alcatel", "wiko",
        "nothing",
    )

    /** Tokens marking a Google-signed certificate. */
    val GOOGLE_TOKENS: List<String> = listOf("google")

    /** Tokens marking an AOSP platform-signed certificate. */
    val AOSP_TOKENS: List<String> = listOf("android")

    /**
     * True when [subject] contains [token] as a whole word (or as a
     * multi-word phrase). Subjects look like
     * `CN=Android, O=Google Inc., L=Mountain View, C=US`; splitting
     * on non-alphanumerics keeps "vivo" from matching inside an
     * unrelated longer word.
     */
    fun matches(subject: String?, token: String): Boolean {
        if (subject.isNullOrBlank() || token.isBlank()) return false
        val normalized = subject.lowercase()
        val needle = token.lowercase().trim()
        if (needle.contains(' ')) return needle in normalized
        return normalized.split(Regex("[^a-z0-9]+")).any { it == needle }
    }

    /** First token from [tokens] matching [subject], or null. */
    fun firstMatch(subject: String?, tokens: List<String>): String? =
        tokens.firstOrNull { matches(subject, it) }

    fun isOemSigner(subject: String?): Boolean = firstMatch(subject, OEM_TOKENS) != null

    fun isGoogleSigner(subject: String?): Boolean = firstMatch(subject, GOOGLE_TOKENS) != null

    fun isAospSigner(subject: String?): Boolean =
        firstMatch(subject, AOSP_TOKENS) != null && !isGoogleSigner(subject)
}

/**
 * Evidence the classifier reasons over. [signerSubject] and
 * [sourceDir] come from scan signals when available; the
 * AppRef-only path (streaming notifications, history entries)
 * classifies from package + system flag alone and stays
 * conservative.
 */
data class SystemAppEvidence(
    val packageName: String,
    val isSystem: Boolean,
    val signerSubject: String? = null,
    val sourceDir: String? = null,
    val installer: String? = null,
    val isUpdatedSystemApp: Boolean = false,
)

/** Classification result with the human-readable reason (evidence strings, tests). */
data class SystemAppClassification(
    val systemClass: SystemAppClass,
    val reason: String,
)

object SystemAppClassifier {

    /** OEM package namespaces (prefix match, dot-boundary aware). */
    val OEM_PACKAGE_PREFIXES: List<String> = listOf(
        "com.vivo", "com.bbk", "com.iqoo",
        "com.xiaomi", "com.miui", "com.redmi", "com.poco",
        "com.samsung", "com.sec", "com.samsung.android",
        "com.oppo", "com.coloros", "com.oneplus", "com.realme", "com.oplus",
        "com.huawei", "com.hihonor",
        "com.motorola", "com.lenovo",
        "com.asus",
        "com.sonyericsson", "com.sonymobile", "com.sony",
        "com.lge", "com.lg",
        "com.htc",
        "com.nokia", "com.hmdglobal",
        "com.transsion", "com.tecno", "com.infinix", "com.itel",
        "com.micromax", "com.lava", "com.karbonn", "com.intex",
        "com.coolpad", "com.zte", "com.nubia", "com.meizu", "com.flyme",
        "com.smartisan", "com.tcl", "com.alcatel", "com.wiko",
        "com.nothing",
        // OEM service namespaces that ship outside the brand prefix:
        "com.qualcomm", "com.qti", "com.mediatek", "com.mtk",
    )

    /** AOSP/Google package namespaces. */
    val AOSP_PACKAGE_PREFIXES: List<String> = listOf(
        "com.android", "android", "com.google.android", "com.google",
        "com.google.android.apps",
    )

    fun classify(evidence: SystemAppEvidence): SystemAppClassification {
        val pkg = evidence.packageName
        if (!evidence.isSystem) {
            return SystemAppClassification(SystemAppClass.USER, "user-installed app")
        }
        val subject = evidence.signerSubject
        val sourceDir = evidence.sourceDir.orEmpty()

        // APEX modules are AOSP/Google platform components, never OEM bloat.
        if (sourceDir.startsWith("/apex/")) {
            return SystemAppClassification(
                SystemAppClass.AOSP_CORE, "APEX platform module ($sourceDir)",
            )
        }
        // AOSP platform components (Settings, Phone Services,
        // Contacts Storage, Shell, Fused Location, Passpoint…)
        // are core on EVERY build: OEMs sign the platform with
        // their own platform key, so an OEM signer subject on
        // com.android.settings proves build origin, not bloat.
        // The OEM-signer rule below must never reclassify a
        // platform component as a monitorable OEM app (v2.1.4:
        // Jit's 10:50 IST screenshot listed Settings, Phone
        // Services, Contacts Storage, Fused Location, Passpoint
        // and Shell as dangers on a Vivo build).
        if (isPlatformComponent(pkg)) {
            return SystemAppClassification(
                SystemAppClass.AOSP_CORE, "AOSP platform component ($pkg)",
            )
        }
        // 1. Signer: OEM organization wins over every other signal
        //    (OEMs occasionally sign forked com.android.* packages).
        SignerTokens.firstMatch(subject, SignerTokens.OEM_TOKENS)?.let { token ->
            return SystemAppClassification(
                SystemAppClass.OEM_PREINSTALLED,
                "OEM signer (subject token '$token')",
            )
        }
        // 2. Package namespace: OEM namespaces are OEM even when the
        //    signer subject is unreadable.
        oemPackagePrefix(pkg)?.let { prefix ->
            // Chipset-vendor service packages (Qualcomm/MediaTek) are
            // platform plumbing, not user-facing bloat: keep them
            // core-silent unless the signer proved an OEM brand.
            if (prefix in CHIPSET_PREFIXES) {
                return SystemAppClassification(
                    SystemAppClass.AOSP_CORE,
                    "chipset-vendor platform service ($prefix)",
                )
            }
            return SystemAppClassification(
                SystemAppClass.OEM_PREINSTALLED,
                "OEM package namespace ($prefix)",
            )
        }
        // 3. Signer: Google / AOSP platform.
        if (SignerTokens.isGoogleSigner(subject)) {
            return SystemAppClassification(
                if (pkg.startsWith("com.google")) {
                    SystemAppClass.GOOGLE_SYSTEM
                } else {
                    SystemAppClass.AOSP_CORE
                },
                "Google signer",
            )
        }
        if (SignerTokens.isAospSigner(subject)) {
            return SystemAppClassification(
                SystemAppClass.AOSP_CORE, "AOSP platform signer",
            )
        }
        // 4. Package namespace: AOSP/Google.
        if (pkg.startsWith("com.google")) {
            return SystemAppClassification(
                SystemAppClass.GOOGLE_SYSTEM, "Google package namespace",
            )
        }
        if (isAospPackage(pkg)) {
            return SystemAppClassification(
                SystemAppClass.AOSP_CORE, "AOSP package namespace",
            )
        }
        // 5. Install origin: /product and /odm preloads that are
        //    neither AOSP nor Google namespaces are OEM preloads
        //    (the partitions OEMs ship their apps in). /vendor holds
        //    HAL/platform services — core-silent.
        val partition = partitionOf(sourceDir)
        return when (partition) {
            "product", "odm" -> SystemAppClassification(
                SystemAppClass.OEM_PREINSTALLED,
                "OEM preload partition (/$partition)",
            )
            "vendor" -> SystemAppClassification(
                SystemAppClass.AOSP_CORE, "vendor platform partition",
            )
            else -> SystemAppClassification(
                SystemAppClass.UNKNOWN_SYSTEM,
                "system app with unproven origin — treated as core",
            )
        }
    }

    fun classify(app: AppRef, signals: AppSignals?): SystemAppClassification = classify(
        SystemAppEvidence(
            packageName = app.packageName,
            isSystem = app.isSystem,
            signerSubject = signals?.signerSubject,
            sourceDir = signals?.sourceDir,
            installer = app.installer,
            isUpdatedSystemApp = signals?.isUpdatedSystemApp ?: false,
        ),
    )

    /** AppRef-only classification (no signals): package + system flag. */
    fun classify(app: AppRef): SystemAppClassification = classify(app, null)

    fun classOf(app: AppRef, signals: AppSignals?): SystemAppClass =
        classify(app, signals).systemClass

    fun classOf(app: AppRef): SystemAppClass = classify(app).systemClass

    private val CHIPSET_PREFIXES = setOf("com.qualcomm", "com.qti", "com.mediatek", "com.mtk")

    /**
     * AOSP platform-component packages: system services,
     * content providers and platform plumbing that ship in
     * every Android build. User-facing OEM apps (dialer,
     * gallery, music, browser forks) are deliberately absent —
     * those stay monitorable and are judged by purpose +
     * actionability. A platform package can only exist as a
     * system app (the platform signature protects it), so
     * package identity is decisive evidence here.
     */
    val PLATFORM_COMPONENT_PACKAGES: Set<String> = setOf(
        "android",
        "com.android.settings",
        "com.android.settings.intelligence",
        "com.android.phone",
        "com.android.shell",
        "com.android.systemui",
        "com.android.location.fused",
        "com.android.documentsui",
        "com.android.externalstorage",
        "com.android.keychain",
        "com.android.certinstaller",
        "com.android.packageinstaller",
        "com.android.permissioncontroller",
        "com.android.managedprovisioning",
        "com.android.defcontainer",
        "com.android.backupconfirm",
        "com.android.mtp",
        "com.android.nfc",
        "com.android.bluetooth",
        "com.android.inputdevices",
        "com.android.wallpaperbackup",
        "com.android.sharedstoragebackup",
        "com.android.localtransport",
        "com.android.dynsystem",
        "com.android.ons",
        "com.android.carrierconfig",
        "com.android.stk",
        "com.android.cellbroadcastreceiver",
        "com.android.emergency",
        "com.android.printspooler",
        "com.android.bips",
        "com.android.captiveportallogin",
        "com.android.pacprocessor",
        "com.android.proxyhandler",
        "com.android.vpndialogs",
        // Companion Device Manager: AOSP companion-device
        // service UI (platform plumbing like vpndialogs) —
        // Jit, 9 Dec 2026: listed as a threat on Vivo because
        // the OEM-signer rule ran before this check.
        "com.android.companiondevicemanager",
        // CTS shim packages (compatibility test plumbing, core
        // on every build — #13 regression set).
        "com.android.cts.priv.ctsshim",
        "com.android.cts.ctsshim",
        "com.android.traceur",
        "com.android.statementservice",
        "com.android.simappdialog",
        "com.android.se",
        "com.android.dreams.basic",
        "com.android.dreams.phototable",
    )

    /** Platform-component package prefixes (providers, servers, Wi-Fi/Passpoint). */
    val PLATFORM_COMPONENT_PREFIXES: List<String> = listOf(
        "com.android.providers",
        "com.android.server",
        "com.android.wifi",
        "com.android.hotspot2",
        "com.android.location",
        "com.android.uwb",
        "com.android.threadnetwork",
        "com.android.ranging",
    )

    /** True for AOSP platform components on any build (see above). */
    fun isPlatformComponent(packageName: String): Boolean =
        packageName in PLATFORM_COMPONENT_PACKAGES ||
            PLATFORM_COMPONENT_PREFIXES.any { prefix ->
                packageName == prefix || packageName.startsWith("$prefix.")
            }

    private fun oemPackagePrefix(pkg: String): String? =
        OEM_PACKAGE_PREFIXES.firstOrNull { prefix ->
            pkg == prefix || pkg.startsWith("$prefix.")
        }

    private fun isAospPackage(pkg: String): Boolean =
        pkg == "android" || pkg.startsWith("android.") ||
            pkg == "com.android" || pkg.startsWith("com.android.")

    /** First path segment of a sourceDir (`/system/product/app/...` → `product`). */
    fun partitionOf(sourceDir: String): String {
        val path = sourceDir.lowercase()
        return when {
            "/product/" in path || path.startsWith("/product/") -> "product"
            "/odm/" in path || path.startsWith("/odm/") -> "odm"
            "/vendor/" in path || path.startsWith("/vendor/") -> "vendor"
            "/system_ext/" in path -> "system_ext"
            "/apex/" in path -> "apex"
            "/system/" in path || path.startsWith("/system/") -> "system"
            else -> ""
        }
    }
}

/**
 * Which granted permissions can actually be removed (v2.1.2 OEM
 * actionability). Only runtime (dangerous-protection) permissions
 * have a working Settings toggle / `pm revoke`; signature and
 * privileged permissions are fixed by the platform. The Android
 * layer fills [AppSignals.removablePermissions] from
 * `PermissionInfo.protectionLevel`; this pure fallback covers
 * signal maps built without it (tests, history entries).
 */
object PermissionRemovability {

    /** Well-known runtime permissions (fallback when protection levels are unknown). */
    val KNOWN_RUNTIME_PERMISSIONS: Set<String> = setOf(
        "android.permission.READ_CALENDAR", "android.permission.WRITE_CALENDAR",
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS",
        "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.ACCESS_MEDIA_LOCATION",
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_PHONE_STATE", "android.permission.READ_PHONE_NUMBERS",
        "android.permission.CALL_PHONE", "android.permission.READ_CALL_LOG",
        "android.permission.WRITE_CALL_LOG", "android.permission.ADD_VOICEMAIL",
        "android.permission.USE_SIP", "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.ANSWER_PHONE_CALLS", "android.permission.ACCEPT_HANDOVER",
        "android.permission.BODY_SENSORS", "android.permission.BODY_SENSORS_BACKGROUND",
        "android.permission.SEND_SMS", "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS", "android.permission.RECEIVE_WAP_PUSH",
        "android.permission.RECEIVE_MMS",
        "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO", "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
        "android.permission.POST_NOTIFICATIONS",
        "android.permission.BLUETOOTH_ADVERTISE", "android.permission.BLUETOOTH_CONNECT",
        "android.permission.BLUETOOTH_SCAN", "android.permission.NEARBY_WIFI_DEVICES",
        "android.permission.UWB_RANGING",
        "android.permission.ACTIVITY_RECOGNITION",
        "android.permission.USE_EXACT_ALARM",
        "android.permission.USE_BIOMETRIC", "android.permission.USE_FINGERPRINT",
        // NOT runtime-revocable (v2.1.4): special app access
        // (SYSTEM_ALERT_WINDOW, REQUEST_INSTALL_PACKAGES,
        // MANAGE_EXTERNAL_STORAGE, SCHEDULE_EXACT_ALARM, BIND_*)
        // is appop/signature controlled — `pm revoke` cannot
        // remove it and the Permissions page has no toggle for
        // it. Those live in [SpecialAccess] with their own
        // changeability rules.
    )

    /**
     * Removable subset of [grantedPermissions]: the signal-provided
     * set when gathered (authoritative, from protection levels —
     * including an authoritative EMPTY set, v2.1.4), else the
     * known-runtime fallback.
     */
    fun removableOf(signals: AppSignals?): Set<String> {
        if (signals == null) return emptySet()
        // System/policy-fixed grants (Jit, 9 Dec 2026): a
        // privileged default grant carries SYSTEM_FIXED — its
        // Settings toggle is disabled and `pm revoke` cannot
        // remove it, so it is never "removable" even though
        // the permission's protection level is dangerous.
        val base = if (signals.removablePermissionsKnown ||
            signals.removablePermissions.isNotEmpty()
        ) {
            signals.removablePermissions.intersect(signals.grantedPermissions)
        } else {
            signals.grantedPermissions.intersect(KNOWN_RUNTIME_PERMISSIONS)
        }
        return base - signals.fixedPermissions
    }

    /** Sensitive + removable: the permissions "Remove permission" targets. */
    fun removableSensitiveOf(signals: AppSignals?): Set<String> =
        removableOf(signals).intersect(ScanThresholds.SENSITIVE_PERMISSIONS)
}
