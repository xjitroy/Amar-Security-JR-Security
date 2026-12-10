package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.behavior.AppBehaviorInput
import com.appcontrol.pro.v2.behavior.BehaviorRules
import com.appcontrol.pro.v2.behavior.DayValues
import com.appcontrol.pro.v2.behavior.PermissionGrant
import com.appcontrol.pro.v2.behavior.Sensitivity
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Context-aware permission verification (v2.1.3, Jit 8 Dec 2026):
 * precision corpus + regression tests.
 *
 * The corpus mirrors Jit's phone: legitimate banking/UPI, telecom,
 * shopping, assistant and system-component apps that the old
 * heuristic flagged as red threats, plus known-bad patterns that
 * must still warn. A test-only replica of the OLD heuristic
 * (context-free combos + the removed Rust "Sensitive Permission
 * Exposure" rule + old sideload/accessibility/admin producers)
 * measures false positives/negatives before vs after.
 */
class PermissionVerificationTest {

    private val play = "com.android.vending"
    private val mb = 1024L * 1024
    private val nowMs = 1_800_000_000_000L

    private fun app(
        pkg: String,
        label: String,
        system: Boolean = false,
        installer: String? = play,
    ): AppRef = AppRef(
        packageName = pkg, label = label, uid = 10123, isSystem = system,
        versionCode = 1, installer = installer, firstInstallMs = 0,
        lastUpdateMs = 0, hasLauncher = true,
    )

    private fun signals(
        pkg: String,
        granted: Set<String> = emptySet(),
        signerSubject: String = "",
        sourceDir: String? = "/data/app/$pkg/base.apk",
        targetSdk: Int = 35,
        accessibility: Boolean = false,
        admin: Boolean = false,
        listener: Boolean = false,
        overlay: Boolean = false,
        defaultSms: Boolean = false,
        defaultDialer: Boolean = false,
        defaultLauncher: Boolean = false,
        canInstall: Boolean = false,
        removable: Set<String> = emptySet(),
        removableKnown: Boolean = false,
        updatedSystemApp: Boolean = false,
        enabled: Boolean = true,
        persistent: Boolean = false,
    ): AppSignals = AppSignals(
        packageName = pkg,
        grantedPermissions = granted,
        requestedPermissions = granted,
        isAccessibilityEnabled = accessibility,
        isDeviceAdminEnabled = admin,
        isNotificationListenerEnabled = listener,
        hasOverlayAccess = overlay,
        isDebuggable = false,
        targetSdk = targetSdk,
        hasLauncher = true,
        signingDigest = "digest-$pkg",
        previousSigningDigest = null,
        sourceDir = sourceDir,
        splitCount = 0,
        isDefaultSms = defaultSms,
        isDefaultDialer = defaultDialer,
        isDefaultLauncher = defaultLauncher,
        isActiveIme = false,
        signerSubject = signerSubject,
        isUpdatedSystemApp = updatedSystemApp,
        isPersistent = persistent,
        removablePermissions = removable,
        removablePermissionsKnown = removableKnown,
        canInstallPackages = canInstall,
        isEnabled = enabled,
    )

    private fun perms(vararg names: String): Set<String> =
        names.map { "android.permission.$it" }.toSet()

    private data class Case(
        val name: String,
        val app: AppRef,
        val signals: AppSignals,
        val extra: AppContextSignals = AppContextSignals.EMPTY,
    ) {
        val context: PermissionContext get() = PermissionContext.of(app, signals, extra)
    }

    // -- Legitimate corpus: must NOT flag ------------------------------------

    private fun legitimateCases(): List<Case> = listOf(
        Case(
            "PhonePe-like UPI",
            app("com.phonepe.app", "PhonePe"),
            signals(
                "com.phonepe.app",
                perms("READ_SMS", "RECEIVE_SMS", "READ_CONTACTS", "READ_PHONE_STATE", "CAMERA", "INTERNET", "USE_BIOMETRIC", "POST_NOTIFICATIONS"),
                signerSubject = "CN=PhonePe, O=PhonePe Private Limited",
            ),
        ),
        Case(
            "Paytm Business-like",
            app("com.paytm.business", "Paytm for Business"),
            signals(
                "com.paytm.business",
                perms("READ_SMS", "READ_PHONE_STATE", "CAMERA", "ACCESS_FINE_LOCATION", "INTERNET", "POST_NOTIFICATIONS"),
                signerSubject = "CN=Paytm, O=ONE 97 COMMUNICATIONS LIMITED",
            ),
        ),
        Case(
            "Navi-like (Play App Signing cert)",
            app("com.naviapp", "Navi: UPI, Payments, Insurance"),
            signals(
                "com.naviapp",
                perms("READ_SMS", "READ_CALL_LOG", "READ_CONTACTS", "READ_PHONE_STATE", "CAMERA", "ACCESS_FINE_LOCATION", "INTERNET", "POST_NOTIFICATIONS"),
                signerSubject = "CN=Android, O=Google Inc.",
            ),
        ),
        Case(
            "novio-like",
            app("com.novio.customer", "novio - UPI Credit Card"),
            signals(
                "com.novio.customer",
                perms("READ_SMS", "READ_CONTACTS", "READ_PHONE_STATE", "CAMERA", "INTERNET"),
                signerSubject = "CN=Credilio, O=Credilio Financial Technologies",
            ),
        ),
        Case(
            "MyJio-like telecom",
            app("com.jio.myjio", "MyJio"),
            signals(
                "com.jio.myjio",
                perms("READ_SMS", "READ_PHONE_STATE", "READ_CALL_LOG", "READ_CONTACTS", "ACCESS_FINE_LOCATION", "INTERNET", "POST_NOTIFICATIONS"),
                signerSubject = "CN=Sameer Anand, O=jio",
            ),
        ),
        Case(
            "Kotak811-like banking",
            app("com.kotak811mobilebankingapp.instantsavingsupiscanandpayrecharge", "Kotak811"),
            signals(
                "com.kotak811mobilebankingapp.instantsavingsupiscanandpayrecharge",
                perms("READ_SMS", "READ_CONTACTS", "READ_PHONE_STATE", "CAMERA", "INTERNET", "USE_BIOMETRIC"),
                signerSubject = "CN=Kotak, O=Kotak Mahindra Bank",
            ),
        ),
        Case(
            "IPPB-like banking",
            app("com.iexceed.appzillon.ippbMB", "IPPB Mobile Banking"),
            signals(
                "com.iexceed.appzillon.ippbMB",
                perms("SEND_SMS", "READ_SMS", "READ_PHONE_STATE", "READ_CONTACTS", "CAMERA", "ACCESS_FINE_LOCATION", "INTERNET", "USE_BIOMETRIC"),
                signerSubject = "CN=IPPB, O=India Post Payments Bank",
            ),
        ),
        Case(
            "Amazon India-like shopping",
            app("in.amazon.mShop.android.shopping", "Amazon India"),
            signals(
                "in.amazon.mShop.android.shopping",
                perms("ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "CAMERA", "READ_CONTACTS", "RECORD_AUDIO", "RECEIVE_SMS", "INTERNET", "POST_NOTIFICATIONS"),
                signerSubject = "CN=Amazon Services LLC, O=Amazon Services LLC",
            ),
        ),
        Case(
            "BookMyShow-like ticketing",
            app("com.bt.bms", "BookMyShow"),
            signals(
                "com.bt.bms",
                perms("ACCESS_BACKGROUND_LOCATION", "ACCESS_FINE_LOCATION", "CAMERA", "RECORD_AUDIO", "INTERNET", "POST_NOTIFICATIONS"),
                signerSubject = "CN=BookMyShow, O=Bigtree Entertainment Pvt. Ltd.",
            ),
        ),
        Case(
            "Muse-like assistant (category wired)",
            app("com.facebook.aura", "Muse from Meta"),
            signals(
                "com.facebook.aura",
                perms("RECORD_AUDIO", "CAMERA", "READ_CONTACTS", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "INTERNET", "POST_NOTIFICATIONS"),
                signerSubject = "CN=Meta Platforms Inc., O=Meta Platforms Inc.",
                listener = true,
            ),
            extra = AppContextSignals(androidCategory = 7), // PRODUCTIVITY
        ),
        Case(
            "Google Dialer user app (dialer role)",
            app("com.google.android.dialer", "Phone"),
            signals(
                "com.google.android.dialer",
                perms("READ_CONTACTS", "READ_CALL_LOG", "READ_PHONE_STATE", "CALL_PHONE", "INTERNET"),
                signerSubject = "CN=Android, O=Google Inc.",
                defaultDialer = true,
            ),
        ),
        Case(
            "Phone Services (AOSP core)",
            app("com.android.phone", "Phone Services", system = true, installer = null),
            signals(
                "com.android.phone",
                perms("READ_SMS", "READ_PHONE_STATE", "INTERNET"),
                signerSubject = "CN=Android, O=Google Inc.",
                sourceDir = "/system/priv-app/TeleService/base.apk",
            ),
        ),
        Case(
            "Phone management (OEM telecom component)",
            app("com.vivo.phonemgmt", "Phone management", system = true, installer = null),
            signals(
                "com.vivo.phonemgmt",
                perms("READ_CONTACTS", "READ_PHONE_STATE", "READ_CALL_LOG", "SEND_SMS", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/PhoneMgmt/base.apk",
            ),
        ),
        Case(
            "WhatsApp-like messaging",
            app("com.whatsapp", "WhatsApp"),
            signals(
                "com.whatsapp",
                perms("READ_CONTACTS", "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "INTERNET", "POST_NOTIFICATIONS"),
                signerSubject = "CN=WhatsApp LLC, O=WhatsApp LLC",
            ),
        ),
        Case(
            "SMS-role app",
            app("com.example.smsapp", "Messages"),
            signals(
                "com.example.smsapp",
                perms("READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "INTERNET"),
                defaultSms = true,
            ),
        ),
        Case(
            "Game with normal permissions",
            app("com.example.racer", "Turbo Racer"),
            signals(
                "com.example.racer",
                perms("INTERNET", "POST_NOTIFICATIONS", "RECORD_AUDIO"),
            ),
            extra = AppContextSignals(androidCategory = 0), // GAME
        ),
        Case(
            "OEM launcher (home role)",
            app("com.bbk.launcher2", "Launcher", system = true, installer = null),
            signals(
                "com.bbk.launcher2",
                perms("INTERNET", "SYSTEM_ALERT_WINDOW"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/Launcher/base.apk",
                overlay = true,
                defaultLauncher = true,
            ),
        ),
        Case(
            "Food-delivery app",
            app("com.example.foodfast", "FoodFast Delivery"),
            signals(
                "com.example.foodfast",
                perms("ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "CAMERA", "INTERNET", "POST_NOTIFICATIONS"),
                signerSubject = "CN=FoodFast, O=FoodFast Pvt Ltd",
            ),
        ),
        Case(
            "Accessibility tool (category wired)",
            app("com.example.voiceaccess", "Voice Access Helper"),
            signals(
                "com.example.voiceaccess",
                perms("INTERNET", "RECORD_AUDIO"),
                accessibility = true,
            ),
            extra = AppContextSignals(androidCategory = 8), // ACCESSIBILITY
        ),
        Case(
            "MDM / device manager (category wired)",
            app("com.example.mdm", "Company Device Manager"),
            signals(
                "com.example.mdm",
                perms("INTERNET", "READ_PHONE_STATE"),
                admin = true,
            ),
            extra = AppContextSignals(androidCategory = 7), // PRODUCTIVITY
        ),
        Case(
            "Banking app with voice payments (mic + bg location)",
            app("com.example.payfast", "PayFast UPI"),
            signals(
                "com.example.payfast",
                perms("READ_SMS", "READ_PHONE_STATE", "READ_CONTACTS", "RECORD_AUDIO", "ACCESS_BACKGROUND_LOCATION", "INTERNET"),
                signerSubject = "CN=PayFast, O=PayFast Bank",
            ),
        ),
        // -- v2.1.4 live cases (Jit's Vivo, 8 Dec 2026 09:24 IST) --
        Case(
            "AlphaCamera-like OEM camera (live)",
            app("com.vivo.alphacamera", "AlphaCamera", system = true, installer = null),
            signals(
                "com.vivo.alphacamera",
                perms("CAMERA", "RECORD_AUDIO", "SYSTEM_ALERT_WINDOW", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/AlphaCamera/base.apk",
                overlay = false,
                removable = perms("CAMERA", "RECORD_AUDIO"),
                removableKnown = true,
            ),
            extra = AppContextSignals(
                features = setOf("android.hardware.camera.any"),
                intentHints = setOf(IntentHint.IMAGE_CAPTURE, IntentHint.VIDEO_CAPTURE),
            ),
        ),
        Case(
            "Albums-like OEM gallery (live)",
            app("com.vivo.gallery", "Albums", system = true, installer = null),
            signals(
                "com.vivo.gallery",
                perms("SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/Albums/base.apk",
                overlay = false,
                canInstall = false,
                removableKnown = true,
            ),
            extra = AppContextSignals(
                intentHints = setOf(IntentHint.VIEW_IMAGE, IntentHint.APP_GALLERY_CATEGORY),
            ),
        ),
        Case(
            "AI Captions-like OEM captions (live)",
            app("com.vivo.aicaptions", "AI Captions", system = true, installer = null),
            signals(
                "com.vivo.aicaptions",
                perms("SYSTEM_ALERT_WINDOW", "RECORD_AUDIO", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/AICaptions/base.apk",
                overlay = false,
                removable = perms("RECORD_AUDIO"),
                removableKnown = true,
            ),
        ),
        // -- 10:50 IST screenshot regression set (8 Dec 2026) --
        // Vivo build: platform components signed with the OEM
        // platform key were listed as dangers (OEM-signer rule
        // reclassified them; Google-package preloads read as
        // "impostors"). All must stay silent.
        Case(
            "Contacts Storage (10:50 set)",
            app("com.android.providers.contacts", "Contacts Storage", system = true, installer = null),
            signals(
                "com.android.providers.contacts",
                perms("READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/system/priv-app/ContactsProvider/base.apk",
                removableKnown = true,
            ),
        ),
        Case(
            "Dialer (10:50 set)",
            app("com.android.dialer", "Dialer", system = true, installer = null),
            signals(
                "com.android.dialer",
                perms("CALL_PHONE", "READ_PHONE_STATE", "READ_CALL_LOG", "WRITE_CALL_LOG", "READ_CONTACTS", "RECORD_AUDIO", "ANSWER_PHONE_CALLS", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/priv-app/Dialer/base.apk",
                defaultDialer = true,
                removable = perms("CALL_PHONE", "READ_PHONE_STATE", "READ_CALL_LOG", "WRITE_CALL_LOG", "READ_CONTACTS", "RECORD_AUDIO", "ANSWER_PHONE_CALLS"),
                removableKnown = true,
            ),
        ),
        Case(
            "Edge Gallery (10:50 set)",
            app("com.vivo.gallery", "Edge Gallery", system = true, installer = null),
            signals(
                "com.vivo.gallery",
                perms("READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "SYSTEM_ALERT_WINDOW", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/Gallery/base.apk",
                overlay = false,
                removableKnown = true,
            ),
            extra = AppContextSignals(
                intentHints = setOf(IntentHint.VIEW_IMAGE, IntentHint.APP_GALLERY_CATEGORY),
            ),
        ),
        Case(
            "Files (10:50 set)",
            app("com.google.android.apps.nbu.files", "Files", system = true, installer = null),
            signals(
                "com.google.android.apps.nbu.files",
                perms("READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/Files/base.apk",
                removableKnown = true,
            ),
        ),
        Case(
            "Play Music (10:50 set)",
            app("com.google.android.music", "Play Music", system = true, installer = null),
            signals(
                "com.google.android.music",
                perms("READ_MEDIA_AUDIO", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/Music/base.apk",
                removableKnown = true,
            ),
        ),
        Case(
            "Fused Location (10:50 set)",
            app("com.android.location.fused", "Fused Location", system = true, installer = null),
            signals(
                "com.android.location.fused",
                perms("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/system/priv-app/FusedLocation/base.apk",
                removableKnown = true,
            ),
        ),
        Case(
            "Passpoint (10:50 set)",
            app("com.android.hotspot2", "Passpoint", system = true, installer = null),
            signals(
                "com.android.hotspot2",
                perms("ACCESS_WIFI_STATE", "CHANGE_WIFI_STATE", "ACCESS_FINE_LOCATION", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/system/priv-app/Hotspot2/base.apk",
                removableKnown = true,
            ),
        ),
        Case(
            "Phone Services (10:50 set)",
            app("com.android.phone", "Phone Services", system = true, installer = null),
            signals(
                "com.android.phone",
                perms("READ_PHONE_STATE", "CALL_PHONE", "SEND_SMS", "READ_SMS", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/system/priv-app/TeleService/base.apk",
                removableKnown = true,
            ),
        ),
        Case(
            "Phone management (10:50 set)",
            app("com.vivo.phone", "Phone management", system = true, installer = null),
            signals(
                "com.vivo.phone",
                perms("READ_PHONE_STATE", "CALL_PHONE", "READ_CALL_LOG", "ANSWER_PHONE_CALLS", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/priv-app/Phone/base.apk",
                removable = perms("READ_PHONE_STATE", "CALL_PHONE", "READ_CALL_LOG", "ANSWER_PHONE_CALLS"),
                removableKnown = true,
            ),
        ),
        Case(
            "Settings (10:50 set)",
            app("com.android.settings", "Settings", system = true, installer = null),
            signals(
                "com.android.settings",
                perms("READ_CONTACTS", "READ_SMS", "ACCESS_FINE_LOCATION", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/system/priv-app/Settings/base.apk",
                removableKnown = true,
            ),
        ),
        Case(
            "Shell (10:50 set)",
            app("com.android.shell", "Shell", system = true, installer = null),
            signals(
                "com.android.shell",
                perms("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/system/priv-app/Shell/base.apk",
                removableKnown = true,
            ),
        ),
    )

    // -- Bad corpus: must flag ------------------------------------------------

    private fun badCases(): List<Case> = listOf(
        Case(
            "Sideloaded spyware pattern (accessibility+overlay+SMS)",
            app("com.free.wallpapers.hd", "HD Wallpapers", installer = null),
            signals(
                "com.free.wallpapers.hd",
                perms("READ_SMS", "INTERNET", "SYSTEM_ALERT_WINDOW"),
                accessibility = true,
                overlay = true,
            ),
        ),
        Case(
            "Flashlight with SMS+contacts",
            app("com.bright.flashlight", "Bright Flashlight"),
            signals(
                "com.bright.flashlight",
                perms("READ_SMS", "READ_CONTACTS", "CAMERA", "INTERNET"),
            ),
        ),
        Case(
            "Game with SMS+call-log+device-admin",
            app("com.example.puzzlequest", "Puzzle Quest"),
            signals(
                "com.example.puzzlequest",
                perms("READ_SMS", "READ_CALL_LOG", "INTERNET"),
                admin = true,
            ),
            extra = AppContextSignals(androidCategory = 0), // GAME
        ),
        Case(
            "Spoofed BookMyShow (sideloaded, wrong signer)",
            app("com.bt.bms", "BookMyShow", installer = null),
            signals(
                "com.bt.bms",
                perms("READ_SMS", "READ_CONTACTS", "ACCESS_BACKGROUND_LOCATION", "INTERNET"),
                signerSubject = "CN=Android, O=Google Inc.",
            ),
        ),
        Case(
            "Sideloaded fake system update (admin+SMS)",
            app("com.system.update.service", "System Update", installer = "com.example.filemanager"),
            signals(
                "com.system.update.service",
                perms("SEND_SMS", "READ_SMS", "INTERNET"),
                admin = true,
            ),
        ),
        Case(
            "Unknown tracker (bg location+mic+contacts)",
            app("com.example.tracker", "Tracker"),
            signals(
                "com.example.tracker",
                perms("ACCESS_BACKGROUND_LOCATION", "RECORD_AUDIO", "READ_CONTACTS", "INTERNET"),
            ),
        ),
        Case(
            "Over-privileged unknown converter",
            app("com.free.pdfconverter", "PDF Converter"),
            signals(
                "com.free.pdfconverter",
                perms("READ_CONTACTS", "READ_SMS", "READ_CALL_LOG", "ACCESS_FINE_LOCATION", "INTERNET"),
            ),
        ),
        Case(
            "News app with SMS+contacts",
            app("com.example.dailynews", "Daily News"),
            signals(
                "com.example.dailynews",
                perms("READ_SMS", "READ_CONTACTS", "INTERNET", "POST_NOTIFICATIONS"),
            ),
            extra = AppContextSignals(androidCategory = 5), // NEWS
        ),
        // -- v2.1.4: OEM bloat with genuinely revocable risky access --
        Case(
            "OEM bloat with revocable SMS access",
            app("com.vivo.bloatnews", "Vivo News", system = true, installer = null),
            signals(
                "com.vivo.bloatnews",
                perms("READ_SMS", "READ_CONTACTS", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/BloatNews/base.apk",
                removable = perms("READ_SMS", "READ_CONTACTS"),
                removableKnown = true,
            ),
        ),
        Case(
            "OEM app with effective overlay + revocable SMS",
            app("com.vivo.promotion", "Promotions", system = true, installer = null),
            signals(
                "com.vivo.promotion",
                perms("READ_SMS", "SYSTEM_ALERT_WINDOW", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/Promotions/base.apk",
                overlay = true,
                removable = perms("READ_SMS"),
                removableKnown = true,
            ),
        ),
    )

    // -- Flag evaluation --------------------------------------------------------

    /** New model: any permission warning danger from the producers. */
    private fun oemInputsOf(
        case: Case,
        danger: Danger,
        device: DeviceCapabilities,
    ): OemWarningPolicy.OemInputs {
        val assessment = PermissionRiskModel.assess(case.app, case.signals, case.context)
        val availability = ActionAvailabilityResolver.resolve(
            case.app, case.signals,
            com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED, device,
        )
        return OemWarningPolicy.OemInputs(
            app = case.app,
            signals = case.signals,
            actionability = OemWarningPolicy.OemActionability(
                removableSensitivePermissions =
                    PermissionRemovability.removableOf(case.signals)
                        .intersect(ScanThresholds.SENSITIVE_PERMISSIONS),
                canRestrictBgData = case.app.uid >= 10000 &&
                    "android.permission.INTERNET" in case.signals.grantedPermissions &&
                    !case.signals.isPersistent,
                canDisableApp = availability.disableApp != null,
            ),
            availability = availability,
            flaggedPermissions = ScanThresholds.flaggedPermissionsOf(assessment),
            assessmentSupplied = true,
            hasComboHit = assessment.comboHits.isNotEmpty(),
            hasAnomalousRuntime = ScanThresholds.hasAnomalousRuntime(assessment),
            device = device,
        )
    }

    private fun flaggedNew(case: Case): Boolean =
        flaggedNew(case, DeviceCapabilities.DEFAULT)

    /**
     * New model end-to-end (v2.1.4): producers → OEM actionability
     * gate → excessive-permission generation. A system/OEM app
     * counts as flagged only when the gate lists it.
     */
    private fun flaggedNew(case: Case, device: DeviceCapabilities): Boolean {
        val contexts = mapOf(case.app.packageName to case.context)
        val appsByPkg = mapOf(case.app.packageName to case.app)
        val produced = mutableListOf<Danger>()
        ScanThresholds.comboDanger(case.app, case.signals, case.context, device)
            ?.let(produced::add)
        ScanThresholds.sideloadedDanger(case.app, case.signals, case.context, device)
            ?.let(produced::add)
        val a11y = if (case.signals.isAccessibilityEnabled) setOf(case.app.packageName) else emptySet()
        val overlay = if (case.signals.hasOverlayAccess) setOf(case.app.packageName) else emptySet()
        produced += ScanThresholds.accessibilityDangers(a11y, appsByPkg, overlay, contexts)
        val admins = if (case.signals.isDeviceAdminEnabled) setOf(case.app.packageName) else emptySet()
        produced += ScanThresholds.deviceAdminDangers(admins, appsByPkg, contexts) { false }

        val systemClass = SystemAppClassifier.classOf(case.app, case.signals)
        if (systemClass != com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED) {
            // Core/Google system apps: the engine's ThreatPolicy
            // suppresses permission findings (v2.1.4 platform
            // components included) — mirror that here.
            if (!case.app.isSystem) return produced.isNotEmpty()
            return ThreatPolicy.filter(produced, device.shizukuConnected).isNotEmpty()
        }
        val assessment = PermissionRiskModel.assess(case.app, case.signals, case.context)
        val availability = ActionAvailabilityResolver.resolve(
            case.app, case.signals, systemClass, device,
        )
        val inputs = OemWarningPolicy.OemInputs(
            app = case.app,
            signals = case.signals,
            actionability = OemWarningPolicy.OemActionability(
                removableSensitivePermissions =
                    PermissionRemovability.removableOf(case.signals)
                        .intersect(ScanThresholds.SENSITIVE_PERMISSIONS),
                canRestrictBgData = case.app.uid >= 10000 &&
                    "android.permission.INTERNET" in case.signals.grantedPermissions &&
                    !case.signals.isPersistent,
                canDisableApp = availability.disableApp != null,
            ),
            availability = availability,
            flaggedPermissions = ScanThresholds.flaggedPermissionsOf(assessment),
            assessmentSupplied = true,
            hasComboHit = assessment.comboHits.isNotEmpty(),
            hasAnomalousRuntime = ScanThresholds.hasAnomalousRuntime(assessment),
            device = device,
        )
        val listed = produced.any { danger ->
            OemWarningPolicy.decide(danger, inputs) is OemWarningPolicy.OemDecision.List
        }
        if (listed) return true
        val comboPkgs = produced
            .filter { it.kind == DangerKind.SENSITIVE_COMBO }
            .mapNotNull { it.app?.packageName }.toSet()
        if (case.app.packageName in comboPkgs) return false
        return OemWarningPolicy.excessivePermissionsDanger(inputs) != null
    }

    /** Test-only replica of the pre-v2.1.3 heuristic (Kotlin combos + Rust exposure + old producers). */
    private fun flaggedOld(case: Case): Boolean {
        val app = case.app
        val sig = case.signals
        val perms = sig.grantedPermissions
        val internet = "android.permission.INTERNET" in perms
        val sms = perms.any {
            it in setOf(
                "android.permission.READ_SMS",
                "android.permission.SEND_SMS",
                "android.permission.RECEIVE_SMS",
            )
        }
        val callLog = "android.permission.READ_CALL_LOG" in perms
        val mic = "android.permission.RECORD_AUDIO" in perms
        val bgLoc = "android.permission.ACCESS_BACKGROUND_LOCATION" in perms
        val oldCombo =
            (internet && sms && !sig.isDefaultSms) ||
                (internet && callLog && !sig.isDefaultDialer) ||
                (sig.isAccessibilityEnabled && sig.hasOverlayAccess) ||
                (sig.isAccessibilityEnabled && internet) ||
                (sig.isDeviceAdminEnabled && internet) ||
                (sig.isNotificationListenerEnabled && internet) ||
                (bgLoc && mic) ||
                (bgLoc && internet)
        val oldRustExposure = !app.isSystem && internet &&
            ("android.permission.READ_SMS" in perms || callLog)
        val sideloaded = !app.isSystem &&
            (app.installer == null || app.installer !in ScanThresholds.TRUSTED_INSTALLERS)
        val oldSideload = sideloaded && (
            perms.intersect(ScanThresholds.SENSITIVE_PERMISSIONS).isNotEmpty() ||
                sig.isAccessibilityEnabled || sig.isDeviceAdminEnabled ||
                sig.isNotificationListenerEnabled
            )
        val oldA11y = !app.isSystem && sig.isAccessibilityEnabled
        val oldAdmin = !app.isSystem && sig.isDeviceAdminEnabled
        return oldCombo || oldRustExposure || oldSideload || oldA11y || oldAdmin
    }

    @Test
    fun corpusPrecisionOldVsNew() {
        val legit = legitimateCases()
        val bad = badCases()
        val oldFp = legit.count { flaggedOld(it) }
        val newFp = legit.count { flaggedNew(it) }
        val oldFn = bad.count { !flaggedOld(it) }
        val newFn = bad.count { !flaggedNew(it) }
        println(
            "Permission corpus: legit=${legit.size} bad=${bad.size} " +
                "FP old=$oldFp new=$newFp; FN old=$oldFn new=$newFn",
        )
        println(
            "New-model FP cases: " +
                legit.filter { flaggedNew(it) }.map { it.name },
        )
        println(
            "New-model FN cases: " +
                bad.filter { !flaggedNew(it) }.map { it.name },
        )
        // The old heuristic flagged most legitimate apps on Jit's phone.
        assertTrue("old heuristic FP should be high (was $oldFp)", oldFp >= 15)
        // The new model: legitimate corpus clean, bad patterns still catch.
        assertEquals("new model false positives", 0, newFp)
        assertEquals("new model false negatives", 0, newFn)
        assertEquals("old model false negatives", 0, oldFn)
    }

    @Test
    fun legitimateAppsProduceNoPermissionThreats() {
        for (case in legitimateCases()) {
            assertNull(
                "${case.name} must not produce a combo danger",
                ScanThresholds.comboDanger(case.app, case.signals, case.context),
            )
            assertNull(
                "${case.name} must not produce a sideload danger",
                ScanThresholds.sideloadedDanger(case.app, case.signals, case.context),
            )
        }
    }

    @Test
    fun badPatternsWarnYellowNeverRed() {
        for (case in badCases()) {
            val danger = ScanThresholds.comboDanger(case.app, case.signals, case.context)
            assertNotNull("${case.name} must warn", danger)
            assertEquals(
                "${case.name} must be WARNING category (yellow)",
                ThreatCategory.WARNING,
                ThreatCategoryClassifier.categoryFor(danger!!),
            )
            assertTrue(
                "${case.name} must never be CRITICAL",
                danger.severity != DangerSeverity.CRITICAL,
            )
        }
    }

    @Test
    fun bankingAppHasNoScoreDeduction() {
        val case = legitimateCases().first { it.name.startsWith("PhonePe") }
        val dangers = listOfNotNull(
            ScanThresholds.comboDanger(case.app, case.signals, case.context),
            ScanThresholds.sideloadedDanger(case.app, case.signals, case.context),
        )
        assertEquals(100, ScoreEngine.score(dangers))
    }

    @Test
    fun warningExplainsAnomalousPermissionsAndPurpose() {
        val case = badCases().first { it.name.startsWith("Flashlight") }
        val danger = ScanThresholds.comboDanger(case.app, case.signals, case.context)!!
        // WHY: purpose + specific anomalous permissions in the reason.
        assertTrue(danger.reason.contains("utility", ignoreCase = true))
        assertTrue(danger.reason.contains("SMS", ignoreCase = true))
        assertTrue(danger.reason.contains("contacts", ignoreCase = true))
        // Inspectable score breakdown in evidence, in plain words
        // (v2.1.4): no raw permission ids or combo keys on the card.
        assertTrue(danger.evidence.contains("Risk score"))
        assertTrue(danger.evidence.contains("read your SMS messages"))
        assertTrue(danger.evidence.contains("one-time codes"))
        assertTrue(!danger.evidence.contains("READ_SMS"))
        assertTrue(!danger.evidence.contains("sms-internet"))
        // Fix actions target the removable anomalous permissions.
        assertEquals(
            listOf("android.permission.READ_CONTACTS", "android.permission.READ_SMS"),
            danger.targetPermissions,
        )
    }

    @Test
    fun sideloadedSpywareIsHighYellowWarning() {
        val case = badCases().first()
        val danger = ScanThresholds.comboDanger(case.app, case.signals, case.context)!!
        assertEquals(DangerSeverity.HIGH, danger.severity)
        assertEquals(ThreatCategory.WARNING, ThreatCategoryClassifier.categoryFor(danger))
        assertTrue(danger.evidence.contains("fake login prompts"))
        assertTrue(!danger.evidence.contains("accessibility-overlay"))
    }

    @Test
    fun systemTelephonyComponentsNeverListed() {
        val phoneServices = legitimateCases().first { it.name.startsWith("Phone Services") }
        val combo = Danger(
            id = "combo-com.android.phone", app = phoneServices.app,
            kind = DangerKind.SENSITIVE_COMBO, severity = DangerSeverity.MEDIUM,
            title = "t", reason = "r", evidence = "e", action = DangerAction.OPEN_SETTINGS,
        )
        // Even a hypothetical core combo is suppressed at the policy
        // boundary, with or without Shizuku.
        assertEquals(
            ThreatDisposition.SUPPRESS,
            ThreatPolicy.disposition(combo, shizukuChangeable = false),
        )
        assertEquals(
            ThreatDisposition.SUPPRESS,
            ThreatPolicy.disposition(combo, shizukuChangeable = true),
        )
        assertTrue(ThreatPolicy.filter(listOf(combo), shizukuChangeable = true).isEmpty())
    }

    /**
     * Live false positives from Jit's phone, 8 Dec 2026 08:50–08:55
     * IST (v2.1.2 "Suspicious application detected" warnings):
     * Kotak811, Navi, Paytm for Business ("sms-internet") and Phone
     * Services ("sms-internet, calllog-internet"), all with
     * accessibility/admin/listener/overlay = false. None may appear
     * as a permission threat in v2.1.3 (delta test sheet C6).
     */
    @Test
    fun liveFalsePositiveCasesDec08() {
        val liveCases = listOf(
            Case(
                "Kotak811 live",
                app("com.kotak811mobilebankingapp.instantsavingsupiscanandpayrecharge", "Kotak811"),
                signals(
                    "com.kotak811mobilebankingapp.instantsavingsupiscanandpayrecharge",
                    perms("READ_SMS", "RECEIVE_SMS", "READ_CONTACTS", "READ_PHONE_STATE", "CAMERA", "INTERNET", "USE_BIOMETRIC"),
                    signerSubject = "CN=Kotak, O=Kotak Mahindra Bank",
                ),
            ),
            Case(
                "Navi live",
                app("com.naviapp", "Navi: UPI, Payments, Insurance"),
                signals(
                    "com.naviapp",
                    perms("READ_SMS", "RECEIVE_SMS", "READ_CONTACTS", "READ_PHONE_STATE", "CAMERA", "INTERNET"),
                    signerSubject = "CN=Android, O=Google Inc.",
                ),
            ),
            Case(
                "Paytm for Business live",
                app("com.paytm.business", "Paytm for Business"),
                signals(
                    "com.paytm.business",
                    perms("READ_SMS", "RECEIVE_SMS", "READ_PHONE_STATE", "CAMERA", "ACCESS_FINE_LOCATION", "INTERNET"),
                    signerSubject = "CN=Paytm, O=ONE 97 COMMUNICATIONS LIMITED",
                ),
            ),
            Case(
                "Phone Services live",
                app("com.android.phone", "Phone Services", system = true, installer = null),
                signals(
                    "com.android.phone",
                    perms("READ_SMS", "READ_CALL_LOG", "READ_PHONE_STATE", "INTERNET"),
                    signerSubject = "CN=Android, O=Google Inc.",
                    sourceDir = "/system/priv-app/TeleService/base.apk",
                ),
            ),
        )
        for (case in liveCases) {
            assertNull(
                "${case.name}: combo danger must not fire",
                ScanThresholds.comboDanger(case.app, case.signals, case.context),
            )
            assertNull(
                "${case.name}: sideloaded danger must not fire",
                ScanThresholds.sideloadedDanger(case.app, case.signals, case.context),
            )
            val assessment = ScanThresholds.assessPermissionRisk(
                case.app, case.signals, case.context,
            )
            assertTrue(
                "${case.name}: band must not be WARNING (was ${assessment.band})",
                assessment.band != RiskBand.WARNING,
            )
        }
        // Phone Services stays silent at the policy boundary too.
        val phoneServices = liveCases.last()
        val hypothetical = Danger(
            id = "combo-com.android.phone", app = phoneServices.app,
            kind = DangerKind.SENSITIVE_COMBO, severity = DangerSeverity.MEDIUM,
            title = "t", reason = "r", evidence = "e", action = DangerAction.OPEN_SETTINGS,
        )
        assertEquals(
            ThreatDisposition.SUPPRESS,
            ThreatPolicy.disposition(hypothetical, shizukuChangeable = true),
        )
    }

    @Test
    fun permissionComboSeverityNeverCritical() {
        // Producer side: every corpus assessment caps at HIGH.
        for (case in legitimateCases() + badCases()) {
            val assessment = ScanThresholds.assessPermissionRisk(case.app, case.signals, case.context)
            assertTrue(assessment.severity != DangerSeverity.CRITICAL)
        }
        // Boundary side: a synthetic CRITICAL combo is capped.
        val synthetic = Danger(
            id = "combo-com.example.app", app = app("com.example.app", "Example"),
            kind = DangerKind.SENSITIVE_COMBO, severity = DangerSeverity.CRITICAL,
            title = "t", reason = "r", evidence = "e", action = null,
        )
        assertEquals(DangerSeverity.HIGH, PermissionSeverityCap.capped(synthetic).severity)
        // Malware is untouched by the cap.
        val malware = synthetic.copy(
            id = "offline:OFFLINE_MALWARE:com.example.app",
            kind = DangerKind.OFFLINE_MALWARE,
        )
        assertEquals(DangerSeverity.CRITICAL, PermissionSeverityCap.capped(malware).severity)
    }

    @Test
    fun dbMalwareStillRedForTrustedApp() {
        val list = TrustedList.parse(
            """
            {"listVersion":"test","googleCertSha256":[],"googlePrefixes":[],
             "entries":[{"package":"com.bt.bms","name":"BookMyShow","category":"entertainment",
             "certSha256":["d016b5d6df662c7ae92ba56805084cb242c111bd29dc4785a9dfd2254a9c1170"]}]}
            """.trimIndent(),
        )
        val bms = app("com.bt.bms", "BookMyShow")
        val malware = Danger(
            id = "offline:OFFLINE_MALWARE:com.bt.bms", app = bms,
            kind = DangerKind.OFFLINE_MALWARE, severity = DangerSeverity.CRITICAL,
            title = "Malware", reason = "r", evidence = "e", action = DangerAction.UNINSTALL_APP,
        )
        val outcome = TrustedPolicy.apply(
            dangers = listOf(malware),
            spoofCandidates = listOf(bms),
            verdictOf = {
                list.verdictFor(
                    it.packageName,
                    setOf("d016b5d6df662c7ae92ba56805084cb242c111bd29dc4785a9dfd2254a9c1170"),
                    it.isSystem,
                )
            },
            trustedNameOf = { list.entryFor(it)?.name },
        )
        val kept = outcome.dangers.first { it.kind == DangerKind.OFFLINE_MALWARE }
        assertEquals(ThreatCategory.MALWARE, ThreatCategoryClassifier.categoryFor(kept))
        assertEquals(DangerSeverity.CRITICAL, kept.severity)
    }

    @Test
    fun spoofedTrustedPackageStillFlagged() {
        val list = TrustedList.parse(
            """
            {"listVersion":"test","googleCertSha256":[],"googlePrefixes":[],
             "entries":[{"package":"com.bt.bms","name":"BookMyShow","category":"entertainment",
             "certSha256":["d016b5d6df662c7ae92ba56805084cb242c111bd29dc4785a9dfd2254a9c1170"]}]}
            """.trimIndent(),
        )
        val fake = app("com.bt.bms", "BookMyShow", installer = null)
        val outcome = TrustedPolicy.apply(
            dangers = emptyList(),
            spoofCandidates = listOf(fake),
            verdictOf = {
                list.verdictFor(it.packageName, setOf("a".repeat(64)), it.isSystem)
            },
            trustedNameOf = { list.entryFor(it)?.name },
        )
        val spoof = outcome.dangers.firstOrNull { it.id == "spoof-com.bt.bms" }
        assertNotNull("spoof danger expected", spoof)
        assertEquals(DangerSeverity.HIGH, spoof!!.severity)
        assertEquals(ThreatCategory.WARNING, ThreatCategoryClassifier.categoryFor(spoof))
    }

    @Test
    fun shippedPackVerifiesNewSignerEntries() {
        val candidates = listOf(
            File("src/main/assets/offline-db/trusted-apps.json"),
            File("app/src/main/assets/offline-db/trusted-apps.json"),
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: error("trusted-apps.json not found (cwd=${File(".").absolutePath})")
        val shipped = TrustedList.parse(file.readText())
        assertEquals("2026.12.08-2", shipped.listVersion)
        val verified = mapOf(
            "com.jio.myjio" to "fbbd7cc8e99bf58cdc03d6fc006b9dabfb5d2b7aea00b69dbcbc783a15aa455b",
            "com.bt.bms" to "d016b5d6df662c7ae92ba56805084cb242c111bd29dc4785a9dfd2254a9c1170",
            "com.facebook.aura" to "a16bbe0247a738bc8f09fef50d890dc177ec875a83a121f877329b1b89667e99",
            "in.amazon.mShop.android.shopping" to
                "2f19adeb284eb36f7f07786152b9a1d14b21653203ad0b04ebbf9c73ab6d7625",
        )
        for ((pkg, cert) in verified) {
            assertEquals(
                "$pkg must verify TRUSTED",
                TrustedVerdict.TRUSTED,
                shipped.verdictFor(pkg, setOf(cert), isSystemApp = false),
            )
            assertEquals(
                "$pkg with a wrong cert must be SPOOF",
                TrustedVerdict.SPOOF,
                shipped.verdictFor(pkg, setOf("b".repeat(64)), isSystemApp = false),
            )
        }
    }

    @Test
    fun behaviorPermissionChangeRespectsPurpose() {
        fun day(bgRx: Long): DayValues = DayValues(
            bgRxBytes = bgRx, bgTxBytes = 0, notifNew = 0, notifEvents = 0,
            wakeups = 0, wakelockMinutes = 0.0, bgActiveMinutesEst = 0.0,
            lastUsedMs = nowMs, launches = 1,
            netKnown = true, usageKnown = true, notifKnown = true, wakeupsKnown = true,
        )
        val baseline = List(7) { day(mb) }
        fun input(purpose: AppPurpose, confidence: PurposeConfidence) = AppBehaviorInput(
            app = app("com.example.app", "Example"),
            today = day(6 * mb),
            baselineDays = baseline,
            nightNotifToday = 0,
            recentGrants = listOf(
                PermissionGrant(
                    "com.example.app", "android.permission.READ_SMS", nowMs - 10 * 3_600_000L,
                ),
            ),
            nowMs = nowMs,
            purpose = purpose,
            purposeConfidence = confidence,
        )
        // Banking app receiving SMS access: purpose-normal → no finding.
        assertNull(
            BehaviorRules.permissionChangeActivity(
                input(AppPurpose.BANKING_FINANCE, PurposeConfidence.HIGH), Sensitivity.NORMAL,
            ),
        )
        // Unknown purpose: anomalous grant + spike → HIGH (legacy behavior).
        val unknown = BehaviorRules.permissionChangeActivity(
            input(AppPurpose.UNKNOWN, PurposeConfidence.LOW), Sensitivity.NORMAL,
        )
        assertEquals(DangerSeverity.HIGH, unknown!!.severity)
        // Known purpose, anomalous grant (game + SMS): MEDIUM.
        val game = BehaviorRules.permissionChangeActivity(
            input(AppPurpose.GAME, PurposeConfidence.MEDIUM), Sensitivity.NORMAL,
        )
        assertEquals(DangerSeverity.MEDIUM, game!!.severity)
    }

    // -- v2.1.4 regression: live Vivo cases (audit B4/B6, D) ---------------

    private fun liveCase(name: String): Case =
        (legitimateCases() + badCases()).first { it.name == name }

    @Test
    fun alphaCameraPurposeFitScoresZeroAndStaysSilent() {
        val case = liveCase("AlphaCamera-like OEM camera (live)")
        assertEquals(AppPurpose.PHOTOGRAPHY_MEDIA, case.context.purpose)
        assertEquals(PurposeConfidence.HIGH, case.context.confidence)
        val assessment = PermissionRiskModel.assess(case.app, case.signals, case.context)
        // Purpose-fit permissions score 0 (audit B6).
        val camera = assessment.scoredPermissions
            .first { it.permission == "android.permission.CAMERA" }
        val mic = assessment.scoredPermissions
            .first { it.permission == "android.permission.RECORD_AUDIO" }
        assertEquals(0, camera.points)
        assertEquals(0, mic.points)
        // Ineffective overlay never scores.
        assertTrue(
            assessment.scoredPermissions.none {
                it.permission == "android.permission.SYSTEM_ALERT_WINDOW"
            },
        )
        assertEquals(RiskBand.NONE, assessment.band)
        assertTrue("AlphaCamera must not be listed", !flaggedNew(case))
        assertEquals(100, ScoreEngine.score(emptyList()))
    }

    @Test
    fun albumsGalleryRecognizedAndNotListed() {
        val case = liveCase("Albums-like OEM gallery (live)")
        assertEquals(AppPurpose.PHOTOGRAPHY_MEDIA, case.context.purpose)
        assertEquals(PurposeConfidence.HIGH, case.context.confidence)
        val assessment = PermissionRiskModel.assess(case.app, case.signals, case.context)
        assertEquals(RiskBand.NONE, assessment.band)
        assertTrue("Albums must not be listed", !flaggedNew(case))
        // Even with Shizuku connected, ineffective special access
        // is not a finding.
        assertTrue(
            !flaggedNew(case, DeviceCapabilities(shizukuConnected = true)),
        )
    }

    @Test
    fun albumsEffectiveUnchangeableListsWithBgDataMitigation() {
        val base = liveCase("Albums-like OEM gallery (live)")
        val effective = base.copy(
            signals = signals(
                "com.vivo.gallery",
                perms("SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "INTERNET"),
                signerSubject = "CN=Android, O=BBK Electronics",
                sourceDir = "/product/app/Albums/base.apk",
                overlay = true,
                canInstall = true,
                removableKnown = true,
            ),
        )
        val assessment = PermissionRiskModel.assess(
            effective.app, effective.signals, effective.context,
        )
        // Effective special access on a gallery is anomalous and
        // reaches WARNING band...
        assertEquals(RiskBand.WARNING, assessment.band)
        // Audit §G.3: two unchangeable special accesses (incl.
        // install-packages) list yellow with the verified
        // background-data mitigation — never a removal claim.
        assertTrue(
            "Albums lists with bg-data mitigation",
            flaggedNew(effective),
        )
        val danger = ScanThresholds.comboDanger(
            effective.app, effective.signals, effective.context,
        )!!
        val inputs = oemInputsOf(effective, danger, DeviceCapabilities())
        val decision = OemWarningPolicy.decide(danger, inputs)
        assertTrue(decision is OemWarningPolicy.OemDecision.List)
        val listed = (decision as OemWarningPolicy.OemDecision.List).danger
        assertEquals(
            com.appcontrol.pro.v2.domain.DangerAction.RESTRICT_BG_DATA,
            listed.action,
        )
        assertTrue(
            "removal targets empty (special access locked)",
            listed.targetPermissions.isEmpty(),
        )
        assertEquals("BACKGROUND_DATA_OFF", listed.permissionRisk?.bestActionKey)
        // With Shizuku the appop toggle is real: listed with the
        // special-access action.
        assertTrue(
            "Shizuku makes the toggle real, so it lists",
            flaggedNew(effective, DeviceCapabilities(shizukuConnected = true)),
        )
    }

    @Test
    fun aiCaptionsRecognizedAndInfoAtMost() {
        val case = liveCase("AI Captions-like OEM captions (live)")
        assertEquals(AppPurpose.ACCESSIBILITY_TOOL, case.context.purpose)
        val assessment = PermissionRiskModel.assess(case.app, case.signals, case.context)
        // Microphone is purpose-normal for live captions.
        val mic = assessment.scoredPermissions
            .first { it.permission == "android.permission.RECORD_AUDIO" }
        assertEquals(0, mic.points)
        assertTrue("AI Captions must not be a danger", !flaggedNew(case))
    }

    @Test
    fun infoBandNeverEntersDangersOrScore() {
        // Audit B4: AI Captions scored 16 (INFO band) yet listed
        // as a Medium danger with −4 points. INFO is a hard band.
        // Unknown-purpose OEM app, effective overlay only:
        // 22 − 6 (OEM baseline) = 16 → INFO.
        val app = app("com.vivo.helper", "Helper", system = true, installer = null)
        val sig = signals(
            "com.vivo.helper",
            perms("SYSTEM_ALERT_WINDOW", "INTERNET"),
            signerSubject = "CN=Android, O=BBK Electronics",
            sourceDir = "/product/app/Helper/base.apk",
            overlay = true,
            removableKnown = true,
        )
        val unknownContext = PermissionContext.of(
            app, sig, AppContextSignals.EMPTY,
        )
        val assessment = PermissionRiskModel.assess(app, sig, unknownContext)
        assertTrue(
            "score ${assessment.score} must be INFO band",
            assessment.band == RiskBand.INFO,
        )
        // No danger from any producer, and the score is untouched.
        assertNull(ScanThresholds.comboDanger(app, sig, unknownContext))
        val dangers = listOfNotNull(
            ScanThresholds.comboDanger(app, sig, unknownContext),
            ScanThresholds.sideloadedDanger(app, sig, unknownContext),
        )
        assertEquals(100, ScoreEngine.score(dangers))
        // Corpus-wide invariant: every INFO-band case produces
        // no combo danger.
        for (case in legitimateCases() + badCases()) {
            val a = PermissionRiskModel.assess(case.app, case.signals, case.context)
            if (a.band == RiskBand.INFO) {
                assertNull(
                    "${case.name} is INFO band but produced a danger",
                    ScanThresholds.comboDanger(case.app, case.signals, case.context),
                )
            }
        }
    }

    @Test
    fun oemRevocableSmsListsYellowWithRevokeAction() {
        val case = liveCase("OEM bloat with revocable SMS access")
        assertTrue("revocable OEM SMS app must list", flaggedNew(case))
        val assessment = PermissionRiskModel.assess(case.app, case.signals, case.context)
        val availability = ActionAvailabilityResolver.resolve(
            case.app, case.signals,
            com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED,
            DeviceCapabilities.DEFAULT,
        )
        val best = ScanThresholds.bestPermissionAction(assessment, availability)
        assertEquals(ActionKind.REVOKE_RUNTIME_PERMISSION, best?.kind)
        val danger = ScanThresholds.comboDanger(
            case.app, case.signals, case.context, DeviceCapabilities.DEFAULT,
        )
        assertNotNull(danger)
        // Targets are only the changeable flagged permissions.
        assertTrue(
            danger!!.targetPermissions.all {
                it in perms("READ_SMS", "READ_CONTACTS")
            },
        )
        assertEquals(
            ActionKind.REVOKE_RUNTIME_PERMISSION.name,
            danger.permissionRisk?.bestActionKey,
        )
    }

    @Test
    fun oemEffectiveOverlayExcludedFromTargetsWhenUnchangeable() {
        val case = liveCase("OEM app with effective overlay + revocable SMS")
        val danger = ScanThresholds.comboDanger(
            case.app, case.signals, case.context, DeviceCapabilities.DEFAULT,
        )
        assertNotNull(danger)
        // READ_SMS is revocable (targeted); the unchangeable
        // overlay toggle is never offered as removable.
        assertEquals(
            listOf("android.permission.READ_SMS"),
            danger!!.targetPermissions,
        )
        assertEquals(
            listOf("android.permission.READ_SMS"),
            danger.permissionRisk?.actionablePermissions,
        )
    }

    @Test
    fun screenshot1049SetStaysSilent() {
        // 8 Dec 2026 10:50 IST: 23 dangers listed, including
        // core telephony/system components (Vivo-signed
        // platform builds read as OEM apps; Google-package
        // preloads read as "impostors"). The 11 named apps
        // must all stay silent after the fix.
        val names = listOf(
            "Contacts Storage (10:50 set)",
            "Dialer (10:50 set)",
            "Edge Gallery (10:50 set)",
            "Files (10:50 set)",
            "Play Music (10:50 set)",
            "Fused Location (10:50 set)",
            "Passpoint (10:50 set)",
            "Phone Services (10:50 set)",
            "Phone management (10:50 set)",
            "Settings (10:50 set)",
            "Shell (10:50 set)",
        )
        val cases = names.map { liveCase(it) }

        // Platform components classify core even with an OEM
        // signer (build origin, not bloat).
        val platformPkgs = setOf(
            "com.android.providers.contacts",
            "com.android.location.fused",
            "com.android.hotspot2",
            "com.android.phone",
            "com.android.settings",
            "com.android.shell",
        )
        for (case in cases) {
            val cls = SystemAppClassifier.classOf(case.app, case.signals)
            if (case.app.packageName in platformPkgs) {
                assertEquals(
                    "${case.name} must classify AOSP_CORE",
                    com.appcontrol.pro.v2.domain.SystemAppClass.AOSP_CORE, cls,
                )
            }
        }

        // Google-package preloads signed by the OEM platform
        // key are UNTRUSTED, never SPOOF (no impostor danger).
        val googleCert = "a".repeat(64)
        val oemCert = "b".repeat(64)
        val list = TrustedList(
            entries = listOf(
                TrustedEntry(
                    "com.google.android.apps.nbu.files", "Files by Google",
                    "google", setOf(googleCert),
                ),
                TrustedEntry(
                    "com.google.android.music", "Play Music",
                    "google", setOf(googleCert),
                ),
            ),
            googleCertSha256s = setOf(googleCert),
            googlePrefixes = listOf("com.google", "com.android"),
            listVersion = "test",
        )
        assertEquals(
            TrustedVerdict.UNTRUSTED,
            list.verdictFor("com.google.android.apps.nbu.files", setOf(oemCert), isSystemApp = true),
        )
        assertEquals(
            TrustedVerdict.UNTRUSTED,
            list.verdictFor("com.google.android.music", setOf(oemCert), isSystemApp = true),
        )
        // A user-installed impostor with the same mismatch
        // still reads SPOOF (the real impostor vector).
        assertEquals(
            TrustedVerdict.SPOOF,
            list.verdictFor("com.google.android.apps.nbu.files", setOf(oemCert), isSystemApp = false),
        )

        val listed = cases.filter { flaggedNew(it) }
        println(
            "10:50 screenshot set: 11 named apps listed before fix; " +
                "v2.1.4 lists ${listed.size}/11" +
                if (listed.isEmpty()) "" else " — still listed: ${listed.map { it.name }}",
        )
        assertTrue("10:50 set must stay silent: ${listed.map { it.name }}", listed.isEmpty())
    }

    @Test
    fun liveScreenshotCasesBeforeAfter() {
        // 8 Dec 2026 09:24 IST: v2.1.3 listed 3/3 (Albums,
        // AlphaCamera, AI Captions). v2.1.4 must list 0/3.
        val live = listOf(
            liveCase("AlphaCamera-like OEM camera (live)"),
            liveCase("Albums-like OEM gallery (live)"),
            liveCase("AI Captions-like OEM captions (live)"),
        )
        val listed = live.count { flaggedNew(it) }
        println("Live screenshot cases: v2.1.3 listed 3/3, v2.1.4 lists $listed/3")
        assertEquals(0, listed)
    }
}
