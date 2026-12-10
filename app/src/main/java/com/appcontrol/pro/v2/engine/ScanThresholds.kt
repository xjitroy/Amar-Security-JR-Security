package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.DevicePosture
import com.appcontrol.pro.v2.domain.InfoNote
import com.appcontrol.pro.v2.domain.SystemAppClass
import java.time.LocalDate
import java.time.temporal.ChronoUnit

// ---------------------------------------------------------------------------
// Context-aware permission verification (v2.1.3, Jit 8 Dec 2026 07:51)
//
// A permission is a threat only when it is genuinely anomalous FOR THE
// APP: its Android role, its purpose (banking/UPI, shopping, telecom,
// messaging, …), its install source and its signer decide what access
// is normal. The model follows the published permission-risk research
// shape: a per-permission sensitivity weight (Olukoya et al., ICISSP
// 2019 — permission sensitivity index + required-vs-requested
// mismatch, 97.6% precision on 43,580 apps), a purpose-fit test
// (MPDroid's minimum-permission-set idea; OWASP MASVS-PRIVACY-1 /
// MASTG-TEST-0254: judge a permission against the feature it serves),
// Google Play's SMS/Call-Log policy (those groups are restricted to
// default SMS/Phone/Assistant handlers plus declared financial
// exceptions such as UPI), and preinstalled-app evidence (Wei et al.,
// ACSAC 2012: preinstalled apps legitimately hold larger permission
// sets, so OEM apps get their own calibration + actionability gate).
//
// Output bands: score < 15 → no entry; 15–29 → calm info note (no
// score deduction); ≥ 30 → yellow WARNING. Red (MALWARE category) is
// reserved for database/rule malware matches only — permission risk
// severity is structurally capped at HIGH (see PermissionSeverityCap
// in ThreatCategory.kt). Every weight below is a named constant with
// its rationale; nothing is a black box.
// ---------------------------------------------------------------------------

/** What an app is for. Drives which permissions are normal for it. */
enum class AppPurpose {
    BANKING_FINANCE, ECOMMERCE, TELECOM, MESSAGING_SOCIAL, FOOD_DELIVERY,
    TRAVEL, ENTERTAINMENT, GAME, PRODUCTIVITY, ASSISTANT, MAPS_NAVIGATION,
    PHOTOGRAPHY_MEDIA, ACCESSIBILITY_TOOL, UTILITY, NEWS, HEALTH_FITNESS,
    EDUCATION, UNKNOWN,
}

/** How strongly the purpose evidence agrees. */
enum class PurposeConfidence { HIGH, MEDIUM, LOW }

/** Android roles an app can hold (RoleManager + classic defaults). */
enum class AppRole {
    DIALER, SMS, CONTACTS_PROVIDER, BROWSER, HOME_LAUNCHER, IME,
    EMERGENCY, CALL_SCREENING, ASSISTANT,
}

/**
 * Intent-filter evidence of what an app does (v2.1.4): the
 * platform-visible contracts an app advertises. A camera app
 * handles IMAGE_CAPTURE; a gallery handles VIEW for image
 * MIME types. These
 * are strong purpose signals — an OEM camera/gallery must
 * classify with confidence, never "unknown (low confidence)".
 */
enum class IntentHint {
    /** Handles MediaStore.ACTION_IMAGE_CAPTURE (a camera). */
    IMAGE_CAPTURE,

    /** Handles MediaStore.ACTION_VIDEO_CAPTURE (a camera). */
    VIDEO_CAPTURE,

    /** Handles VIEW / GET_CONTENT for image MIME types (a gallery / viewer). */
    VIEW_IMAGE,

    /** Declares a MAIN activity in CATEGORY_APP_GALLERY. */
    APP_GALLERY_CATEGORY,
}

/**
 * Extra per-app context the scan signals do not carry yet: the
 * declared Android category (`ApplicationInfo.category`, API 26+),
 * held roles beyond the classic defaults, declared hardware
 * features (`PackageInfo.reqFeatures`) and intent-filter hints
 * (v2.1.4). Gathered by
 * [com.appcontrol.pro.v2.data.AppInventory.contextSignalsFor]; the
 * scan engine passes it in. [EMPTY] keeps every producer correct
 * (purpose still classifies from signer/package/label/profile/roles
 * already present in [AppSignals]).
 */
data class AppContextSignals(
    /** ApplicationInfo.CATEGORY_* value; null = not gathered. */
    val androidCategory: Int? = null,
    val roles: Set<AppRole> = emptySet(),
    val features: Set<String> = emptySet(),
    val intentHints: Set<IntentHint> = emptySet(),
) {
    companion object {
        val EMPTY = AppContextSignals()
    }
}

/** How a permission fits an app's role/purpose. */
enum class PermissionFit { NORMAL, PLAUSIBLE, ANOMALOUS }

/**
 * Everything the permission-risk model knows about one app: purpose
 * + confidence, origin class, roles, install source trust, signer
 * agreement, targetSdk age and (optionally) background-behavior
 * points from the behavior engine. [evidence] names the signals that
 * produced the purpose, so every warning can explain itself.
 */
data class PermissionContext(
    val purpose: AppPurpose,
    val confidence: PurposeConfidence,
    val systemClass: SystemAppClass,
    val roles: Set<AppRole>,
    val sideloaded: Boolean,
    val trustedStore: Boolean,
    val signerMatchesPurpose: Boolean,
    val targetSdk: Int,
    /** 0..12 points from background-behavior signals (coordinator seam). */
    val behaviorRiskPoints: Int = 0,
    val evidence: List<String> = emptyList(),
) {
    companion object {
        fun of(
            app: AppRef,
            signals: AppSignals,
            extra: AppContextSignals = AppContextSignals.EMPTY,
            behaviorRiskPoints: Int = 0,
        ): PermissionContext =
            PurposeClassifier.classify(app, signals, extra, behaviorRiskPoints)
    }
}

/**
 * Purpose classifier: combines role, Android category, signer
 * organization, declared features, permission-profile coherence,
 * package-name patterns and label tokens — never package name alone.
 *
 * Points per purpose: role 3, signer token 2, Android category 2,
 * feature 1, coherent profile 1, package pattern 1, label token 1
 * (only when the package pattern agrees), trusted source 1.
 * HIGH confidence needs ≥ 4 points including a role/signer/category
 * signal; MEDIUM ≥ 3; otherwise LOW. Sideloaded apps are capped at
 * LOW: a copied label/package/profile proves nothing without a
 * trusted store or a verified signer behind it (the trusted-apps
 * cert check is the strong form of signer verification).
 */
object PurposeClassifier {

    // ApplicationInfo.CATEGORY_* (kept as ints: this file stays Android-free).
    private const val CATEGORY_GAME = 0
    private const val CATEGORY_AUDIO = 1
    private const val CATEGORY_VIDEO = 2
    private const val CATEGORY_IMAGE = 3
    private const val CATEGORY_SOCIAL = 4
    private const val CATEGORY_NEWS = 5
    private const val CATEGORY_MAPS = 6
    private const val CATEGORY_PRODUCTIVITY = 7
    private const val CATEGORY_ACCESSIBILITY = 8

    /** Signer-subject organization tokens → purpose (whole-word match). */
    private val SIGNER_PURPOSE_TOKENS: Map<AppPurpose, List<String>> = mapOf(
        AppPurpose.BANKING_FINANCE to listOf(
            "phonepe", "paytm", "one97", "one 97", "navi", "credilio", "novio",
            "kotak", "ippb", "iexceed", "appzillon", "bhim", "npci", "zerodha",
            "groww", "razorpay", "hdfc", "icici", "axis", "pnb", "bank",
        ),
        AppPurpose.TELECOM to listOf("jio", "airtel", "vodafone", "bsnl"),
        AppPurpose.ECOMMERCE to listOf(
            "amazon", "flipkart", "myntra", "meesho", "ajio", "snapdeal", "ebay",
        ),
        AppPurpose.ENTERTAINMENT to listOf(
            "bigtree", "bookmyshow", "netflix", "spotify", "hotstar",
        ),
        AppPurpose.MESSAGING_SOCIAL to listOf(
            "whatsapp", "facebook", "meta", "instagram", "telegram", "signal",
            "twitter", "snapchat",
        ),
        AppPurpose.FOOD_DELIVERY to listOf("zomato", "swiggy", "doordash"),
        AppPurpose.TRAVEL to listOf("makemytrip", "irctc", "expedia", "uber", "ola"),
    )

    /** Package-segment tokens → purpose (segment match, see [packagePurposeOf]). */
    private val PACKAGE_PURPOSE_TOKENS: Map<AppPurpose, List<String>> = mapOf(
        AppPurpose.BANKING_FINANCE to listOf(
            "phonepe", "paytm", "navi", "novio", "credilio", "kotak", "ippb",
            "appzillon", "upi", "bank", "banking", "wallet", "finance", "loan",
            "credit", "paisa", "bhim", "zerodha", "groww",
        ),
        AppPurpose.ECOMMERCE to listOf(
            "amazon", "flipkart", "shop", "store", "mart", "commerce", "myntra",
            "meesho", "ajio", "bms",
        ),
        AppPurpose.TELECOM to listOf(
            "jio", "airtel", "vodafone", "bsnl", "telecom", "dialer", "phone",
            "telephony", "incallui", "calling",
        ),
        AppPurpose.MESSAGING_SOCIAL to listOf(
            "whatsapp", "messenger", "telegram", "chat", "instagram", "facebook",
        ),
        AppPurpose.FOOD_DELIVERY to listOf("zomato", "swiggy", "food", "delivery", "eats"),
        AppPurpose.TRAVEL to listOf("travel", "trip", "hotel", "flight", "irctc", "taxi", "cab"),
        AppPurpose.ENTERTAINMENT to listOf(
            "music", "video", "movie", "movies", "stream", "bookmyshow", "tv",
        ),
        AppPurpose.MAPS_NAVIGATION to listOf("maps", "navigation", "gps", "compass"),
        AppPurpose.HEALTH_FITNESS to listOf("health", "fitness", "workout", "yoga"),
        AppPurpose.EDUCATION to listOf("learn", "education", "school", "exam", "course"),
        AppPurpose.PRODUCTIVITY to listOf(
            "office", "docs", "mail", "calendar", "tasks", "drive",
            "files", "file", "documents", "explorer", "storage", "documentsui",
        ),
        AppPurpose.UTILITY to listOf(
            "flashlight", "torch", "scanner", "cleaner", "booster", "battery",
            "wallpaper", "calculator",
        ),
        AppPurpose.GAME to listOf("game", "games"),
        // v2.1.4: camera/gallery OEM apps (AlphaCamera, Albums)
        // classified UNKNOWN because photography had no tokens.
        AppPurpose.PHOTOGRAPHY_MEDIA to listOf(
            "camera", "gallery", "album", "albums", "photo", "photos",
            "picture", "pictures", "image", "images", "snapshot", "cam",
        ),
        AppPurpose.ACCESSIBILITY_TOOL to listOf(
            "captions", "caption", "subtitles", "subtitle", "accessibility",
        ),
    )

    /** Label word tokens → purpose (counted only with package agreement). */
    private val LABEL_PURPOSE_TOKENS: Map<AppPurpose, List<String>> = mapOf(
        AppPurpose.BANKING_FINANCE to listOf(
            "upi", "bank", "banking", "pay", "wallet", "finance", "loan", "credit",
        ),
        AppPurpose.ECOMMERCE to listOf("shop", "store", "shopping"),
        AppPurpose.TELECOM to listOf("recharge", "telecom", "dialer", "phone", "calling"),
        AppPurpose.PRODUCTIVITY to listOf("files", "documents", "explorer"),
        AppPurpose.MESSAGING_SOCIAL to listOf("chat", "messenger"),
        AppPurpose.GAME to listOf("game"),
        AppPurpose.UTILITY to listOf("flashlight", "torch"),
        AppPurpose.FOOD_DELIVERY to listOf("food", "delivery"),
        AppPurpose.TRAVEL to listOf("travel", "hotel", "flight"),
        AppPurpose.ENTERTAINMENT to listOf("movie", "movies", "music", "video", "tickets"),
        AppPurpose.PHOTOGRAPHY_MEDIA to listOf(
            "camera", "gallery", "albums", "album", "photos", "photo",
            "pictures", "picture", "images", "image",
        ),
        AppPurpose.ACCESSIBILITY_TOOL to listOf(
            "captions", "caption", "subtitles", "subtitle", "accessibility",
        ),
    )

    fun classify(
        app: AppRef,
        signals: AppSignals,
        extra: AppContextSignals = AppContextSignals.EMPTY,
        behaviorRiskPoints: Int = 0,
    ): PermissionContext {
        val systemClass = SystemAppClassifier.classOf(app, signals)
        val roles = rolesOf(signals, extra)
        val sideloaded = ScanThresholds.isSideloaded(app)
        val trustedStore = !app.isSystem && app.installer in ScanThresholds.TRUSTED_INSTALLERS

        val scores = mutableMapOf<AppPurpose, Int>()
        val strong = mutableSetOf<AppPurpose>() // backed by role/signer/category
        val signerBacked = mutableSetOf<AppPurpose>()
        val roleBacked = mutableSetOf<AppPurpose>()
        val categoryBacked = mutableSetOf<AppPurpose>()
        val evidence = mutableListOf<String>()
        fun add(purpose: AppPurpose, points: Int, why: String, isStrong: Boolean = false) {
            scores[purpose] = (scores[purpose] ?: 0) + points
            if (isStrong) strong += purpose
            evidence += why
        }

        // 1. Roles (system-granted: the strongest purpose evidence).
        for (role in roles) {
            val (purpose, points) = when (role) {
                AppRole.DIALER, AppRole.EMERGENCY, AppRole.CALL_SCREENING ->
                    AppPurpose.TELECOM to 3
                AppRole.SMS -> AppPurpose.MESSAGING_SOCIAL to 3
                AppRole.CONTACTS_PROVIDER -> AppPurpose.PRODUCTIVITY to 3
                AppRole.ASSISTANT -> AppPurpose.ASSISTANT to 3
                AppRole.BROWSER, AppRole.HOME_LAUNCHER, AppRole.IME ->
                    AppPurpose.PRODUCTIVITY to 2
            }
            add(purpose, points, "role: ${role.name.lowercase()}", isStrong = true)
            roleBacked += purpose
        }

        // 2. Android category (developer-declared, Play-reviewed).
        categoryPurpose(extra.androidCategory)?.let { purpose ->
            add(purpose, 2, "Android category: ${purpose.name.lowercase()}", isStrong = true)
            categoryBacked += purpose
        }

        // 3. Signer organization (cert subject; whole-word tokens).
        val signerPurpose = signerPurposeOf(signals.signerSubject)
        if (signerPurpose != null) {
            // A Meta-signed productivity app is an assistant-class app
            // (Muse), not a messenger.
            val effective = if (
                signerPurpose == AppPurpose.MESSAGING_SOCIAL &&
                extra.androidCategory == CATEGORY_PRODUCTIVITY
            ) {
                AppPurpose.ASSISTANT
            } else {
                signerPurpose
            }
            add(effective, 2, "signer organization matches ${effective.name.lowercase()}", isStrong = true)
            signerBacked += effective
        }

        // 4. Declared features.
        if ("android.hardware.nfc" in extra.features) {
            add(AppPurpose.BANKING_FINANCE, 1, "declares NFC (payments)")
        }
        if ("android.hardware.telephony" in extra.features) {
            add(AppPurpose.TELECOM, 1, "declares telephony")
        }
        if ("android.hardware.camera.flash" in extra.features) {
            add(AppPurpose.UTILITY, 1, "declares camera flash")
        }
        // v2.1.4: a declared camera requirement is photography
        // evidence (a flashlight declares flash, not camera).
        if (extra.features.any {
                it == "android.hardware.camera" ||
                    it == "android.hardware.camera.any" ||
                    it.startsWith("android.hardware.camera.")
            }
        ) {
            add(AppPurpose.PHOTOGRAPHY_MEDIA, 2, "declares camera hardware")
        }

        // 4b. Intent-filter hints (v2.1.4): the contracts the app
        // advertises to the platform. Strong evidence — a camera
        // handles IMAGE_CAPTURE, a gallery handles VIEW image/*.
        for (hint in extra.intentHints) {
            when (hint) {
                IntentHint.IMAGE_CAPTURE, IntentHint.VIDEO_CAPTURE -> add(
                    AppPurpose.PHOTOGRAPHY_MEDIA, 3,
                    "handles camera capture intents", isStrong = true,
                )
                IntentHint.VIEW_IMAGE, IntentHint.APP_GALLERY_CATEGORY -> add(
                    AppPurpose.PHOTOGRAPHY_MEDIA, 3,
                    "handles image viewing intents", isStrong = true,
                )
            }
        }

        // 5. Package pattern (+ label token when they agree).
        // v2.1.4: a PREINSTALLED app's name is OEM evidence from
        // the system image — "AlphaCamera" / "Albums" name their
        // function and cannot be spoofed by a sideloaded copy
        // (system apps are not sideloaded). System-app label
        // tokens therefore score strongly on their own; user-app
        // labels still need package agreement.
        val packagePurpose = packagePurposeOf(app.packageName)
        val labelPurpose = labelPurposeOf(app.label)
        if (app.isSystem && labelPurpose != null) {
            add(
                labelPurpose, 2,
                "preinstalled app name: ${labelPurpose.name.lowercase()}",
                isStrong = true,
            )
        }
        if (packagePurpose != null) {
            add(packagePurpose, 1, "package pattern: ${packagePurpose.name.lowercase()}")
            if (labelPurpose == packagePurpose && !app.isSystem) {
                add(packagePurpose, 1, "app name agrees: ${packagePurpose.name.lowercase()}")
            }
        }

        // 6. Permission-profile coherence (weak, tiebreak-grade):
        // a coherent profile only boosts a purpose another signal
        // already evidenced — permissions alone never establish a
        // purpose (an unknown tracker holding contacts+mic is not
        // thereby a messaging app).
        profilePurposes(signals).forEach { purpose ->
            if ((scores[purpose] ?: 0) > 0) {
                add(purpose, 1, "permission profile fits ${purpose.name.lowercase()}")
            }
        }

        // Winner: highest score; ties prefer signer-backed, then
        // role-backed, then category-backed purposes (a signer
        // organization is more specific than a declared category —
        // e.g. a Meta-signed productivity app is an assistant).
        val winner = scores.entries
            .filter { it.value > 0 }
            .maxWithOrNull(
                compareBy<Map.Entry<AppPurpose, Int>> { it.value }
                    .thenBy { if (it.key in signerBacked) 1 else 0 }
                    .thenBy { if (it.key in roleBacked) 1 else 0 }
                    .thenBy { if (it.key in categoryBacked) 1 else 0 },
            )?.key ?: AppPurpose.UNKNOWN

        var score = scores[winner] ?: 0
        if (winner != AppPurpose.UNKNOWN && (trustedStore || app.isSystem)) {
            score += 1
            evidence += if (app.isSystem) "source: preinstalled system app"
            else "source: trusted app store"
        }
        var confidence = when {
            winner == AppPurpose.UNKNOWN -> PurposeConfidence.LOW
            score >= 4 && winner in strong -> PurposeConfidence.HIGH
            score >= 3 -> PurposeConfidence.MEDIUM
            else -> PurposeConfidence.LOW
        }
        // Sideloaded claims prove nothing by themselves: cap at LOW
        // unless a system-granted role backs the purpose.
        if (sideloaded && roles.isEmpty()) confidence = PurposeConfidence.LOW

        return PermissionContext(
            purpose = winner,
            confidence = confidence,
            systemClass = systemClass,
            roles = roles,
            sideloaded = sideloaded,
            trustedStore = trustedStore,
            signerMatchesPurpose = signerPurpose != null &&
                (signerPurpose == winner ||
                    (winner == AppPurpose.ASSISTANT &&
                        signerPurpose == AppPurpose.MESSAGING_SOCIAL)),
            targetSdk = signals.targetSdk,
            behaviorRiskPoints = behaviorRiskPoints.coerceIn(0, 12),
            evidence = evidence,
        )
    }

    private fun rolesOf(signals: AppSignals, extra: AppContextSignals): Set<AppRole> {
        val roles = extra.roles.toMutableSet()
        if (signals.isDefaultDialer) roles += AppRole.DIALER
        if (signals.isDefaultSms) roles += AppRole.SMS
        if (signals.isDefaultLauncher) roles += AppRole.HOME_LAUNCHER
        if (signals.isActiveIme) roles += AppRole.IME
        return roles
    }

    private fun categoryPurpose(category: Int?): AppPurpose? = when (category) {
        CATEGORY_GAME -> AppPurpose.GAME
        CATEGORY_AUDIO, CATEGORY_VIDEO, CATEGORY_IMAGE -> AppPurpose.PHOTOGRAPHY_MEDIA
        CATEGORY_SOCIAL -> AppPurpose.MESSAGING_SOCIAL
        CATEGORY_NEWS -> AppPurpose.NEWS
        CATEGORY_MAPS -> AppPurpose.MAPS_NAVIGATION
        CATEGORY_PRODUCTIVITY -> AppPurpose.PRODUCTIVITY
        CATEGORY_ACCESSIBILITY -> AppPurpose.ACCESSIBILITY_TOOL
        else -> null
    }

    private fun signerPurposeOf(subject: String?): AppPurpose? {
        if (subject.isNullOrBlank()) return null
        return SIGNER_PURPOSE_TOKENS.entries.firstOrNull { (_, tokens) ->
            tokens.any { SignerTokens.matches(subject, it) }
        }?.key
    }

    /** Generic package-segment suffixes that may follow a purpose token. */
    private val PACKAGE_SUFFIXES = setOf(
        "app", "apps", "fast", "india", "pro", "lite", "hd", "go", "pay",
        "now", "plus", "max", "mini", "one", "free", "hub", "kart", "2", "3",
    )

    /**
     * Package-segment match, deliberately strict (a loose prefix
     * match turns "example" into "exam"): a segment equals the
     * token; a long token (≥5) is a prefix of or inside the segment
     * ("kotak811mobilebankingapp" → kotak); a shorter token is a
     * prefix followed by a generic suffix ("naviapp" → navi,
     * "foodfast" → food) or a suffix of the segment ("mshop" →
     * shop, "snapchat" → chat).
     */
    private fun packagePurposeOf(packageName: String): AppPurpose? {
        val segments = packageName.lowercase().split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }
        return PACKAGE_PURPOSE_TOKENS.entries.firstOrNull { (_, tokens) ->
            tokens.any { token ->
                segments.any { segment ->
                    segment == token ||
                        (token.length >= 5 && segment.startsWith(token)) ||
                        (token.length >= 5 && token in segment) ||
                        (token.length >= 3 && segment.startsWith(token) &&
                            segment.removePrefix(token) in PACKAGE_SUFFIXES) ||
                        (token.length >= 4 && segment.endsWith(token))
                }
            }
        }?.key
    }

    private fun labelPurposeOf(label: String): AppPurpose? {
        // Split on non-alphanumerics AND camelCase humps, so
        // "AlphaCamera" yields [alpha, camera] (v2.1.4). A long
        // token (≥5) inside a word also matches ("alphacamera").
        val words = label
            .replace(Regex("([a-z0-9])([A-Z])"), "$1 $2")
            .lowercase().split(Regex("[^a-z0-9]+")).filter { it.isNotEmpty() }
        return LABEL_PURPOSE_TOKENS.entries.firstOrNull { (_, tokens) ->
            tokens.any { token ->
                token in words ||
                    (token.length >= 5 && words.any { token in it })
            }
        }?.key
    }

    /** Coherent permission profiles (each worth one weak point). */
    private fun profilePurposes(signals: AppSignals): List<AppPurpose> {
        val perms = signals.grantedPermissions
        val out = mutableListOf<AppPurpose>()
        val hasSms = perms.any { it in SMS_PERMISSIONS }
        val hasPhoneState = "android.permission.READ_PHONE_STATE" in perms ||
            "android.permission.READ_PHONE_NUMBERS" in perms
        val hasBiometric = "android.permission.USE_BIOMETRIC" in perms ||
            "android.permission.USE_FINGERPRINT" in perms
        if (hasSms && hasPhoneState &&
            ("android.permission.READ_CONTACTS" in perms ||
                "android.permission.CAMERA" in perms || hasBiometric)
        ) {
            out += AppPurpose.BANKING_FINANCE
        }
        if ("android.permission.READ_CONTACTS" in perms &&
            ("android.permission.RECORD_AUDIO" in perms || "android.permission.CAMERA" in perms)
        ) {
            out += AppPurpose.MESSAGING_SOCIAL
        }
        if (hasPhoneState && (hasSms || "android.permission.READ_CALL_LOG" in perms)) {
            out += AppPurpose.TELECOM
        }
        if ("android.permission.ACCESS_BACKGROUND_LOCATION" in perms &&
            "android.permission.ACCESS_FINE_LOCATION" in perms && !hasSms
        ) {
            out += AppPurpose.MAPS_NAVIGATION
        }
        // v2.1.4: camera (+ mic for video) is the photography
        // profile — boosts only, never establishes purpose alone.
        if ("android.permission.CAMERA" in perms && !hasSms) {
            out += AppPurpose.PHOTOGRAPHY_MEDIA
        }
        return out
    }

    private val SMS_PERMISSIONS = setOf(
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
    )
}

/**
 * Purpose-fit tables: which permissions are NORMAL (the app's job),
 * PLAUSIBLE (a legitimate feature may need it) or ANOMALOUS (no
 * feature of this purpose explains it). Role-required permissions
 * are NORMAL regardless of purpose — Play policy likewise reserves
 * SMS/Call-Log for default SMS/Phone/Assistant handlers, with a
 * declared financial exception for UPI SMS flows (hence SMS is
 * NORMAL for banking, call-log only PLAUSIBLE there since the
 * call-based verification exception was withdrawn).
 *
 * Fit downgrade: a NORMAL fit needs MEDIUM+ purpose confidence;
 * at LOW confidence (incl. every sideloaded non-role app) NORMAL
 * becomes PLAUSIBLE, so copied labels/profiles cannot fully exempt
 * a sideloaded impostor.
 */
object PurposePermissions {

    // Elevation pseudo-permissions (special app access, not runtime grants).
    const val ELEV_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
    const val ELEV_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
    const val ELEV_NOTIFICATION_LISTENER = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
    const val ELEV_OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"

    private const val READ_SMS = "android.permission.READ_SMS"
    private const val SEND_SMS = "android.permission.SEND_SMS"
    private const val RECEIVE_SMS = "android.permission.RECEIVE_SMS"
    private const val READ_CALL_LOG = "android.permission.READ_CALL_LOG"
    private const val WRITE_CALL_LOG = "android.permission.WRITE_CALL_LOG"
    private const val READ_CONTACTS = "android.permission.READ_CONTACTS"
    private const val WRITE_CONTACTS = "android.permission.WRITE_CONTACTS"
    private const val READ_PHONE_STATE = "android.permission.READ_PHONE_STATE"
    private const val READ_PHONE_NUMBERS = "android.permission.READ_PHONE_NUMBERS"
    private const val CALL_PHONE = "android.permission.CALL_PHONE"
    private const val ANSWER_PHONE_CALLS = "android.permission.ANSWER_PHONE_CALLS"
    private const val PROCESS_OUTGOING_CALLS = "android.permission.PROCESS_OUTGOING_CALLS"
    private const val CAMERA = "android.permission.CAMERA"
    private const val RECORD_AUDIO = "android.permission.RECORD_AUDIO"
    private const val FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION"
    private const val COARSE_LOCATION = "android.permission.ACCESS_COARSE_LOCATION"
    private const val BG_LOCATION = "android.permission.ACCESS_BACKGROUND_LOCATION"
    private const val READ_CALENDAR = "android.permission.READ_CALENDAR"
    private const val WRITE_CALENDAR = "android.permission.WRITE_CALENDAR"
    private const val GET_ACCOUNTS = "android.permission.GET_ACCOUNTS"
    private const val BODY_SENSORS = "android.permission.BODY_SENSORS"
    private const val INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"

    /** Permissions each role requires (NORMAL for its holder). */
    private val ROLE_NORMAL: Map<AppRole, Set<String>> = mapOf(
        AppRole.DIALER to setOf(
            READ_CONTACTS, WRITE_CONTACTS, READ_CALL_LOG, WRITE_CALL_LOG,
            READ_PHONE_STATE, READ_PHONE_NUMBERS, CALL_PHONE, ANSWER_PHONE_CALLS,
            PROCESS_OUTGOING_CALLS, SEND_SMS, GET_ACCOUNTS,
        ),
        AppRole.SMS to setOf(
            READ_SMS, SEND_SMS, RECEIVE_SMS, READ_CONTACTS, READ_PHONE_STATE,
            "android.permission.RECEIVE_MMS", "android.permission.RECEIVE_WAP_PUSH",
            "android.permission.WRITE_SMS",
        ),
        AppRole.CONTACTS_PROVIDER to setOf(READ_CONTACTS, WRITE_CONTACTS, GET_ACCOUNTS),
        AppRole.BROWSER to emptySet(),
        AppRole.HOME_LAUNCHER to emptySet(),
        AppRole.IME to emptySet(),
        AppRole.EMERGENCY to setOf(
            FINE_LOCATION, BG_LOCATION, CALL_PHONE, SEND_SMS, READ_PHONE_STATE,
        ),
        AppRole.CALL_SCREENING to setOf(READ_PHONE_STATE, ANSWER_PHONE_CALLS),
        AppRole.ASSISTANT to setOf(
            RECORD_AUDIO, CAMERA, READ_CONTACTS, FINE_LOCATION, COARSE_LOCATION,
            BG_LOCATION, ELEV_NOTIFICATION_LISTENER, READ_PHONE_STATE,
            READ_SMS, SEND_SMS, RECEIVE_SMS,
        ),
    )

    /** Permissions a role may plausibly need (feature-dependent). */
    private val ROLE_PLAUSIBLE: Map<AppRole, Set<String>> = mapOf(
        AppRole.DIALER to setOf(RECORD_AUDIO, CAMERA),
        AppRole.BROWSER to setOf(CAMERA, RECORD_AUDIO, FINE_LOCATION, COARSE_LOCATION),
        AppRole.HOME_LAUNCHER to setOf(ELEV_OVERLAY, ELEV_ACCESSIBILITY),
        AppRole.IME to setOf(RECORD_AUDIO, READ_CONTACTS),
        AppRole.CALL_SCREENING to setOf(READ_CALL_LOG),
        AppRole.ASSISTANT to setOf(ELEV_OVERLAY),
    )

    private data class FitTable(val normal: Set<String>, val plausible: Set<String>)

    private val PURPOSE_FITS: Map<AppPurpose, FitTable> = mapOf(
        AppPurpose.BANKING_FINANCE to FitTable(
            normal = setOf(
                READ_SMS, RECEIVE_SMS, SEND_SMS, READ_CONTACTS, READ_PHONE_STATE,
                READ_PHONE_NUMBERS, CAMERA, FINE_LOCATION, COARSE_LOCATION, BG_LOCATION,
            ),
            // Mic is plausible (voice payments/assistants in UPI apps);
            // call-log only plausible (call-verification exception withdrawn).
            plausible = setOf(READ_CALL_LOG, WRITE_CONTACTS, GET_ACCOUNTS, RECORD_AUDIO),
        ),
        AppPurpose.ECOMMERCE to FitTable(
            normal = setOf(
                FINE_LOCATION, COARSE_LOCATION, BG_LOCATION, CAMERA, READ_CONTACTS,
                RECORD_AUDIO,
            ),
            plausible = setOf(READ_SMS, RECEIVE_SMS, READ_PHONE_STATE, READ_PHONE_NUMBERS),
        ),
        AppPurpose.TELECOM to FitTable(
            normal = setOf(
                READ_PHONE_STATE, READ_PHONE_NUMBERS, READ_SMS, RECEIVE_SMS, SEND_SMS,
                READ_CALL_LOG, WRITE_CALL_LOG, READ_CONTACTS, FINE_LOCATION,
                COARSE_LOCATION, CALL_PHONE,
                // Dialers record calls and answer calls — core
                // telephony function, not an anomaly (10:50 set).
                RECORD_AUDIO, ANSWER_PHONE_CALLS,
            ),
            plausible = setOf(BG_LOCATION, CAMERA),
        ),
        AppPurpose.MESSAGING_SOCIAL to FitTable(
            normal = setOf(
                READ_CONTACTS, WRITE_CONTACTS, RECORD_AUDIO, CAMERA, FINE_LOCATION,
                COARSE_LOCATION, BG_LOCATION, READ_PHONE_STATE,
            ),
            plausible = setOf(READ_SMS, RECEIVE_SMS, CALL_PHONE),
        ),
        AppPurpose.FOOD_DELIVERY to FitTable(
            normal = setOf(FINE_LOCATION, COARSE_LOCATION, BG_LOCATION, CAMERA),
            plausible = setOf(READ_CONTACTS, RECORD_AUDIO, RECEIVE_SMS, READ_PHONE_STATE),
        ),
        AppPurpose.TRAVEL to FitTable(
            normal = setOf(FINE_LOCATION, COARSE_LOCATION, BG_LOCATION, CAMERA),
            plausible = setOf(READ_CONTACTS, RECORD_AUDIO, RECEIVE_SMS),
        ),
        AppPurpose.ENTERTAINMENT to FitTable(
            normal = setOf(CAMERA, RECORD_AUDIO, FINE_LOCATION, COARSE_LOCATION),
            plausible = setOf(BG_LOCATION, READ_CONTACTS),
        ),
        AppPurpose.GAME to FitTable(
            normal = emptySet(),
            plausible = setOf(
                RECORD_AUDIO, CAMERA, FINE_LOCATION, COARSE_LOCATION, BG_LOCATION,
                ELEV_OVERLAY,
            ),
        ),
        AppPurpose.PRODUCTIVITY to FitTable(
            normal = setOf(
                READ_CONTACTS, WRITE_CONTACTS, READ_CALENDAR, WRITE_CALENDAR,
                CAMERA, RECORD_AUDIO,
            ),
            plausible = setOf(
                FINE_LOCATION, COARSE_LOCATION, ELEV_DEVICE_ADMIN,
                ELEV_NOTIFICATION_LISTENER, ELEV_OVERLAY, ELEV_ACCESSIBILITY,
                READ_PHONE_STATE, READ_PHONE_NUMBERS,
            ),
        ),
        AppPurpose.ASSISTANT to FitTable(
            normal = setOf(
                RECORD_AUDIO, CAMERA, READ_CONTACTS, FINE_LOCATION, COARSE_LOCATION,
                BG_LOCATION, ELEV_NOTIFICATION_LISTENER, READ_PHONE_STATE,
            ),
            plausible = setOf(READ_SMS, RECEIVE_SMS, SEND_SMS, ELEV_OVERLAY),
        ),
        AppPurpose.MAPS_NAVIGATION to FitTable(
            normal = setOf(FINE_LOCATION, COARSE_LOCATION, BG_LOCATION),
            plausible = setOf(RECORD_AUDIO, CAMERA, READ_CONTACTS),
        ),
        AppPurpose.PHOTOGRAPHY_MEDIA to FitTable(
            normal = setOf(CAMERA, RECORD_AUDIO, FINE_LOCATION, COARSE_LOCATION),
            plausible = emptySet(),
        ),
        AppPurpose.ACCESSIBILITY_TOOL to FitTable(
            // Mic is normal: live-captions tools transcribe speech.
            normal = setOf(ELEV_ACCESSIBILITY, ELEV_OVERLAY, RECORD_AUDIO),
            plausible = setOf(ELEV_NOTIFICATION_LISTENER),
        ),
        AppPurpose.UTILITY to FitTable(
            normal = setOf(CAMERA),
            plausible = setOf(FINE_LOCATION, COARSE_LOCATION, RECORD_AUDIO),
        ),
        AppPurpose.NEWS to FitTable(
            normal = emptySet(),
            plausible = setOf(COARSE_LOCATION, FINE_LOCATION),
        ),
        AppPurpose.HEALTH_FITNESS to FitTable(
            normal = setOf(BODY_SENSORS, FINE_LOCATION, COARSE_LOCATION, BG_LOCATION),
            plausible = setOf(CAMERA, READ_CONTACTS),
        ),
        AppPurpose.EDUCATION to FitTable(
            normal = emptySet(),
            plausible = setOf(CAMERA, RECORD_AUDIO),
        ),
    )

    /** Fit of [permission] for [context] (role first, then purpose). */
    fun fit(context: PermissionContext, permission: String): PermissionFit {
        for (role in context.roles) {
            if (permission in ROLE_NORMAL[role].orEmpty()) return PermissionFit.NORMAL
        }
        for (role in context.roles) {
            if (permission in ROLE_PLAUSIBLE[role].orEmpty()) return PermissionFit.PLAUSIBLE
        }
        val table = PURPOSE_FITS[context.purpose] ?: return PermissionFit.ANOMALOUS
        val base = when (permission) {
            in table.normal -> PermissionFit.NORMAL
            in table.plausible -> PermissionFit.PLAUSIBLE
            else -> PermissionFit.ANOMALOUS
        }
        // Unproven purpose (LOW confidence, incl. sideloaded claims)
        // cannot fully normalize a permission.
        return if (base == PermissionFit.NORMAL &&
            context.confidence == PurposeConfidence.LOW
        ) {
            PermissionFit.PLAUSIBLE
        } else {
            base
        }
    }

    /** Plain-language purpose phrase for warning explanations. */
    fun purposePhrase(purpose: AppPurpose): String = when (purpose) {
        AppPurpose.BANKING_FINANCE -> "a banking / payments app"
        AppPurpose.ECOMMERCE -> "a shopping app"
        AppPurpose.TELECOM -> "a telecom / phone app"
        AppPurpose.MESSAGING_SOCIAL -> "a messaging / social app"
        AppPurpose.FOOD_DELIVERY -> "a food-delivery app"
        AppPurpose.TRAVEL -> "a travel app"
        AppPurpose.ENTERTAINMENT -> "an entertainment app"
        AppPurpose.GAME -> "a game"
        AppPurpose.PRODUCTIVITY -> "a productivity app"
        AppPurpose.ASSISTANT -> "an assistant app"
        AppPurpose.MAPS_NAVIGATION -> "a maps / navigation app"
        AppPurpose.PHOTOGRAPHY_MEDIA -> "a camera / media app"
        AppPurpose.ACCESSIBILITY_TOOL -> "an accessibility tool"
        AppPurpose.UTILITY -> "a utility app"
        AppPurpose.NEWS -> "a news app"
        AppPurpose.HEALTH_FITNESS -> "a health / fitness app"
        AppPurpose.EDUCATION -> "an education app"
        AppPurpose.UNKNOWN -> "an app whose purpose could not be verified"
    }

    /** Plain-language permission phrase for warning explanations. */
    fun permissionPhrase(permission: String): String = when (permission) {
        READ_SMS -> "read your SMS messages"
        SEND_SMS -> "send SMS messages"
        RECEIVE_SMS -> "receive your SMS messages"
        READ_CALL_LOG -> "read your call history"
        READ_CONTACTS -> "read your contacts"
        WRITE_CONTACTS -> "change your contacts"
        READ_PHONE_STATE -> "read phone state and identifiers"
        READ_PHONE_NUMBERS -> "read your phone numbers"
        CALL_PHONE -> "place phone calls"
        CAMERA -> "use the camera"
        RECORD_AUDIO -> "use the microphone"
        FINE_LOCATION -> "track your precise location"
        COARSE_LOCATION -> "track your approximate location"
        BG_LOCATION -> "track your location in the background"
        READ_CALENDAR -> "read your calendar"
        BODY_SENSORS -> "read body sensors"
        INSTALL_PACKAGES -> "install other apps"
        ELEV_ACCESSIBILITY -> "use Accessibility (read the screen and tap for you)"
        ELEV_DEVICE_ADMIN -> "act as a device administrator"
        ELEV_NOTIFICATION_LISTENER -> "read your notifications"
        ELEV_OVERLAY -> "draw over other apps"
        else -> "use ${permission.substringAfterLast('.').lowercase().replace('_', ' ')}"
    }
}

/** One scored permission: its weight and how it fit the app's purpose. */
data class AnomalousPermission(
    val permission: String,
    val weight: Int,
    val fit: PermissionFit,
    /** Points actually added (0 NORMAL, weight/4 PLAUSIBLE, weight ANOMALOUS). */
    val points: Int,
)

/** One anomalous-combination pattern that fired. */
data class ComboHit(
    val key: String,
    val severity: DangerSeverity,
    val explanation: String,
    /** Granted permissions driving this combo (removable subset is stamped on the danger). */
    val permissions: List<String> = emptyList(),
    /** Bonus points this combo added to the risk score. */
    val bonusPoints: Int = 0,
)

/** Risk bands: no entry / calm info note / yellow WARNING. */
enum class RiskBand { NONE, INFO, WARNING }

/** Full, inspectable result of the permission-risk model for one app. */
data class RiskAssessment(
    val score: Int,
    val band: RiskBand,
    /** WARNING severity when [band] is WARNING; never CRITICAL. */
    val severity: DangerSeverity,
    val scoredPermissions: List<AnomalousPermission>,
    val comboHits: List<ComboHit>,
    /** Human-readable score breakdown lines (evidence). */
    val breakdown: List<String>,
    /** Structured breakdown (checker D-7): localized evidence source. */
    val breakdownParts: List<com.appcontrol.pro.v2.domain.EvidenceBreakdownPart> = emptyList(),
) {
    val anomalousPermissions: List<AnomalousPermission>
        get() = scoredPermissions.filter { it.fit == PermissionFit.ANOMALOUS }
}

/**
 * Multi-signal permission-risk model (v2.1.3). Score =
 * Σ anomalous-permission weights (purpose-fit scaled) + combo
 * bonuses + context adjustments. Thresholds: INFO ≥ 15, WARNING
 * ≥ 30. Banding is hard (v2.1.4, audit B4): an INFO-band finding
 * is a calm info note — never a danger, never a deduction. The
 * one escalation left: a user app with a single high-danger
 * anomalous grant (weight ≥ 18) or full-strength combo at
 * INFO-level score still warns, so reputation discounts cannot
 * hide a genuinely anomalous grant on a user app; system apps
 * warn on score alone (baseline discount + actionability gate).
 * HIGH severity needs score ≥ 35 in an unknown-purpose or
 * sideloaded app; known-purpose store apps cap at MEDIUM. CRITICAL
 * is structurally impossible here (red = malware DB only).
 */
object PermissionRiskModel {

    const val INFO_THRESHOLD = 15
    const val WARNING_THRESHOLD = 30
    const val HIGH_SCORE_THRESHOLD = 35
    /** Anomalous weight at/above which a warning always fires. */
    const val HIGH_DANGER_WEIGHT = 18
    /** Full-strength combo bonus at/above which a warning always fires. */
    const val HIGH_DANGER_BONUS = 15

    /**
     * Per-permission sensitivity weights. Ordering follows the
     * evidence: special app access that can read screens, intercept
     * OTPs or resist uninstall (accessibility, device admin,
     * notification listener, overlay — MASTG special-access tests)
     * and the Play-restricted SMS/Call-Log groups sit at the top;
     * background location and microphone (covert surveillance) next;
     * contacts/calendar/phone-state (data exposure) lower; camera
     * lowest of the dangerous set (user-visible when active).
     * INTERNET and POST_NOTIFICATIONS weigh 0: they amplify other
     * permissions (combo bonuses) but expose nothing alone.
     */
    val PERMISSION_WEIGHTS: Map<String, Int> = mapOf(
        PurposePermissions.ELEV_ACCESSIBILITY to 30,
        PurposePermissions.ELEV_DEVICE_ADMIN to 28,
        "android.permission.SEND_SMS" to 26,
        "android.permission.READ_SMS" to 24,
        PurposePermissions.ELEV_NOTIFICATION_LISTENER to 24,
        "android.permission.READ_CALL_LOG" to 22,
        PurposePermissions.ELEV_OVERLAY to 22,
        "android.permission.ACCESS_BACKGROUND_LOCATION" to 20,
        "android.permission.REQUEST_INSTALL_PACKAGES" to 20,
        "android.permission.RECEIVE_SMS" to 18,
        "android.permission.RECORD_AUDIO" to 18,
        "android.permission.READ_CONTACTS" to 14,
        "android.permission.WRITE_CONTACTS" to 12,
        "android.permission.ACCESS_FINE_LOCATION" to 12,
        "android.permission.CAMERA" to 10,
        "android.permission.READ_PHONE_NUMBERS" to 10,
        "android.permission.CALL_PHONE" to 10,
        "android.permission.BODY_SENSORS" to 10,
        "android.permission.READ_PHONE_STATE" to 8,
        "android.permission.READ_CALENDAR" to 8,
        "android.permission.GET_ACCOUNTS" to 8,
        "android.permission.ACCESS_COARSE_LOCATION" to 6,
    )

    // Context adjustments (named, inspectable).
    const val SIDELOADED_POINTS = 12
    const val TRUSTED_STORE_KNOWN_PURPOSE_POINTS = -6
    const val TRUSTED_STORE_UNKNOWN_PURPOSE_POINTS = -2
    const val SIGNER_MATCH_POINTS = -8
    const val OEM_SYSTEM_POINTS = -6
    const val TARGET_SDK_LEGACY_POINTS = 10 // targetSdk < 26: pre-runtime-permission model
    const val TARGET_SDK_OLD_POINTS = 6 // targetSdk 26..29: pre-scoped-storage era

    fun assess(
        app: AppRef,
        signals: AppSignals,
        context: PermissionContext,
    ): RiskAssessment {
        val breakdown = mutableListOf<String>()
        val breakdownParts =
            mutableListOf<com.appcontrol.pro.v2.domain.EvidenceBreakdownPart>()
        val scored = scoredPermissions(signals, context)
        var score = 0
        for (entry in scored) {
            if (entry.points > 0) {
                score += entry.points
                // Plain words only (v2.1.4): the breakdown is shown
                // to the user as evidence — never raw permission ids,
                // fit enum names or purpose keys.
                val phrase = PurposePermissions.permissionPhrase(entry.permission)
                breakdown += if (entry.fit == PermissionFit.ANOMALOUS) {
                    "Can $phrase (+${entry.points})"
                } else {
                    "Can $phrase — partly expected for this app type (+${entry.points})"
                }
                breakdownParts += com.appcontrol.pro.v2.domain.EvidenceBreakdownPart(
                    kind = "PERMISSION",
                    permissionId = entry.permission,
                    points = entry.points,
                    anomalous = entry.fit == PermissionFit.ANOMALOUS,
                )
            }
        }

        val hits = comboHits(signals, context, scored)
        var fullDangerBonus = false
        for (hit in hits) {
            score += hit.bonusPoints
            if (hit.bonusPoints >= HIGH_DANGER_BONUS) fullDangerBonus = true
            breakdown += "Risky combination (+${hit.bonusPoints})"
            breakdownParts += com.appcontrol.pro.v2.domain.EvidenceBreakdownPart(
                kind = "COMBO", points = hit.bonusPoints,
            )
        }

        // Context adjustments.
        if (context.sideloaded) {
            score += SIDELOADED_POINTS
            breakdown += "Installed outside an app store (+$SIDELOADED_POINTS)"
            breakdownParts += com.appcontrol.pro.v2.domain.EvidenceBreakdownPart(
                kind = "SIDELOADED", points = SIDELOADED_POINTS,
            )
        }
        if (context.trustedStore) {
            val points = if (context.confidence == PurposeConfidence.LOW) {
                TRUSTED_STORE_UNKNOWN_PURPOSE_POINTS
            } else {
                TRUSTED_STORE_KNOWN_PURPOSE_POINTS
            }
            score += points
            breakdown += "Installed from a trusted app store ($points)"
            breakdownParts += com.appcontrol.pro.v2.domain.EvidenceBreakdownPart(
                kind = "TRUSTED_STORE", points = points,
            )
        }
        if (context.signerMatchesPurpose) {
            score += SIGNER_MATCH_POINTS
            breakdown += "Made by the expected company ($SIGNER_MATCH_POINTS)"
            breakdownParts += com.appcontrol.pro.v2.domain.EvidenceBreakdownPart(
                kind = "SIGNER_MATCH", points = SIGNER_MATCH_POINTS,
            )
        }
        if (context.systemClass == SystemAppClass.OEM_PREINSTALLED) {
            score += OEM_SYSTEM_POINTS
            breakdown += "Came preinstalled by the phone maker ($OEM_SYSTEM_POINTS)"
            breakdownParts += com.appcontrol.pro.v2.domain.EvidenceBreakdownPart(
                kind = "OEM_PREINSTALLED", points = OEM_SYSTEM_POINTS,
            )
        }
        val sdkPoints = when {
            context.targetSdk in 1..25 -> TARGET_SDK_LEGACY_POINTS
            context.targetSdk in 26..29 -> TARGET_SDK_OLD_POINTS
            else -> 0
        }
        if (sdkPoints > 0) {
            score += sdkPoints
            breakdown += "Built for a very old Android version (+$sdkPoints)"
            breakdownParts += com.appcontrol.pro.v2.domain.EvidenceBreakdownPart(
                kind = "OLD_SDK", points = sdkPoints,
            )
        }
        if (context.behaviorRiskPoints > 0) {
            score += context.behaviorRiskPoints
            breakdown += "Suspicious background behavior (+${context.behaviorRiskPoints})"
            breakdownParts += com.appcontrol.pro.v2.domain.EvidenceBreakdownPart(
                kind = "BEHAVIOR", points = context.behaviorRiskPoints,
            )
        }
        score = score.coerceAtLeast(0)

        val hasHighDangerAnomalous = scored.any {
            it.fit == PermissionFit.ANOMALOUS && it.weight >= HIGH_DANGER_WEIGHT
        }
        // Banding (v2.1.4, audit B4): INFO is a hard band — an
        // info-band finding is a calm info note, never a danger,
        // never a score deduction. The high-danger escalation
        // that promoted AI Captions (score 16, INFO band) to a
        // Medium danger is removed for system apps: their
        // calibration already discounts the preinstalled
        // baseline, and the actionability gate decides listing.
        // For user apps a single high-danger anomalous grant at
        // INFO-level score still warns (a lone SEND_SMS on an
        // unknown user app is a real risk, not a note).
        val band = when {
            score >= WARNING_THRESHOLD -> RiskBand.WARNING
            !app.isSystem && score >= INFO_THRESHOLD &&
                (hasHighDangerAnomalous || fullDangerBonus) -> RiskBand.WARNING
            score >= INFO_THRESHOLD -> RiskBand.INFO
            else -> RiskBand.NONE
        }
        val severity = if (
            band == RiskBand.WARNING && score >= HIGH_SCORE_THRESHOLD &&
            (context.sideloaded || context.purpose == AppPurpose.UNKNOWN ||
                context.confidence == PurposeConfidence.LOW)
        ) {
            DangerSeverity.HIGH
        } else {
            DangerSeverity.MEDIUM
        }
        return RiskAssessment(
            score = score,
            band = band,
            severity = severity,
            scoredPermissions = scored,
            comboHits = hits.map { it.copy(severity = severity) },
            breakdown = breakdown,
            breakdownParts = breakdownParts,
        )
    }

    /**
     * Granted runtime permissions (plus EFFECTIVE special access)
     * with fit + points.
     *
     * v2.1.4: special access is scored only in its effective
     * state. The manifest grant flag for SYSTEM_ALERT_WINDOW /
     * REQUEST_INSTALL_PACKAGES reads "granted" for preinstalled
     * apps whose AppOps mode is off (Albums / AlphaCamera /
     * AI Captions, Jit 8 Dec 2026) — scoring the flag invented
     * access the apps do not hold. Runtime permissions keep
     * using the grant state (that IS their effective state).
     */
    private fun scoredPermissions(
        signals: AppSignals,
        context: PermissionContext,
    ): List<AnomalousPermission> {
        val present = signals.grantedPermissions
            .filterNot { SpecialAccess.isSpecial(it) }
            .toMutableSet()
        present += SpecialAccess.effectiveOf(signals)
        return present.mapNotNull { permission ->
            val weight = PERMISSION_WEIGHTS[permission] ?: return@mapNotNull null
            var fit = PurposePermissions.fit(context, permission)
            // Unproven purpose (LOW confidence: package pattern only,
            // sideloaded claims) cannot soften high-danger access:
            // a "WhatsApp" whose signer does not back the claim gets
            // no plausible discount on SMS-class permissions. A
            // signer organization matching the purpose keeps the
            // discount (the sideloaded-source warning still fires).
            if (fit == PermissionFit.PLAUSIBLE &&
                context.confidence == PurposeConfidence.LOW &&
                !context.signerMatchesPurpose &&
                weight >= HIGH_DANGER_WEIGHT
            ) {
                fit = PermissionFit.ANOMALOUS
            }
            val points = when (fit) {
                PermissionFit.NORMAL -> 0
                PermissionFit.PLAUSIBLE -> maxOf(1, weight / 4)
                PermissionFit.ANOMALOUS -> weight
            }
            AnomalousPermission(permission, weight, fit, points)
        }.sortedByDescending { it.points }
    }

    /**
     * Known-bad combination patterns. A combo's bonus is scaled by
     * the worst purpose-fit among its sensitive legs: full when a
     * leg is anomalous, quarter when merely plausible, zero when
     * every leg is normal for the app (a banking app's SMS+internet
     * is its job, not an exfiltration path).
     */
    private fun comboHits(
        signals: AppSignals,
        context: PermissionContext,
        scored: List<AnomalousPermission>,
    ): List<ComboHit> {
        val perms = signals.grantedPermissions
        val hasInternet = "android.permission.INTERNET" in perms
        val fitOf = scored.associate { it.permission to it.fit }
        fun worstFit(legs: List<String>): PermissionFit = when {
            legs.any { fitOf[it] == PermissionFit.ANOMALOUS } -> PermissionFit.ANOMALOUS
            legs.any { fitOf[it] == PermissionFit.PLAUSIBLE } -> PermissionFit.PLAUSIBLE
            else -> PermissionFit.NORMAL
        }
        fun scaled(bonus: Int, legs: List<String>): Int = when (worstFit(legs)) {
            PermissionFit.ANOMALOUS -> bonus
            PermissionFit.PLAUSIBLE -> maxOf(1, bonus / 4)
            PermissionFit.NORMAL -> 0
        }

        val hits = mutableListOf<ComboHit>()
        fun hit(
            key: String,
            bonus: Int,
            legs: List<String>,
            explanation: String,
        ) {
            val points = scaled(bonus, legs)
            if (points > 0) {
                hits += ComboHit(
                    key = key,
                    severity = DangerSeverity.MEDIUM, // calibrated in assess()
                    explanation = explanation,
                    permissions = legs,
                    bonusPoints = points,
                )
            }
        }

        val smsLegs = listOf(
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
        ).filter { it in perms }
        if (hasInternet && "android.permission.SEND_SMS" in perms) {
            hit(
                "sms-send", 18, smsLegs,
                "can send SMS messages and access the internet — " +
                    "a path for premium-SMS fraud and message leaks",
            )
        } else if (hasInternet && smsLegs.isNotEmpty()) {
            hit(
                "sms-internet", 15, smsLegs,
                "can read or receive SMS messages and also access the internet — " +
                    "a path for leaking one-time codes and private messages",
            )
        }
        if (hasInternet && "android.permission.READ_CALL_LOG" in perms) {
            hit(
                "calllog-internet", 10, listOf("android.permission.READ_CALL_LOG"),
                "can read your call history and also access the internet",
            )
        }
        if (hasInternet && "android.permission.READ_CONTACTS" in perms) {
            hit(
                "contacts-internet", 8, listOf("android.permission.READ_CONTACTS"),
                "can read your contacts and also access the internet — " +
                    "a path for uploading your address book",
            )
        }
        if (signals.isAccessibilityEnabled && signals.hasOverlayAccess) {
            hit(
                "accessibility-overlay", 25,
                listOf(
                    PurposePermissions.ELEV_ACCESSIBILITY,
                    PurposePermissions.ELEV_OVERLAY,
                ),
                "has Accessibility access and can draw over other apps — " +
                    "together these can read screens and fake login prompts",
            )
        } else if (signals.isAccessibilityEnabled && hasInternet) {
            hit(
                "accessibility-internet", 10,
                listOf(PurposePermissions.ELEV_ACCESSIBILITY),
                "has Accessibility access (can observe screen content) and internet access",
            )
        }
        if (signals.isDeviceAdminEnabled && hasInternet) {
            hit(
                "admin-internet", 15, listOf(PurposePermissions.ELEV_DEVICE_ADMIN),
                "is an active device administrator and can access the internet — " +
                    "device admins can resist uninstall and control lock policies",
            )
        }
        if (signals.isNotificationListenerEnabled && hasInternet) {
            hit(
                "listener-internet", 12,
                listOf(PurposePermissions.ELEV_NOTIFICATION_LISTENER),
                "can read your notifications (including one-time codes) and access the internet",
            )
        }
        val hasBgLocation = "android.permission.ACCESS_BACKGROUND_LOCATION" in perms
        val hasMic = "android.permission.RECORD_AUDIO" in perms
        if (hasBgLocation && hasMic) {
            hit(
                "bglocation-mic", 15,
                listOf(
                    "android.permission.ACCESS_BACKGROUND_LOCATION",
                    "android.permission.RECORD_AUDIO",
                ),
                "can track your location in the background and use the microphone",
            )
        } else if (hasBgLocation && hasInternet) {
            hit(
                "bglocation-internet", 8,
                listOf("android.permission.ACCESS_BACKGROUND_LOCATION"),
                "can track your location in the background and send data over the internet",
            )
        }
        return hits
    }
}

/**
 * Smart Scan heuristic thresholds and severity mapping (pure logic).
 *
 * Every threshold is a named constant with its source:
 * feasibility-android.md §7 (usage thresholds), feasibility-external.md §1
 * v2-spec.md (findings list). All
 * functions are deterministic and unit-tested; the engine only gathers
 * signals and calls into here.
 *
 * Severity summary:
 * - VT malicious ≥3 → CRITICAL; malicious 1–2 or suspicious ≥2 → HIGH; suspicious =1 → MEDIUM.
 * - Flagged-country destination: user app HIGH, system app MEDIUM.
 *   Flagged-country + sensitive combo escalates to HIGH (v2.1.3:
 *   CRITICAL/red is reserved for malware-database matches only).
 * - Permission risk → context-aware model ([PermissionRiskModel]):
 *   purpose-normal access is never flagged; anomalous access warns
 *   yellow (MEDIUM, or HIGH for dangerous combos in unknown /
 *   sideloaded apps). Android core system apps are never
 *   permission-flagged.
 * - Hidden user app → MEDIUM. Excess notifications/data/battery → MEDIUM.
 * - Sideloaded + anomalous sensitive access → MEDIUM. Device posture → LOW.
 */
object ScanThresholds {

    // -- Excess notifications (feasibility §7) -------------------------------
    /** More than this many NEW (distinct) notifications per day → MEDIUM. */
    const val EXCESS_NOTIF_NEW_PER_DAY = 100.0

    /** More than this many notification post events (incl. re-posts) per day → MEDIUM. */
    const val EXCESS_NOTIF_EVENTS_PER_DAY = 300.0

    // -- Excess background data (feasibility §7) -----------------------------
    /** 7-day background bytes at/above this (50 MB) can flag → MEDIUM. */
    const val EXCESS_BG_DATA_BYTES_7D: Long = 50L * 1024 * 1024

    /** Background share of total traffic at/above this (70%) counts as excess. */
    const val EXCESS_BG_DATA_SHARE = 0.70

    /** 7-day background bytes at/above this (500 MB) escalates the wording. */
    const val EXCESS_BG_DATA_BYTES_7D_SEVERE: Long = 500L * 1024 * 1024

    /** "Barely used" horizon shared by the data/battery rules: 3 days. */
    const val UNUSED_DAYS_MS: Long = 3L * 24 * 60 * 60 * 1000

    // -- Excess background battery (feasibility §7) --------------------------
    /** Partial-wakelock minutes per 24 h (normalized) at/above this → MEDIUM. */
    const val EXCESS_WAKELOCK_MIN_PER_24H = 60.0

    /** Alarm wakeups per day at/above this → MEDIUM. */
    const val EXCESS_ALARM_WAKEUPS_PER_DAY = 500.0

    /** Standby buckets rare (40) and restricted (45) count as "system already suspicious". */
    const val BUCKET_RARE = 40
    const val BUCKET_RESTRICTED = 45

    // -- Device posture -------------------------------------------------------
    /** Security patch older than this many days → LOW. */
    const val PATCH_MAX_AGE_DAYS = 90

    // -- Flagged destinations -------------------------------------------------
    /** Only look at flows from the last 30 days for flagged-country dangers. */
    const val FLAGGED_FLOW_WINDOW_MS: Long = 30L * 24 * 60 * 60 * 1000

    val DEFAULT_FLAGGED_COUNTRIES: Set<String> = setOf("CN", "RU", "KP", "IR")

    /** Installers treated as trusted stores; anything else (or null) = sideloaded. */
    val TRUSTED_INSTALLERS: Set<String> = setOf(
        "com.android.vending", // Google Play
        "com.google.android.packageinstaller",
        "com.vivo.appstore",
        "com.bbk.appstore",
        "com.sec.android.app.samsungapps",
    )

    /** Permissions that make a sideloaded app a MEDIUM risk on their own. */
    val SENSITIVE_PERMISSIONS: Set<String> = setOf(
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.RECORD_AUDIO",
        "android.permission.CAMERA",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "android.permission.READ_CONTACTS",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
    )

    /** True when [app] was not installed by a trusted store (user apps only). */
    fun isSideloaded(app: AppRef): Boolean =
        !app.isSystem && (app.installer == null || app.installer !in TRUSTED_INSTALLERS)

    // -----------------------------------------------------------------------
    // Flagged-country destinations
    // -----------------------------------------------------------------------

    /** User app → HIGH, system app → MEDIUM (with "system app" note in the reason). */
    fun flaggedSeverity(app: AppRef): DangerSeverity =
        if (app.isSystem) DangerSeverity.MEDIUM else DangerSeverity.HIGH

    fun flaggedDanger(
        app: AppRef,
        countries: Set<String>,
        destinations: List<String>,
        totalBytes: Long,
        /** Age in days of the newest flagged flow (30-day window disclosure, audit G8). */
        lastSeenAgeDays: Int? = null,
    ): Danger {
        val severity = flaggedSeverity(app)
        val countryList = countries.sorted().joinToString(", ")
        val destList = destinations.take(4).joinToString(", ")
        val systemNote = if (app.isSystem) {
            " This is a system app, so it may be part of the phone's built-in software — check before disabling."
        } else {
            ""
        }
        return Danger(
            id = "flagged-${app.packageName}",
            app = app,
            kind = DangerKind.FLAGGED_COUNTRY,
            severity = severity,
            title = "Connects to flagged countries",
            reason = "${app.label} connected to servers in $countryList, which you marked as flagged. " +
                "The country is where the server address is registered — shared server " +
                    "networks can make this inexact.$systemNote",
            evidence = "Connected to: $destList. Countries: $countryList. " +
                "Data exchanged: ${formatBytes(totalBytes)}." +
                (lastSeenAgeDays?.let { age ->
                    " Last seen " + when {
                        age <= 0 -> "today"
                        age == 1 -> "1 day ago"
                        else -> "$age days ago"
                    } + " (checked over the last 30 days)."
                } ?: ""),
            action = if (app.isSystem) DangerAction.OPEN_SETTINGS else DangerAction.RESTRICT_BG_DATA,
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                destinations = destinations.take(4),
                // Sorted: EvidenceFacts.countries is a List and
                // must render deterministically (same order as
                // the evidence text above), never Set order.
                countries = countries.sorted(),
                totalBytes = totalBytes,
                lastSeenAgeDays = lastSeenAgeDays,
            ),
        )
    }

    /**
     * Escalation: flagged-country + anomalous sensitive access on
     * the same app is a HIGH finding with a disable action.
     * v2.1.3 (Jit): capped at HIGH — CRITICAL/red presentation is
     * reserved for malware-database matches, never for permission
     * or network-behavior findings.
     */
    fun escalateFlaggedWithCombo(dangers: List<Danger>): List<Danger> {
        val comboByPkg = dangers
            .filter { it.kind == DangerKind.SENSITIVE_COMBO }
            .mapNotNull { combo -> combo.app?.packageName?.let { it to combo } }
            .toMap()
        if (comboByPkg.isEmpty()) return dangers
        return dangers.map { danger ->
            val pkg = danger.app?.packageName
            val combo = pkg?.let { comboByPkg[it] }
            if (danger.kind == DangerKind.FLAGGED_COUNTRY && combo != null &&
                danger.severity != DangerSeverity.CRITICAL
            ) {
                danger.copy(
                    severity = DangerSeverity.HIGH,
                    reason = danger.reason +
                        " Combined with this app's anomalous sensitive access, this is treated as high risk.",
                    evidence = danger.evidence +
                        "; escalated: flagged destination + sensitive permission combo (capped at HIGH)",
                    action = DangerAction.DISABLE_APP,
                    // v2.1.4: carry the combo's structured risk facts
                    // so the plain explanation can say both halves
                    // ("flagged country + risky permissions").
                    permissionRisk = danger.permissionRisk ?: combo.permissionRisk,
                )
            } else {
                danger
            }
        }
    }

    // -----------------------------------------------------------------------
    // Context-aware permission verification (v2.1.3)
    // -----------------------------------------------------------------------

    /**
     * Full permission-risk assessment for one app. Android core /
     * Google / unproven-origin system apps ([SystemAppClass.isCoreSilent])
     * are never permission-flagged — Phone Services, Phone
     * management, the dialer/contacts components and other platform
     * parts hold telephony/contacts access by design.
     */
    fun assessPermissionRisk(
        app: AppRef,
        signals: AppSignals,
        context: PermissionContext = PermissionContext.of(app, signals),
    ): RiskAssessment {
        if (context.systemClass.isCoreSilent) {
            return RiskAssessment(
                score = 0,
                band = RiskBand.NONE,
                severity = DangerSeverity.MEDIUM,
                scoredPermissions = emptyList(),
                comboHits = emptyList(),
                breakdown = listOf(
                    "Core system app — Amar never flags its built-in permissions",
                ),
            )
        }
        return PermissionRiskModel.assess(app, signals, context)
    }

    /**
     * Anomalous combination patterns for one app (purpose-fit
     * scaled). Kept for callers that only need the pattern list;
     * [comboDanger] uses the full [assessPermissionRisk].
     */
    fun detectCombos(
        app: AppRef,
        signals: AppSignals,
        context: PermissionContext = PermissionContext.of(app, signals),
    ): List<ComboHit> = assessPermissionRisk(app, signals, context).comboHits

    /**
     * Builds the SENSITIVE_COMBO warning when the risk model reaches
     * the WARNING band. The reason names the specific permissions
     * that are anomalous for this app's purpose (explainability);
     * flagged permissions with a working removal path are stamped
     * as [Danger.targetPermissions] (v2.1.4, via
     * [ActionAvailabilityResolver]: runtime-revocable or changeable
     * special access) so every action ladder works from source and
     * never promises a removal that cannot happen.
     */
    fun comboDanger(
        app: AppRef,
        signals: AppSignals,
        context: PermissionContext = PermissionContext.of(app, signals),
        device: DeviceCapabilities = DeviceCapabilities.DEFAULT,
    ): Danger? {
        val assessment = assessPermissionRisk(app, signals, context)
        if (assessment.band != RiskBand.WARNING) return null
        val anomalous = assessment.anomalousPermissions
        val purposePhrase = PurposePermissions.purposePhrase(context.purpose)
        val anomalyText = when {
            anomalous.isNotEmpty() -> anomalous.take(3).joinToString(", ") {
                PurposePermissions.permissionPhrase(it.permission)
            }
            assessment.comboHits.isNotEmpty() -> assessment.comboHits.first().explanation
            else -> "holds sensitive access that does not fit its purpose"
        }
        val comboText = assessment.comboHits.take(2).joinToString("; ") { it.explanation }
        val availability = ActionAvailabilityResolver.resolve(
            app, signals, context.systemClass, device,
        )
        return Danger(
            id = "combo-${app.packageName}",
            app = app,
            kind = DangerKind.SENSITIVE_COMBO,
            severity = PermissionSeverityCap.cappedSeverity(
                DangerKind.SENSITIVE_COMBO, "combo-${app.packageName}", assessment.severity,
            ),
            title = "Sensitive permission combination",
            reason = "${app.label} is $purposePhrase, but it can $anomalyText. " +
                "That access is unusual for this kind of app — review whether it really needs it." +
                if (comboText.isNotEmpty()) " In particular, it $comboText." else "",
            evidence = riskEvidence(app, context, assessment, signals),
            action = DangerAction.OPEN_SETTINGS,
            targetPermissions = flaggedTargets(assessment, availability),
            permissionRisk = permissionRiskInfo(context, assessment, availability, signals),
            evidenceFacts = evidenceFactsFor(app, context, assessment, signals),
        )
    }

    /** Flagged permissions (scored > 0) for one assessment — the action targets. */
    fun flaggedPermissionsOf(assessment: RiskAssessment): Set<String> =
        assessment.scoredPermissions.filter { it.points > 0 }
            .map { it.permission }.toSet()

    /** True when an anomalous runtime (non-special) permission drives the score. */
    fun hasAnomalousRuntime(assessment: RiskAssessment): Boolean =
        assessment.anomalousPermissions.any { !SpecialAccess.isSpecial(it.permission) }

    /** Best available action for a permission assessment (null = not listable). */
    fun bestPermissionAction(
        assessment: RiskAssessment,
        availability: AppActionAvailability,
        oemProtectedSpecialAccess: Boolean = false,
    ): ActionOption? = BestActionSelector.best(
        FindingDriver.PERMISSIONS,
        availability,
        flaggedPermissions = flaggedPermissionsOf(assessment),
        hasComboHit = assessment.comboHits.isNotEmpty(),
        hasAnomalousRuntime = hasAnomalousRuntime(assessment),
        oemProtectedSpecialAccess = oemProtectedSpecialAccess,
    )

    /**
     * Structured plain-language inputs for the UI (v2.1.4): the
     * classified purpose, the permissions that drove the warning
     * (anomalous first, worst first; plausible scorers only when
     * nothing is anomalous), and the combo patterns that fired.
     * The card face explains itself from these facts in simple
     * words; the technical breakdown stays in [riskEvidence].
     */
    private fun permissionRiskInfo(
        context: PermissionContext,
        assessment: RiskAssessment,
        availability: AppActionAvailability? = null,
        signals: AppSignals? = null,
    ): com.appcontrol.pro.v2.domain.PermissionRiskInfo {
        val anomalous = assessment.anomalousPermissions
            .sortedByDescending { it.points }
            .map { it.permission }
        val driving = anomalous.ifEmpty {
            assessment.scoredPermissions
                .filter { it.points > 0 }
                .sortedByDescending { it.points }
                .map { it.permission }
        }.distinct()
        return com.appcontrol.pro.v2.domain.PermissionRiskInfo(
            purposeKey = context.purpose.name,
            drivingPermissions = driving,
            comboKeys = assessment.comboHits.map { it.key }.distinct(),
            // v2.1.4 (Worker E): which driving permissions can
            // really be changed, and the best available action.
            actionablePermissions = availability
                ?.changeableFlagged(driving.toSet()) ?: emptyList(),
            bestActionKey = availability
                ?.let {
                    bestPermissionAction(
                        assessment, it,
                        oemProtectedSpecialAccess = context.systemClass ==
                            com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED,
                    )?.kind?.name
                },
            // v2.1.4 (Worker D): every truly available action,
            // best first, for the Threat Details action list.
            availableActionKeys = availability?.let {
                BestActionSelector.ordered(
                    FindingDriver.PERMISSIONS,
                    it,
                    flaggedPermissions = flaggedPermissionsOf(assessment),
                    hasComboHit = assessment.comboHits.isNotEmpty(),
                    hasAnomalousRuntime = hasAnomalousRuntime(assessment),
                    oemProtectedSpecialAccess = context.systemClass ==
                        com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED,
                ).map { option -> option.kind.name }.distinct()
            } ?: emptyList(),
            // v2.1.4 (audit B3): special accesses granted in
            // flags but currently off — details-only plain
            // distinction, never a card "can …" claim.
            inactivePermissions = signals?.let { sig ->
                SpecialAccess.PERMISSIONS.filter { permission ->
                    permission in sig.grantedPermissions &&
                        !SpecialAccess.isEffective(permission, sig)
                }
            } ?: emptyList(),
        )
    }

    /**
     * Calm info note for the INFO band (borderline access: worth
     * knowing, not a threat, no score deduction). The scan engine
     * adds these beside trusted-app info notes.
     *
     * v2.1.4: a system app whose borderline access has no
     * addressing action gets no note either — nothing pointless
     * is listed for system apps (Jit 09:25).
     */
    fun permissionInfoNote(
        app: AppRef,
        signals: AppSignals,
        context: PermissionContext = PermissionContext.of(app, signals),
        device: DeviceCapabilities = DeviceCapabilities.DEFAULT,
    ): InfoNote? {
        val assessment = assessPermissionRisk(app, signals, context)
        if (assessment.band != RiskBand.INFO) return null
        if (app.isSystem) {
            val availability = ActionAvailabilityResolver.resolve(
                app, signals, context.systemClass, device,
            )
            if (bestPermissionAction(assessment, availability) == null) return null
        }
        val notable = assessment.scoredPermissions.filter { it.points > 0 }
        val notableText = notable.take(3).joinToString(", ") {
            PurposePermissions.permissionPhrase(it.permission)
        }
        return InfoNote(
            id = "info-perm-${app.packageName}",
            packageName = app.packageName,
            appLabel = app.label,
            title = "Permission note",
            reason = "${app.label} is ${PurposePermissions.purposePhrase(context.purpose)} " +
                "and can $notableText. This is borderline for its purpose — no action " +
                "needed unless you do not recognize the app.",
            evidence = riskEvidence(app, context, assessment, signals),
            sourceKind = DangerKind.SENSITIVE_COMBO,
            // D-7 residual round 2: same structured facts the
            // danger path sets, so note details localize too.
            evidenceFacts = evidenceFactsFor(app, context, assessment, signals),
        )
    }

    /**
     * Flagged permissions with a working removal path (v2.1.4):
     * runtime-revocable or changeable special access. A flagged
     * permission with no working toggle is never stamped as a
     * removal target.
     */
    private fun flaggedTargets(
        assessment: RiskAssessment,
        availability: AppActionAvailability,
    ): List<String> = availability.changeableFlagged(flaggedPermissionsOf(assessment))

    /**
     * Structured evidence facts (checker D-7): the same content
     * as [riskEvidence] as measured facts, so the UI composes
     * the evidence in the app language.
     */
    private fun evidenceFactsFor(
        app: AppRef,
        context: PermissionContext,
        assessment: RiskAssessment,
        signals: AppSignals,
    ): com.appcontrol.pro.v2.domain.EvidenceFacts =
        com.appcontrol.pro.v2.domain.EvidenceFacts(
            score = assessment.score,
            breakdown = assessment.breakdownParts,
            purposeKnown = !(
                context.purpose == AppPurpose.UNKNOWN ||
                    context.confidence == PurposeConfidence.LOW
                ),
            origin = when {
                app.isSystem -> "PREINSTALLED"
                context.sideloaded -> "SIDELOADED"
                app.installer != null -> "STORE"
                else -> "UNKNOWN"
            },
            storeName = app.installer?.let { installerDisplayName(it) },
            specialAccess = buildList {
                if (signals.isAccessibilityEnabled) add("ACCESSIBILITY")
                if (signals.isDeviceAdminEnabled) add("DEVICE_ADMIN")
                if (signals.isNotificationListenerEnabled) add("NOTIFICATION_LISTENER")
                if (signals.hasOverlayAccess) add("OVERLAY")
            },
        )

    /**
     * User-facing evidence in plain sentences (v2.1.4): the score,
     * why it scored that way, what kind of app Amar reads it as,
     * where it came from, any risky combination, and its special
     * access. No permission ids, enum names, thresholds or
     * key=value dumps — those stay internal.
     */
    private fun riskEvidence(
        app: AppRef,
        context: PermissionContext,
        assessment: RiskAssessment,
        signals: AppSignals,
    ): String {
        val parts = mutableListOf<String>()
        parts += "Risk score ${assessment.score}."
        if (assessment.breakdown.isNotEmpty()) {
            parts += "Why: ${assessment.breakdown.joinToString(" · ")}."
        }
        assessment.comboHits.take(2).forEach { hit ->
            parts += "Risky combination: it ${hit.explanation}."
        }
        parts += if (
            context.purpose == AppPurpose.UNKNOWN ||
            context.confidence == PurposeConfidence.LOW
        ) {
            "Amar could not confirm what kind of app this is, so it is extra careful."
        } else {
            "Amar reads this as ${PurposePermissions.purposePhrase(context.purpose)}."
        }
        parts += when {
            app.isSystem -> "It came preinstalled on the phone."
            context.sideloaded -> "It was installed outside an app store."
            context.trustedStore ->
                "It was installed from ${installerDisplayName(app.installer)}."
            app.installer != null ->
                "It was installed from ${installerDisplayName(app.installer)}."
            else -> "Amar could not tell where it was installed from."
        }
        val special = buildList {
            if (signals.isAccessibilityEnabled) add("Accessibility is on")
            if (signals.isDeviceAdminEnabled) add("device administrator")
            if (signals.isNotificationListenerEnabled) add("can read notifications")
            if (signals.hasOverlayAccess) add("can draw over other apps")
        }
        parts += if (special.isEmpty()) {
            "Special access: none."
        } else {
            "Special access: ${special.joinToString(" · ")}."
        }
        return parts.joinToString(" ")
    }

    /** Friendly installer name for evidence text (never a raw package id). */
    internal fun installerDisplayName(installer: String?): String = when (installer) {
        null -> "an unknown source"
        "com.android.vending" -> "Google Play"
        "com.sec.android.app.samsungapps" -> "the Galaxy Store"
        "com.xiaomi.market" -> "the Xiaomi app store"
        "com.bbk.appstore", "com.vivo.appstore" -> "the Vivo app store"
        "com.oppo.market", "com.heytap.market" -> "the OPPO app store"
        "com.huawei.appmarket" -> "the Huawei app store"
        "com.amazon.venezia" -> "the Amazon app store"
        "com.android.packageinstaller", "com.google.android.packageinstaller" ->
            "a downloaded file"
        else -> "another app store"
    }

    // -----------------------------------------------------------------------
    // Hidden / sideloaded
    // -----------------------------------------------------------------------

    fun hiddenDanger(app: AppRef): Danger? {
        if (app.isSystem || app.hasLauncher) return null
        return Danger(
            id = "hidden-${app.packageName}",
            app = app,
            kind = DangerKind.HIDDEN_APP,
            severity = DangerSeverity.MEDIUM,
            title = "Hidden app",
            reason = "${app.label} is installed but has no icon in your app list. " +
                "Hidden apps are harder to notice and review.",
            evidence = "No icon in the app list. Installed from " +
                "${installerDisplayName(app.installer)}.",
            action = DangerAction.OPEN_SETTINGS,
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                origin = if (app.installer != null) "STORE" else "UNKNOWN",
                storeName = app.installer?.let { installerDisplayName(it) },
            ),
        )
    }

    /**
     * Sideloaded-app warning, purpose-gated (v2.1.3): fires only
     * when the app's sensitive access is not fully explained by its
     * purpose/role — the risk model scores at least INFO, or it
     * holds elevated access that does not fit. A sideloaded app
     * whose access is entirely purpose-normal (e.g. a banking app
     * installed from the bank's own site, verified by role/signer
     * context) still scores INFO via the sideloaded points, so the
     * source warning stays truthful without inventing a combo
     * threat; a sideloaded app with no sensitive access at all
     * never fires.
     */
    fun sideloadedDanger(
        app: AppRef,
        signals: AppSignals,
        context: PermissionContext = PermissionContext.of(app, signals),
        device: DeviceCapabilities = DeviceCapabilities.DEFAULT,
    ): Danger? {
        if (!isSideloaded(app)) return null
        val sensitive = signals.grantedPermissions.intersect(SENSITIVE_PERMISSIONS)
        val elevated = signals.isAccessibilityEnabled || signals.isDeviceAdminEnabled ||
            signals.isNotificationListenerEnabled
        if (sensitive.isEmpty() && !elevated) return null
        val assessment = assessPermissionRisk(app, signals, context)
        if (assessment.band == RiskBand.NONE) return null
        val anomalous = assessment.anomalousPermissions
        val detail = buildList {
            if (anomalous.isNotEmpty()) {
                add(
                    "Access that does not fit this app: it can " +
                        anomalous.joinToString(", ") {
                            PurposePermissions.permissionPhrase(it.permission)
                        } + ".",
                )
            } else if (sensitive.isNotEmpty()) {
                add(
                    "Sensitive access: it can " +
                        sensitive.sorted().joinToString(", ") {
                            PurposePermissions.permissionPhrase(it)
                        } + ".",
                )
            }
            if (elevated) {
                add("It also holds special access (Accessibility, device admin or notification access).")
            }
            add("Risk score ${assessment.score}.")
        }.joinToString(" ")
        return Danger(
            id = "sideload-${app.packageName}",
            app = app,
            kind = DangerKind.SIDELOADED_RISK,
            severity = DangerSeverity.MEDIUM,
            title = "Sideloaded app with sensitive access",
            reason = "${app.label} was installed outside a trusted app store and holds sensitive access. " +
                "Only keep sideloaded apps from sources you fully trust.",
            evidence = "Installed from ${installerDisplayName(app.installer)}. $detail",
            action = DangerAction.OPEN_SETTINGS,
            targetPermissions = flaggedTargets(
                assessment,
                ActionAvailabilityResolver.resolve(app, signals, context.systemClass, device),
            ),
            permissionRisk = permissionRiskInfo(
                context, assessment,
                ActionAvailabilityResolver.resolve(app, signals, context.systemClass, device),
                signals,
            ),
            evidenceFacts = evidenceFactsFor(app, context, assessment, signals).copy(
                sensitivePermissionIds = (
                    anomalous.map { it.permission }.ifEmpty { sensitive.sorted() }
                    ),
            ),
        )
    }

    // -----------------------------------------------------------------------
    // Excess usage (feasibility §7)
    // -----------------------------------------------------------------------

    fun excessNotificationsDanger(app: AppRef, newPerDay: Double?, eventsPerDay: Double?): Danger? {
        val newHit = newPerDay != null && newPerDay > EXCESS_NOTIF_NEW_PER_DAY
        val eventHit = eventsPerDay != null && eventsPerDay > EXCESS_NOTIF_EVENTS_PER_DAY
        if (!newHit && !eventHit) return null
        val parts = buildList {
            if (newPerDay != null) add("${formatRate(newPerDay)} new notifications/day")
            if (eventsPerDay != null) add("${formatRate(eventsPerDay)} notification events/day")
        }.joinToString(", ")
        return Danger(
            id = "notif-${app.packageName}",
            app = app,
            kind = DangerKind.EXCESS_NOTIFICATIONS,
            severity = DangerSeverity.MEDIUM,
            title = "Excessive notifications",
            reason = "${app.label} sends an unusual number of notifications ($parts). " +
                "You can silence it without uninstalling.",
            evidence = "Amar counted $parts. It flags apps above " +
                "${EXCESS_NOTIF_NEW_PER_DAY.toInt()} new notifications a day.",
            action = DangerAction.DISABLE_NOTIFICATIONS,
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                notifNewPerDay = newPerDay,
                notifEventsPerDay = eventsPerDay,
                notifThreshold = EXCESS_NOTIF_NEW_PER_DAY.toInt(),
            ),
        )
    }

    /**
     * Excess background data: 7-day background ≥ 50 MB AND (background share
     * ≥ 70% OR last used ≥ 3 days ago). Unknown share + unknown last-used
     * cannot flag (insufficient evidence).
     */
    fun excessBgDataDanger(
        app: AppRef,
        bgBytes7d: Long?,
        totalBytes7d: Long?,
        lastUsedMs: Long?,
        nowMs: Long,
    ): Danger? {
        if (bgBytes7d == null || bgBytes7d < EXCESS_BG_DATA_BYTES_7D) return null
        val share = if (totalBytes7d != null && totalBytes7d > 0) {
            bgBytes7d.toDouble() / totalBytes7d.toDouble()
        } else {
            null
        }
        val shareHit = share != null && share >= EXCESS_BG_DATA_SHARE
        val unusedHit = lastUsedMs != null && (nowMs - lastUsedMs) >= UNUSED_DAYS_MS
        if (!shareHit && !unusedHit) return null
        val severe = bgBytes7d >= EXCESS_BG_DATA_BYTES_7D_SEVERE
        val shareText = share?.let { "${(it * 100).toInt()}% of its traffic is background" }
        val unusedText = lastUsedMs?.let { "last opened ${daysAgoText(nowMs - it)}" }
        val why = listOfNotNull(shareText, unusedText).joinToString("; ")
        return Danger(
            id = "bgdata-${app.packageName}",
            app = app,
            kind = DangerKind.EXCESS_BG_DATA,
            severity = DangerSeverity.MEDIUM,
            title = "Excessive background data",
            reason = "${app.label} used ${formatBytes(bgBytes7d)} of background data in 7 days" +
                (if (severe) " — a very large amount" else "") +
                (if (why.isNotEmpty()) " ($why)" else "") +
                ". Restricting it stops background mobile data.",
            evidence = "Background data in 7 days: ${formatBytes(bgBytes7d)}. " +
                "Total data in 7 days: ${totalBytes7d?.let { formatBytes(it) } ?: "unknown"}. " +
                "Background share: ${share?.let { "${(it * 100).toInt()}%" } ?: "unknown"}. " +
                "Last opened: ${lastUsedMs?.let { daysAgoText(nowMs - it) } ?: "unknown"}.",
            action = DangerAction.RESTRICT_BG_DATA,
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                bgBytes7d = bgBytes7d,
                totalBytes7d = totalBytes7d,
                bgSharePercent = share?.let { (it * 100).toInt() },
                lastOpenedDaysAgo = lastUsedMs?.let {
                    ((nowMs - it) / (24L * 60 * 60 * 1000)).toInt().coerceAtLeast(0)
                },
            ),
        )
    }

    /**
     * Excess background battery: (wakelock ≥ 60 min/24 h OR alarm wakeups
     * ≥ 500/day) AND not user-whitelisted AND (bucket rare/restricted OR
     * last used ≥ 3 days). Heavy background work from a barely-used app.
     */
    fun excessBgBatteryDanger(
        app: AppRef,
        wakelockMinPer24h: Double?,
        alarmWakeupsPerDay: Double?,
        batteryWhitelisted: Boolean,
        standbyBucket: Int?,
        lastUsedMs: Long?,
        nowMs: Long,
    ): Danger? {
        val wakelockHit = wakelockMinPer24h != null && wakelockMinPer24h >= EXCESS_WAKELOCK_MIN_PER_24H
        val alarmHit = alarmWakeupsPerDay != null && alarmWakeupsPerDay >= EXCESS_ALARM_WAKEUPS_PER_DAY
        if (!wakelockHit && !alarmHit) return null
        if (batteryWhitelisted) return null
        val bucketHit = standbyBucket == BUCKET_RARE || standbyBucket == BUCKET_RESTRICTED
        val unusedHit = lastUsedMs != null && (nowMs - lastUsedMs) >= UNUSED_DAYS_MS
        if (!bucketHit && !unusedHit) return null
        val parts = buildList {
            if (wakelockMinPer24h != null) add("held the phone awake ${formatMinutes(wakelockMinPer24h)} per day")
            if (alarmWakeupsPerDay != null) add("woke the phone ${formatRate(alarmWakeupsPerDay)} times a day")
        }.joinToString(", ")
        return Danger(
            id = "bgbattery-${app.packageName}",
            app = app,
            kind = DangerKind.EXCESS_BG_BATTERY,
            severity = DangerSeverity.MEDIUM,
            title = "Excessive background battery use",
            reason = "${app.label} does heavy background work ($parts) although you rarely open it. " +
                "Disabling its background running saves battery; the app still opens normally.",
            evidence = "Kept the phone awake: ${wakelockMinPer24h?.let { formatMinutes(it) + " a day" } ?: "unknown"}. " +
                "Woke the phone: ${alarmWakeupsPerDay?.let { formatRate(it) + " times a day" } ?: "unknown"}. " +
                "Android treats this app as: ${standbyBucketLabel(standbyBucket)}. " +
                "Last opened: ${lastUsedMs?.let { daysAgoText(nowMs - it) } ?: "unknown"}.",
            action = DangerAction.DISABLE_BG_BATTERY,
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                wakelockMinPer24h = wakelockMinPer24h,
                alarmWakeupsPerDay = alarmWakeupsPerDay,
                standbyBucket = standbyBucket,
                lastOpenedDaysAgo = lastUsedMs?.let {
                    ((nowMs - it) / (24L * 60 * 60 * 1000)).toInt().coerceAtLeast(0)
                },
            ),
        )
    }

    // -----------------------------------------------------------------------
    // Device posture (LOW)
    // -----------------------------------------------------------------------

    /** Days between a `yyyy-MM-dd` security patch string and [today]; null when unparseable. */
    fun patchAgeDays(securityPatch: String, today: LocalDate): Int? {
        val patchDate = runCatching { LocalDate.parse(securityPatch.trim()) }.getOrNull() ?: return null
        return ChronoUnit.DAYS.between(patchDate, today).toInt().coerceAtLeast(0)
    }

    /**
     * True when a VPN transport is active that is NOT Amar's own engine
     * in either mode (Network Tracking or Global VPN). Amar's own VPN
     * must never raise posture-other-vpn against itself (audit G4).
     */
    fun otherVpnActive(vpnTransport: Boolean, trackingOn: Boolean, ownVpnRunning: Boolean): Boolean =
        vpnTransport && !trackingOn && !ownVpnRunning

    fun postureDangers(posture: DevicePosture): List<Danger> {
        val dangers = mutableListOf<Danger>()
        if (posture.adbEnabled) {
            dangers += Danger(
                id = "posture-adb",
                app = null,
                kind = DangerKind.DEVICE_POSTURE,
                severity = DangerSeverity.LOW,
                title = "USB / wireless debugging is on",
                reason = "Debugging (ADB) is enabled. Shizuku in ADB mode needs it, " +
                    "but turn debugging off when you are not using Shizuku or development tools.",
                evidence = "USB / wireless debugging (ADB) is turned on in phone settings.",
                action = DangerAction.OPEN_SETTINGS,
                evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(),
            )
        }
        val age = posture.patchAgeDays
        if (age != null && age > PATCH_MAX_AGE_DAYS) {
            dangers += Danger(
                id = "posture-patch",
                app = null,
                kind = DangerKind.DEVICE_POSTURE,
                // LOW, WARNING tier: past ~3 months (PATCH_MAX_AGE_DAYS
                // = 90) publicly known holes stay unpatched; severity
                // matches the other posture dangers (audit-verified).
                severity = DangerSeverity.LOW,
                title = "Old security patch",
                reason = "Your phone's security patch (${posture.securityPatch}) is $age days old. " +
                    "Check for a system update — patches fix known security holes.",
                evidence = "Last security update: ${posture.securityPatch} ($age days ago). " +
                    "Amar flags updates older than $PATCH_MAX_AGE_DAYS days.",
                action = DangerAction.OPEN_SETTINGS,
                evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                    securityPatch = posture.securityPatch,
                    patchAgeDays = age,
                ),
            )
        }
        if (!posture.screenLockSecure) {
            dangers += Danger(
                id = "posture-screen-lock",
                app = null,
                kind = DangerKind.DEVICE_POSTURE,
                // LOW + WARNING tier (audit G7): a settings fix with
                // exact manual steps, matching the other posture dangers.
                severity = DangerSeverity.LOW,
                title = "No screen lock",
                reason = "Anyone who picks up this phone can open it without a PIN, " +
                    "pattern, or password. Set a screen lock so your messages, " +
                    "photos, and accounts stay private.",
                evidence = "No screen lock (PIN, pattern or password) is set.",
                action = DangerAction.OPEN_SETTINGS,
                evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(),
            )
        }
        if (posture.buildTags.contains("test-keys")) {
            dangers += Danger(
                id = "posture-testkeys",
                app = null,
                kind = DangerKind.DEVICE_POSTURE,
                severity = DangerSeverity.LOW,
                title = "Test-signed phone software",
                reason = "This phone's software is signed with test keys instead of official " +
                    "release keys, so Android cannot fully verify it at startup. This is " +
                    "normal for custom ROMs — make sure you trust where the software came from.",
                evidence = "Software build tags: ${posture.buildTags}.",
                action = DangerAction.OPEN_SETTINGS,
                evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                    buildTags = posture.buildTags,
                ),
            )
        }
        if (posture.httpProxyConfigured) {
            dangers += Danger(
                id = "posture-proxy",
                app = null,
                kind = DangerKind.DEVICE_POSTURE,
                severity = DangerSeverity.LOW,
                title = "A proxy is set for this phone",
                reason = "A system-wide proxy is set, so some traffic passes through another " +
                    "server first. If you did not set one, check your Wi-Fi proxy settings — " +
                    "a proxy can observe unencrypted traffic.",
                evidence = "A system-wide proxy is set on this phone.",
                action = DangerAction.OPEN_SETTINGS,
                evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(),
            )
        }
        if (posture.otherVpnActive) {
            dangers += Danger(
                id = "posture-other-vpn",
                app = null,
                kind = DangerKind.DEVICE_POSTURE,
                severity = DangerSeverity.LOW,
                title = "Another VPN is active",
                reason = "A VPN is routing your traffic right now, and it is not Amar " +
                    "Security's own engine. If it is an app you trust, this is fine — " +
                    "but a VPN can see which servers you connect to. Open VPN settings " +
                    "to see which app is active, and turn off any VPN you do not recognize.",
                evidence = "Another VPN is active right now, and Amar monitoring is off.",
                action = DangerAction.OPEN_SETTINGS,
                evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(),
            )
        }
        if (posture.privateDnsOff) {
            dangers += Danger(
                id = "posture-dns-off",
                app = null,
                kind = DangerKind.DEVICE_POSTURE,
                severity = DangerSeverity.LOW,
                title = "Private DNS is off",
                reason = "Private DNS is explicitly turned off, so DNS lookups are " +
                    "unencrypted and visible to the network. The DNS card on the " +
                    "dashboard can switch on an encrypted DNS in one tap.",
                evidence = "Private DNS is turned off in phone settings.",
                action = DangerAction.OPEN_SETTINGS,
                evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(),
            )
        }
        return dangers
    }

    // -----------------------------------------------------------------------
    // Tier-0 extras: accessibility services + device-admin apps
    // -----------------------------------------------------------------------

    /**
     * Parses Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES (colon-separated
     * flattened ComponentNames) into package names. Pure + unit-tested.
     */
    fun parseEnabledAccessibilityPackages(raw: String?): Set<String> {
        if (raw.isNullOrBlank()) return emptySet()
        return raw.split(':')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .mapNotNull { entry ->
                val pkg = entry.substringBefore('/').trim()
                pkg.takeIf { it.isNotEmpty() }
            }
            .toSet()
    }

    /**
     * One danger per non-system app with an enabled accessibility service.
     * Accessibility can read the screen and tap for the user, so an unknown
     * app holding it is a real risk; escalates to HIGH when the same app
     * also holds overlay (SYSTEM_ALERT_WINDOW) permission.
     */
    fun accessibilityDangers(
        enabledPackages: Set<String>,
        appsByPkg: Map<String, AppRef>,
        overlayPackages: Set<String>,
        /**
         * Per-package permission contexts (v2.1.3): a verified
         * accessibility-purpose app from a trusted store is doing
         * its job and is not flagged for holding the service it
         * exists to provide. Sideloaded or unknown-purpose holders
         * still warn. Empty map = legacy behavior for every app.
         */
        contexts: Map<String, PermissionContext> = emptyMap(),
    ): List<Danger> = enabledPackages.mapNotNull { pkg ->
        val app = appsByPkg[pkg] ?: return@mapNotNull null
        if (app.isSystem || pkg == "com.appcontrol.pro") return@mapNotNull null
        val context = contexts[pkg]
        if (context != null &&
            context.purpose == AppPurpose.ACCESSIBILITY_TOOL &&
            context.confidence != PurposeConfidence.LOW &&
            !context.sideloaded
        ) {
            return@mapNotNull null
        }
        val withOverlay = pkg in overlayPackages
        Danger(
            id = "accessibility-$pkg",
            app = app,
            kind = DangerKind.ACCESSIBILITY_ACTIVE,
            severity = if (withOverlay) DangerSeverity.HIGH else DangerSeverity.MEDIUM,
            title = "Accessibility service is ON for ${app.label}",
            reason = "This app can read your screen and perform taps through " +
                "Accessibility. Only keep this on for apps you fully trust." +
                if (withOverlay) " It also can draw over other apps — a risky combination." else "",
            evidence = "Accessibility is turned on for this app" +
                if (withOverlay) ", and it can also draw over other apps." else ".",
            action = DangerAction.OPEN_SETTINGS,
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                withOverlay = withOverlay,
            ),
            permissionRisk = com.appcontrol.pro.v2.domain.PermissionRiskInfo(
                purposeKey = context?.purpose?.name ?: "",
                drivingPermissions = buildList {
                    add(PurposePermissions.ELEV_ACCESSIBILITY)
                    if (withOverlay) add(PurposePermissions.ELEV_OVERLAY)
                },
                comboKeys = if (withOverlay) {
                    listOf("accessibility-overlay")
                } else {
                    emptyList()
                },
                // User apps only (system excluded above): the
                // service toggle is changeable on its exact
                // Settings page.
                actionablePermissions = buildList {
                    add(PurposePermissions.ELEV_ACCESSIBILITY)
                    if (withOverlay) add(PurposePermissions.ELEV_OVERLAY)
                },
                bestActionKey = "SPECIAL_ACCESS_TOGGLE",
                availableActionKeys = listOf("SPECIAL_ACCESS_TOGGLE"),
            ),
        )
    }

    /**
     * One danger per non-system app that is an active device administrator.
     * Device admins can enforce policies and resist uninstall; escalates to
     * HIGH when the app was also sideloaded (unknown installer).
     */
    fun deviceAdminDangers(
        activeAdminPackages: Set<String>,
        appsByPkg: Map<String, AppRef>,
        /**
         * Per-package permission contexts (v2.1.3): a verified
         * productivity/MDM-purpose app from a trusted store holds
         * admin as its job and is not flagged. Sideloaded or
         * unknown-purpose admins still warn (HIGH when sideloaded).
         */
        contexts: Map<String, PermissionContext> = emptyMap(),
        /**
         * Legitimate-admin allowlist (v2.1.1): Google Find My Device
         * & co. verified by package + origin + signer are never
         * flagged for holding admin. Last so existing trailing-lambda
         * callers keep binding here.
         */
        isAllowlistedAdmin: (String) -> Boolean = { false },
    ): List<Danger> = activeAdminPackages.mapNotNull { pkg ->
        val app = appsByPkg[pkg] ?: return@mapNotNull null
        if (app.isSystem || pkg == "com.appcontrol.pro") return@mapNotNull null
        if (isAllowlistedAdmin(pkg)) return@mapNotNull null
        val context = contexts[pkg]
        if (context != null &&
            context.purpose == AppPurpose.PRODUCTIVITY &&
            context.confidence != PurposeConfidence.LOW &&
            !context.sideloaded
        ) {
            return@mapNotNull null
        }
        val sideloaded = app.installer == null || app.installer !in TRUSTED_INSTALLERS
        Danger(
            id = "device-admin-$pkg",
            app = app,
            kind = DangerKind.DEVICE_ADMIN_ACTIVE,
            severity = if (sideloaded) DangerSeverity.HIGH else DangerSeverity.MEDIUM,
            title = "${app.label} is a device administrator",
            reason = "Device administrator apps can lock the phone, enforce " +
                "policies, and block uninstall. Remove admin access for apps " +
                "you do not fully trust (Settings → Security → Device admin apps)." +
                if (sideloaded) " This app was also installed outside an app store." else "",
            evidence = "Device administrator access is active" +
                if (sideloaded) {
                    ". Installed from ${installerDisplayName(app.installer)}."
                } else {
                    "."
                },
            action = DangerAction.OPEN_SETTINGS,
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                sideloaded = sideloaded,
                origin = if (app.installer != null) "STORE" else "UNKNOWN",
                storeName = app.installer?.let { installerDisplayName(it) },
            ),
            permissionRisk = com.appcontrol.pro.v2.domain.PermissionRiskInfo(
                purposeKey = context?.purpose?.name ?: "",
                drivingPermissions = listOf(PurposePermissions.ELEV_DEVICE_ADMIN),
                comboKeys = emptyList(),
                actionablePermissions = listOf(PurposePermissions.ELEV_DEVICE_ADMIN),
                bestActionKey = "SPECIAL_ACCESS_TOGGLE",
                availableActionKeys = listOf("SPECIAL_ACCESS_TOGGLE"),
            ),
        )
    }

    // -----------------------------------------------------------------------
    // Formatting helpers (evidence strings)
    // -----------------------------------------------------------------------

    /** Plain label for an Android standby bucket (never the raw number). */
    internal fun standbyBucketLabel(bucket: Int?): String = when (bucket) {
        null -> "unknown"
        5 -> "always allowed (exempt)"
        10 -> "actively used"
        20 -> "regularly used"
        30 -> "used sometimes"
        BUCKET_RARE -> "rarely used"
        BUCKET_RESTRICTED -> "restricted by Android"
        50 -> "never used"
        else -> "rarely used"
    }

    fun formatBytes(bytes: Long): String = when {
        bytes >= 1024L * 1024 * 1024 -> String.format("%.1f GB", bytes / (1024.0 * 1024 * 1024))
        bytes >= 1024L * 1024 -> String.format("%.1f MB", bytes / (1024.0 * 1024))
        bytes >= 1024L -> String.format("%.1f KB", bytes / 1024.0)
        else -> "$bytes B"
    }

    fun formatRate(perDay: Double): String =
        if (perDay >= 100) perDay.toInt().toString() else String.format("%.1f", perDay)

    fun formatMinutes(minutes: Double): String {
        val total = minutes.toInt()
        return if (total >= 60) "${total / 60} h ${total % 60} m" else "$total min"
    }

    fun daysAgoText(ageMs: Long): String {
        val days = ageMs / (24L * 60 * 60 * 1000)
        return when {
            days <= 0L -> "today"
            days == 1L -> "1 day ago"
            else -> "$days days ago"
        }
    }
}
