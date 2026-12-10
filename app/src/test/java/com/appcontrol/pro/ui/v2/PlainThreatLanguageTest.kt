package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.PermissionRiskInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * v2.1.4 Worker D regression tests (Jit, 8 Dec 2026 09:25):
 * threat-card text must be compact plain language — never raw
 * permission names, risk-score breakdowns, "purpose: unknown
 * (low confidence)" or `accessibility=false`-style flags.
 *
 * Pure JVM: [PlainThreatLanguage] is keyed by string-resource
 * name; these tests resolve its output against the real
 * strings.xml files (EN + BN) and assert on the exact words
 * the card face and Threat Details will render.
 */
class PlainThreatLanguageTest {

    // ------------------------------------------------------------------
    // String resources (all strings*.xml per locale)
    // ------------------------------------------------------------------

    private fun resDir(localeDir: String): File {
        val candidates = listOf(
            File("src/main/res/$localeDir"),
            File("app/src/main/res/$localeDir"),
        )
        return candidates.firstOrNull { it.isDirectory }
            ?: error("res dir not found for $localeDir (cwd=${File(".").absolutePath})")
    }

    private fun stringMap(localeDir: String): Map<String, String> {
        val map = mutableMapOf<String, String>()
        val pattern = Regex("""<string name="([^"]+)">(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
        resDir(localeDir).listFiles { f -> f.name.startsWith("strings") && f.extension == "xml" }
            ?.forEach { file ->
                pattern.findAll(file.readText()).forEach { match ->
                    map[match.groupValues[1]] = match.groupValues[2]
                        // Android keeps edge whitespace only inside
                        // quotes; mirror the compiled value.
                        .let { v ->
                            if (v.length >= 2 && v.startsWith("\"") && v.endsWith("\"")) {
                                v.substring(1, v.length - 1)
                            } else {
                                v.trim()
                            }
                        }
                        .replace("\\'", "'")
                        .replace("&amp;", "&")
                        .replace("&lt;", "<")
                        .replace("&gt;", ">")
                }
            }
        return map
    }

    private val en: Map<String, String> by lazy { stringMap("values") }
    private val bn: Map<String, String> by lazy { stringMap("values-bn") }

    private fun resolve(map: Map<String, String>, key: String): String =
        map[key] ?: error("string key missing: $key")

    private fun joinPhrases(
        map: Map<String, String>,
        phrases: List<String>,
        maxShown: Int,
    ): String {
        val clean = phrases.filter { it.isNotBlank() }
        if (clean.isEmpty()) return ""
        val comma = resolve(map, "v214_join_comma")
        val and = resolve(map, "v214_join_and")
        val more = resolve(map, "v214_join_more")
        val shown = clean.take(maxShown)
        val hasMore = clean.size > maxShown
        val body = when {
            shown.size == 1 -> shown[0]
            hasMore -> shown.joinToString(comma)
            else -> shown.dropLast(1).joinToString(comma) + and + shown.last()
        }
        return if (hasMore) body + more else body
    }

    private fun resolveArg(
        map: Map<String, String>,
        arg: PlainThreatLanguage.PlainArg,
    ): String = when (arg) {
        is PlainThreatLanguage.PlainArg.Key -> resolve(map, arg.key)
        is PlainThreatLanguage.PlainArg.Literal -> arg.value
        is PlainThreatLanguage.PlainArg.Joined -> joinPhrases(
            map,
            arg.keys.map { resolve(map, it) },
            arg.maxShown,
        )
    }

    private fun format(
        map: Map<String, String>,
        key: String,
        args: List<PlainThreatLanguage.PlainArg>,
    ): String {
        val template = resolve(map, key)
        if (args.isEmpty()) return template
        return String.format(template, *args.map { resolveArg(map, it) }.toTypedArray())
    }

    /** All user-visible plain texts for one danger in one locale. */
    private fun resolvedTexts(
        map: Map<String, String>,
        danger: Danger,
        isDbWarning: Boolean = false,
    ): List<String> {
        val text = PlainThreatLanguage.textFor(danger, isDbWarning)
        return buildList {
            add(resolve(map, text.labelKey))
            add(format(map, text.whyKey, text.whyArgs))
            add(format(map, text.detailKey, text.detailArgs))
            text.capabilityKeys.forEach { key ->
                add(String.format(resolve(map, "v214_cap_line_fmt"), resolve(map, key)))
            }
            text.comboSentenceKey?.let { add(resolve(map, it)) }
            text.inactivePhraseKeys.forEach { add(resolve(map, it)) }
        }
    }

    // ------------------------------------------------------------------
    // Forbidden jargon (Jit's 09:25 screenshot text)
    // ------------------------------------------------------------------

    private val forbiddenSubstrings = listOf(
        "SYSTEM_ALERT_WINDOW",
        "REQUEST_INSTALL_PACKAGES",
        "android.permission",
        "Risk score",
        "risk score",
        "purpose:",
        "low confidence",
        "confidence",
        "accessibility=",
        "admin=",
        "listener=",
        "overlay=",
        "anomalous",
        "breakdown",
        "oem_preinstalled",
        "combos:",
        ">=15",
        ">=30",
        "info >=",
        "warning >=",
    )

    private val rawPermissionPattern = Regex("""[A-Z][A-Z0-9]{2,}(_[A-Z0-9]+)+""")

    private fun assertPlain(texts: List<String>, context: String) {
        for (text in texts) {
            assertTrue("$context: blank text", text.isNotBlank())
            for (forbidden in forbiddenSubstrings) {
                assertTrue(
                    "$context: forbidden '$forbidden' in: $text",
                    !text.contains(forbidden),
                )
            }
            assertTrue(
                "$context: raw permission name in: $text",
                !rawPermissionPattern.containsMatchIn(text),
            )
        }
    }

    // ------------------------------------------------------------------
    // Danger fixtures
    // ------------------------------------------------------------------

    private fun app(label: String, isSystem: Boolean = false) = AppRef(
        packageName = "com.example.${label.lowercase().replace(" ", "")}",
        label = label,
        uid = 10001,
        isSystem = isSystem,
        versionCode = 1L,
        installer = "com.android.vending",
        firstInstallMs = 0L,
        lastUpdateMs = 0L,
        hasLauncher = true,
    )

    private fun danger(
        kind: DangerKind,
        id: String = "x-com.example.app",
        severity: DangerSeverity = DangerSeverity.MEDIUM,
        appLabel: String = "Example",
        isSystem: Boolean = false,
        permissionRisk: PermissionRiskInfo? = null,
        destinationHost: String? = null,
        destinationIp: String? = null,
        targetPermissions: List<String> = emptyList(),
    ) = Danger(
        id = id,
        app = app(appLabel, isSystem),
        kind = kind,
        severity = severity,
        title = "producer title",
        reason = "producer reason",
        evidence = "Risk score 36 (info >=15, warning >=30); purpose: unknown " +
            "(low confidence); SYSTEM_ALERT_WINDOW anomalous +22; " +
            "accessibility=false, admin=false, listener=false, overlay=false",
        action = null,
        destinationHost = destinationHost,
        destinationIp = destinationIp,
        targetPermissions = targetPermissions,
        permissionRisk = permissionRisk,
    )

    private val overlay = "android.permission.SYSTEM_ALERT_WINDOW"
    private val installApps = "android.permission.REQUEST_INSTALL_PACKAGES"
    private val mic = "android.permission.RECORD_AUDIO"
    private val camera = "android.permission.CAMERA"

    // ------------------------------------------------------------------
    // Jit's screenshot cases
    // ------------------------------------------------------------------


    @Test
    fun locationTrioCollapsesToOnePlainSentence() {
        // Jit, 9 Dec 2026: fine + coarse + background location
        // read as ONE access, correctly spaced — never
        // "track your location in the background,track your
        // approximate locationandtrack your precise location".
        val driving = listOf(
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_FINE_LOCATION",
        )
        val d = danger(
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.HIGH,
            appLabel = "Companion Device Manager",
            isSystem = true,
            permissionRisk = PermissionRiskInfo(
                purposeKey = "UNKNOWN",
                drivingPermissions = driving,
                comboKeys = emptyList(),
            ),
        )
        val text = PlainThreatLanguage.textFor(d)
        val why = format(en, text.whyKey, text.whyArgs)
        assertEquals(
            "Can track your precise and approximate location, " +
                "even in the background. Most apps don't need this access.",
            why,
        )
        assertFalse("no glued words: $why", why.contains("locationand"))
        assertFalse("no glued comma: $why", why.contains(",track"))
        assertEquals(
            "location described once: $why",
            1, why.split("track your").size - 1,
        )
        assertPlain(resolvedTexts(en, d), "Location trio EN")
        assertPlain(resolvedTexts(bn, d), "Location trio BN")
        // Button phrases collapse to one short label.
        assertEquals(
            listOf("v214_btn_location"),
            PlainThreatLanguage.buttonPhraseKeysOf(driving),
        )
        // Pairs collapse too; singles stay specific.
        assertEquals(
            listOf("v214_cap_location_fine_bg"),
            PlainThreatLanguage.collapseLocationKeys(
                listOf("v214_cap_precise_location", "v214_cap_bg_location"),
                setOf(
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.ACCESS_BACKGROUND_LOCATION",
                ),
            ),
        )
        assertEquals(
            listOf("v214_cap_precise_location"),
            PlainThreatLanguage.collapseLocationKeys(
                listOf("v214_cap_precise_location"),
                setOf("android.permission.ACCESS_FINE_LOCATION"),
            ),
        )
    }

    @Test
    fun albumsUnknownPurposeExplainsPlainly() {
        val d = danger(
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.HIGH,
            appLabel = "Albums",
            isSystem = true,
            permissionRisk = PermissionRiskInfo(
                purposeKey = "UNKNOWN",
                drivingPermissions = listOf(overlay, installApps),
                comboKeys = emptyList(),
            ),
        )
        val why = format(en, PlainThreatLanguage.textFor(d).whyKey, PlainThreatLanguage.textFor(d).whyArgs)
        assertEquals(
            "Can draw over other apps and install other apps. " +
                "Most apps don't need this access.",
            why,
        )
        assertPlain(resolvedTexts(en, d), "Albums EN")
        assertPlain(resolvedTexts(bn, d), "Albums BN")
    }

    @Test
    fun albumsClassifiedPurposeNamesThePurpose() {
        val d = danger(
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.HIGH,
            appLabel = "Albums",
            isSystem = true,
            permissionRisk = PermissionRiskInfo(
                purposeKey = "PHOTOGRAPHY_MEDIA",
                drivingPermissions = listOf(overlay, installApps),
                comboKeys = emptyList(),
            ),
        )
        val text = PlainThreatLanguage.textFor(d)
        val why = format(en, text.whyKey, text.whyArgs)
        assertEquals(
            "Can draw over other apps and install other apps — unusual for a photo app.",
            why,
        )
        assertPlain(resolvedTexts(en, d), "Albums classified EN")
        assertPlain(resolvedTexts(bn, d), "Albums classified BN")
    }

    @Test
    fun alphaCameraNamesMicrophoneCameraAndPurpose() {
        val d = danger(
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.HIGH,
            appLabel = "AlphaCamera",
            isSystem = true,
            permissionRisk = PermissionRiskInfo(
                purposeKey = "PHOTOGRAPHY_MEDIA",
                drivingPermissions = listOf(overlay, mic, camera),
                comboKeys = emptyList(),
            ),
        )
        val text = PlainThreatLanguage.textFor(d)
        val why = format(en, text.whyKey, text.whyArgs)
        assertTrue("microphone named: $why", why.contains("microphone"))
        assertTrue("camera named: $why", why.contains("camera"))
        assertTrue("purpose named: $why", why.contains("photo app"))
        assertPlain(resolvedTexts(en, d), "AlphaCamera EN")
        assertPlain(resolvedTexts(bn, d), "AlphaCamera BN")
    }

    @Test
    fun aiCaptionsSingleDriverPlainWhy() {
        val d = danger(
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.MEDIUM,
            appLabel = "AI Captions",
            isSystem = true,
            permissionRisk = PermissionRiskInfo(
                purposeKey = "UNKNOWN",
                drivingPermissions = listOf(overlay),
                comboKeys = emptyList(),
            ),
        )
        val text = PlainThreatLanguage.textFor(d)
        assertEquals(
            "Can draw over other apps. Most apps don't need this access.",
            format(en, text.whyKey, text.whyArgs),
        )
        assertPlain(resolvedTexts(bn, d), "AI Captions BN")
    }

    @Test
    fun comboWhyUsesComboPhraseAndSentence() {
        val d = danger(
            kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.HIGH,
            appLabel = "Chatty",
            permissionRisk = PermissionRiskInfo(
                purposeKey = "GAME",
                drivingPermissions = listOf("android.permission.READ_SMS"),
                comboKeys = listOf("sms-internet"),
            ),
        )
        val text = PlainThreatLanguage.textFor(d)
        val why = format(en, text.whyKey, text.whyArgs)
        assertTrue("combo phrase: $why", why.contains("read your SMS and use the internet"))
        assertTrue("purpose: $why", why.contains("a game"))
        val sentence = resolve(en, text.comboSentenceKey!!)
        assertTrue(sentence.contains("one-time codes"))
        assertPlain(resolvedTexts(en, d), "combo EN")
        assertPlain(resolvedTexts(bn, d), "combo BN")
    }

    @Test
    fun malwareSeveritiesPlainWhy() {
        val critical = danger(
            DangerKind.OFFLINE_MALWARE, severity = DangerSeverity.CRITICAL,
            appLabel = "BadApp",
        )
        assertEquals(
            "Exactly matches known malware in the offline database.",
            format(en, PlainThreatLanguage.textFor(critical).whyKey, emptyList()),
        )
        val weak = danger(
            DangerKind.OFFLINE_MALWARE, severity = DangerSeverity.MEDIUM,
            appLabel = "MaybeApp",
        )
        assertEquals(
            "Matches one malware pattern — worth a review.",
            format(en, PlainThreatLanguage.textFor(weak).whyKey, emptyList()),
        )
        assertPlain(resolvedTexts(en, critical), "malware critical EN")
        assertPlain(resolvedTexts(bn, weak), "malware weak BN")
    }

    @Test
    fun accessibilityOverlayComboPlainWhy() {
        val d = danger(
            kind = DangerKind.ACCESSIBILITY_ACTIVE,
            id = "accessibility-com.example.app",
            severity = DangerSeverity.HIGH,
            appLabel = "Helper",
            permissionRisk = PermissionRiskInfo(
                purposeKey = "",
                drivingPermissions = listOf(
                    "android.permission.BIND_ACCESSIBILITY_SERVICE", overlay,
                ),
                comboKeys = listOf("accessibility-overlay"),
            ),
        )
        val text = PlainThreatLanguage.textFor(d)
        val why = format(en, text.whyKey, text.whyArgs)
        assertTrue(why.contains("read your screen"))
        assertTrue(why.contains("draw over other apps"))
        assertPlain(resolvedTexts(en, d), "accessibility EN")
        assertPlain(resolvedTexts(bn, d), "accessibility BN")
    }

    @Test
    fun flaggedAndEscalatedPlainWhy() {
        val host = danger(
            DangerKind.FLAGGED_COUNTRY, id = "flagged-com.example.app",
            severity = DangerSeverity.HIGH, appLabel = "Chatty",
            destinationHost = "api.example.cn", destinationIp = "203.0.113.7",
        )
        assertEquals(
            "Sends data to api.example.cn in a flagged country.",
            format(en, PlainThreatLanguage.textFor(host).whyKey, PlainThreatLanguage.textFor(host).whyArgs),
        )
        val escalated = danger(
            DangerKind.FLAGGED_COUNTRY, id = "flagged-com.example.app",
            severity = DangerSeverity.HIGH, appLabel = "Chatty",
            destinationHost = "api.example.cn", destinationIp = "203.0.113.7",
            permissionRisk = PermissionRiskInfo("UNKNOWN", listOf(mic), emptyList()),
        )
        assertEquals(
            "Sends data to a flagged country and holds risky permissions.",
            format(en, PlainThreatLanguage.textFor(escalated).whyKey, emptyList()),
        )
        assertPlain(resolvedTexts(bn, escalated), "flagged escalated BN")
    }

    @Test
    fun sideloadedPlainWhy() {
        val d = danger(
            kind = DangerKind.SIDELOADED_RISK,
            id = "sideload-com.example.app",
            appLabel = "SideApp",
            permissionRisk = PermissionRiskInfo(
                purposeKey = "UNKNOWN",
                drivingPermissions = listOf(mic),
                comboKeys = emptyList(),
            ),
        )
        val why = format(en, PlainThreatLanguage.textFor(d).whyKey, PlainThreatLanguage.textFor(d).whyArgs)
        assertTrue(why.startsWith("Installed outside an app store."))
        assertTrue(why.contains("microphone"))
        assertPlain(resolvedTexts(en, d), "sideloaded EN")
        assertPlain(resolvedTexts(bn, d), "sideloaded BN")
    }

    @Test
    fun unknownPurposeKeyAndPermissionDegradeSafely() {
        // Worker E may add purpose values (e.g. a gallery purpose);
        // unknown keys must never leak jargon or crash.
        val d = danger(
            kind = DangerKind.SENSITIVE_COMBO,
            appLabel = "FutureApp",
            permissionRisk = PermissionRiskInfo(
                purposeKey = "GALLERY",
                drivingPermissions = listOf("android.permission.SOME_FUTURE_PERMISSION"),
                comboKeys = listOf("future-combo"),
            ),
        )
        val why = format(en, PlainThreatLanguage.textFor(d).whyKey, PlainThreatLanguage.textFor(d).whyArgs)
        assertTrue("generic capability: $why", why.contains("sensitive access"))
        assertTrue("unknown-purpose wording: $why", why.contains("Most apps don't need"))
        assertPlain(resolvedTexts(en, d), "future EN")
        assertPlain(resolvedTexts(bn, d), "future BN")
    }

    @Test
    fun legacyDangerWithoutRiskInfoStillPlain() {
        // Pre-v2.1.4 history records carry no PermissionRiskInfo;
        // removable targets still explain the card in plain words.
        val d = danger(
            kind = DangerKind.SENSITIVE_COMBO,
            appLabel = "OldApp",
            targetPermissions = listOf(overlay),
        )
        val why = format(en, PlainThreatLanguage.textFor(d).whyKey, PlainThreatLanguage.textFor(d).whyArgs)
        assertTrue(why.contains("draw over other apps"))
        assertPlain(resolvedTexts(en, d), "legacy EN")
    }

    // ------------------------------------------------------------------
    // Full matrix: every kind/sub-case/purpose/permission/combo
    // ------------------------------------------------------------------

    @Test
    fun everyKindSeverityAndSubCaseIsPlainInBothLanguages() {
        val subCaseIds = listOf(
            "posture-adb", "posture-patch", "posture-screen-lock",
            "posture-testkeys", "posture-proxy", "posture-other-vpn",
            "posture-dns-off", "vpn-wrong-country", "posture-db-unverified",
            "posture-unknown",
            "behavior-bg-active-unused-com.example.app",
            "behavior-bg-upload-heavy-com.example.app",
            "behavior-spike-vs-baseline-com.example.app",
            "behavior-active-before-first-open-com.example.app",
            "behavior-frequent-wakeups-com.example.app",
            "behavior-notif-burst-com.example.app",
            "behavior-permission-change-activity-com.example.app",
            "behavior-excess-bg-battery-est-com.example.app",
            "behavior-unknown-rule-com.example.app",
            "raredest-com.example.app", "doh-com.example.app",
            "oddhour-com.example.app",
            "certdrift-com.example.app", "threat-com.example.app",
            "debuggable-com.example.app", "exported-com.example.app",
            "oldsdk-com.example.app", "spoof-com.example.app",
            "sideload-com.example.app",
            "feedmatch-com.example.app", "feedmatch-spy-com.example.app",
            "feedmatch-blocked-com.example.app", "banking-com.example.app",
            "accessibility-com.example.app", "device-admin-com.example.app",
            "combo-com.example.app", "flagged-com.example.app",
            "hidden-com.example.app", "notif-com.example.app",
            "bgdata-com.example.app", "bgbattery-com.example.app",
            "offline:OFFLINE_MALWARE:com.example.app",
            "x-com.example.app",
        )
        val purposes = PlainThreatLanguage.PURPOSE_PHRASE_KEYS.keys +
            listOf("UNKNOWN", "", "GALLERY")
        val permissionSets = listOf(
            emptyList(),
            listOf(overlay),
            listOf(overlay, installApps, mic, camera),
            PlainThreatLanguage.CAPABILITY_KEYS.keys.toList(),
            listOf("android.permission.SOME_FUTURE_PERMISSION"),
        )
        val comboSets = listOf(
            emptyList(),
            listOf("sms-internet"),
            PlainThreatLanguage.COMBO_PHRASE_KEYS.keys.toList(),
            listOf("future-combo"),
        )
        for (kind in DangerKind.entries) {
            for (severity in DangerSeverity.entries) {
                for (id in subCaseIds) {
                    val d = danger(
                        kind = kind, id = id, severity = severity,
                        destinationHost = "api.example.cn",
                        destinationIp = "203.0.113.7",
                    )
                    assertPlain(resolvedTexts(en, d), "$kind/$severity/$id EN")
                    assertPlain(resolvedTexts(bn, d), "$kind/$severity/$id BN")
                }
            }
        }
        for (purpose in purposes) {
            for (permissions in permissionSets) {
                for (combos in comboSets) {
                    for (kind in listOf(
                        DangerKind.SENSITIVE_COMBO,
                        DangerKind.SIDELOADED_RISK,
                        DangerKind.ACCESSIBILITY_ACTIVE,
                        DangerKind.DEVICE_ADMIN_ACTIVE,
                    )) {
                        val d = danger(
                            kind = kind,
                            id = if (kind == DangerKind.SIDELOADED_RISK) {
                                "sideload-com.example.app"
                            } else {
                                "x-com.example.app"
                            },
                            permissionRisk = PermissionRiskInfo(
                                purposeKey = purpose,
                                drivingPermissions = permissions,
                                comboKeys = combos,
                            ),
                        )
                        assertPlain(resolvedTexts(en, d), "$kind/$purpose EN")
                        assertPlain(resolvedTexts(bn, d), "$kind/$purpose BN")
                    }
                }
            }
        }
    }

    @Test
    fun everyEmittedKeyExistsInEnglishAndBengali() {
        val emitted = mutableSetOf<String>()
        for (kind in DangerKind.entries) {
            for (severity in DangerSeverity.entries) {
                emitted += PlainThreatLanguage.textFor(
                    danger(kind, severity = severity),
                ).allKeys()
            }
        }
        // Permission-driven variants across purposes/permissions/combos.
        for (purpose in PlainThreatLanguage.PURPOSE_PHRASE_KEYS.keys + "UNKNOWN") {
            for (permission in PlainThreatLanguage.CAPABILITY_KEYS.keys) {
                emitted += PlainThreatLanguage.textFor(
                    danger(
                        DangerKind.SENSITIVE_COMBO,
                        permissionRisk = PermissionRiskInfo(
                            purpose, listOf(permission), emptyList(),
                        ),
                    ),
                ).allKeys()
            }
            for (combo in PlainThreatLanguage.COMBO_PHRASE_KEYS.keys) {
                emitted += PlainThreatLanguage.textFor(
                    danger(
                        DangerKind.SENSITIVE_COMBO,
                        permissionRisk = PermissionRiskInfo(
                            purpose, listOf(mic), listOf(combo),
                        ),
                    ),
                ).allKeys()
            }
        }
        emitted += PlainThreatLanguage.textFor(
            danger(DangerKind.DEVICE_POSTURE, id = "posture-db-unverified"),
            isDbWarning = true,
        ).allKeys()
        emitted += setOf(
            "v214_join_comma", "v214_join_and", "v214_join_more",
            "v214_cap_line_fmt", "v214_cap_generic",
        )
        for (key in emitted) {
            assertTrue("EN missing $key", key in en)
            assertTrue("BN missing $key", key in bn)
        }
        // Full v214 parity: every EN v214 key has a BN twin.
        val enV214 = en.keys.filter { it.startsWith("v214_") }.toSet()
        val bnV214 = bn.keys.filter { it.startsWith("v214_") }.toSet()
        assertEquals("v214 EN/BN parity", enV214, bnV214)
    }

    @Test
    fun noV214StringValueContainsJargon() {
        for ((locale, map) in listOf("EN" to en, "BN" to bn)) {
            for ((key, value) in map) {
                if (!key.startsWith("v214_")) continue
                assertPlain(listOf(value.replace(Regex("%\\d+\\\$s"), "X")), "$locale $key")
            }
        }
    }

    // ------------------------------------------------------------------
    // Card-face inventory: every string the card can render
    // ------------------------------------------------------------------

    @Test
    fun cardFaceInventoryContainsNoTechnicalStrings() {
        // Audit B1 card face: short points under the severity
        // pill, severity labels, action buttons, mark target,
        // mitigated status. No chips, no category labels, no
        // filler lines.
        val pointsTexts = listOf(
            String.format(resolve(en, "v214_points_short_fmt"), 8),
            String.format(resolve(en, "v214_points_short_mitigated_fmt"), 8),
            String.format(resolve(bn, "v214_points_short_fmt"), 8),
            String.format(resolve(bn, "v214_points_short_mitigated_fmt"), 8),
        )
        assertTrue(pointsTexts[0].contains("−8"))
        val faceKeys = listOf(
            "v214_mark_non_threat_short",
            "v214_mitigated_status",
            "v2_severity_critical",
            "v2_severity_high",
            "v2_severity_medium",
            "v2_severity_low",
            "v214_detail_access_title",
            "v214_technical_details",
            "v214_suggested_action",
            "v214_detail_mitigation_note",
            "v213_containment_title",
            "v213_other_actions_title",
        ) + ThreatActionOptions.allLabelKeys() +
            PlainThreatLanguage.allButtonPhraseKeys() +
            PlainThreatLanguage.allInactivePhraseKeys()
        for ((locale, map) in listOf("EN" to en, "BN" to bn)) {
            assertPlain(pointsTexts, "$locale points")
            assertPlain(faceKeys.map { resolve(map, it) }, "$locale card face keys")
            // Named remove buttons (audit B5) stay plain with a
            // real access name filled in.
            val named = String.format(
                resolve(map, "v214_action_remove_permission_named_fmt"),
                resolve(map, "v214_btn_overlay"),
            )
            assertPlain(listOf(named), "$locale named remove")
            assertFalse(
                "$locale named remove must not be the vague label: $named",
                named == resolve(map, "v214_action_remove_permission"),
            )
        }
    }

    @Test
    fun inactiveOverlayDistinguishedInDetailsOnly() {
        // Audit B3: overlay granted but currently off must never
        // be claimed as "can draw over other apps" on the card;
        // details distinguish granted vs active.
        val d = danger(
            kind = DangerKind.SENSITIVE_COMBO,
            appLabel = "Albums",
            permissionRisk = PermissionRiskInfo(
                purposeKey = "PHOTOGRAPHY_MEDIA",
                drivingPermissions = listOf(installApps),
                comboKeys = emptyList(),
                inactivePermissions = listOf(overlay),
            ),
        )
        val text = PlainThreatLanguage.textFor(d)
        val why = format(en, text.whyKey, text.whyArgs)
        assertTrue("why names install: $why", why.contains("install other apps"))
        assertFalse(
            "why must not claim inactive overlay: $why",
            why.contains("draw over other apps"),
        )
        assertFalse(
            "capabilities exclude inactive overlay",
            text.capabilityKeys.contains("v214_cap_overlay"),
        )
        assertTrue(
            "inactive line present: ${text.inactivePhraseKeys}",
            text.inactivePhraseKeys.contains("v214_inactive_overlay"),
        )
        val inactive = resolve(en, "v214_inactive_overlay")
        assertTrue(inactive.contains("currently off"))
        assertPlain(resolvedTexts(en, d), "inactive EN")
        assertPlain(resolvedTexts(bn, d), "inactive BN")
    }

    @Test
    fun bengaliWhyUsesBengaliScript() {
        val d = danger(
            kind = DangerKind.SENSITIVE_COMBO,
            appLabel = "Albums",
            permissionRisk = PermissionRiskInfo(
                "PHOTOGRAPHY_MEDIA", listOf(overlay, installApps), emptyList(),
            ),
        )
        val text = PlainThreatLanguage.textFor(d)
        val why = format(bn, text.whyKey, text.whyArgs)
        assertTrue("BN why has Bengali script: $why", why.any { it in '\u0980'..'\u09FF' })
        assertTrue("BN why names purpose: $why", why.contains("ছবির অ্যাপ"))
    }
    @Test
    fun safeListInfoNoteIdsResolvePreciseLabels() {
        // Worker J safe list: permission findings become info
        // notes (info-safelist-<danger id>). The stripped id
        // must still resolve the precise plain label, and the
        // label stays jargon-free in both languages.
        val stripped = "info-safelist-debuggable-com.example.app"
            .removePrefix("info-safelist-").removePrefix("info-")
        val key = PlainThreatLanguage.labelKeyFor(
            DangerKind.SIDELOADED_RISK,
            stripped,
            DangerSeverity.MEDIUM,
        )
        assertEquals("v214_label_debuggable", key)
        assertPlain(listOf(resolve(en, key)), "safelist label EN")
        assertPlain(listOf(resolve(bn, key)), "safelist label BN")
        assertPlain(
            listOf(resolve(en, "v214_safe_list_badge")),
            "safelist badge EN",
        )
        assertPlain(
            listOf(resolve(bn, "v214_safe_list_badge")),
            "safelist badge BN",
        )
    }

}
