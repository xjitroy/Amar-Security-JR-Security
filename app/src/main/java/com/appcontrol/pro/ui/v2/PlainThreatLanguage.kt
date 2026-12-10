package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity

/**
 * Amar Security v2.1.4 (Worker D) — plain-language threat text.
 *
 * Jit's v2.1.3 finding: threat cards were huge and full of
 * technical jargon ("Risk score 36 (info >=15, warning >=30);
 * purpose: unknown (low confidence); … SYSTEM_ALERT_WINDOW
 * anomalous … accessibility=false …"). This builder turns a
 * [Danger] into short, simple words a non-technical user
 * understands:
 *
 *  - a short plain label ("Risky permissions", "Malware found"),
 *  - a one-sentence WHY for the compact card face
 *    ("Can draw over other apps and install other apps —
 *    unusual for a photo app."),
 *  - a fuller plain explanation for Threat Details,
 *  - plain capability phrases ("draw over other apps") for the
 *    details list, and a plain combo sentence when a known-bad
 *    combination fired.
 *
 * The builder is pure JVM logic keyed by string-resource NAME
 * (same contract as [DangerGuidance]): the mapping resolves keys
 * in the in-app language, so EN/BN parity is unit-testable
 * against the strings.xml files. It NEVER emits raw permission
 * names, risk scores, thresholds, "purpose:"/"confidence"
 * wording or `accessibility=false`-style flags — the technical
 * evidence string stays behind the Threat Details
 * "Technical details" expander.
 *
 * Permission-driven WHY sentences are built from the structured
 * [com.appcontrol.pro.v2.domain.PermissionRiskInfo] the engine
 * stamps on the danger (classified purpose + driving
 * permissions + combo keys) — never by parsing evidence text.
 * When the purpose is classified, the sentence names it
 * ("unusual for a camera app"); when it is not, the wording is
 * simply "Most apps don't need this access" — "unknown (low
 * confidence)" never reaches the user. Unknown purpose keys,
 * permission ids or combo keys (e.g. new ones from the
 * verification layer) degrade to safe generic plain wording.
 */
object PlainThreatLanguage {

    /** One template argument: a string key, a literal, or a joined key list. */
    sealed interface PlainArg {
        /** Resolve this string-resource key. */
        data class Key(val key: String) : PlainArg

        /** A literal value (app name, host) — data, never jargon. */
        data class Literal(val value: String) : PlainArg

        /**
         * Join the resolved phrases: up to [maxShown] named, then
         * the localized "and more" tail when the list is longer.
         */
        data class Joined(val keys: List<String>, val maxShown: Int = 3) : PlainArg
    }

    /** Everything the card face and Threat Details render in plain words. */
    data class PlainThreatText(
        /** Short plain label, e.g. "Risky permissions". */
        val labelKey: String,
        /** Card-face WHY template key. */
        val whyKey: String,
        val whyArgs: List<PlainArg> = emptyList(),
        /** Threat Details plain explanation template key. */
        val detailKey: String,
        val detailArgs: List<PlainArg> = emptyList(),
        /** Plain capability phrase keys for the details list (worst first). */
        val capabilityKeys: List<String> = emptyList(),
        /** Plain combo sentence key for details, when a combo fired. */
        val comboSentenceKey: String? = null,
        /**
         * v2.1.4 (audit B3): plain "granted but currently off"
         * lines for the details access list (never on the card).
         */
        val inactivePhraseKeys: List<String> = emptyList(),
    ) {
        /** Every string key this text needs (parity tests). */
        fun allKeys(): Set<String> = buildSet {
            add(labelKey)
            add(whyKey)
            add(detailKey)
            addAll(capabilityKeys)
            addAll(inactivePhraseKeys)
            comboSentenceKey?.let(::add)
            for (arg in whyArgs + detailArgs) {
                when (arg) {
                    is PlainArg.Key -> add(arg.key)
                    is PlainArg.Joined -> addAll(arg.keys)
                    is PlainArg.Literal -> Unit
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Entry point
    // ------------------------------------------------------------------

    /**
     * Builds the plain text for [danger]. [isDbWarning] marks the
     * protection-database self-warning (its label/why/detail come
     * from the existing localized db_warning_* strings).
     */
    fun textFor(danger: Danger, isDbWarning: Boolean = false): PlainThreatText {
        if (isDbWarning) {
            return PlainThreatText(
                labelKey = "db_warning_title",
                whyKey = "db_warning_body",
                detailKey = "db_warning_body",
            )
        }
        val appName = danger.app?.label ?: "This app"
        return when (danger.kind) {
            DangerKind.SENSITIVE_COMBO -> permissionText(danger, appName, sideloaded = false)
            DangerKind.SIDELOADED_RISK -> sideloadedText(danger, appName)
            DangerKind.ACCESSIBILITY_ACTIVE -> accessibilityText(danger, appName)
            DangerKind.DEVICE_ADMIN_ACTIVE -> deviceAdminText(danger, appName)
            DangerKind.OFFLINE_MALWARE -> malwareText(danger, appName)
            DangerKind.KNOWN_SPYWARE -> PlainThreatText(
                labelKey = "v214_label_spyware",
                whyKey = "v214_why_spyware",
                detailKey = "v214_detail_spyware",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            DangerKind.KNOWN_STALKERWARE -> stalkerwareText(danger, appName)
            DangerKind.FLAGGED_COUNTRY -> flaggedText(danger, appName)
            DangerKind.NETWORK_THREAT_FEED -> threatFeedText(danger, appName)
            DangerKind.HIDDEN_APP -> PlainThreatText(
                labelKey = "v214_label_hidden",
                whyKey = "v214_why_hidden",
                detailKey = "v214_detail_hidden",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            DangerKind.EXCESS_NOTIFICATIONS -> PlainThreatText(
                labelKey = "v214_label_excess_notifications",
                whyKey = "v214_why_excess_notifications",
                detailKey = "v214_detail_excess_notifications",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            DangerKind.EXCESS_BG_DATA -> PlainThreatText(
                labelKey = "v214_label_excess_bg_data",
                whyKey = "v214_why_excess_bg_data",
                detailKey = "v214_detail_excess_bg_data",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            DangerKind.EXCESS_BG_BATTERY -> PlainThreatText(
                labelKey = "v214_label_excess_bg_battery",
                whyKey = "v214_why_excess_bg_battery",
                detailKey = "v214_detail_excess_bg_battery",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            DangerKind.BEHAVIOR_ANOMALY -> behaviorText(danger, appName)
            DangerKind.DEVICE_POSTURE -> postureText(danger)
        }
    }

    /** Plain label key only (history rows, non-threat rows). */
    fun labelKeyFor(
        kind: DangerKind,
        dangerId: String,
        severity: DangerSeverity,
        isDbWarning: Boolean = false,
    ): String = textFor(
        Danger(
            id = dangerId,
            app = null,
            kind = kind,
            severity = severity,
            title = "",
            reason = "",
            evidence = "",
            action = null,
        ),
        isDbWarning = isDbWarning,
    ).labelKey

    // ------------------------------------------------------------------
    // Permission-driven warnings
    // ------------------------------------------------------------------

    private fun permissionText(
        danger: Danger,
        appName: String,
        sideloaded: Boolean,
    ): PlainThreatText {
        val risk = danger.permissionRisk
        val capabilityKeys = capabilityKeysOf(risk, danger)
        val comboKey = risk?.comboKeys?.firstOrNull { it in COMBO_PHRASE_KEYS }
        val purposeKey = purposePhraseKey(risk?.purposeKey)
        val why: Pair<String, List<PlainArg>> = when {
            comboKey != null && purposeKey != null -> (
                if (sideloaded) "v214_why_sideloaded_combo_purpose"
                else "v214_why_combo_purpose"
                ) to listOf(
                PlainArg.Key(COMBO_PHRASE_KEYS.getValue(comboKey)),
                PlainArg.Key(purposeKey),
            )
            comboKey != null -> (
                if (sideloaded) "v214_why_sideloaded_combo_unknown"
                else "v214_why_combo_unknown"
                ) to listOf(PlainArg.Key(COMBO_PHRASE_KEYS.getValue(comboKey)))
            capabilityKeys.isNotEmpty() && purposeKey != null -> (
                if (sideloaded) "v214_why_sideloaded_caps_purpose"
                else "v214_why_caps_purpose"
                ) to listOf(
                PlainArg.Joined(capabilityKeys),
                PlainArg.Key(purposeKey),
            )
            capabilityKeys.isNotEmpty() -> (
                if (sideloaded) "v214_why_sideloaded_caps_unknown"
                else "v214_why_caps_unknown"
                ) to listOf(PlainArg.Joined(capabilityKeys))
            sideloaded -> "v214_why_sideloaded_generic" to emptyList()
            else -> "v214_why_perm_generic" to emptyList()
        }
        // Details trim (Jit, 9 Dec 2026): the "Access that
        // doesn't fit" list carries each access as its own
        // line, so the detail paragraph uses the short
        // templates and never repeats the joined list.
        val detail: Pair<String, List<PlainArg>> = when {
            capabilityKeys.isNotEmpty() && purposeKey != null ->
                if (sideloaded) {
                    "v214_detail_sideloaded_purpose_short" to listOf(
                        PlainArg.Literal(appName),
                        PlainArg.Key(purposeKey),
                    )
                } else {
                    "v214_detail_perm_purpose_short" to listOf(
                        PlainArg.Key(purposeKey),
                    )
                }
            capabilityKeys.isNotEmpty() ->
                if (sideloaded) {
                    "v214_detail_sideloaded_unknown_short" to listOf(
                        PlainArg.Literal(appName),
                    )
                } else {
                    "v214_detail_perm_unknown_short" to listOf(
                        PlainArg.Literal(appName),
                    )
                }
            sideloaded -> "v214_detail_sideloaded_generic" to
                listOf(PlainArg.Literal(appName))
            else -> "v214_detail_perm_generic" to
                listOf(PlainArg.Literal(appName))
        }
        return PlainThreatText(
            labelKey = if (sideloaded) {
                "v214_label_sideloaded"
            } else {
                "v214_label_risky_permissions"
            },
            whyKey = why.first,
            whyArgs = why.second,
            detailKey = detail.first,
            detailArgs = detail.second,
            capabilityKeys = capabilityKeys,
            comboSentenceKey = comboKey?.let { COMBO_SENTENCE_KEYS[it] },
            inactivePhraseKeys = inactivePhraseKeysOf(risk),
        )
    }

    private fun sideloadedText(danger: Danger, appName: String): PlainThreatText {
        // Sub-case dangers from the local scanner / trusted-apps
        // rule encode their case in the id; the plain sideloaded
        // permission text covers the generic "sideload-<pkg>" case.
        val id = danger.id
        val subCase: Triple<String, String, String>? = when {
            id.startsWith("certdrift-") -> Triple(
                "v214_label_cert_changed",
                "v214_why_cert_changed",
                "v214_detail_cert_changed",
            )
            id.startsWith("threat-") -> Triple(
                "v214_label_local_threat_list",
                "v214_why_local_threat_list",
                "v214_detail_local_threat_list",
            )
            id.startsWith("debuggable-") -> Triple(
                "v214_label_debuggable",
                "v214_why_debuggable",
                "v214_detail_debuggable",
            )
            id.startsWith("exported-") -> Triple(
                "v214_label_exported",
                "v214_why_exported",
                "v214_detail_exported",
            )
            id.startsWith("oldsdk-") -> Triple(
                "v214_label_outdated",
                "v214_why_outdated",
                "v214_detail_outdated",
            )
            id.startsWith("spoof-") -> Triple(
                "v214_label_fake_app",
                "v214_why_fake_app",
                "v214_detail_fake_app",
            )
            else -> null
        }
        if (subCase != null) {
            return PlainThreatText(
                labelKey = subCase.first,
                whyKey = subCase.second,
                detailKey = subCase.third,
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
        }
        return permissionText(danger, appName, sideloaded = true)
    }

    private fun accessibilityText(danger: Danger, appName: String): PlainThreatText {
        val risk = danger.permissionRisk
        val withOverlay = risk?.comboKeys?.contains("accessibility-overlay") == true ||
            risk?.drivingPermissions?.contains(OVERLAY_PERMISSION) == true ||
            danger.severity == DangerSeverity.HIGH
        return PlainThreatText(
            labelKey = "v214_label_accessibility",
            whyKey = if (withOverlay) {
                "v214_why_accessibility_overlay"
            } else {
                "v214_why_accessibility"
            },
            detailKey = if (withOverlay) {
                "v214_detail_accessibility_overlay"
            } else {
                "v214_detail_accessibility"
            },
            detailArgs = listOf(PlainArg.Literal(appName)),
            capabilityKeys = capabilityKeysOf(risk, danger),
            inactivePhraseKeys = inactivePhraseKeysOf(risk),
            comboSentenceKey = if (withOverlay) {
                COMBO_SENTENCE_KEYS["accessibility-overlay"]
            } else {
                null
            },
        )
    }

    private fun deviceAdminText(danger: Danger, appName: String): PlainThreatText {
        // HIGH = also sideloaded (engine escalates sideloaded admins).
        val sideloaded = danger.severity == DangerSeverity.HIGH
        return PlainThreatText(
            labelKey = "v214_label_device_admin",
            whyKey = "v214_why_device_admin",
            detailKey = if (sideloaded) {
                "v214_detail_device_admin_sideloaded"
            } else {
                "v214_detail_device_admin"
            },
            detailArgs = listOf(PlainArg.Literal(appName)),
            capabilityKeys = capabilityKeysOf(danger.permissionRisk, danger),
            inactivePhraseKeys = inactivePhraseKeysOf(danger.permissionRisk),
        )
    }

    // ------------------------------------------------------------------
    // Malware / network / behavior / posture
    // ------------------------------------------------------------------

    private fun malwareText(danger: Danger, appName: String): PlainThreatText =
        when (danger.severity) {
            DangerSeverity.CRITICAL -> PlainThreatText(
                labelKey = "v214_label_malware",
                whyKey = "v214_why_malware_exact",
                detailKey = "v214_detail_malware_exact",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            DangerSeverity.HIGH -> PlainThreatText(
                labelKey = "v214_label_malware",
                whyKey = "v214_why_malware_pattern",
                detailKey = "v214_detail_malware_pattern",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            else -> PlainThreatText(
                labelKey = "v214_label_possible_malware",
                whyKey = "v214_why_malware_weak",
                detailKey = "v214_detail_malware_weak",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
        }

    private fun stalkerwareText(danger: Danger, appName: String): PlainThreatText =
        if (danger.severity == DangerSeverity.CRITICAL) {
            PlainThreatText(
                labelKey = "v214_label_stalkerware",
                whyKey = "v214_why_stalkerware",
                detailKey = "v214_detail_stalkerware",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
        } else {
            PlainThreatText(
                labelKey = "v214_label_monitoring_app",
                whyKey = "v214_why_monitoring_app",
                detailKey = "v214_detail_monitoring_app",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
        }

    private fun flaggedText(danger: Danger, appName: String): PlainThreatText {
        val host = danger.destinationHost?.takeIf { it.isNotBlank() }
        val escalated = danger.permissionRisk != null
        return when {
            escalated -> PlainThreatText(
                labelKey = "v214_label_flagged_country",
                whyKey = "v214_why_flagged_escalated",
                detailKey = "v214_detail_flagged_escalated",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            host != null -> PlainThreatText(
                labelKey = "v214_label_flagged_country",
                whyKey = "v214_why_flagged_host",
                whyArgs = listOf(PlainArg.Literal(host)),
                detailKey = "v214_detail_flagged_host",
                detailArgs = listOf(PlainArg.Literal(appName), PlainArg.Literal(host)),
            )
            else -> PlainThreatText(
                labelKey = "v214_label_flagged_country",
                whyKey = "v214_why_flagged",
                detailKey = "v214_detail_flagged",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
        }
    }

    private fun threatFeedText(danger: Danger, appName: String): PlainThreatText {
        val id = danger.id
        val host = danger.destinationHost?.takeIf { it.isNotBlank() }
            ?: danger.destinationIp?.takeIf { it.isNotBlank() }
        return when {
            id.startsWith("banking-") -> PlainThreatText(
                labelKey = "v214_label_banking_server",
                whyKey = "v214_why_banking_server",
                detailKey = "v214_detail_banking_server",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            id.startsWith("feedmatch-spy-") -> PlainThreatText(
                labelKey = "v214_label_spyware_server",
                whyKey = "v214_why_spyware_server",
                detailKey = "v214_detail_spyware_server",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            id.startsWith("feedmatch-blocked-") -> PlainThreatText(
                labelKey = "v214_label_blocked_address",
                whyKey = "v214_why_blocked_address",
                detailKey = "v214_detail_blocked_address",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
            host != null -> PlainThreatText(
                labelKey = "v214_label_threat_list_address",
                whyKey = "v214_why_threat_list_host",
                whyArgs = listOf(PlainArg.Literal(host)),
                detailKey = "v214_detail_threat_list_host",
                detailArgs = listOf(PlainArg.Literal(appName), PlainArg.Literal(host)),
            )
            else -> PlainThreatText(
                labelKey = "v214_label_threat_list_address",
                whyKey = "v214_why_threat_list",
                detailKey = "v214_detail_threat_list",
                detailArgs = listOf(PlainArg.Literal(appName)),
            )
        }
    }

    private fun behaviorText(danger: Danger, appName: String): PlainThreatText {
        val id = danger.id
        val rule = when {
            id.startsWith("raredest-") -> "rare-destination"
            id.startsWith("doh-") -> "hidden-dns"
            id.startsWith("oddhour-") -> "odd-hour"
            id.startsWith("behavior-") -> id.removePrefix("behavior-")
                .substringBeforeLast('-', missingDelimiterValue = "")
                .let { prefix ->
                    // behavior-<rule-key>-<package>: the rule key
                    // itself contains dashes; match known keys.
                    BEHAVIOR_RULE_KEYS.firstOrNull { id.startsWith("behavior-$it-") }
                        ?: prefix
                }
            else -> ""
        }
        val keys = BEHAVIOR_TEXT_KEYS[rule] ?: Triple(
            "v214_label_unusual_behavior",
            "v214_why_unusual_behavior",
            "v214_detail_unusual_behavior",
        )
        return PlainThreatText(
            labelKey = keys.first,
            whyKey = keys.second,
            detailKey = keys.third,
            detailArgs = listOf(PlainArg.Literal(appName)),
        )
    }

    private fun postureText(danger: Danger): PlainThreatText {
        val keys = POSTURE_TEXT_KEYS[danger.id] ?: Triple(
            "v214_label_phone_setting",
            "v214_why_phone_setting",
            "v214_detail_phone_setting",
        )
        return PlainThreatText(
            labelKey = keys.first,
            whyKey = keys.second,
            detailKey = keys.third,
        )
    }

    // ------------------------------------------------------------------
    // Capability + purpose phrase maps
    // ------------------------------------------------------------------

    /**
     * Plain capability phrase keys for the driving permissions.
     * Falls back to the danger's removable target permissions for
     * records stamped before v2.1.4 (history), so old entries
     * still explain themselves in plain words.
     */
    private fun capabilityKeysOf(
        risk: com.appcontrol.pro.v2.domain.PermissionRiskInfo?,
        danger: Danger,
    ): List<String> {
        val permissions = risk?.drivingPermissions?.takeIf { it.isNotEmpty() }
            ?: danger.targetPermissions
        return collapseLocationKeys(
            permissions.map { CAPABILITY_KEYS[it] ?: "v214_cap_generic" }.distinct(),
            permissions.toSet(),
        )
    }

    /**
     * Location dedupe (Jit, 9 Dec 2026): fine + coarse +
     * background location are ONE access in plain words —
     * never "track your location in the background, track
     * your approximate location and track your precise
     * location". The combined phrase takes the first
     * location phrase's position.
     */
    internal fun collapseLocationKeys(
        keys: List<String>,
        permissions: Set<String>,
    ): List<String> {
        val fine = "android.permission.ACCESS_FINE_LOCATION" in permissions
        val coarse = "android.permission.ACCESS_COARSE_LOCATION" in permissions
        val background = "android.permission.ACCESS_BACKGROUND_LOCATION" in permissions
        val combined = when {
            fine && coarse && background -> "v214_cap_location_all"
            fine && background -> "v214_cap_location_fine_bg"
            coarse && background -> "v214_cap_location_coarse_bg"
            fine && coarse -> "v214_cap_location_fine_coarse"
            else -> return keys
        }
        val locationKeys = setOf(
            "v214_cap_precise_location",
            "v214_cap_approx_location",
            "v214_cap_bg_location",
        )
        val result = mutableListOf<String>()
        var inserted = false
        for (key in keys) {
            if (key in locationKeys) {
                if (!inserted) {
                    result += combined
                    inserted = true
                }
            } else {
                result += key
            }
        }
        if (!inserted) result.add(0, combined)
        return result
    }

    /** Purpose phrase key, or null when the purpose is not classified. */
    /**
     * v2.1.4 (audit B3): plain "granted but currently off"
     * lines from the risk info's inactive special accesses.
     * Details only — the card WHY never claims these.
     */
    fun inactivePhraseKeysOf(
        risk: com.appcontrol.pro.v2.domain.PermissionRiskInfo?,
    ): List<String> = risk?.inactivePermissions.orEmpty()
        .map { INACTIVE_PHRASE_KEYS[it] ?: "v214_inactive_generic" }
        .distinct()

    /**
     * Button-naming phrase keys (audit B5): the exact access a
     * "Remove" button acts on, named in plain words. EN reuses
     * the capability verb phrases; BN uses short noun phrases
     * that read naturally after "সরান:".
     */
    fun buttonPhraseKey(permission: String): String =
        BUTTON_PHRASE_KEYS[permission] ?: "v214_btn_generic"

    /**
     * Button phrase keys for a permission set, with the
     * location trio collapsed to one short phrase (Jit,
     * 9 Dec 2026: "Remove: location access", never a
     * three-phrase button).
     */
    fun buttonPhraseKeysOf(permissions: List<String>): List<String> {
        val locationCount = permissions.count {
            it == "android.permission.ACCESS_FINE_LOCATION" ||
                it == "android.permission.ACCESS_COARSE_LOCATION" ||
                it == "android.permission.ACCESS_BACKGROUND_LOCATION"
        }
        val keys = permissions.map { buttonPhraseKey(it) }.distinct()
        if (locationCount < 2) return keys
        val locationKeys = setOf(
            "v214_btn_precise_location",
            "v214_btn_approx_location",
            "v214_btn_bg_location",
        )
        val result = mutableListOf<String>()
        var inserted = false
        for (key in keys) {
            if (key in locationKeys) {
                if (!inserted) {
                    result += "v214_btn_location"
                    inserted = true
                }
            } else {
                result += key
            }
        }
        return result
    }

    /** All button phrase keys (parity tests). */
    fun allButtonPhraseKeys(): Set<String> =
        BUTTON_PHRASE_KEYS.values.toSet() + "v214_btn_generic" + "v214_btn_location"

    /** All inactive phrase keys (parity tests). */
    fun allInactivePhraseKeys(): Set<String> =
        INACTIVE_PHRASE_KEYS.values.toSet() + "v214_inactive_generic"

    private fun purposePhraseKey(purposeKey: String?): String? =
        purposeKey?.let { PURPOSE_PHRASE_KEYS[it] }

    /** Purpose phrase key for evidence rendering (checker D-7). */
    fun purposePhraseKeyFor(purposeKey: String?): String? =
        purposePhraseKey(purposeKey)

    private const val OVERLAY_PERMISSION = "android.permission.SYSTEM_ALERT_WINDOW"

    /**
     * Permission id → plain capability phrase key. EN phrases are
     * verb phrases ("draw over other apps"); BN phrases are full
     * predicates ("অন্য অ্যাপের ওপর আঁকতে পারে") — each locale's
     * templates are worded to fit its phrase shape.
     */
    val CAPABILITY_KEYS: Map<String, String> = mapOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to "v214_cap_accessibility",
        "android.permission.BIND_DEVICE_ADMIN" to "v214_cap_device_admin",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to "v214_cap_notifications",
        "android.permission.SYSTEM_ALERT_WINDOW" to "v214_cap_overlay",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "v214_cap_install_apps",
        "android.permission.READ_SMS" to "v214_cap_read_sms",
        "android.permission.SEND_SMS" to "v214_cap_send_sms",
        "android.permission.RECEIVE_SMS" to "v214_cap_receive_sms",
        "android.permission.READ_CALL_LOG" to "v214_cap_call_history",
        "android.permission.READ_CONTACTS" to "v214_cap_read_contacts",
        "android.permission.WRITE_CONTACTS" to "v214_cap_change_contacts",
        "android.permission.READ_PHONE_STATE" to "v214_cap_phone_state",
        "android.permission.READ_PHONE_NUMBERS" to "v214_cap_phone_numbers",
        "android.permission.CALL_PHONE" to "v214_cap_call_phone",
        "android.permission.CAMERA" to "v214_cap_camera",
        "android.permission.RECORD_AUDIO" to "v214_cap_microphone",
        "android.permission.ACCESS_FINE_LOCATION" to "v214_cap_precise_location",
        "android.permission.ACCESS_COARSE_LOCATION" to "v214_cap_approx_location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "v214_cap_bg_location",
        "android.permission.READ_CALENDAR" to "v214_cap_calendar",
        "android.permission.BODY_SENSORS" to "v214_cap_body_sensors",
        "android.permission.GET_ACCOUNTS" to "v214_cap_accounts",
    )

    /**
     * v2.1.4 (audit B3): full plain sentences for special
     * accesses granted on paper but currently off.
     */
    val INACTIVE_PHRASE_KEYS: Map<String, String> = mapOf(
        "android.permission.SYSTEM_ALERT_WINDOW" to "v214_inactive_overlay",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "v214_inactive_install_apps",
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to "v214_inactive_accessibility",
        "android.permission.BIND_DEVICE_ADMIN" to "v214_inactive_device_admin",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to "v214_inactive_notifications",
    )

    /**
     * v2.1.4 (audit B5): short access names for action buttons
     * ("Remove: draw over other apps"). Same permission set as
     * [CAPABILITY_KEYS]; BN values are noun phrases.
     */
    val BUTTON_PHRASE_KEYS: Map<String, String> = mapOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to "v214_btn_accessibility",
        "android.permission.BIND_DEVICE_ADMIN" to "v214_btn_device_admin",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to "v214_btn_notifications",
        "android.permission.SYSTEM_ALERT_WINDOW" to "v214_btn_overlay",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "v214_btn_install_apps",
        "android.permission.READ_SMS" to "v214_btn_read_sms",
        "android.permission.SEND_SMS" to "v214_btn_send_sms",
        "android.permission.RECEIVE_SMS" to "v214_btn_receive_sms",
        "android.permission.READ_CALL_LOG" to "v214_btn_call_history",
        "android.permission.READ_CONTACTS" to "v214_btn_read_contacts",
        "android.permission.WRITE_CONTACTS" to "v214_btn_change_contacts",
        "android.permission.READ_PHONE_STATE" to "v214_btn_phone_state",
        "android.permission.READ_PHONE_NUMBERS" to "v214_btn_phone_numbers",
        "android.permission.CALL_PHONE" to "v214_btn_call_phone",
        "android.permission.CAMERA" to "v214_btn_camera",
        "android.permission.RECORD_AUDIO" to "v214_btn_microphone",
        "android.permission.ACCESS_FINE_LOCATION" to "v214_btn_precise_location",
        "android.permission.ACCESS_COARSE_LOCATION" to "v214_btn_approx_location",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "v214_btn_bg_location",
        "android.permission.READ_CALENDAR" to "v214_btn_calendar",
        "android.permission.BODY_SENSORS" to "v214_btn_body_sensors",
        "android.permission.GET_ACCOUNTS" to "v214_btn_accounts",
    )

    /** AppPurpose name → plain purpose phrase key (UNKNOWN absent). */
    val PURPOSE_PHRASE_KEYS: Map<String, String> = mapOf(
        "BANKING_FINANCE" to "v214_purpose_banking",
        "ECOMMERCE" to "v214_purpose_shopping",
        "TELECOM" to "v214_purpose_telecom",
        "MESSAGING_SOCIAL" to "v214_purpose_messaging",
        "FOOD_DELIVERY" to "v214_purpose_food_delivery",
        "TRAVEL" to "v214_purpose_travel",
        "ENTERTAINMENT" to "v214_purpose_entertainment",
        "GAME" to "v214_purpose_game",
        "PRODUCTIVITY" to "v214_purpose_productivity",
        "ASSISTANT" to "v214_purpose_assistant",
        "MAPS_NAVIGATION" to "v214_purpose_maps",
        "PHOTOGRAPHY_MEDIA" to "v214_purpose_photo",
        "ACCESSIBILITY_TOOL" to "v214_purpose_accessibility_tool",
        "UTILITY" to "v214_purpose_utility",
        "NEWS" to "v214_purpose_news",
        "HEALTH_FITNESS" to "v214_purpose_health",
        "EDUCATION" to "v214_purpose_education",
    )

    /** Combo key → plain verb-phrase key for the card WHY. */
    val COMBO_PHRASE_KEYS: Map<String, String> = mapOf(
        "sms-send" to "v214_combo_sms_send",
        "sms-internet" to "v214_combo_sms_internet",
        "calllog-internet" to "v214_combo_calllog_internet",
        "contacts-internet" to "v214_combo_contacts_internet",
        "accessibility-overlay" to "v214_combo_accessibility_overlay",
        "accessibility-internet" to "v214_combo_accessibility_internet",
        "admin-internet" to "v214_combo_admin_internet",
        "listener-internet" to "v214_combo_listener_internet",
        "bglocation-mic" to "v214_combo_bglocation_mic",
        "bglocation-internet" to "v214_combo_bglocation_internet",
    )

    /** Combo key → plain full-sentence key for Threat Details. */
    val COMBO_SENTENCE_KEYS: Map<String, String> = mapOf(
        "sms-send" to "v214_combo_sentence_sms_send",
        "sms-internet" to "v214_combo_sentence_sms_internet",
        "calllog-internet" to "v214_combo_sentence_calllog_internet",
        "contacts-internet" to "v214_combo_sentence_contacts_internet",
        "accessibility-overlay" to "v214_combo_sentence_accessibility_overlay",
        "accessibility-internet" to "v214_combo_sentence_accessibility_internet",
        "admin-internet" to "v214_combo_sentence_admin_internet",
        "listener-internet" to "v214_combo_sentence_listener_internet",
        "bglocation-mic" to "v214_combo_sentence_bglocation_mic",
        "bglocation-internet" to "v214_combo_sentence_bglocation_internet",
    )

    private val BEHAVIOR_RULE_KEYS = listOf(
        "bg-active-unused",
        "bg-upload-heavy",
        "spike-vs-baseline",
        "active-before-first-open",
        "frequent-wakeups",
        "notif-burst",
        "permission-change-activity",
        "excess-bg-battery-est",
    )

    /** Behavior rule → (label, why, detail) keys. */
    val BEHAVIOR_TEXT_KEYS: Map<String, Triple<String, String, String>> = mapOf(
        "bg-active-unused" to Triple(
            "v214_label_bg_active_unused",
            "v214_why_bg_active_unused",
            "v214_detail_bg_active_unused",
        ),
        "bg-upload-heavy" to Triple(
            "v214_label_bg_upload_heavy",
            "v214_why_bg_upload_heavy",
            "v214_detail_bg_upload_heavy",
        ),
        "spike-vs-baseline" to Triple(
            "v214_label_behavior_spike",
            "v214_why_behavior_spike",
            "v214_detail_behavior_spike",
        ),
        "active-before-first-open" to Triple(
            "v214_label_active_before_open",
            "v214_why_active_before_open",
            "v214_detail_active_before_open",
        ),
        "frequent-wakeups" to Triple(
            "v214_label_frequent_wakeups",
            "v214_why_frequent_wakeups",
            "v214_detail_frequent_wakeups",
        ),
        "notif-burst" to Triple(
            "v214_label_notif_burst",
            "v214_why_notif_burst",
            "v214_detail_notif_burst",
        ),
        "permission-change-activity" to Triple(
            "v214_label_permission_change_activity",
            "v214_why_permission_change_activity",
            "v214_detail_permission_change_activity",
        ),
        "rare-destination" to Triple(
            "v214_label_rare_destination",
            "v214_why_rare_destination",
            "v214_detail_rare_destination",
        ),
        "hidden-dns" to Triple(
            "v214_label_hidden_dns",
            "v214_why_hidden_dns",
            "v214_detail_hidden_dns",
        ),
        "odd-hour" to Triple(
            "v214_label_odd_hour",
            "v214_why_odd_hour",
            "v214_detail_odd_hour",
        ),
    )

    /** Device-posture danger id → (label, why, detail) keys. */
    val POSTURE_TEXT_KEYS: Map<String, Triple<String, String, String>> = mapOf(
        "posture-adb" to Triple(
            "v214_label_posture_adb",
            "v214_why_posture_adb",
            "v214_detail_posture_adb",
        ),
        "posture-patch" to Triple(
            "v214_label_posture_patch",
            "v214_why_posture_patch",
            "v214_detail_posture_patch",
        ),
        "posture-screen-lock" to Triple(
            "v214_label_posture_screen_lock",
            "v214_why_posture_screen_lock",
            "v214_detail_posture_screen_lock",
        ),
        "posture-testkeys" to Triple(
            "v214_label_posture_testkeys",
            "v214_why_posture_testkeys",
            "v214_detail_posture_testkeys",
        ),
        "posture-proxy" to Triple(
            "v214_label_posture_proxy",
            "v214_why_posture_proxy",
            "v214_detail_posture_proxy",
        ),
        "posture-other-vpn" to Triple(
            "v214_label_posture_other_vpn",
            "v214_why_posture_other_vpn",
            "v214_detail_posture_other_vpn",
        ),
        "posture-dns-off" to Triple(
            "v214_label_posture_dns_off",
            "v214_why_posture_dns_off",
            "v214_detail_posture_dns_off",
        ),
        "vpn-wrong-country" to Triple(
            "v214_label_vpn_wrong_country",
            "v214_why_vpn_wrong_country",
            "v214_detail_vpn_wrong_country",
        ),
        "posture-db-unverified" to Triple(
            "v214_label_posture_db_unverified",
            "v214_why_posture_db_unverified",
            "v214_detail_posture_db_unverified",
        ),
    )
}
