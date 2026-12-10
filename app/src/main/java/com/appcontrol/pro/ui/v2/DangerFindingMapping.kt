package com.appcontrol.pro.ui.v2

import android.content.Context
import com.appcontrol.pro.R
import com.appcontrol.pro.ui.v2.state.DangerAction
import com.appcontrol.pro.ui.v2.state.DangerFinding
import com.appcontrol.pro.ui.v2.state.Severity
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity

/**
 * Domain → UI danger mapping for the dashboard.
 *
 * Guidance text, primary/secondary actions and the settings target
 * come from [DangerGuidance] (v2.1 contract), so producers keep
 * setting only the domain fields. Guidance strings are resolved by
 * key in the in-app language; the app label is passed as the %1$s
 * template argument (harmless for strings without one).
 */
object DangerFindingMapping {

    fun toFinding(
        danger: Danger,
        context: Context,
        shizukuConnected: Boolean = false,
        /**
         * v2.1.4 (Worker E): live per-app action availability.
         * When present, guidance actions are filtered to what
         * can actually be taken for this app; Worker D's
         * ThreatActionOptions additionally governs via the
         * stamped PermissionRiskInfo verdict.
         */
        availability: com.appcontrol.pro.v2.engine.AppActionAvailability? = null,
        /** #16: corroborating signals for this app (names). */
        corroborationSignals: List<String> = emptyList(),
        /**
         * v2.1.6: for network dangers, whether the destination
         * is actually blocked (Threat) vs flagged-pending
         * (Review). Null for scan dangers.
         */
        networkBlocked: Boolean? = null,
    ): DangerFinding {
        val isSystem = danger.app?.isSystem ?: false
        val isOem = danger.systemClass.isOem
        val spec = DangerGuidance.specFor(
            kind = danger.kind,
            dangerId = danger.id,
            severity = danger.severity,
            producerAction = danger.action,
            isSystemApp = isSystem,
            systemClass = danger.systemClass,
            hasRemovablePermissions = danger.targetPermissions.isNotEmpty(),
            availability = availability,
            permissionRisk = danger.permissionRisk,
        )
        // v2.1.2: the protection-database warning is Amar Security
        // reporting its own database problem — never "Device",
        // never infection wording. Title and body render from
        // localized resources.
        val isDbWarning =
            danger.id == com.appcontrol.pro.v2.offline.ProtectionDbWarning.DANGER_ID
        val label = if (isDbWarning) {
            context.getString(R.string.db_warning_app_label)
        } else {
            danger.app?.label ?: "Device"
        }
        val guidanceRes = context.resources.getIdentifier(
            spec.guidanceKey,
            "string",
            context.packageName,
        )
        var guidance = if (guidanceRes != 0) {
            context.getString(guidanceRes, label)
        } else {
            context.getString(R.string.v21_guidance_generic, label)
        }
        // System-app malware notice (v2.1.1): without Shizuku the
        // actionable fix is turning its data access off (Mobile
        // data & Wi-Fi page); with Shizuku, Disable executes
        // directly. Never a fake Uninstall. OEM malware (v2.1.2)
        // keeps Disable primary in both tiers: without Shizuku it
        // opens App info, where Disable lives for phone-maker apps.
        val category = com.appcontrol.pro.v2.engine.ThreatCategoryClassifier
            .categoryFor(danger)
        val primary = if (isSystem && !isOem &&
            category == com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE &&
            !shizukuConnected
        ) {
            DangerAction.RESTRICT_DATA
        } else {
            spec.primaryAction
        }
        // v2.1.2 OEM card: one-line "why it matters" by driver.
        val whyItMatters = if (isOem) {
            context.getString(
                when {
                    category == com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE ->
                        R.string.v212_oem_why_malware
                    danger.kind == com.appcontrol.pro.v2.domain.DangerKind.FLAGGED_COUNTRY ||
                        danger.kind == com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED ->
                        R.string.v212_oem_why_network
                    danger.kind == com.appcontrol.pro.v2.domain.DangerKind.SENSITIVE_COMBO ||
                        danger.kind == com.appcontrol.pro.v2.domain.DangerKind.ACCESSIBILITY_ACTIVE ||
                        danger.kind == com.appcontrol.pro.v2.domain.DangerKind.DEVICE_ADMIN_ACTIVE ->
                        R.string.v212_oem_why_permissions
                    else -> R.string.v212_oem_why_background
                },
            )
        } else {
            ""
        }
        var secondary = spec.secondaryAction
        if (isSystem && secondary == DangerAction.UNINSTALL) {
            // System apps cannot be uninstalled: hide the button.
            secondary = null
        }
        if (isSystem && (spec.primaryAction == DangerAction.DISABLE_APP ||
                spec.secondaryAction == DangerAction.DISABLE_APP ||
                spec.secondaryAction == DangerAction.UNINSTALL)
        ) {
            // Let the guidance explain the disable-only path and its risks.
            guidance += "\n\n" + context.getString(R.string.v21_guidance_system_app_note)
        }
        // v2.1.3: containment/alternative rungs for the detail
        // sheet, against the final primary/secondary so no
        // action is offered twice.
        val additional = DangerGuidance.additionalActionsFor(
            kind = danger.kind,
            dangerId = danger.id,
            category = category,
            isSystemApp = isSystem,
            shizukuConnected = shizukuConnected,
            hasRemovablePermissions = danger.targetPermissions.isNotEmpty(),
            hasDestination = !danger.destinationIp.isNullOrBlank() ||
                !danger.destinationHost.isNullOrBlank(),
            primary = primary,
            secondary = secondary,
            availability = availability,
            severity = danger.severity,
            permissionRisk = danger.permissionRisk,
            systemClass = danger.systemClass,
        )
        // v2.1.4 (Worker D): plain-language card/details text and
        // the truly-available action options with path-honest
        // labels. The suggested option becomes the card's action;
        // when the guidance primary cannot actually be taken for
        // this app, the next best real action is suggested.
        // Worker E's stamped availability verdict (when present)
        // governs which actions exist and which is suggested;
        // the remove button names the exact access (audit B5).
        val plain = PlainThreatLanguage.textFor(danger, isDbWarning)
        val risk = danger.permissionRisk
        val removablePermissions = when {
            risk != null && risk.actionablePermissions.isNotEmpty() ->
                risk.actionablePermissions
            danger.targetPermissions.isNotEmpty() -> danger.targetPermissions
            else -> risk?.drivingPermissions.orEmpty()
        }
        val options = ThreatActionOptions.resolve(
            kind = danger.kind,
            dangerId = danger.id,
            category = category,
            isSystemApp = isSystem,
            isOemApp = isOem,
            shizukuConnected = shizukuConnected,
            hasRemovablePermissions = danger.targetPermissions.isNotEmpty(),
            hasBlockableDestination = !danger.destinationIp.isNullOrBlank(),
            primary = primary,
            secondary = secondary,
            additional = additional,
            settingsTarget = spec.settingsTarget,
            hasVerifiedRisk = risk != null,
            eBestActionKey = risk?.bestActionKey,
            eAvailableActionKeys = risk?.availableActionKeys.orEmpty(),
            eActionablePermissions = risk?.actionablePermissions.orEmpty(),
            removablePermissions = removablePermissions,
            removablePhraseKeys = PlainThreatLanguage
                .buttonPhraseKeysOf(removablePermissions),
        ).map { option ->
            option.copy(
                label = resolveTemplate(context, option.labelKey, option.labelArgs),
            )
        }
        val suggested = options.firstOrNull { it.suggested }?.action
        // v2.1.4 (audit C): containment suggested because the
        // flagged permissions cannot be changed = mitigation,
        // never "threat removed".
        val permissionDriven = danger.kind == DangerKind.SENSITIVE_COMBO ||
            danger.kind == DangerKind.SIDELOADED_RISK ||
            danger.kind == DangerKind.ACCESSIBILITY_ACTIVE ||
            danger.kind == DangerKind.DEVICE_ADMIN_ACTIVE
        val mitigationOnly = permissionDriven &&
            options.none { it.action == DangerAction.REMOVE_PERMISSION } &&
            suggested in setOf(
                DangerAction.RESTRICT_DATA,
                DangerAction.TURN_OFF_DATA_NETWORK,
                DangerAction.TURN_OFF_WIFI,
                DangerAction.BLOCK_DESTINATION,
            )
        return DangerFinding(
            id = danger.id,
            kind = danger.kind,
            category = category,
            packageName = danger.app?.packageName ?: "",
            appName = label,
            title = if (isDbWarning) {
                context.getString(R.string.db_warning_title)
            } else {
                danger.title
            },
            reason = if (isDbWarning) {
                context.getString(R.string.db_warning_body)
            } else {
                danger.reason
            },
            severity = when (danger.severity) {
                DangerSeverity.CRITICAL -> Severity.CRITICAL
                DangerSeverity.HIGH -> Severity.HIGH
                DangerSeverity.MEDIUM -> Severity.MEDIUM
                DangerSeverity.LOW -> Severity.LOW
            },
            action = suggested ?: primary,
            isSystemApp = isSystem,
            isOemApp = isOem,
            whyItMatters = whyItMatters,
            targetPermissions = danger.targetPermissions,
            evidence = localizedEvidence(danger, context)
                ?: danger.evidence.takeIf { it.isNotBlank() },
            guidance = guidance,
            secondaryAction = secondary,
            settingsTarget = spec.settingsTarget,
            destinationHost = danger.destinationHost,
            destinationIp = danger.destinationIp,
            networkBlocked = networkBlocked,
            additionalActions = additional,
            plainLabel = resolveKey(context, plain.labelKey),
            cardWhy = corroboratedWhy(
                context,
                resolveTemplate(context, plain.whyKey, plain.whyArgs),
                danger.kind,
                corroborationSignals,
            ),
            corroborationSignals = corroborationSignals,
            // Mitigation honesty (Role 1 decision rules): when
            // the flagged access cannot be changed, the detail
            // text must present background-data-off as
            // mitigation — never end with "remove the access".
            // The removal-ending detail variants swap to their
            // mitigation twins (same args); sideloaded variants
            // make no removal claim and stay as they are.
            detailExplanation = resolveTemplate(
                context,
                if (mitigationOnly) {
                    when (plain.detailKey) {
                        "v214_detail_perm_purpose" ->
                            "v214_detail_perm_purpose_mitigation"
                        "v214_detail_perm_unknown" ->
                            "v214_detail_perm_unknown_mitigation"
                        "v214_detail_perm_generic" ->
                            "v214_detail_perm_generic_mitigation"
                        "v214_detail_perm_purpose_short" ->
                            "v214_detail_perm_purpose_short_mitigation"
                        "v214_detail_perm_unknown_short" ->
                            "v214_detail_perm_unknown_short_mitigation"
                        else -> plain.detailKey
                    }
                } else {
                    plain.detailKey
                },
                plain.detailArgs,
            ),
            capabilityPhrases = plain.capabilityKeys.map { resolveKey(context, it) },
            comboSentence = plain.comboSentenceKey
                ?.let { resolveKey(context, it) } ?: "",
            actionOptions = options,
            inactivePhrases = plain.inactivePhraseKeys.map {
                resolveKey(context, it)
            },
            mitigationOnly = mitigationOnly,
            mitigated = danger.mitigated,
        )
    }

    // ------------------------------------------------------------------
    // Localized technical evidence (checker D-7): compose from
    // structured EvidenceFacts in the app language. Null when
    // the producer has no structured form — the caller falls
    // back to the engine evidence string.
    // ------------------------------------------------------------------

    private fun localizedEvidence(danger: Danger, context: Context): String? {
        val facts = danger.evidenceFacts ?: return null
        val parts = mutableListOf<String>()
        fun s(res: Int, vararg args: Any): String = context.getString(res, *args)
        fun capabilityPhrase(permissionId: String): String = resolveKey(
            context,
            PlainThreatLanguage.CAPABILITY_KEYS[permissionId] ?: "v214_cap_generic",
        )
        fun lastOpened(days: Int?): String = s(
            R.string.v214r3_ev_last_opened,
            when (days) {
                null -> s(R.string.v214r3_ev_unknown_value)
                0 -> s(R.string.v214r3_ev_last_opened_today)
                1 -> s(R.string.v214r3_ev_last_opened_1day)
                else -> s(R.string.v214r3_ev_last_opened_days, days)
            },
        )
        fun originLine(): String = when (facts.origin) {
            "PREINSTALLED" -> s(R.string.v214r3_ev_origin_preinstalled)
            "SIDELOADED" -> s(R.string.v214r3_ev_origin_sideloaded)
            "STORE" -> s(
                R.string.v214r3_ev_origin_store,
                facts.storeName ?: s(R.string.v214r3_ev_unknown_value),
            )
            else -> s(R.string.v214r3_ev_origin_unknown)
        }
        fun specialLine(): String {
            if (facts.specialAccess.isEmpty()) return s(R.string.v214r3_ev_special_none)
            val names = facts.specialAccess.map { key ->
                s(
                    when (key) {
                        "ACCESSIBILITY" -> R.string.v214r3_ev_special_accessibility
                        "DEVICE_ADMIN" -> R.string.v214r3_ev_special_device_admin
                        "NOTIFICATION_LISTENER" -> R.string.v214r3_ev_special_notifications
                        else -> R.string.v214r3_ev_special_overlay
                    },
                )
            }
            return s(R.string.v214r3_ev_special_list, names.joinToString(" · "))
        }
        when (danger.kind) {
            DangerKind.SENSITIVE_COMBO, DangerKind.SIDELOADED_RISK -> {
                when {
                    facts.impersonatedName != null -> parts += s(
                        R.string.v214r3_ev_spoof, facts.impersonatedName,
                    )
                    facts.changeableCount != null -> {
                        parts += s(
                            R.string.v214r3_ev_sideload_sensitive,
                            joinPhrases(
                                context,
                                facts.sensitivePermissionIds.map { capabilityPhrase(it) },
                                maxShown = 5,
                            ),
                        )
                        parts += s(
                            R.string.v214r3_ev_oem_remove,
                            facts.changeableCount,
                            facts.flaggedCount ?: facts.sensitivePermissionIds.size,
                        )
                    }
                    facts.sensitivePermissionIds.isNotEmpty() -> {
                        parts += s(
                            R.string.v214r3_ev_installed_from,
                            facts.storeName ?: s(R.string.v214r3_ev_unknown_value),
                        )
                        parts += s(
                            R.string.v214r3_ev_sideload_anomalous,
                            joinPhrases(
                                context,
                                facts.sensitivePermissionIds.map { capabilityPhrase(it) },
                                maxShown = 5,
                            ),
                        )
                        if (facts.specialAccess.isNotEmpty()) {
                            parts += s(R.string.v214r3_ev_sideload_special)
                        }
                        facts.score?.let { parts += s(R.string.v214r3_ev_score, it) }
                    }
                    else -> {
                        facts.score?.let { parts += s(R.string.v214r3_ev_score, it) }
                        if (facts.breakdown.isNotEmpty()) {
                            val lines = facts.breakdown.map { part ->
                                when (part.kind) {
                                    "PERMISSION" -> s(
                                        if (part.anomalous) {
                                            R.string.v214r3_ev_breakdown_permission
                                        } else {
                                            R.string.v214r3_ev_breakdown_permission_partial
                                        },
                                        capabilityPhrase(part.permissionId ?: ""),
                                        part.points,
                                    )
                                    "COMBO" -> s(
                                        R.string.v214r3_ev_breakdown_combo, part.points,
                                    )
                                    "SIDELOADED" -> s(
                                        R.string.v214r3_ev_breakdown_sideloaded, part.points,
                                    )
                                    "TRUSTED_STORE" -> s(
                                        R.string.v214r3_ev_breakdown_trusted_store, part.points,
                                    )
                                    "SIGNER_MATCH" -> s(
                                        R.string.v214r3_ev_breakdown_signer, part.points,
                                    )
                                    "OEM_PREINSTALLED" -> s(
                                        R.string.v214r3_ev_breakdown_oem, part.points,
                                    )
                                    "OLD_SDK" -> s(
                                        R.string.v214r3_ev_breakdown_old_sdk, part.points,
                                    )
                                    else -> s(
                                        R.string.v214r3_ev_breakdown_behavior, part.points,
                                    )
                                }
                            }
                            parts += s(R.string.v214r3_ev_why, lines.joinToString(" · "))
                        }
                        val purposeKey = PlainThreatLanguage.purposePhraseKeyFor(
                            danger.permissionRisk?.purposeKey,
                        )
                        parts += if (facts.purposeKnown && purposeKey != null) {
                            s(R.string.v214r3_ev_purpose_known, resolveKey(context, purposeKey))
                        } else {
                            s(R.string.v214r3_ev_purpose_unknown)
                        }
                        parts += originLine()
                        parts += specialLine()
                    }
                }
            }
            DangerKind.FLAGGED_COUNTRY -> {
                if (facts.destinations.isNotEmpty()) {
                    parts += s(
                        R.string.v214r3_ev_connected_to,
                        facts.destinations.joinToString(", "),
                    )
                }
                if (facts.countries.isNotEmpty()) {
                    parts += s(
                        R.string.v214r3_ev_countries,
                        facts.countries.joinToString(", "),
                    )
                }
                if (facts.connectionCount != null) {
                    parts += s(
                        R.string.v214r3_ev_connections_window,
                        facts.windowDays ?: 7,
                        facts.connectionCount,
                        facts.distinctDays ?: 0,
                    )
                }
                facts.totalBytes?.let {
                    parts += s(
                        R.string.v214r3_ev_data_exchanged,
                        com.appcontrol.pro.v2.engine.ScanThresholds.formatBytes(it),
                    )
                }
                facts.lastSeenAgeDays?.let { age ->
                    parts += when {
                        age <= 0 -> s(R.string.v214r3_ev_last_seen_today)
                        age == 1 -> s(R.string.v214r3_ev_last_seen_1day)
                        else -> s(R.string.v214r3_ev_last_seen_days, age)
                    }
                }
            }
            DangerKind.HIDDEN_APP -> {
                parts += s(R.string.v214r3_ev_no_icon)
                parts += s(
                    R.string.v214r3_ev_installed_from,
                    facts.storeName ?: s(R.string.v214r3_ev_unknown_value),
                )
            }
            DangerKind.EXCESS_NOTIFICATIONS -> {
                val counted = buildList {
                    facts.notifNewPerDay?.let {
                        add(
                            s(
                                R.string.v214r3_ev_notif_new_rate,
                                com.appcontrol.pro.v2.engine.ScanThresholds.formatRate(it),
                            ),
                        )
                    }
                    facts.notifEventsPerDay?.let {
                        add(
                            s(
                                R.string.v214r3_ev_notif_events_rate,
                                com.appcontrol.pro.v2.engine.ScanThresholds.formatRate(it),
                            ),
                        )
                    }
                }
                if (counted.isNotEmpty()) {
                    parts += s(R.string.v214r3_ev_notif_counted, counted.joinToString(", "))
                }
                facts.notifThreshold?.let {
                    parts += s(R.string.v214r3_ev_notif_threshold, it)
                }
            }
            DangerKind.EXCESS_BG_DATA -> {
                facts.bgBytes7d?.let {
                    parts += s(
                        R.string.v214r3_ev_bgdata_bg,
                        com.appcontrol.pro.v2.engine.ScanThresholds.formatBytes(it),
                    )
                }
                parts += s(
                    R.string.v214r3_ev_bgdata_total,
                    facts.totalBytes7d?.let {
                        com.appcontrol.pro.v2.engine.ScanThresholds.formatBytes(it)
                    } ?: s(R.string.v214r3_ev_unknown_value),
                )
                parts += s(
                    R.string.v214r3_ev_bgdata_share,
                    facts.bgSharePercent?.let { "$it%" }
                        ?: s(R.string.v214r3_ev_unknown_value),
                )
                parts += lastOpened(facts.lastOpenedDaysAgo)
            }
            DangerKind.EXCESS_BG_BATTERY -> {
                parts += s(
                    R.string.v214r3_ev_awake,
                    facts.wakelockMinPer24h?.let {
                        com.appcontrol.pro.v2.engine.ScanThresholds.formatMinutes(it)
                    } ?: s(R.string.v214r3_ev_unknown_value),
                )
                parts += s(
                    R.string.v214r3_ev_woke,
                    facts.alarmWakeupsPerDay?.let {
                        com.appcontrol.pro.v2.engine.ScanThresholds.formatRate(it)
                    } ?: s(R.string.v214r3_ev_unknown_value),
                )
                parts += s(
                    R.string.v214r3_ev_bucket,
                    s(
                        when (facts.standbyBucket) {
                            5 -> R.string.v213_standby_exempted
                            10 -> R.string.v213_standby_active
                            20 -> R.string.v213_standby_working_set
                            30 -> R.string.v213_standby_frequent
                            40 -> R.string.v213_standby_rare
                            45 -> R.string.v213_standby_restricted
                            50 -> R.string.v213_standby_never
                            else -> R.string.v213_standby_unknown
                        },
                    ),
                )
                parts += lastOpened(facts.lastOpenedDaysAgo)
            }
            DangerKind.DEVICE_POSTURE -> {
                parts += when (danger.id) {
                    "posture-adb" -> s(R.string.v214r3_ev_posture_adb)
                    "posture-patch" -> s(
                        R.string.v214r3_ev_posture_patch,
                        facts.securityPatch ?: "",
                        facts.patchAgeDays ?: 0,
                        com.appcontrol.pro.v2.engine.ScanThresholds.PATCH_MAX_AGE_DAYS,
                    )
                    "posture-screen-lock" -> s(R.string.v214r3_ev_posture_screen_lock)
                    "posture-testkeys" -> s(
                        R.string.v214r3_ev_posture_testkeys, facts.buildTags ?: "",
                    )
                    "posture-proxy" -> s(R.string.v214r3_ev_posture_proxy)
                    "posture-other-vpn" -> s(R.string.v214r3_ev_posture_other_vpn)
                    "posture-dns-off" -> s(R.string.v214r3_ev_posture_dns_off)
                    // Checker D-7 residual: protection-database warning.
                    "posture-db-unverified" -> s(
                        R.string.v214r3_ev_posture_db_unverified,
                        facts.dbLastUpdatedMs?.let { formatDbUpdatedDate(context, it) }
                            ?: s(R.string.v214r3_ev_posture_db_never),
                    )
                    else -> return null
                }
            }
            DangerKind.ACCESSIBILITY_ACTIVE -> {
                parts += s(
                    if (facts.withOverlay) {
                        R.string.v214r3_ev_accessibility_overlay
                    } else {
                        R.string.v214r3_ev_accessibility_on
                    },
                )
            }
            DangerKind.DEVICE_ADMIN_ACTIVE -> {
                parts += if (facts.sideloaded) {
                    s(
                        R.string.v214r3_ev_device_admin_from,
                        facts.storeName ?: s(R.string.v214r3_ev_unknown_value),
                    )
                } else {
                    s(R.string.v214r3_ev_device_admin)
                }
            }
            DangerKind.OFFLINE_MALWARE, DangerKind.KNOWN_SPYWARE,
            DangerKind.KNOWN_STALKERWARE -> {
                // D-7 residual round 2: downloaded-APK dangers
                // name the file first (installed-app dangers
                // leave downloadFileName empty).
                if (facts.downloadFileName.isNotEmpty()) {
                    parts += s(
                        R.string.v214r3_ev_download_file, facts.downloadFileName,
                    )
                }
                facts.offlineMatches.forEach { match ->
                    val kindText = s(
                        when (match.matchKind) {
                            "hash" -> R.string.v214r3_ev_offline_kind_hash
                            "yara" -> R.string.v214r3_ev_offline_kind_yara
                            "ip" -> R.string.v214r3_ev_offline_kind_ip
                            "host" -> R.string.v214r3_ev_offline_kind_host
                            else -> R.string.v214r3_ev_offline_kind_other
                        },
                    )
                    var line = s(
                        R.string.v214r3_ev_offline_match,
                        match.source, kindText, match.ruleOrIndicator,
                    )
                    if (match.note.isNotBlank()) line += " ${match.note}"
                    parts += line
                }
                facts.apkSha256?.let { parts += s(R.string.v214r3_ev_offline_sha, it) }
            }
            DangerKind.BEHAVIOR_ANOMALY -> {
                // Checker D-7: compose from the rule + measured
                // metrics; -1 metric values are "not measured"
                // sentinels and are skipped.
                val m = facts.behaviorMetrics
                fun bytes(key: String): String? = m[key]?.takeIf { it >= 0 }?.let {
                    com.appcontrol.pro.v2.engine.ScanThresholds.formatBytes(it.toLong())
                }
                fun rate(key: String): String? = m[key]?.takeIf { it >= 0 }?.let {
                    com.appcontrol.pro.v2.engine.ScanThresholds.formatRate(it)
                }
                when (facts.behaviorRule) {
                    "bg-active-unused" -> {
                        val tx = bytes("bgTxBytes")
                        val rx = bytes("bgRxBytes")
                        val days = rate("daysSinceOpened")
                        if (tx != null && rx != null && days != null) {
                            parts += s(R.string.v214r3_ev_behavior_bg_active_unused, tx, rx, days)
                        }
                    }
                    "bg-upload-heavy" -> {
                        val tx = bytes("bgTxBytes")
                        val rx = bytes("bgRxBytes")
                        if (tx != null && rx != null) {
                            parts += s(R.string.v214r3_ev_behavior_bg_upload_heavy, tx, rx)
                        }
                    }
                    "spike-vs-baseline" -> {
                        val today = bytes("bgBytes")
                        val usual = bytes("bgMedian")
                        if (today != null && usual != null) {
                            parts += s(R.string.v214r3_ev_behavior_spike, today, usual)
                        } else if (today != null) {
                            parts += s(R.string.v214r3_ev_behavior_generic, today)
                        }
                    }
                    "active-before-first-open" -> {
                        bytes("bgBytes")?.let {
                            parts += s(R.string.v214r3_ev_behavior_before_first_open, it)
                        }
                    }
                    "frequent-wakeups" -> {
                        rate("wakeups")?.let {
                            parts += s(R.string.v214r3_ev_behavior_wakeups, it)
                        }
                    }
                    "notif-burst" -> {
                        val new = rate("notifNew")
                        val night = rate("nightNotif")
                        if (new != null && night != null) {
                            parts += s(R.string.v214r3_ev_behavior_notif_burst, new, night)
                        }
                    }
                    "permission-change-activity" -> {
                        rate("hoursSinceGrant")?.let {
                            parts += s(R.string.v214r3_ev_behavior_permission_change, it)
                        }
                    }
                    // Checker D-7 residual: network-behavior rules.
                    "rare-destination" -> {
                        val tx = bytes("txBytes")
                        val floor = bytes("txFloorBytes")
                        if (facts.destinations.isNotEmpty() && tx != null) {
                            parts += s(
                                R.string.v214r3_ev_behavior_rare_destination,
                                facts.destinations.joinToString(", "), tx,
                            )
                            parts += lastOpened(facts.lastOpenedDaysAgo)
                            if (floor != null) {
                                parts += s(R.string.v214r3_ev_behavior_rare_threshold, floor)
                            }
                        }
                    }
                    "doh-bypass" -> {
                        val total = bytes("totalBytes")
                        if (facts.destinations.isNotEmpty() && total != null) {
                            parts += s(
                                R.string.v214r3_ev_behavior_doh,
                                facts.destinations.joinToString(", "),
                                facts.dohProviders.joinToString(", "), total,
                            )
                            if (facts.dohRetired) {
                                parts += s(R.string.v214r3_ev_behavior_doh_retired)
                            }
                        }
                    }
                    "odd-hour" -> {
                        val tx = bytes("txBytes")
                        if (facts.destinations.isNotEmpty() && tx != null &&
                            facts.nightLatestTime.isNotEmpty()
                        ) {
                            parts += s(
                                R.string.v214r3_ev_behavior_odd_hour,
                                facts.destinations.joinToString(", "), tx,
                                facts.nightLatestTime,
                            )
                            parts += lastOpened(facts.lastOpenedDaysAgo)
                            if (facts.nightRepeated) {
                                parts += s(R.string.v214r3_ev_behavior_odd_hour_repeated)
                            }
                        }
                    }
                    else -> {
                        bytes("bgBytes")?.let {
                            parts += s(R.string.v214r3_ev_behavior_generic, it)
                        }
                    }
                }
                if (parts.isEmpty()) return null
            }
            DangerKind.NETWORK_THREAT_FEED -> {
                if (facts.feedNames.isNotEmpty()) {
                    parts += s(
                        R.string.v214r3_ev_feed_listed,
                        facts.feedNames.joinToString(", "),
                    )
                }
                if (facts.feedMatchedValues.isNotEmpty()) {
                    parts += s(
                        R.string.v214r3_ev_feed_matched,
                        facts.feedMatchedValues.joinToString(", "),
                    )
                }
                if (facts.destinations.isNotEmpty()) {
                    parts += s(
                        R.string.v214r3_ev_connected_to,
                        facts.destinations.joinToString(", "),
                    )
                }
                if (facts.countries.isNotEmpty()) {
                    parts += s(
                        R.string.v214r3_ev_countries,
                        facts.countries.joinToString(", "),
                    )
                }
                if (facts.feedTxBytes != null && facts.feedRxBytes != null) {
                    parts += s(
                        R.string.v214r3_ev_feed_data,
                        com.appcontrol.pro.v2.engine.ScanThresholds
                            .formatBytes(facts.feedTxBytes),
                        com.appcontrol.pro.v2.engine.ScanThresholds
                            .formatBytes(facts.feedRxBytes),
                    )
                }
                if (facts.feedDetail.isNotBlank()) parts += facts.feedDetail
                if (facts.feedCritical) {
                    parts += s(
                        R.string.v214r3_ev_feed_critical,
                        com.appcontrol.pro.v2.engine.ScanThresholds
                            .formatBytes(facts.feedCriticalFloorBytes ?: 0L),
                        s(
                            if (facts.feedNotOpenedRecently) {
                                R.string.v214r3_ev_feed_critical_not_opened
                            } else {
                                R.string.v214r3_ev_feed_critical_upload
                            },
                        ),
                    )
                }
                if (facts.feedBanking) parts += s(R.string.v214r3_ev_feed_banking)
                if (facts.feedCompromised) parts += s(R.string.v214r3_ev_feed_compromised)
                if (facts.feedWeakOnly) parts += s(R.string.v214r3_ev_feed_weak)
                if (facts.feedBlocked) parts += s(R.string.v214r3_ev_feed_blocked)
                if (parts.isEmpty()) return null
            }
            else -> return null
        }
        return parts.filter { it.isNotBlank() }.joinToString(" ")
            .takeIf { it.isNotBlank() }
    }

    /** Medium date in the app language; tolerant of empty locale lists. */
    private fun formatDbUpdatedDate(context: Context, ms: Long): String {
        val locales = context.resources.configuration.locales
        val locale = runCatching {
            if (locales.size() > 0) locales.get(0) else null
        }.getOrNull() ?: java.util.Locale.getDefault()
        return java.text.DateFormat
            .getDateInstance(java.text.DateFormat.MEDIUM, locale)
            .format(java.util.Date(ms))
    }

    // ------------------------------------------------------------------
    // Plain-text resolution (v2.1.4): string keys -> in-app language
    // ------------------------------------------------------------------

    private fun resolveKey(context: Context, key: String): String {
        val resId = context.resources.getIdentifier(key, "string", context.packageName)
        return if (resId != 0) context.getString(resId) else ""
    }

    private fun resolveTemplate(
        context: Context,
        key: String,
        args: List<PlainThreatLanguage.PlainArg>,
    ): String {
        val resId = context.resources.getIdentifier(key, "string", context.packageName)
        if (resId == 0) return ""
        if (args.isEmpty()) return context.getString(resId)
        val resolved = args.map { arg ->
            when (arg) {
                is PlainThreatLanguage.PlainArg.Key -> resolveKey(context, arg.key)
                is PlainThreatLanguage.PlainArg.Literal -> arg.value
                is PlainThreatLanguage.PlainArg.Joined -> joinPhrases(
                    context,
                    arg.keys.map { resolveKey(context, it) },
                    arg.maxShown,
                )
            }
        }
        return context.getString(resId, *resolved.toTypedArray())
    }

    /**
     * Joins plain capability phrases: "X", "X and Y",
     * "X, Y and Z", and with a tail "X, Y, Z and more" when the
     * list exceeds [maxShown]. Conjunctions are localized
     * resources so BN reads naturally.
     */
    /**
     * #16: the card WHY shows the corroborating signals
     * together. Permission capabilities are already in the
     * plain why sentence; the behavior/network signals are
     * appended as one calm "Also:" clause (never repeating
     * this danger's own signal).
     */
    fun corroboratedWhy(
        context: Context,
        baseWhy: String,
        kind: com.appcontrol.pro.v2.domain.DangerKind,
        corroborationSignals: List<String>,
    ): String {
        val ownSignal = when (kind) {
            com.appcontrol.pro.v2.domain.DangerKind.EXCESS_BG_DATA -> "BG_DATA"
            com.appcontrol.pro.v2.domain.DangerKind.EXCESS_BG_BATTERY -> "BG_ACTIVITY"
            com.appcontrol.pro.v2.domain.DangerKind.EXCESS_NOTIFICATIONS -> "NOTIFICATIONS"
            com.appcontrol.pro.v2.domain.DangerKind.BEHAVIOR_ANOMALY -> "BEHAVIOR"
            com.appcontrol.pro.v2.domain.DangerKind.FLAGGED_COUNTRY,
            com.appcontrol.pro.v2.domain.DangerKind.NETWORK_THREAT_FEED -> "NETWORK_FLAGGED"
            com.appcontrol.pro.v2.domain.DangerKind.SIDELOADED_RISK -> "SIDELOADED"
            com.appcontrol.pro.v2.domain.DangerKind.HIDDEN_APP -> "HIDDEN"
            else -> null
        }
        val phrases = corroborationSignals.mapNotNull { signal ->
            if (signal == ownSignal) {
                null
            } else {
                when (signal) {
                    "BG_DATA" -> "v215_signal_bg_data"
                    "BG_ACTIVITY" -> "v215_signal_bg_activity"
                    "NOTIFICATIONS" -> "v215_signal_notifications"
                    "BEHAVIOR" -> "v215_signal_behavior"
                    "NETWORK_FLAGGED" -> "v215_signal_network_flagged"
                    "SIDELOADED" -> "v215_signal_sideloaded"
                    "HIDDEN" -> "v215_signal_hidden"
                    else -> null
                }?.let { resolveKey(context, it) }?.takeIf { it.isNotBlank() }
            }
        }
        if (phrases.isEmpty() || baseWhy.isBlank()) return baseWhy
        val joined = joinPhrases(context, phrases, maxShown = 3)
        if (joined.isBlank()) return baseWhy
        val alsoId = context.resources.getIdentifier(
            "v215_why_also_fmt", "string", context.packageName,
        )
        if (alsoId == 0) return baseWhy
        return "$baseWhy ${context.getString(alsoId, joined)}"
    }

    private fun joinPhrases(
        context: Context,
        phrases: List<String>,
        maxShown: Int,
    ): String {
        val clean = phrases.filter { it.isNotBlank() }.map { it.trim() }
        if (clean.isEmpty()) return ""
        // Separators padded in code (Jit, 9 Dec 2026): Android
        // trims unquoted resource whitespace, which glued words
        // ("locationandtrack"). Never trust resource spacing.
        val comma = resolveKey(context, "v214_join_comma").trim().ifEmpty { "," } + " "
        val and = " " + resolveKey(context, "v214_join_and").trim().ifEmpty { "and" } + " "
        val more = " " + resolveKey(context, "v214_join_more").trim().ifEmpty { "and more" }
        val shown = clean.take(maxShown)
        val hasMore = clean.size > maxShown
        val body = when {
            shown.size == 1 -> shown[0]
            hasMore -> shown.joinToString(comma)
            else -> shown.dropLast(1).joinToString(comma) + and + shown.last()
        }
        return if (hasMore) body + more else body
    }
}
