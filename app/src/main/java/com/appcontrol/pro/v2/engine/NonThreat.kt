package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.json.JSONArray
import org.json.JSONObject

/**
 * "Mark as non-threat" (Jit, 7 Dec 2026 23:58): false-positive
 * suppression for apps Jit trusts.
 *
 * Safeguard (stated in-app): a mark is tied to the app AS SCANNED —
 * package + detection signature + APK SHA-256. If the app updates
 * (hash changes) or a different detection fires, Amar Security
 * flags it again and notifies. A trusted app that later turns bad
 * never stays invisible.
 *
 * Marks for destination detections (feedmatch/banking) carry no APK
 * hash: the detection signature already pins the exact destination.
 */
data class NonThreatMark(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    /** APK SHA-256 at mark time; null for destination detections. */
    val apkSha256: String?,
    /** Detection signature: the danger id (kind+app+destination). */
    val detectionId: String,
    val kind: DangerKind,
    val severity: DangerSeverity,
    val title: String,
    val reason: String,
    val evidence: String,
    val destinationHost: String?,
    val destinationIp: String?,
    val markedAtMs: Long,
    /** v2.1.2 OEM handling: origin class + revocable permissions. */
    val systemClass: com.appcontrol.pro.v2.domain.SystemAppClass =
        com.appcontrol.pro.v2.domain.SystemAppClass.USER,
    val targetPermissions: List<String> = emptyList(),
    /** v2.1.4: structured risk facts for the plain explanation. */
    val permissionRisk: com.appcontrol.pro.v2.domain.PermissionRiskInfo? = null,
    /**
     * D-7 residual round 2: structured technical-evidence
     * facts, so the suppressed danger rebuilt via [toDanger]
     * keeps localized Technical details. Null for pre-fix
     * marks (English fallback, as before).
     */
    val evidenceFacts: com.appcontrol.pro.v2.domain.EvidenceFacts? = null,
    /**
     * v2.1.5 (#10): app version identity at mark time. When the
     * APK hash cannot be read at scan time (transient IO failure
     * on some OEM builds), an unchanged versionCode +
     * lastUpdateTime still proves "same app as marked", so the
     * mark keeps suppressing instead of re-flagging every scan.
     * 0 = legacy mark without version identity (hash-only).
     */
    val appVersionCode: Long = 0L,
    val appLastUpdateMs: Long = 0L,
) {
    /** True when this mark came from the Danger Mode Safe List (#11). */
    val fromSafeList: Boolean
        get() = detectionId.startsWith(NonThreatLogic.SAFELIST_PREFIX)
    /** Rebuilds the suppressed danger for the details view. */
    fun toDanger(): Danger = Danger(
        id = detectionId,
        app = AppRef(
            packageName = packageName,
            label = appName,
            uid = 0,
            isSystem = isSystemApp,
            versionCode = 0L,
            installer = null,
            firstInstallMs = 0L,
            lastUpdateMs = 0L,
            hasLauncher = true,
        ),
        kind = kind,
        severity = severity,
        title = title,
        reason = reason,
        evidence = evidence,
        action = null,
        destinationHost = destinationHost,
        destinationIp = destinationIp,
        systemClass = systemClass,
        targetPermissions = targetPermissions,
        permissionRisk = permissionRisk,
        evidenceFacts = evidenceFacts,
    )
}

object NonThreatLogic {

    /**
     * Verified Disable availability (checker D-2): an app can
     * be disabled unless a static exclusion applies (system
     * UID, persistent, role holder, device owner, missing).
     * A battery-only fixed exemption does not block disabling.
     */
    fun isDisableable(
        unavailableReason: com.appcontrol.pro.v2.domain.BatteryUnchangeableReason?,
    ): Boolean = unavailableReason == null ||
        unavailableReason ==
        com.appcontrol.pro.v2.domain.BatteryUnchangeableReason.FIXED_EXEMPTION

    fun markFrom(danger: Danger, apkSha256: String?, nowMs: Long): NonThreatMark? {
        val app = danger.app ?: return null
        // v2.1.7 (Jit): manual trust must never silence a
        // malware-database match or an impostor (spoof) finding.
        // Those stay actionable until the app is removed.
        if (ThreatCategoryClassifier.categoryFor(danger) == ThreatCategory.MALWARE) {
            return null
        }
        if (danger.id.startsWith("spoof-")) return null
        return NonThreatMark(
            packageName = app.packageName,
            appName = app.label,
            isSystemApp = app.isSystem,
            apkSha256 = apkSha256,
            detectionId = danger.id,
            kind = danger.kind,
            severity = danger.severity,
            title = danger.title,
            reason = danger.reason,
            evidence = danger.evidence,
            destinationHost = danger.destinationHost,
            destinationIp = danger.destinationIp,
            markedAtMs = nowMs,
            systemClass = danger.systemClass,
            targetPermissions = danger.targetPermissions,
            permissionRisk = danger.permissionRisk,
            evidenceFacts = danger.evidenceFacts,
            appVersionCode = app.versionCode,
            appLastUpdateMs = app.lastUpdateMs,
        )
    }

    /** Detection id of the package-wide Safe List mark (#11). */
    fun safeListDetectionId(packageName: String): String =
        SAFELIST_PREFIX + packageName

    /**
     * Builds the Safe List mark for [app] (#11): package-wide,
     * hash/version-bound like a manual mark. Suppresses
     * permission/behavior findings only — malware database
     * matches and network warnings still apply.
     */
    fun safeListMark(
        app: AppRef,
        apkSha256: String?,
        nowMs: Long,
        systemClass: com.appcontrol.pro.v2.domain.SystemAppClass =
            com.appcontrol.pro.v2.domain.SystemAppClass.USER,
    ): NonThreatMark = NonThreatMark(
        packageName = app.packageName,
        appName = app.label,
        isSystemApp = app.isSystem,
        apkSha256 = apkSha256,
        detectionId = safeListDetectionId(app.packageName),
        kind = DangerKind.SENSITIVE_COMBO,
        severity = DangerSeverity.LOW,
        title = app.label,
        reason = "",
        evidence = "",
        destinationHost = null,
        destinationIp = null,
        markedAtMs = nowMs,
        systemClass = systemClass,
        appVersionCode = app.versionCode,
        appLastUpdateMs = app.lastUpdateMs,
    )

    /** Kinds a Safe List mark may suppress (never malware/network). */
    val SAFELIST_SUPPRESSIBLE_KINDS: Set<DangerKind> = setOf(
        DangerKind.SENSITIVE_COMBO,
        DangerKind.ACCESSIBILITY_ACTIVE,
        DangerKind.DEVICE_ADMIN_ACTIVE,
        DangerKind.SIDELOADED_RISK,
        DangerKind.HIDDEN_APP,
        DangerKind.BEHAVIOR_ANOMALY,
        DangerKind.EXCESS_NOTIFICATIONS,
        DangerKind.EXCESS_BG_DATA,
        DangerKind.EXCESS_BG_BATTERY,
    )

    const val SAFELIST_PREFIX: String = "safelist-"

    /** True when [mark]'s recorded version identity still matches [danger]'s app. */
    fun versionMatches(mark: NonThreatMark, danger: Danger): Boolean {
        val app = danger.app ?: return false
        return mark.appVersionCode > 0L &&
            app.versionCode == mark.appVersionCode &&
            app.lastUpdateMs == mark.appLastUpdateMs
    }

    /** True when [mark] covers [danger]'s detection (exact or Safe List package-wide). */
    fun covers(mark: NonThreatMark, danger: Danger): Boolean {
        val pkg = danger.app?.packageName ?: return false
        if (mark.packageName != pkg) return false
        return mark.detectionId == danger.id ||
            (mark.fromSafeList && danger.kind in SAFELIST_SUPPRESSIBLE_KINDS)
    }

    /**
     * True when [danger] is covered by a mark. [currentHash] is the
     * app's APK SHA-256 right now (null = could not be read): a
     * hashed mark suppresses on an exact hash match; a readable
     * DIFFERENT hash means the app updated and re-flags (the
     * safeguard). When the hash cannot be read at all, an
     * unchanged versionCode + lastUpdateTime proves the same app
     * build and the mark still suppresses (#10: a transient hash
     * read failure must not resurrect the threat every scan).
     */
    fun isSuppressed(
        danger: Danger,
        marks: List<NonThreatMark>,
        currentHash: String?,
    ): Boolean = marks.any { mark ->
        covers(mark, danger) && when {
            mark.apkSha256 == null -> true
            currentHash != null -> currentHash == mark.apkSha256
            else -> versionMatches(mark, danger)
        }
    }

    /**
     * Synchronous suppression check without a hash read (report
     * application path): exact-signature or Safe List coverage
     * with version identity intact. A readable-hash mismatch is
     * still caught at scan time by [isSuppressed]; this keeps a
     * marked app out of Threats even if a stored report is
     * re-applied before the next scan.
     */
    fun isSuppressedByVersion(
        danger: Danger,
        marks: List<NonThreatMark>,
    ): Boolean = marks.any { mark ->
        covers(mark, danger) &&
            (mark.apkSha256 == null || versionMatches(mark, danger))
    }

    /** True when any mark exists for this danger's signature (hash check pending). */
    fun hasMarkFor(danger: Danger, marks: List<NonThreatMark>): Boolean =
        marks.any { covers(it, danger) }

    fun addMark(
        marks: List<NonThreatMark>,
        mark: NonThreatMark,
    ): List<NonThreatMark> =
        (marks.filterNot {
            it.packageName == mark.packageName && it.detectionId == mark.detectionId
        } + mark).sortedByDescending { it.markedAtMs }

    fun removeMark(
        marks: List<NonThreatMark>,
        packageName: String,
        detectionId: String,
    ): List<NonThreatMark> = marks.filterNot {
        it.packageName == packageName && it.detectionId == detectionId
    }

    fun removeForPackage(
        marks: List<NonThreatMark>,
        packageName: String,
    ): List<NonThreatMark> = marks.filterNot { it.packageName == packageName }
}

/** JSON codec for non-threat marks. */
object NonThreatCodec {

    /** Blank and org.json's "null" rendering both mean absent. */
    private fun String.nullableString(): String? =
        takeIf { it.isNotBlank() && it != "null" }

    fun encode(marks: List<NonThreatMark>): String {
        val arr = JSONArray()
        for (m in marks) {
            arr.put(
                JSONObject()
                    .put("pkg", m.packageName)
                    .put("app", m.appName)
                    .put("sys", m.isSystemApp)
                    .put("hash", m.apkSha256 ?: JSONObject.NULL)
                    .put("detection", m.detectionId)
                    .put("kind", m.kind.name)
                    .put("severity", m.severity.name)
                    .put("title", m.title)
                    .put("reason", m.reason)
                    .put("evidence", m.evidence)
                    .put("host", m.destinationHost ?: JSONObject.NULL)
                    .put("ip", m.destinationIp ?: JSONObject.NULL)
                    .put("markedAt", m.markedAtMs)
                    .put("sysclass", m.systemClass.name)
                    .put("tperms", JSONArray(m.targetPermissions))
                    .put(
                        "prisk",
                        m.permissionRisk?.let { risk ->
                            JSONObject()
                                .put("purpose", risk.purposeKey)
                                .put("perms", JSONArray(risk.drivingPermissions))
                                .put("combos", JSONArray(risk.comboKeys))
                                .put("act", JSONArray(risk.actionablePermissions))
                                .put("best", risk.bestActionKey ?: JSONObject.NULL)
                                .put("acts", JSONArray(risk.availableActionKeys))
                                .put("inact", JSONArray(risk.inactivePermissions))
                        } ?: JSONObject.NULL,
                    )
                    // D-7 residual round 2: EvidenceFacts JSON
                    // (EvidenceFactsCodec) for localized details.
                    .put(
                        "efacts",
                        EvidenceFactsCodec.encode(m.evidenceFacts) ?: JSONObject.NULL,
                    )
                    .put("vc", m.appVersionCode)
                    .put("upd", m.appLastUpdateMs),
            )
        }
        return arr.toString()
    }

    fun decode(json: String?): List<NonThreatMark> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(json)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val pkg = o.optString("pkg").takeIf { it.isNotBlank() } ?: continue
                    val detection = o.optString("detection")
                        .takeIf { it.isNotBlank() } ?: continue
                    val kind = runCatching {
                        DangerKind.valueOf(o.optString("kind"))
                    }.getOrNull() ?: continue
                    add(
                        NonThreatMark(
                            packageName = pkg,
                            appName = o.optString("app").ifBlank { pkg },
                            isSystemApp = o.optBoolean("sys"),
                            // org.json renders JSONObject.NULL as the
                            // string "null" via optString — treat it
                            // as absent, or a null-hash mark would
                            // never match suppression again (v2.1.3).
                            apkSha256 = o.optString("hash").nullableString(),
                            detectionId = detection,
                            kind = kind,
                            severity = runCatching {
                                DangerSeverity.valueOf(o.optString("severity"))
                            }.getOrDefault(DangerSeverity.MEDIUM),
                            title = o.optString("title"),
                            reason = o.optString("reason"),
                            evidence = o.optString("evidence"),
                            destinationHost = o.optString("host").nullableString(),
                            destinationIp = o.optString("ip").nullableString(),
                            markedAtMs = o.optLong("markedAt"),
                            systemClass = runCatching {
                                com.appcontrol.pro.v2.domain.SystemAppClass
                                    .valueOf(o.optString("sysclass"))
                            }.getOrDefault(
                                com.appcontrol.pro.v2.domain.SystemAppClass.USER,
                            ),
                            targetPermissions = o.optJSONArray("tperms")?.let { arr ->
                                buildList {
                                    for (j in 0 until arr.length()) {
                                        arr.optString(j).takeIf { it.isNotBlank() }?.let(::add)
                                    }
                                }
                            } ?: emptyList(),
                            permissionRisk = o.optJSONObject("prisk")?.let { risk ->
                                fun strings(key: String): List<String> =
                                    risk.optJSONArray(key)?.let { arr ->
                                        buildList {
                                            for (j in 0 until arr.length()) {
                                                arr.optString(j)
                                                    .takeIf { it.isNotBlank() }?.let(::add)
                                            }
                                        }
                                    } ?: emptyList()
                                com.appcontrol.pro.v2.domain.PermissionRiskInfo(
                                    purposeKey = risk.optString("purpose"),
                                    drivingPermissions = strings("perms"),
                                    comboKeys = strings("combos"),
                                    actionablePermissions = strings("act"),
                                    bestActionKey = risk.optString("best")
                                        .takeIf { it.isNotBlank() },
                                    availableActionKeys = strings("acts"),
                                    inactivePermissions = strings("inact"),
                                )
                            },
                            evidenceFacts = o.optString("efacts")
                                .nullableString()
                                ?.let { EvidenceFactsCodec.decode(it) },
                            appVersionCode = o.optLong("vc"),
                            appLastUpdateMs = o.optLong("upd"),
                        ),
                    )
                }
            }
        }.getOrDefault(emptyList())
    }
}
