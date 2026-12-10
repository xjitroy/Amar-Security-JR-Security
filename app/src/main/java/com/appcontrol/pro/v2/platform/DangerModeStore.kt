package com.appcontrol.pro.v2.platform

import android.content.Context
import com.appcontrol.pro.v2.engine.DangerModeReport
import com.appcontrol.pro.v2.engine.DangerModeReportCodec
import com.appcontrol.pro.v2.engine.DangerModeRestoreReport
import com.appcontrol.pro.v2.engine.DangerModeSnapshot
import com.appcontrol.pro.v2.engine.DangerModeSnapshotCodec

/**
 * SharedPreferences-backed Danger Mode persistence (v2.1.4):
 * the pre-lockdown snapshot (so Restore survives app restart
 * and process death), the last lockdown report, and the last
 * restore report. The snapshot is written BEFORE any lockdown
 * change executes and cleared only after a fully successful
 * restore — a partial restore keeps it so Restore can retry.
 */
class DangerModeStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    @Synchronized
    fun saveSnapshot(snapshot: DangerModeSnapshot): Boolean =
        prefs.edit()
            .putString(KEY_SNAPSHOT, DangerModeSnapshotCodec.encode(snapshot))
            .commit()

    @Synchronized
    fun loadSnapshot(): DangerModeSnapshot? =
        DangerModeSnapshotCodec.decode(prefs.getString(KEY_SNAPSHOT, null))

    @Synchronized
    fun clearSnapshot() {
        prefs.edit().remove(KEY_SNAPSHOT).apply()
    }

    @Synchronized
    fun saveReport(report: DangerModeReport) {
        prefs.edit()
            .putString(KEY_REPORT, DangerModeReportCodec.encode(report))
            .apply()
    }

    @Synchronized
    fun loadReport(): DangerModeReport? =
        DangerModeReportCodec.decode(prefs.getString(KEY_REPORT, null))

    @Synchronized
    fun saveRestoreReport(report: DangerModeRestoreReport) {
        prefs.edit()
            .putString(KEY_RESTORE_REPORT, DangerModeReportCodec.encodeRestore(report))
            .apply()
    }

    @Synchronized
    fun loadRestoreReport(): DangerModeRestoreReport? =
        DangerModeReportCodec.decodeRestore(prefs.getString(KEY_RESTORE_REPORT, null))

    @Synchronized
    fun saveCheckpoint(checkpoint: DangerModeCheckpoint) {
        prefs.edit()
            .putString(KEY_CHECKPOINT, DangerModeCheckpointCodec.encode(checkpoint))
            .commit()
    }

    @Synchronized
    fun loadCheckpoint(): DangerModeCheckpoint? =
        DangerModeCheckpointCodec.decode(prefs.getString(KEY_CHECKPOINT, null))

    @Synchronized
    fun clearCheckpoint() {
        prefs.edit().remove(KEY_CHECKPOINT).commit()
    }

    companion object {
        private const val PREFS_NAME = "danger_mode_v214"
        private const val KEY_SNAPSHOT = "snapshot_json"
        private const val KEY_REPORT = "report_json"
        private const val KEY_RESTORE_REPORT = "restore_report_json"
        private const val KEY_CHECKPOINT = "checkpoint_json"
    }
}

/**
 * Mid-run checkpoint (Jit, 9 Dec 2026): persisted after
 * every app so a killed process resumes where it stopped —
 * completed apps are not redone, results are preserved.
 */
data class DangerModeCheckpoint(
    val runId: String,
    /** PREPARE, EXECUTE, or RESTORE. */
    val kind: String,
    val snapshotId: String?,
    val counts: com.appcontrol.pro.v2.engine.DangerModeCounts?,
    val items: List<com.appcontrol.pro.v2.engine.DangerModeItemResult>,
    val malware: List<com.appcontrol.pro.v2.engine.DangerModeMalwareOutcome>,
    val startedMs: Long,
    val updatedMs: Long,
)

object DangerModeCheckpointCodec {

    fun encode(checkpoint: DangerModeCheckpoint): String {
        val root = org.json.JSONObject()
        root.put("runId", checkpoint.runId)
        root.put("kind", checkpoint.kind)
        checkpoint.snapshotId?.let { root.put("snapshotId", it) }
        root.put("startedMs", checkpoint.startedMs)
        root.put("updatedMs", checkpoint.updatedMs)
        checkpoint.counts?.let { root.put("counts", encodeCounts(it)) }
        val items = org.json.JSONArray()
        checkpoint.items.forEach { item ->
            val o = org.json.JSONObject()
            o.put("pkg", item.packageName)
            o.put("label", item.label)
            o.put("category", item.category.name)
            o.put("status", item.status.name)
            item.permission?.let { o.put("permission", it) }
            o.put("detail", item.detail)
            item.skipReason?.let { o.put("skipReason", it.name) }
            items.put(o)
        }
        root.put("items", items)
        val malware = org.json.JSONArray()
        checkpoint.malware.forEach { outcome ->
            val o = org.json.JSONObject()
            o.put("pkg", outcome.packageName)
            o.put("label", outcome.label)
            outcome.dangerId?.let { o.put("dangerId", it) }
            outcome.detectionTitle?.let { o.put("title", it) }
            o.put("status", outcome.status.name)
            o.put("detail", outcome.detail)
            o.put("atMs", outcome.atMs)
            o.put("wasSafeListed", outcome.wasSafeListed)
            malware.put(o)
        }
        root.put("malware", malware)
        return root.toString()
    }

    fun decode(json: String?): DangerModeCheckpoint? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val root = org.json.JSONObject(json)
            val items = mutableListOf<com.appcontrol.pro.v2.engine.DangerModeItemResult>()
            val itemsArray = root.optJSONArray("items") ?: org.json.JSONArray()
            for (i in 0 until itemsArray.length()) {
                val o = itemsArray.getJSONObject(i)
                items += com.appcontrol.pro.v2.engine.DangerModeItemResult(
                    packageName = o.getString("pkg"),
                    label = o.optString("label"),
                    category = com.appcontrol.pro.v2.engine.DangerModeCategory
                        .valueOf(o.getString("category")),
                    status = com.appcontrol.pro.v2.engine.DangerModeItemStatus
                        .valueOf(o.getString("status")),
                    permission = o.optString("permission").ifBlank { null },
                    detail = o.optString("detail"),
                    skipReason = o.optString("skipReason").ifBlank { null }?.let {
                        com.appcontrol.pro.v2.engine.DangerModeSkipReason.valueOf(it)
                    },
                )
            }
            val malware = mutableListOf<com.appcontrol.pro.v2.engine.DangerModeMalwareOutcome>()
            val malwareArray = root.optJSONArray("malware") ?: org.json.JSONArray()
            for (i in 0 until malwareArray.length()) {
                val o = malwareArray.getJSONObject(i)
                malware += com.appcontrol.pro.v2.engine.DangerModeMalwareOutcome(
                    packageName = o.getString("pkg"),
                    label = o.optString("label"),
                    dangerId = o.optString("dangerId").ifBlank { null },
                    detectionTitle = o.optString("title").ifBlank { null },
                    status = com.appcontrol.pro.v2.engine.DangerModeMalwareStatus
                        .valueOf(o.getString("status")),
                    detail = o.optString("detail"),
                    atMs = o.optLong("atMs"),
                    wasSafeListed = o.optBoolean("wasSafeListed"),
                )
            }
            DangerModeCheckpoint(
                runId = root.getString("runId"),
                kind = root.getString("kind"),
                snapshotId = root.optString("snapshotId").ifBlank { null },
                counts = root.optJSONObject("counts")?.let { decodeCounts(it) },
                items = items,
                malware = malware,
                startedMs = root.optLong("startedMs"),
                updatedMs = root.optLong("updatedMs"),
            )
        }.getOrNull()
    }

    private fun encodeCounts(
        counts: com.appcontrol.pro.v2.engine.DangerModeCounts,
    ): org.json.JSONObject {
        val o = org.json.JSONObject()
        o.put("totalApps", counts.totalApps)
        o.put("affectedApps", counts.affectedApps)
        o.put("exemptApps", counts.exemptApps)
        o.put("bgDataApps", counts.bgDataApps)
        o.put("overlayApps", counts.overlayApps)
        o.put("writeSettingsApps", counts.writeSettingsApps)
        o.put("installPackagesApps", counts.installPackagesApps)
        o.put("deviceAdminApps", counts.deviceAdminApps)
        o.put("permissionRevocations", counts.permissionRevocations)
        o.put("permissionApps", counts.permissionApps)
        o.put("fixedPermissionsSkipped", counts.fixedPermissionsSkipped)
        o.put("malwareDeleteApps", counts.malwareDeleteApps)
        o.put("malwareContainApps", counts.malwareContainApps)
        o.put("malwareNoticeApps", counts.malwareNoticeApps)
        o.put("plannedItems", counts.plannedItems)
        o.put("safeListApps", counts.safeListApps)
        o.put("appLinksApps", counts.appLinksApps)
        o.put("usageAccessApps", counts.usageAccessApps)
        o.put("notificationListenerApps", counts.notificationListenerApps)
        o.put("accessibilityApps", counts.accessibilityApps)
        o.put("vpnConsentApps", counts.vpnConsentApps)
        o.put("pipApps", counts.pipApps)
        o.put("exactAlarmApps", counts.exactAlarmApps)
        o.put("allFilesApps", counts.allFilesApps)
        o.put("mediaManagementApps", counts.mediaManagementApps)
        o.put("wifiControlApps", counts.wifiControlApps)
        o.put("appOpsTotal", counts.appOpsTotal)
        o.put("premiumSmsApps", counts.premiumSmsApps)
        return o
    }

    private fun decodeCounts(
        o: org.json.JSONObject,
    ): com.appcontrol.pro.v2.engine.DangerModeCounts =
        com.appcontrol.pro.v2.engine.DangerModeCounts(
            totalApps = o.optInt("totalApps"),
            affectedApps = o.optInt("affectedApps"),
            exemptApps = o.optInt("exemptApps"),
            bgDataApps = o.optInt("bgDataApps"),
            overlayApps = o.optInt("overlayApps"),
            writeSettingsApps = o.optInt("writeSettingsApps"),
            installPackagesApps = o.optInt("installPackagesApps"),
            deviceAdminApps = o.optInt("deviceAdminApps"),
            permissionRevocations = o.optInt("permissionRevocations"),
            permissionApps = o.optInt("permissionApps"),
            fixedPermissionsSkipped = o.optInt("fixedPermissionsSkipped"),
            malwareDeleteApps = o.optInt("malwareDeleteApps"),
            malwareContainApps = o.optInt("malwareContainApps"),
            malwareNoticeApps = o.optInt("malwareNoticeApps"),
            plannedItems = o.optInt("plannedItems"),
            safeListApps = o.optInt("safeListApps"),
            appLinksApps = o.optInt("appLinksApps"),
            usageAccessApps = o.optInt("usageAccessApps"),
            notificationListenerApps = o.optInt("notificationListenerApps"),
            accessibilityApps = o.optInt("accessibilityApps"),
            vpnConsentApps = o.optInt("vpnConsentApps"),
            pipApps = o.optInt("pipApps"),
            exactAlarmApps = o.optInt("exactAlarmApps"),
            allFilesApps = o.optInt("allFilesApps"),
            mediaManagementApps = o.optInt("mediaManagementApps"),
            wifiControlApps = o.optInt("wifiControlApps"),
            appOpsTotal = o.optInt("appOpsTotal"),
            premiumSmsApps = o.optInt("premiumSmsApps"),
        )
}
