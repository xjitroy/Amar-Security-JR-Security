package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.InfoNote
import com.appcontrol.pro.v2.domain.SystemAppClass
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Durable full-scan checkpoint (Jit, 9 Dec 2026 22:18 IST):
 * if a full scan is interrupted — process death, system kill,
 * app close, anything except the user's manual Stop — reopening
 * the app within 24 hours resumes the scan where it stopped
 * instead of restarting from zero. Apps installed meanwhile are
 * appended to the remaining queue. A checkpoint older than
 * 24 hours is discarded and the next scan starts fresh. A
 * manual Stop clears the checkpoint (user intent: no resume).
 *
 * Full scans only; targeted/quick checks never checkpoint.
 */
data class FullScanCheckpoint(
    val startedAtMs: Long,
    val updatedAtMs: Long,
    /** Original queue order (package names) at scan start. */
    val queueOrder: List<String>,
    /** Packages whose heuristic per-app checks completed. */
    val heuristicChecked: List<String>,
    /** Heuristic-loop dangers accumulated so far (pre-policy). */
    val heuristicDangers: List<Danger>,
    val infoNotes: List<InfoNote>,
    /** True once the heuristic loop finished (resume skips it). */
    val heuristicComplete: Boolean,
    /** Packages whose offline verdict completed. */
    val offlineChecked: List<String>,
    /** Offline dangers accumulated so far. */
    val offlineDangers: List<Danger>,
) {
    companion object {
        const val RESUME_WINDOW_MS: Long = 24L * 60 * 60 * 1000

        /** A checkpoint resumes only inside the 24 h window. */
        fun isResumable(checkpoint: FullScanCheckpoint?, nowMs: Long): Boolean =
            checkpoint != null &&
                nowMs - checkpoint.updatedAtMs in 0..RESUME_WINDOW_MS &&
                checkpoint.queueOrder.isNotEmpty()

        /**
         * Remaining queue for a resumed run: original order minus
         * checked, then apps that appeared meanwhile appended at
         * the end (never skipped, never a queue restart).
         */
        fun remainingQueue(
            checkpoint: FullScanCheckpoint,
            currentPackages: List<String>,
            checked: Set<String>,
        ): List<String> {
            val current = currentPackages.toSet()
            val original = checkpoint.queueOrder.filter { it in current && it !in checked }
            val appended = currentPackages.filter {
                it !in checkpoint.queueOrder && it !in checked
            }
            return original + appended
        }
    }
}

/**
 * File-backed checkpoint store (app-private files dir, atomic
 * temp+rename writes so a kill mid-write never corrupts the
 * last good checkpoint).
 */
class FullScanCheckpointStore(private val file: File) {

    fun save(checkpoint: FullScanCheckpoint) {
        runCatching {
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeText(encode(checkpoint))
            if (!tmp.renameTo(file)) {
                file.writeText(encode(checkpoint))
                tmp.delete()
            }
        }
    }

    fun load(): FullScanCheckpoint? = runCatching {
        if (!file.isFile) return null
        decode(JSONObject(file.readText()))
    }.getOrNull()

    /** Loads only a resumable checkpoint; an expired one is discarded. */
    fun loadResumable(nowMs: Long): FullScanCheckpoint? {
        val checkpoint = load() ?: return null
        if (!FullScanCheckpoint.isResumable(checkpoint, nowMs)) {
            clear()
            return null
        }
        return checkpoint
    }

    fun clear() {
        runCatching { file.delete() }
        runCatching { File(file.parentFile, file.name + ".tmp").delete() }
    }

    private fun encode(checkpoint: FullScanCheckpoint): String = JSONObject().apply {
        put("v", 1)
        put("startedAtMs", checkpoint.startedAtMs)
        put("updatedAtMs", checkpoint.updatedAtMs)
        put("queueOrder", JSONArray(checkpoint.queueOrder))
        put("heuristicChecked", JSONArray(checkpoint.heuristicChecked))
        put("heuristicDangers", DangerCodec.encode(checkpoint.heuristicDangers))
        put("infoNotes", InfoNoteCodec.encode(checkpoint.infoNotes))
        put("heuristicComplete", checkpoint.heuristicComplete)
        put("offlineChecked", JSONArray(checkpoint.offlineChecked))
        put("offlineDangers", DangerCodec.encode(checkpoint.offlineDangers))
    }.toString()

    private fun decode(json: JSONObject): FullScanCheckpoint = FullScanCheckpoint(
        startedAtMs = json.optLong("startedAtMs"),
        updatedAtMs = json.optLong("updatedAtMs"),
        queueOrder = json.optJSONArray("queueOrder").toStringList(),
        heuristicChecked = json.optJSONArray("heuristicChecked").toStringList(),
        heuristicDangers = DangerCodec.decode(json.optString("heuristicDangers")),
        infoNotes = InfoNoteCodec.decode(json.optString("infoNotes")),
        heuristicComplete = json.optBoolean("heuristicComplete"),
        offlineChecked = json.optJSONArray("offlineChecked").toStringList(),
        offlineDangers = DangerCodec.decode(json.optString("offlineDangers")),
    )

    private fun JSONArray?.toStringList(): List<String> {
        if (this == null) return emptyList()
        return List(length()) { optString(it) }.filter { it.isNotEmpty() }
    }
}

/**
 * Danger JSON codec mirroring the ScanStore column set, so a
 * checkpoint danger rehydrates with the same fidelity as a
 * persisted report danger.
 */
internal object DangerCodec {

    fun encode(dangers: List<Danger>): String {
        val arr = JSONArray()
        for (danger in dangers) {
            arr.put(JSONObject().apply {
                put("id", danger.id)
                put("pkg", danger.app?.packageName ?: JSONObject.NULL)
                put("label", danger.app?.label ?: JSONObject.NULL)
                put("isSystem", danger.app?.isSystem ?: false)
                put("kind", danger.kind.name)
                put("severity", danger.severity.name)
                put("title", danger.title)
                put("reason", danger.reason)
                put("evidence", danger.evidence)
                put("action", danger.action?.name ?: JSONObject.NULL)
                put("systemClass", danger.systemClass.name)
                put("targetPerms", JSONArray(danger.targetPermissions))
                put("destHost", danger.destinationHost ?: JSONObject.NULL)
                put("destIp", danger.destinationIp ?: JSONObject.NULL)
                put("mitigated", danger.mitigated)
                put(
                    "evidenceFacts",
                    EvidenceFactsCodec.encode(danger.evidenceFacts) ?: JSONObject.NULL,
                )
                put(
                    "permissionRisk",
                    danger.permissionRisk?.let { risk ->
                        JSONObject().apply {
                            put("purposeKey", risk.purposeKey)
                            put("drivingPermissions", JSONArray(risk.drivingPermissions))
                            put("comboKeys", JSONArray(risk.comboKeys))
                            put("actionablePermissions", JSONArray(risk.actionablePermissions))
                            put("bestActionKey", risk.bestActionKey ?: JSONObject.NULL)
                            put("availableActionKeys", JSONArray(risk.availableActionKeys))
                            put("inactivePermissions", JSONArray(risk.inactivePermissions))
                        }
                    } ?: JSONObject.NULL,
                )
            })
        }
        return arr.toString()
    }

    fun decode(json: String?): List<Danger> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(json)
            List(arr.length()) { i ->
                val o = arr.getJSONObject(i)
                val pkg = o.optString("pkg").takeIf { it.isNotEmpty() && !o.isNull("pkg") }
                Danger(
                    id = o.optString("id"),
                    app = pkg?.let {
                        AppRef(
                            packageName = it,
                            label = o.optString("label").takeIf { l -> l.isNotEmpty() } ?: it,
                            uid = -1,
                            isSystem = o.optBoolean("isSystem"),
                            versionCode = 0,
                            installer = null,
                            firstInstallMs = 0,
                            lastUpdateMs = 0,
                            hasLauncher = true,
                        )
                    },
                    kind = runCatching { DangerKind.valueOf(o.optString("kind")) }
                        .getOrDefault(DangerKind.DEVICE_POSTURE),
                    severity = runCatching { DangerSeverity.valueOf(o.optString("severity")) }
                        .getOrDefault(DangerSeverity.LOW),
                    title = o.optString("title"),
                    reason = o.optString("reason"),
                    evidence = o.optString("evidence"),
                    action = if (o.isNull("action")) null else
                        runCatching { DangerAction.valueOf(o.optString("action")) }.getOrNull(),
                    systemClass = runCatching {
                        SystemAppClass.valueOf(o.optString("systemClass"))
                    }.getOrDefault(SystemAppClass.USER),
                    targetPermissions = o.optJSONArray("targetPerms")?.let { a ->
                        List(a.length()) { a.optString(it) }.filter { it.isNotEmpty() }
                    } ?: emptyList(),
                    destinationHost = if (o.isNull("destHost")) null else o.optString("destHost"),
                    destinationIp = if (o.isNull("destIp")) null else o.optString("destIp"),
                    mitigated = o.optBoolean("mitigated"),
                    evidenceFacts = if (o.isNull("evidenceFacts")) null else
                        EvidenceFactsCodec.decode(o.optString("evidenceFacts")),
                    permissionRisk = if (o.isNull("permissionRisk")) null else
                        o.optJSONObject("permissionRisk")?.let { risk ->
                            com.appcontrol.pro.v2.domain.PermissionRiskInfo(
                                purposeKey = risk.optString("purposeKey"),
                                drivingPermissions = risk.stringList("drivingPermissions"),
                                comboKeys = risk.stringList("comboKeys"),
                                actionablePermissions = risk.stringList("actionablePermissions"),
                                bestActionKey = if (risk.isNull("bestActionKey")) null
                                else risk.optString("bestActionKey"),
                                availableActionKeys = risk.stringList("availableActionKeys"),
                                inactivePermissions = risk.stringList("inactivePermissions"),
                            )
                        },
                )
            }
        }.getOrDefault(emptyList())
    }

    private fun JSONObject.stringList(key: String): List<String> =
        optJSONArray(key)?.let { a ->
            List(a.length()) { a.optString(it) }.filter { it.isNotEmpty() }
        } ?: emptyList()
}
