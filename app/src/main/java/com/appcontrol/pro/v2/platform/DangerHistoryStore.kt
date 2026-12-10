package com.appcontrol.pro.v2.platform

import android.content.Context
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.engine.DangerHistoryCodec
import com.appcontrol.pro.v2.engine.DangerHistoryEntry
import com.appcontrol.pro.v2.engine.DangerHistoryLogic
import com.appcontrol.pro.v2.engine.DangerHistoryRecorder
import com.appcontrol.pro.v2.engine.RunHistoryCodec
import com.appcontrol.pro.v2.engine.RunHistoryEntry
import com.appcontrol.pro.v2.engine.RunHistoryLogic

/**
 * SharedPreferences-backed threat history (v2.1.1). One JSON blob,
 * capped at [DangerHistoryLogic.MAX_ENTRIES]; every write goes
 * through the pure logic so behavior is identical in tests.
 */
class DangerHistoryStore(context: Context) : DangerHistoryRecorder {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    @Synchronized
    override fun record(dangers: List<Danger>, nowMs: Long) {
        if (dangers.isEmpty()) return
        save(DangerHistoryLogic.record(load(), dangers, nowMs))
    }

    @Synchronized
    override fun markSolved(dangerIds: Collection<String>, nowMs: Long) {
        if (dangerIds.isEmpty()) return
        save(DangerHistoryLogic.solve(load(), dangerIds, nowMs))
    }

    @Synchronized
    override fun markIgnored(packageName: String, nowMs: Long) {
        save(DangerHistoryLogic.ignore(load(), packageName, nowMs))
    }

    @Synchronized
    override fun markNonThreat(dangerIds: Collection<String>, nowMs: Long) {
        if (dangerIds.isEmpty()) return
        save(DangerHistoryLogic.nonThreat(load(), dangerIds, nowMs))
    }

    @Synchronized
    override fun markReactivated(dangerIds: Collection<String>, nowMs: Long) {
        if (dangerIds.isEmpty()) return
        save(DangerHistoryLogic.reactivate(load(), dangerIds, nowMs))
    }

    @Synchronized
    override fun markDeleted(dangerIds: Collection<String>, nowMs: Long) {
        if (dangerIds.isEmpty()) return
        save(DangerHistoryLogic.delete(load(), dangerIds, nowMs))
    }

    @Synchronized
    override fun markContained(dangerIds: Collection<String>, nowMs: Long) {
        if (dangerIds.isEmpty()) return
        save(DangerHistoryLogic.contain(load(), dangerIds, nowMs))
    }

    @Synchronized
    override fun recordInfoNotes(
        notes: List<com.appcontrol.pro.v2.domain.InfoNote>,
        nowMs: Long,
    ) {
        if (notes.isEmpty()) return
        save(DangerHistoryLogic.recordInfoNotes(load(), notes, nowMs))
    }

    @Synchronized
    override fun markKeptSafe(dangerIds: Collection<String>, nowMs: Long) {
        if (dangerIds.isEmpty()) return
        save(DangerHistoryLogic.keptSafe(load(), dangerIds, nowMs))
    }

    @Synchronized
    override fun markAllowed(dangerIds: Collection<String>, nowMs: Long) {
        if (dangerIds.isEmpty()) return
        save(DangerHistoryLogic.allow(load(), dangerIds, nowMs))
    }

    @Synchronized
    override fun markAllowedDestination(host: String?, ip: String?, nowMs: Long) {
        save(DangerHistoryLogic.allowByDestination(load(), host, ip, nowMs))
    }

    @Synchronized
    override fun markReactivatedDestination(host: String?, ip: String?, nowMs: Long) {
        save(DangerHistoryLogic.reactivateByDestination(load(), host, ip, nowMs))
    }

    @Synchronized
    override fun recordInstallCheck(
        packageName: String,
        appLabel: String,
        versionCode: Long,
        isUpdate: Boolean,
        nowMs: Long,
    ) {
        save(
            DangerHistoryLogic.recordInstallCheck(
                load(), packageName, appLabel, versionCode, isUpdate, nowMs,
            ),
        )
    }

    @Synchronized
    override fun load(): List<DangerHistoryEntry> =
        DangerHistoryCodec.decode(prefs.getString(KEY_ENTRIES, null))

    override fun byId(dangerId: String): DangerHistoryEntry? =
        load().firstOrNull { it.id == dangerId }

    private fun save(entries: List<DangerHistoryEntry>) {
        prefs.edit().putString(KEY_ENTRIES, DangerHistoryCodec.encode(entries)).apply()
    }

    companion object {
        private const val PREFS_NAME = "danger_history_v211"
        private const val KEY_ENTRIES = "entries_json"
    }
}

/**
 * SharedPreferences-backed run history (v2.1.3): every scan and
 * auto-removal action, recorded at completion time by the workers
 * and the scan-state observer. One JSON blob, capped at
 * [RunHistoryLogic.MAX_ENTRIES]; writes go through the pure logic
 * (dedupe by report timestamp) so the worker and the UI observer
 * can both record the same scan safely.
 */
class RunHistoryStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    @Synchronized
    fun record(entry: RunHistoryEntry) {
        save(RunHistoryLogic.record(load(), entry))
    }

    @Synchronized
    fun recordAll(entries: List<RunHistoryEntry>) {
        var merged = load()
        for (entry in entries) {
            merged = RunHistoryLogic.record(merged, entry)
        }
        save(merged)
    }

    @Synchronized
    fun load(): List<RunHistoryEntry> =
        RunHistoryCodec.decode(prefs.getString(KEY_ENTRIES, null))

    /** True when an auto-removal for [packageName] was recorded for [reportMs]. */
    @Synchronized
    fun hasAutoRemovalFor(reportMs: Long?, packageName: String): Boolean =
        RunHistoryLogic.hasAutoRemovalFor(load(), reportMs, packageName)

    private fun save(entries: List<RunHistoryEntry>) {
        prefs.edit().putString(KEY_ENTRIES, RunHistoryCodec.encode(entries)).apply()
    }

    companion object {
        private const val PREFS_NAME = "run_history_v213"
        private const val KEY_ENTRIES = "entries_json"
    }
}
