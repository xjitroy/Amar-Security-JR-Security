package com.appcontrol.pro.v2.platform

import android.content.Context
import com.appcontrol.pro.v2.engine.SafeListCodec
import com.appcontrol.pro.v2.engine.SafeListEntry
import com.appcontrol.pro.v2.engine.SafeListLogic

/**
 * SharedPreferences-backed Safe List (v2.1.4, Worker J): the
 * apps Jit keeps outside the Danger Zone. Package-based and
 * persistent across restarts and app updates; all transitions
 * go through [SafeListLogic] so behavior matches the unit
 * tests exactly. Writes commit synchronously — a safe-list
 * choice must survive process death immediately (Danger Mode
 * planning reads this store).
 */
class SafeListStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    @Synchronized
    fun load(): List<SafeListEntry> =
        SafeListCodec.decode(prefs.getString(KEY_ENTRIES, null))

    /** Safe-listed packages (scan-engine + Danger Mode seam). */
    @Synchronized
    fun packages(): Set<String> = SafeListLogic.packagesOf(load())

    @Synchronized
    fun isSafeListed(packageName: String): Boolean =
        SafeListLogic.isSafeListed(packageName, load())

    /** Adds (or refreshes) one app. Returns the new list. */
    @Synchronized
    fun add(entry: SafeListEntry): List<SafeListEntry> {
        val updated = SafeListLogic.add(load(), entry)
        save(updated)
        return updated
    }

    /** Removes one app. Returns the new list. */
    @Synchronized
    fun remove(packageName: String): List<SafeListEntry> {
        val updated = SafeListLogic.remove(load(), packageName)
        save(updated)
        return updated
    }

    private fun save(entries: List<SafeListEntry>) {
        prefs.edit().putString(KEY_ENTRIES, SafeListCodec.encode(entries)).commit()
    }

    companion object {
        private const val PREFS_NAME = "safe_list_v214"
        private const val KEY_ENTRIES = "entries_json"
    }
}
