package com.appcontrol.pro.v2.platform

import android.content.Context
import com.appcontrol.pro.v2.engine.NonThreatCodec
import com.appcontrol.pro.v2.engine.NonThreatLogic
import com.appcontrol.pro.v2.engine.NonThreatMark

/**
 * SharedPreferences-backed non-threat marks (v2.1.1). All
 * transitions go through [NonThreatLogic] so behavior matches the
 * unit tests exactly.
 */
class NonThreatStore(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    @Synchronized
    fun load(): List<NonThreatMark> =
        NonThreatCodec.decode(prefs.getString(KEY_MARKS, null))

    @Synchronized
    fun add(mark: NonThreatMark) {
        save(NonThreatLogic.addMark(load(), mark))
    }

    @Synchronized
    fun remove(packageName: String, detectionId: String) {
        save(NonThreatLogic.removeMark(load(), packageName, detectionId))
    }

    @Synchronized
    fun removeForPackage(packageName: String) {
        save(NonThreatLogic.removeForPackage(load(), packageName))
    }

    private fun save(marks: List<NonThreatMark>) {
        prefs.edit().putString(KEY_MARKS, NonThreatCodec.encode(marks)).apply()
    }

    companion object {
        private const val PREFS_NAME = "non_threat_marks_v211"
        private const val KEY_MARKS = "marks_json"
    }
}
