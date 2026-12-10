package com.appcontrol.pro.v2.platform

import android.content.ContextWrapper
import android.content.SharedPreferences
import com.appcontrol.pro.v2.engine.SafeListEntry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Safe List persistence (v2.1.4, Worker J): add/remove survive
 * an app restart (a fresh store over the same preferences),
 * updates refresh the label without duplicating the entry,
 * and the package set the scan engine / Danger Mode consume
 * matches the stored entries exactly.
 *
 * Plain JVM test (Robolectric is not in the offline cache):
 * the store runs against a fake [SharedPreferences] whose
 * backing map outlives store instances — exactly the
 * restart semantics a prefs-backed store must honor. The
 * store code path (codec + logic + commit) is the real one.
 */
class SafeListStoreTest {

    /** In-memory SharedPreferences with commit/apply semantics. */
    private class FakePrefs : SharedPreferences {
        val values = mutableMapOf<String, Any?>()

        override fun getAll(): MutableMap<String, *> = values.toMutableMap()
        override fun getString(key: String, defValue: String?): String? =
            values[key] as? String ?: defValue
        override fun getStringSet(
            key: String,
            defValues: MutableSet<String>?,
        ): MutableSet<String>? = defValues
        override fun getInt(key: String, defValue: Int): Int =
            values[key] as? Int ?: defValue
        override fun getLong(key: String, defValue: Long): Long =
            values[key] as? Long ?: defValue
        override fun getFloat(key: String, defValue: Float): Float =
            values[key] as? Float ?: defValue
        override fun getBoolean(key: String, defValue: Boolean): Boolean =
            values[key] as? Boolean ?: defValue
        override fun contains(key: String): Boolean = key in values
        override fun edit(): SharedPreferences.Editor = FakeEditor()
        override fun registerOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit
        override fun unregisterOnSharedPreferenceChangeListener(
            listener: SharedPreferences.OnSharedPreferenceChangeListener?,
        ) = Unit

        private inner class FakeEditor : SharedPreferences.Editor {
            private val pending = mutableMapOf<String, Any?>()
            private val removals = mutableSetOf<String>()
            private var clearAll = false

            override fun putString(key: String, value: String?) = apply {
                pending[key] = value
            }
            override fun putStringSet(
                key: String,
                values: MutableSet<String>?,
            ) = apply { pending[key] = values }
            override fun putInt(key: String, value: Int) = apply {
                pending[key] = value
            }
            override fun putLong(key: String, value: Long) = apply {
                pending[key] = value
            }
            override fun putFloat(key: String, value: Float) = apply {
                pending[key] = value
            }
            override fun putBoolean(key: String, value: Boolean) = apply {
                pending[key] = value
            }
            override fun remove(key: String) = apply { removals += key }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean {
                apply()
                return true
            }
            override fun apply() {
                if (clearAll) values.clear()
                removals.forEach { values.remove(it) }
                values.putAll(pending)
            }
        }
    }

    /** Context exposing only what SafeListStore calls. */
    private class FakeContext(private val prefs: FakePrefs) :
        ContextWrapper(null) {
        override fun getApplicationContext(): android.content.Context = this
        override fun getSharedPreferences(
            name: String,
            mode: Int,
        ): SharedPreferences = prefs
    }

    private fun entry(
        pkg: String,
        label: String = pkg,
        addedAtMs: Long = 1_000L,
    ): SafeListEntry = SafeListEntry(
        packageName = pkg,
        labelAtAdd = label,
        isSystemApp = false,
        addedAtMs = addedAtMs,
    )

    @Test
    fun addSurvivesRestartAndRemovePersists() {
        val prefs = FakePrefs()
        val store = SafeListStore(FakeContext(prefs))
        store.add(entry("com.a", "App A", 100L))
        store.add(entry("com.b", "App B", 200L))

        // Restart: a brand-new store instance over the same
        // persisted preferences reads the same list.
        val restarted = SafeListStore(FakeContext(prefs))
        assertEquals(
            listOf("com.a", "com.b"),
            restarted.load().map { it.packageName },
        )
        assertEquals(setOf("com.a", "com.b"), restarted.packages())
        assertTrue(restarted.isSafeListed("com.a"))
        assertFalse(restarted.isSafeListed("com.c"))

        restarted.remove("com.a")
        val afterRemove = SafeListStore(FakeContext(prefs))
        assertEquals(listOf("com.b"), afterRemove.load().map { it.packageName })
        assertFalse(afterRemove.isSafeListed("com.a"))
    }

    @Test
    fun reAddAfterUpdateRefreshesLabelWithoutDuplicating() {
        val prefs = FakePrefs()
        val store = SafeListStore(FakeContext(prefs))
        store.add(entry("com.a", "Old Name", 100L))
        // App updated + re-added from the picker with its new label.
        val updated = store.add(entry("com.a", "New Name", 999L))
        assertEquals(1, updated.size)
        assertEquals("New Name", updated.single().labelAtAdd)
        assertEquals(100L, updated.single().addedAtMs)
        assertEquals(updated, SafeListStore(FakeContext(prefs)).load())
    }

    @Test
    fun functionalNecessitiesCannotBeStored() {
        val prefs = FakePrefs()
        val store = SafeListStore(FakeContext(prefs))
        store.add(entry("com.appcontrol.pro", "Amar Security"))
        store.add(entry("moe.shizuku.privileged.api", "Shizuku"))
        assertTrue(SafeListStore(FakeContext(prefs)).load().isEmpty())
    }

    @Test
    fun corruptStoredValueLoadsAsEmptyList() {
        val prefs = FakePrefs()
        prefs.values["entries_json"] = "{corrupt"
        assertTrue(SafeListStore(FakeContext(prefs)).load().isEmpty())
    }
}
