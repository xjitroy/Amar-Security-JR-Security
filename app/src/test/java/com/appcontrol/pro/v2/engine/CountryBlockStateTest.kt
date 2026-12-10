package com.appcontrol.pro.v2.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Blocked-countries model tests (Jit, 9 Dec 2026): the four
 * default-blocked countries, user unblock/add, and legacy
 * flagged-set migration preserving the effective set.
 */
class CountryBlockStateTest {

    @Test
    fun defaultsBlockTheFourDangerousCountries() {
        val state = CountryBlockState()
        assertEquals(setOf("CN", "KP", "RU", "IR"), state.effective)
        for (code in listOf("CN", "KP", "RU", "IR")) {
            assertTrue(state.isBlocked(code))
            assertEquals(
                CountryBlockStatus.BLOCKED_BY_DEFAULT, state.statusOf(code),
            )
        }
        assertFalse(state.isBlocked("IN"))
        assertEquals(CountryBlockStatus.ALLOWED, state.statusOf("IN"))
    }

    @Test
    fun unblockingADefaultAllowsIt() {
        val state = CountryBlockState().withBlocked("CN", false)
        assertFalse(state.isBlocked("CN"))
        assertEquals(CountryBlockStatus.ALLOWED, state.statusOf("CN"))
        assertEquals(setOf("KP", "RU", "IR"), state.effective)
        // Re-blocking restores the default status.
        val reblocked = state.withBlocked("CN", true)
        assertTrue(reblocked.isBlocked("CN"))
        assertEquals(
            CountryBlockStatus.BLOCKED_BY_DEFAULT, reblocked.statusOf("CN"),
        )
    }

    @Test
    fun manualAddBlocksAndRemoves() {
        val state = CountryBlockState().withBlocked("BD", true)
        assertTrue(state.isBlocked("BD"))
        assertEquals(CountryBlockStatus.BLOCKED_BY_YOU, state.statusOf("BD"))
        val removed = state.withBlocked("BD", false)
        assertFalse(removed.isBlocked("BD"))
        assertEquals(CountryBlockStatus.ALLOWED, removed.statusOf("BD"))
    }

    @Test
    fun legacyMigrationPreservesEffectiveSet() {
        // Pre-2.1.6 flagged set: defaults minus IR plus US.
        val migrated = CountryBlockState.fromLegacyFlagged(
            setOf("CN", "KP", "RU", "US"),
        )
        assertEquals(setOf("CN", "KP", "RU", "US"), migrated.effective)
        assertEquals(
            CountryBlockStatus.ALLOWED, migrated.statusOf("IR"),
        )
        assertEquals(
            CountryBlockStatus.BLOCKED_BY_YOU, migrated.statusOf("US"),
        )
        assertEquals(
            CountryBlockStatus.BLOCKED_BY_DEFAULT, migrated.statusOf("CN"),
        )
        // Empty legacy set (user unflagged everything) stays empty.
        val empty = CountryBlockState.fromLegacyFlagged(emptySet())
        assertEquals(emptySet<String>(), empty.effective)
    }

    @Test
    fun codesNormalizeCase() {
        val state = CountryBlockState().withBlocked("bd", true)
        assertTrue(state.isBlocked("BD"))
        assertTrue(state.isBlocked("bd"))
    }
}
