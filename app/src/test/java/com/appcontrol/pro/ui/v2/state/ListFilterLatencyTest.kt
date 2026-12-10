package com.appcontrol.pro.ui.v2.state

import com.appcontrol.pro.ui.v2.mapParallel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger

/**
 * List-filter + parallel-read equivalence (v2.1.4, Worker F).
 *
 * Search filtering moved from per-read computed getters (with
 * per-item lowercase allocations on every recomposition and
 * keystroke) to a single pass over precomputed search keys,
 * lazy-cached per state instance. These tests pin the results
 * to the straightforward per-field reference semantics and
 * cover the empty-searchKey fallback used by hand-built items.
 */
class ListFilterLatencyTest {

    private fun bulkItem(
        pkg: String,
        name: String,
        system: Boolean = false,
        selected: Boolean = false,
        precomputed: Boolean = true,
    ) = BulkAppItem(
        packageName = pkg,
        appName = name,
        state = BulkAppState.ENABLED,
        selected = selected,
        isSystemApp = system,
        searchKey = if (precomputed) bulkSearchKey(name, pkg) else "",
    )

    /** Reference semantics: per-field lowercase contains. */
    private fun referenceBulkFilter(
        apps: List<BulkAppItem>,
        query: String,
        showSystemApps: Boolean,
    ): List<BulkAppItem> {
        val q = query.trim().lowercase()
        return apps.filter { item ->
            if (!showSystemApps && item.isSystemApp) return@filter false
            if (q.isEmpty()) return@filter true
            item.appName.lowercase().contains(q) ||
                item.packageName.lowercase().contains(q)
        }
    }

    @Test
    fun bulkFilterMatchesReferenceSemantics() {
        val apps = listOf(
            bulkItem("com.example.chat", "Chat"),
            bulkItem("com.example.mail", "Mail Box"),
            bulkItem("com.vendor.nav", "Nav Bar", system = true),
            bulkItem("org.test.CHATbot", "Helper"),
        )
        val queries = listOf("", "chat", "CHAT", "mail", "com.example", "nav", "zzz", "  chat  ")
        for (query in queries) {
            for (showSystem in listOf(false, true)) {
                assertEquals(
                    "query=$query showSystem=$showSystem",
                    referenceBulkFilter(apps, query, showSystem),
                    filterBulkApps(apps, query, showSystem),
                )
            }
        }
    }

    @Test
    fun bulkFilterFallsBackWhenSearchKeyMissing() {
        val apps = listOf(
            bulkItem("com.example.chat", "Chat", precomputed = false),
            bulkItem("com.example.mail", "Mail", precomputed = false),
        )
        assertEquals(
            listOf("com.example.chat"),
            filterBulkApps(apps, "chat", false).map { it.packageName },
        )
    }

    @Test
    fun bulkStateDerivedValuesAreConsistent() {
        val state = BulkUiState(
            apps = listOf(
                bulkItem("com.example.chat", "Chat", selected = true),
                bulkItem("com.example.mail", "Mail"),
                bulkItem("com.vendor.nav", "Nav Bar", system = true),
            ),
        )
        assertEquals(2, state.visibleApps.size)
        assertEquals(1, state.selectedCount)
        assertEquals(1, state.hiddenSystemCount)
        assertEquals(false, state.allVisibleSelected)

        val allSelected = state.copy(
            apps = state.apps.map {
                if (it.isSystemApp) it else it.copy(selected = true)
            },
        )
        assertTrue(allSelected.allVisibleSelected)

        val queried = state.copy(query = "chat")
        assertEquals(
            listOf("com.example.chat"),
            queried.visibleApps.map { it.packageName },
        )
    }

    @Test
    fun batteryFilterMatchesModeAndQuery() {
        val apps = listOf(
            BatteryAppItem(
                "com.example.chat", "Chat",
                mode = BatteryMode.SMART,
                searchKey = bulkSearchKey("Chat", "com.example.chat"),
            ),
            BatteryAppItem(
                "com.example.mail", "Mail",
                mode = BatteryMode.DISABLE,
                searchKey = bulkSearchKey("Mail", "com.example.mail"),
            ),
            BatteryAppItem(
                "com.vendor.svc", "Svc",
                mode = BatteryMode.DISABLE, isSystemApp = true,
                searchKey = bulkSearchKey("Svc", "com.vendor.svc"),
            ),
        )
        assertEquals(
            listOf("com.example.mail"),
            filterBatteryApps(apps, "", BatteryFilter.DISABLED, false)
                .map { it.packageName },
        )
        assertEquals(
            listOf("com.example.mail", "com.vendor.svc"),
            filterBatteryApps(apps, "", BatteryFilter.DISABLED, true)
                .map { it.packageName },
        )
        assertEquals(
            listOf("com.example.chat"),
            filterBatteryApps(apps, "chat", BatteryFilter.ALL, false)
                .map { it.packageName },
        )
        // Unknown-mode rows never match a mode filter.
        val unknown = listOf(
            BatteryAppItem(
                "com.example.x", "X",
                mode = BatteryMode.DISABLE, modeKnown = false,
                searchKey = bulkSearchKey("X", "com.example.x"),
            ),
        )
        assertTrue(
            filterBatteryApps(unknown, "", BatteryFilter.DISABLED, false).isEmpty(),
        )
    }

    @Test
    fun mapParallelPreservesOrderAndBoundsConcurrency() = runBlocking {
        val inFlight = AtomicInteger(0)
        val maxInFlight = AtomicInteger(0)
        val input = (1..40).toList()
        val result = input.mapParallel(concurrency = 4) { value ->
            val now = inFlight.incrementAndGet()
            maxInFlight.updateAndGet { maxOf(it, now) }
            delay(5)
            inFlight.decrementAndGet()
            value * 2
        }
        assertEquals(input.map { it * 2 }, result)
        assertTrue("maxInFlight=${maxInFlight.get()}", maxInFlight.get() <= 4)
        assertTrue("parallelism actually used", maxInFlight.get() >= 2)
    }

    @Test
    fun mapParallelHandlesEmptyAndSingle() = runBlocking {
        assertEquals(emptyList<Int>(), emptyList<Int>().mapParallel(4) { it })
        assertEquals(listOf(2), listOf(1).mapParallel(4) { it + 1 })
        assertEquals(listOf(1, 2), listOf(1, 2).mapParallel(1) { it })
    }
}
