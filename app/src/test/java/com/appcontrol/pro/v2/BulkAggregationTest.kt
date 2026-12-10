package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.domain.BulkItemResult
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.domain.aggregateBulk
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BulkAggregationTest {

    @Test
    fun emptyBulk() {
        val summary = aggregateBulk(emptyList())
        assertEquals(0, summary.total)
        assertEquals(0, summary.succeeded)
        assertEquals(0, summary.failed)
        assertEquals(0, summary.unverified)
        assertFalse(summary.allSucceeded)
        assertTrue(summary.failures.isEmpty())
    }

    @Test
    fun allSucceeded() {
        val items = listOf(
            BulkItemResult("com.a", OpResult.Success),
            BulkItemResult("com.b", OpResult.Success),
            BulkItemResult("com.c", OpResult.Success),
        )
        val summary = aggregateBulk(items)
        assertEquals(3, summary.total)
        assertEquals(3, summary.succeeded)
        assertEquals(0, summary.failed)
        assertEquals(0, summary.unverified)
        assertTrue(summary.allSucceeded)
    }

    @Test
    fun mixedResultsCountedHonestly() {
        val items = listOf(
            BulkItemResult("com.a", OpResult.Success),
            BulkItemResult("com.b", OpResult.Failed("appop write rejected")),
            BulkItemResult("com.c", OpResult.Unverified),
            BulkItemResult("com.d", OpResult.Success),
            BulkItemResult("com.e", OpResult.Failed("Shizuku disconnected")),
        )
        val summary = aggregateBulk(items)
        assertEquals(5, summary.total)
        assertEquals(2, summary.succeeded)
        assertEquals(2, summary.failed)
        assertEquals(1, summary.unverified)
        assertFalse(summary.allSucceeded)
        assertEquals(
            listOf("com.b", "com.e"),
            summary.failures.map { it.packageName },
        )
        assertEquals(
            "appop write rejected",
            summary.failures.first().result.failureReason,
        )
    }

    @Test
    fun unverifiedAloneIsNotSuccess() {
        val summary = aggregateBulk(listOf(BulkItemResult("com.a", OpResult.Unverified)))
        assertEquals(1, summary.unverified)
        assertFalse(summary.allSucceeded)
    }

    @Test
    fun preservesItemOrder() {
        val items = listOf(
            BulkItemResult("com.z", OpResult.Failed("x")),
            BulkItemResult("com.a", OpResult.Success),
        )
        val summary = aggregateBulk(items)
        assertEquals(listOf("com.z", "com.a"), summary.items.map { it.packageName })
    }
}
