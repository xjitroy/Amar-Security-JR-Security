package com.appcontrol.pro.v2.offline

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * DB content gate (v2.1.7): an unchanged re-download (HTTP 200
 * with identical content) must produce the identical digest so
 * the pack is not rebuilt — and, since Problem 5, a DB change
 * never triggers a scan either way. The digest only decides
 * pack rebuilds.
 */
class OfflineContentDigestTest {

    private fun contribution(
        sourceId: String,
        hashes: Set<String> = setOf("aaa", "bbb"),
        domains: List<IndicatorEntry> = listOf(
            IndicatorEntry("evil.example", "eset", "Malware", "HIGH"),
        ),
        rules: String? = "rule X { condition: true }",
    ) = SourceContribution(
        sourceId = sourceId,
        sourceName = sourceId,
        license = "test",
        commit = "c1",
        fetchedMs = 1_000L,
        rulesText = rules,
        sha256Hashes = hashes,
        domains = domains,
    )

    @Test
    fun identicalContentSameDigestRegardlessOfOrder() {
        val a = OfflineContentDigest.digest(
            listOf(contribution("eset"), contribution("amnesty")),
            amarRulesText = "rules",
            trustedAppsJson = "{}",
        )
        val b = OfflineContentDigest.digest(
            listOf(
                contribution("amnesty", hashes = setOf("bbb", "aaa")),
                contribution("eset"),
            ),
            amarRulesText = "rules",
            trustedAppsJson = "{}",
        )
        assertEquals(a, b)
    }

    @Test
    fun fetchMetadataDoesNotChangeDigest() {
        val a = OfflineContentDigest.digest(
            listOf(contribution("eset")), "rules", "{}",
        )
        val refetched = contribution("eset").copy(
            commit = "c2", fetchedMs = 9_999_999L,
        )
        val b = OfflineContentDigest.digest(listOf(refetched), "rules", "{}")
        assertEquals(a, b)
    }

    @Test
    fun changedHashChangesDigest() {
        val a = OfflineContentDigest.digest(
            listOf(contribution("eset")), "rules", "{}",
        )
        val b = OfflineContentDigest.digest(
            listOf(contribution("eset", hashes = setOf("aaa", "ccc"))),
            "rules", "{}",
        )
        assertNotEquals(a, b)
    }

    @Test
    fun changedDomainChangesDigest() {
        val a = OfflineContentDigest.digest(
            listOf(contribution("eset")), "rules", "{}",
        )
        val b = OfflineContentDigest.digest(
            listOf(
                contribution(
                    "eset",
                    domains = listOf(
                        IndicatorEntry("other.example", "eset", "Malware", "HIGH"),
                    ),
                ),
            ),
            "rules", "{}",
        )
        assertNotEquals(a, b)
    }

    @Test
    fun changedRulesOrTrustedAppsChangeDigest() {
        val base = OfflineContentDigest.digest(
            listOf(contribution("eset")), "rules", "{}",
        )
        assertNotEquals(
            base,
            OfflineContentDigest.digest(
                listOf(contribution("eset", rules = "rule Y { }")), "rules", "{}",
            ),
        )
        assertNotEquals(
            base,
            OfflineContentDigest.digest(
                listOf(contribution("eset")), "rules v2", "{}",
            ),
        )
        assertNotEquals(
            base,
            OfflineContentDigest.digest(
                listOf(contribution("eset")), "rules", "{\"x\":1}",
            ),
        )
    }

    @Test
    fun rebuildTruthTable() {
        assertFalse(OfflineContentDigest.shouldRebuild(packReady = true, digestChanged = false))
        assertTrue(OfflineContentDigest.shouldRebuild(packReady = true, digestChanged = true))
        assertTrue(OfflineContentDigest.shouldRebuild(packReady = false, digestChanged = false))
        assertTrue(OfflineContentDigest.shouldRebuild(packReady = false, digestChanged = true))
    }
}
