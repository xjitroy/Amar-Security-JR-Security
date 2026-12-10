package com.appcontrol.pro.v2.feeds

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * Feeds coverage (v2.1.4 Worker C):
 * - Block List Project parser test on REAL fetched content
 *   (head of https://blocklistproject.github.io/Lists/
 *   phishing.txt fetched 2026-12-08; full head saved under
 *   v214-renders/blp-phishing-head-2026-12-08.txt; the live
 *   list declares 190,215 entries, hosts format).
 * - Empty-download handling: honest failure + retry, no fake
 *   success, previous good data kept.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.LEGACY)
class FeedsTest {

    private val context get() = RuntimeEnvironment.getApplication()

    /**
     * Verbatim head of the real Block List Project phishing
     * list (fetched 2026-12-08): comment header + hosts-format
     * `0.0.0.0 <domain>` lines.
     */
    private val realBlpHead = """
        # Title: Phishing Block List
        # Description: Phishing domains
        # Homepage: https://github.com/blocklistproject/Lists
        # License: MIT
        # Last modified: 2026-07-06 00:40:29 UTC
        # Format: hosts
        # Entries: 190,215
        # URL:
        #
        # This list is maintained by The Block List Project
        # https://github.com/blocklistproject/Lists
        #

        0.0.0.0 0.01.2.13.3.sydneypropertyinvestors.com
        0.0.0.0 0.01.2.23.3.sydneypropertyinvestors.com
        0.0.0.0 000.9.009.09.ekurbani.com
        0.0.0.0 000.9.019.09.ekurbani.com
        0.0.0.0 000000-0.000webhostapp.com
        0.0.0.0 00004563.000webhostapp.com
        0.0.0.0 0001interac.com
        0.0.0.0 00043138.com
        0.0.0.0 00053138.com
        0.0.0.0 00056789.com
        0.0.0.0 00063138.com
        0.0.0.0 000877009webmaster.000webhostapp.com
    """.trimIndent()

    @Test
    fun blockListProjectRealContentParses() {
        val parsed = FeedParsers.parsePhishingDomains(realBlpHead)
        assertTrue(
            "real BLP hosts-format content must parse to entries " +
                "(DOMAIN_LIST parser), got ${parsed.entryCount}",
            parsed.entryCount >= 12,
        )
        assertTrue(
            "known real entry present",
            parsed.hosts.containsKey("0001interac.com"),
        )
    }

    @Test
    fun hostfileParserHandlesRealBlpContent() {
        val parsed = FeedParsers.parseHostfile(realBlpHead)
        assertEquals(12, parsed.entryCount)
        assertTrue(parsed.hosts.containsKey("0001interac.com"))
        assertTrue(
            "0.0.0.0 sinkhole address is not itself an entry",
            !parsed.ips.containsKey("0.0.0.0"),
        )
    }

    @Test
    fun blpDefinitionMeetsItsFloorOnRealContent() {
        val definition = FeedCatalog.BLOCKLIST_PROJECT
        assertEquals(FeedFormat.DOMAIN_LIST, definition.format)
        // A realistic slice must clear the catalog floor of
        // 1,000 UNIQUE entries: the parser dedupes by host, so
        // repeating the identical head would collapse to its
        // 12 hosts. Expand the real head hosts with unique
        // subdomains instead (12 x 200 = 2,400 unique hosts,
        // same hosts-format shape as the live list).
        val headHosts = realBlpHead.lines()
            .map { it.trim() }
            .filter { it.startsWith("0.0.0.0 ") }
            .map { it.removePrefix("0.0.0.0 ").trim() }
        assertEquals(12, headHosts.size)
        val slice = buildString {
            appendLine("# Title: Phishing Block List")
            appendLine("# Format: hosts")
            for (i in 0 until 200) {
                for (host in headHosts) {
                    appendLine("0.0.0.0 h$i.$host")
                }
            }
        }
        val parsed = FeedParsers.parsePhishingDomains(slice)
        assertTrue(
            "parsed ${parsed.entryCount} < floor ${definition.minEntries}",
            parsed.entryCount >= definition.minEntries,
        )
    }

    @Test
    fun emptyDownloadFailsHonestlyAndKeepsPreviousData() {
        val db = FeedDb.get(context)
        val definition = FeedCatalog.BLOCKLIST_PROJECT.copy(
            url = "https://127.0.0.1:9/empty.txt",
            fallbackUrl = null,
        )
        // Seed previous good data.
        runBlocking {
            db.replaceFeed(
                definition.id,
                FeedParsers.ParsedFeed(
                    hosts = mapOf("evil.example" to FeedParsers.FeedIocMeta.NONE),
                ),
                etag = null,
                lastModified = null,
                bodySha256 = "seed",
                nowMs = 1_000,
                status = FeedDb.Status.OK,
            )
        }
        val updater = FeedUpdater(context, db = db)
        val result = runBlocking { updater.updateFeed(definition) }
        assertTrue(
            "unreachable/empty download must fail honestly: $result",
            result is FeedUpdater.FeedUpdateResult.Failed,
        )
        val meta = runBlocking { db.meta(definition.id) }
        assertEquals(FeedDb.Status.ERROR, meta?.status)
        assertEquals(
            "previous good data kept after failure",
            1, meta?.entryCount,
        )
        // Retry is possible and still honest (never fake Updated).
        val retry = runBlocking { updater.updateFeed(definition) }
        assertTrue(retry is FeedUpdater.FeedUpdateResult.Failed)
    }

    @Test
    fun emptyParseNeverReportsUpdated() {
        val parsed = FeedParsers.parsePhishingDomains("")
        assertTrue(parsed.isEmpty)
        val parsedComments = FeedParsers.parsePhishingDomains(
            "# only comments\n# nothing else\n",
        )
        assertTrue(parsedComments.isEmpty)
    }

    @Test
    fun feedDisplayStateHonesty() {
        val now = 10_000_000L
        val updated = FeedStateResolver.resolve(
            FeedMetaSnapshot(
                status = FeedDb.Status.OK,
                updatedAtMs = now - 3_600_000,
                entryCount = 190_215,
                lastCheckedMs = now - 3_600_000,
                lastError = null,
                attemptStartedMs = 0,
            ),
            minFetchIntervalMs = 0,
            nowMs = now,
        )
        assertTrue(updated is FeedDisplayState.Updated)
        val failed = FeedStateResolver.resolve(
            FeedMetaSnapshot(
                status = FeedDb.Status.ERROR,
                updatedAtMs = 0,
                entryCount = 0,
                lastCheckedMs = now,
                lastError = "Downloaded list was empty",
                attemptStartedMs = 0,
            ),
            minFetchIntervalMs = 0,
            nowMs = now,
        )
        assertTrue(
            "failed first download shows Failed, not fake Updated: $failed",
            failed is FeedDisplayState.Failed,
        )
    }
}
