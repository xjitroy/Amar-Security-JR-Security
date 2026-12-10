package com.appcontrol.pro.v2.feeds

import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * VM-side benchmark harness for the FeedIndex hot path (v2.1.3
 * Worker F). Prints throughput numbers for the record; assertions
 * only sanity-check that matching still works at scale (timing
 * assertions would be flaky in CI). The packet-path before/after
 * numbers live in crates/acp-net/examples/bench_pipeline.rs.
 */
class FeedMatcherBenchmarkTest {

    private fun bigIndex(): FeedIndex {
        val ranges = (0 until 2_000).map { i ->
            FeedParsers.RangedIoc(
                IpMath.parseCidr("203.${i % 256}.${(i / 256) % 256}.0/24")!!,
                "SBL$i",
            )
        }
        val hosts = (0 until 50_000).associate { i ->
            "bad$i.phish-example-${i % 977}.com" to FeedParsers.FeedIocMeta.NONE
        }
        val ips = (0 until 5_000).associate { i ->
            "198.51.${i % 256}.${i / 256}" to FeedParsers.FeedIocMeta.NONE
        }
        return FeedIndex(
            rangesByFeed = mapOf("spamhaus_drop" to ranges),
            ranges6ByFeed = emptyMap(),
            hostsByFeed = mapOf("phishing_database_active" to hosts),
            ipsByFeed = mapOf("test_feed_b" to ips),
        )
    }

    @Test
    fun matchThroughputBenchmark() {
        val index = bigIndex()
        // Correctness at scale first.
        assertTrue(index.match("203.7.3.9", null).isNotEmpty())
        assertTrue(index.match(null, "bad42.phish-example-42.com").isNotEmpty())
        assertTrue(index.match(null, "sub.bad42.phish-example-42.com").isNotEmpty())
        assertTrue(index.match("93.184.216.34", "example.com").isEmpty())

        val iterations = 20_000
        // Warmup.
        repeat(2_000) { index.match("93.184.216.34", "www.example.org") }

        val t0 = System.nanoTime()
        var hits = 0
        repeat(iterations) { i ->
            hits += index.match("93.184.${i % 250}.34", "www.site${i % 500}.example.org").size
        }
        val missMs = (System.nanoTime() - t0) / 1_000_000.0
        println(
            "FeedIndex.match miss: ${iterations * 1000.0 / missMs} ops/s " +
                "(${missMs * 1e6 / iterations} ns/op)",
        )

        val t1 = System.nanoTime()
        repeat(iterations) { i ->
            hits += index.match("203.${i % 256}.3.9", null).size
        }
        val hitMs = (System.nanoTime() - t1) / 1_000_000.0
        println(
            "FeedIndex.match range-hit: ${iterations * 1000.0 / hitMs} ops/s " +
                "(${hitMs * 1e6 / iterations} ns/op)",
        )
        assertTrue(hits > 0)
    }
}
