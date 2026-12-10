package com.appcontrol.pro.v2.feeds

import android.content.Context
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** How a destination matched a feed indicator. */
enum class FeedMatchType { IP_RANGE, IP6_RANGE, IP_EXACT, HOST, HOST_PARENT }

/** One feed hit: which feed, what matched, how, and indicator metadata. */
data class FeedHit(
    val feedId: String,
    val feedName: String,
    val matchedValue: String,
    val matchType: FeedMatchType,
    /** Feed confidence 0–100 when known. */
    val confidence: Int? = null,
    /** True when the indicator is a compromised legitimate site. */
    val isCompromised: Boolean = false,
    /** Feed status text when the feed provides one. */
    val status: String? = null,
    /** Human detail (malware family, threat/tags, SBL reference). */
    val detail: String? = null,
) {
    /**
     * Strong hits drive HIGH/CRITICAL severity: confidence ≥50 (or feed
     * has no confidence concept) and not known-offline. Weak hits
     * (low-confidence or offline) still display, at lower severity.
     */
    val isStrong: Boolean
        get() = (confidence == null || confidence >= 50) && status != "offline"
}

/** Lookup seam used by network-suspicion rules (faked in unit tests). */
fun interface FeedLookup {
    fun match(ip: String?, host: String?): List<FeedHit>
}

/**
 * In-memory feed index (pure, unit-tested).
 *
 * - IPv4/IPv6 ranges are merged per feed at construction (overlapping or
 *   adjacent intervals coalesce), then matched by binary search. Merging
 *   first makes the single-candidate binary search correct for
 *   overlapping CIDRs. The SBL reference is resolved from the original
 *   entries after a merged-range hit.
 * - Hosts match exactly, then by parent domain (`a.b.evil.com` matches a
 *   listed `evil.com` as [FeedMatchType.HOST_PARENT]); the walk stops at
 *   two labels so a bare TLD never matches.
 * - IPs match exactly (IPv4 dotted-quad or canonical IPv6 text) and by
 *   range.
 */
class FeedIndex(
    rangesByFeed: Map<String, List<FeedParsers.RangedIoc>>,
    ranges6ByFeed: Map<String, List<FeedParsers.Ranged6Ioc>>,
    hostsByFeed: Map<String, Map<String, FeedParsers.FeedIocMeta>>,
    ipsByFeed: Map<String, Map<String, FeedParsers.FeedIocMeta>>,
    private val feedNames: Map<String, String> = FeedCatalog.ALL.associate { it.id to it.name },
) : FeedLookup {

    private val entries4: Map<String, List<FeedParsers.RangedIoc>> =
        rangesByFeed.mapValues { (_, entries) -> entries.sortedBy { it.range.start } }

    private val merged4: Map<String, List<IpMath.IpRange>> =
        entries4.mapValues { (_, entries) -> mergeRanges(entries.map { it.range }) }

    private val entries6: Map<String, List<FeedParsers.Ranged6Ioc>> =
        ranges6ByFeed.mapValues { (_, entries) ->
            entries.sortedWith { a, b ->
                IpMath.compare6(
                    a.range.startHi, a.range.startLo, b.range.startHi, b.range.startLo,
                )
            }
        }

    private val merged6: Map<String, List<IpMath.Ip6Range>> =
        entries6.mapValues { (_, entries) -> mergeRanges6(entries.map { it.range }) }

    /**
     * For each merged range, the slice of original entries that formed
     * it (v2.1.3 Worker F). The SBL-reference lookup scans only this
     * slice (usually one entry) instead of the feed's whole range
     * list; results are identical because any original entry
     * containing a hit IP is a constituent of the merged range, and
     * slice order preserves the legacy first-match order.
     */
    private val merged4Slices: Map<String, List<IntRange>> =
        entries4.mapValues { (feedId, entries) ->
            merged4[feedId].orEmpty().map { range ->
                lowerBound4(entries, range.start) until upperBound4(entries, range.end)
            }
        }

    /** IPv6 counterpart of [merged4Slices]. */
    private val merged6Slices: Map<String, List<IntRange>> =
        entries6.mapValues { (feedId, entries) ->
            merged6[feedId].orEmpty().map { range ->
                lowerBound6(entries, range.startHi, range.startLo) until
                    upperBound6(entries, range.endHi, range.endLo)
            }
        }

    private val hosts: Map<String, Map<String, FeedParsers.FeedIocMeta>> =
        hostsByFeed.mapValues { (_, map) ->
            map.entries.mapNotNull { (host, meta) ->
                IpMath.normalizeHost(host)?.let { it to meta }
            }.toMap()
        }

    private val ips: Map<String, Map<String, FeedParsers.FeedIocMeta>> =
        ipsByFeed.mapValues { (_, map) ->
            map.entries.mapNotNull { (ip, meta) ->
                IpMath.normalizeHost(ip)?.let { it to meta }
            }.toMap()
        }

    /** Total indicators held (diagnostics / UI). */
    val entryCount: Int =
        entries4.values.sumOf { it.size } + entries6.values.sumOf { it.size } +
            hosts.values.sumOf { it.size } + ips.values.sumOf { it.size }

    val isEmpty: Boolean get() = entryCount == 0

    override fun match(ip: String?, host: String?): List<FeedHit> {
        val hits = mutableListOf<FeedHit>()
        val normalizedHost = IpMath.normalizeHost(host)
        val ip4 = IpMath.parseIpv4(ip) ?: IpMath.parseIpv4(normalizedHost)
        val ip6 = IpMath.parseIpv6(ip) ?: IpMath.parseIpv6(normalizedHost)
        val ipText = when {
            ip4 != null -> IpMath.formatIpv4(ip4)
            ip6 != null -> IpMath.formatIpv6(ip6.first, ip6.second)
            else -> normalizedHost?.takeIf { ':' in it }
        }

        if (ip4 != null) {
            for ((feedId, ranges) in merged4) {
                val rangeIdx = findRangeIndex(ranges, ip4)
                if (rangeIdx < 0) continue
                val range = ranges[rangeIdx]
                val slice = merged4Slices[feedId]?.getOrNull(rangeIdx)
                val entries = entries4[feedId].orEmpty()
                val reference = slice
                    ?.firstOrNull { i -> entries.getOrNull(i)?.range?.contains(ip4) == true }
                    ?.let { entries[it].reference }
                hits += FeedHit(
                    feedId = feedId,
                    feedName = feedNames[feedId] ?: feedId,
                    matchedValue = "${IpMath.formatIpv4(range.start)}/${prefixLength(range)}",
                    matchType = FeedMatchType.IP_RANGE,
                    detail = reference?.let { "SBL reference: $it" },
                )
            }
        }
        if (ip6 != null) {
            for ((feedId, ranges) in merged6) {
                val rangeIdx = findRange6Index(ranges, ip6.first, ip6.second)
                if (rangeIdx < 0) continue
                val range = ranges[rangeIdx]
                val slice = merged6Slices[feedId]?.getOrNull(rangeIdx)
                val entries = entries6[feedId].orEmpty()
                val reference = slice
                    ?.firstOrNull { i ->
                        entries.getOrNull(i)?.range?.contains(ip6.first, ip6.second) == true
                    }
                    ?.let { entries[it].reference }
                hits += FeedHit(
                    feedId = feedId,
                    feedName = feedNames[feedId] ?: feedId,
                    matchedValue = "${IpMath.formatIpv6(range.startHi, range.startLo)}/${prefixLength6(range)}",
                    matchType = FeedMatchType.IP6_RANGE,
                    detail = reference?.let { "SBL reference: $it" },
                )
            }
        }
        if (ipText != null) {
            for ((feedId, feedIps) in ips) {
                val meta = feedIps[ipText] ?: continue
                hits += FeedHit(
                    feedId = feedId,
                    feedName = feedNames[feedId] ?: feedId,
                    matchedValue = ipText,
                    matchType = FeedMatchType.IP_EXACT,
                    confidence = meta.confidence,
                    isCompromised = meta.isCompromised,
                    status = meta.status,
                    detail = meta.detail,
                )
            }
        }
        if (normalizedHost != null && !IpMath.isIpv4(normalizedHost) && ':' !in normalizedHost) {
            // Parent-walk without materializing the chain list
            // (v2.1.3 Worker F): same candidates as IpMath.hostChain —
            // full host first, then strip leftmost labels, stopping at
            // two labels so a bare TLD never matches.
            for ((feedId, feedHosts) in hosts) {
                var candidate: String = normalizedHost
                var depth = 0
                while (true) {
                    val meta = feedHosts[candidate]
                    if (meta != null) {
                        hits += FeedHit(
                            feedId = feedId,
                            feedName = feedNames[feedId] ?: feedId,
                            matchedValue = candidate,
                            matchType = if (depth == 0) FeedMatchType.HOST else FeedMatchType.HOST_PARENT,
                            confidence = meta.confidence,
                            isCompromised = meta.isCompromised,
                            status = meta.status,
                            detail = meta.detail,
                        )
                        break
                    }
                    val dot = candidate.indexOf('.')
                    if (dot < 0) break
                    val parent = candidate.substring(dot + 1)
                    if ('.' !in parent) break // parent would be a bare TLD
                    candidate = parent
                    depth++
                }
            }
        }
        return hits
    }

    companion object {
        /** Sorts and coalesces overlapping/adjacent IPv4 intervals. Pure. */
        fun mergeRanges(ranges: List<IpMath.IpRange>): List<IpMath.IpRange> {
            if (ranges.size <= 1) return ranges.sortedBy { it.start }
            val sorted = ranges.sortedWith(compareBy({ it.start }, { it.end }))
            val merged = mutableListOf<IpMath.IpRange>()
            var current = sorted[0]
            for (next in sorted.drop(1)) {
                if (next.start <= current.end + 1) {
                    if (next.end > current.end) current = IpMath.IpRange(current.start, next.end)
                } else {
                    merged += current
                    current = next
                }
            }
            merged += current
            return merged
        }

        /** Sorts and coalesces overlapping/adjacent IPv6 intervals. Pure. */
        fun mergeRanges6(ranges: List<IpMath.Ip6Range>): List<IpMath.Ip6Range> {
            if (ranges.size <= 1) return ranges
            val sorted = ranges.sortedWith { a, b ->
                IpMath.compare6(a.startHi, a.startLo, b.startHi, b.startLo)
            }
            val merged = mutableListOf<IpMath.Ip6Range>()
            var current = sorted[0]
            for (next in sorted.drop(1)) {
                // Adjacent when next.start == current.end + 1 (128-bit).
                val (nextStartHi, nextStartLo) = decrement6(next.startHi, next.startLo)
                val overlapsOrAdjacent =
                    IpMath.compare6(nextStartHi, nextStartLo, current.endHi, current.endLo) <= 0
                if (overlapsOrAdjacent) {
                    if (IpMath.compare6(next.endHi, next.endLo, current.endHi, current.endLo) > 0) {
                        current = IpMath.Ip6Range(
                            current.startHi, current.startLo, next.endHi, next.endLo,
                        )
                    }
                } else {
                    merged += current
                    current = next
                }
            }
            merged += current
            return merged
        }

        private fun decrement6(hi: Long, lo: Long): Pair<Long, Long> =
            if (lo != 0L) hi to (lo - 1) else (hi - 1) to -1L

        /**
         * Binary search over merged (sorted, non-overlapping) IPv4
         * intervals: the only interval that can contain [ip] is the last
         * one whose start is ≤ ip. Pure.
         */
        fun findRange(ranges: List<IpMath.IpRange>, ip: Long): IpMath.IpRange? {
            val idx = findRangeIndex(ranges, ip)
            return if (idx >= 0) ranges[idx] else null
        }

        /** Index form of [findRange] (-1 when no interval contains [ip]). Pure. */
        fun findRangeIndex(ranges: List<IpMath.IpRange>, ip: Long): Int {
            var lo = 0
            var hi = ranges.size - 1
            var candidate = -1
            while (lo <= hi) {
                val mid = (lo + hi) ushr 1
                val range = ranges[mid]
                when {
                    ip < range.start -> hi = mid - 1
                    ip > range.end -> {
                        candidate = mid
                        lo = mid + 1
                    }
                    else -> return mid
                }
            }
            return if (candidate >= 0 && ranges[candidate].contains(ip)) candidate else -1
        }

        /** IPv6 counterpart of [findRange]. Pure. */
        fun findRange6(ranges: List<IpMath.Ip6Range>, hi: Long, lo: Long): IpMath.Ip6Range? {
            val idx = findRange6Index(ranges, hi, lo)
            return if (idx >= 0) ranges[idx] else null
        }

        /** Index form of [findRange6] (-1 when no interval contains the IP). Pure. */
        fun findRange6Index(ranges: List<IpMath.Ip6Range>, hi: Long, lo: Long): Int {
            var low = 0
            var high = ranges.size - 1
            var candidate = -1
            while (low <= high) {
                val mid = (low + high) ushr 1
                val range = ranges[mid]
                when {
                    IpMath.compare6(hi, lo, range.startHi, range.startLo) < 0 -> high = mid - 1
                    IpMath.compare6(hi, lo, range.endHi, range.endLo) > 0 -> {
                        candidate = mid
                        low = mid + 1
                    }
                    else -> return mid
                }
            }
            return if (candidate >= 0 && ranges[candidate].contains(hi, lo)) candidate else -1
        }

        /** First index whose entry start is ≥ [start] (entries sorted by start). */
        private fun lowerBound4(entries: List<FeedParsers.RangedIoc>, start: Long): Int {
            var lo = 0
            var hi = entries.size
            while (lo < hi) {
                val mid = (lo + hi) ushr 1
                if (entries[mid].range.start < start) lo = mid + 1 else hi = mid
            }
            return lo
        }

        /** First index whose entry start is > [end] (entries sorted by start). */
        private fun upperBound4(entries: List<FeedParsers.RangedIoc>, end: Long): Int {
            var lo = 0
            var hi = entries.size
            while (lo < hi) {
                val mid = (lo + hi) ushr 1
                if (entries[mid].range.start <= end) lo = mid + 1 else hi = mid
            }
            return lo
        }

        /** IPv6 counterpart of [lowerBound4]. */
        private fun lowerBound6(entries: List<FeedParsers.Ranged6Ioc>, hi: Long, lo: Long): Int {
            var low = 0
            var high = entries.size
            while (low < high) {
                val mid = (low + high) ushr 1
                val r = entries[mid].range
                if (IpMath.compare6(r.startHi, r.startLo, hi, lo) < 0) low = mid + 1 else high = mid
            }
            return low
        }

        /** IPv6 counterpart of [upperBound4]. */
        private fun upperBound6(entries: List<FeedParsers.Ranged6Ioc>, hi: Long, lo: Long): Int {
            var low = 0
            var high = entries.size
            while (low < high) {
                val mid = (low + high) ushr 1
                val r = entries[mid].range
                if (IpMath.compare6(r.startHi, r.startLo, hi, lo) <= 0) low = mid + 1 else high = mid
            }
            return low
        }

        /** CIDR prefix text for a merged IPv4 range (or explicit range text). */
        fun prefixLength(range: IpMath.IpRange): String {
            val size = range.end - range.start + 1
            val isPowerOfTwo = size > 0 && (size and (size - 1)) == 0L
            if (!isPowerOfTwo) {
                return "range ${IpMath.formatIpv4(range.start)}-${IpMath.formatIpv4(range.end)}"
            }
            val hostBits = java.lang.Long.numberOfTrailingZeros(size)
            val aligned = hostBits == 32 || (range.start and (size - 1)) == 0L
            return if (aligned) (32 - hostBits).toString()
            else "range ${IpMath.formatIpv4(range.start)}-${IpMath.formatIpv4(range.end)}"
        }

        /** CIDR prefix text for a merged IPv6 range (or explicit range text). */
        fun prefixLength6(range: IpMath.Ip6Range): String {
            // Host-bit count: trailing ones of (end XOR start) when the block
            // is a clean aligned CIDR; otherwise show the explicit range.
            val diffHi = range.endHi xor range.startHi
            val diffLo = range.endLo xor range.startLo
            val hostBits = when {
                diffHi == 0L && diffLo == 0L -> 0
                diffHi == 0L -> java.lang.Long.bitCount(diffLo).takeIf {
                    diffLo != 0L && (diffLo and (diffLo + 1)) == 0L
                } ?: -1
                diffLo == -1L -> if ((diffHi and (diffHi + 1)) == 0L) {
                    64 + java.lang.Long.bitCount(diffHi)
                } else {
                    -1
                }
                else -> -1
            }
            if (hostBits < 0) {
                return "range ${IpMath.formatIpv6(range.startHi, range.startLo)}-" +
                    IpMath.formatIpv6(range.endHi, range.endLo)
            }
            val aligned = when {
                hostBits == 0 -> true
                hostBits < 64 -> (range.startLo and ((1L shl hostBits) - 1)) == 0L
                hostBits == 64 -> range.startLo == 0L
                else -> range.startLo == 0L &&
                    (range.startHi and ((1L shl (hostBits - 64)) - 1)) == 0L
            }
            return if (aligned) (128 - hostBits).toString()
            else "range ${IpMath.formatIpv6(range.startHi, range.startLo)}-" +
                IpMath.formatIpv6(range.endHi, range.endLo)
        }
    }
}

/**
 * Database-backed matcher: lazily loads every feed into a [FeedIndex]
 * snapshot and serves [match] from memory. [FeedUpdater] calls
 * [invalidate] after a successful replacement; the next match reloads.
 * Process-wide singleton via [get] so the update worker and the scan
 * engine share one snapshot.
 */
class FeedMatcher private constructor(private val db: FeedDb) : FeedLookup {

    @Volatile
    private var index: FeedIndex? = null

    private val loadMutex = Mutex()

    /** Loads the in-memory index if needed. Safe to call repeatedly. */
    suspend fun ensureLoaded() {
        if (index != null) return
        loadMutex.withLock {
            if (index != null) return
            val ranges = mutableMapOf<String, List<FeedParsers.RangedIoc>>()
            val ranges6 = mutableMapOf<String, List<FeedParsers.Ranged6Ioc>>()
            val hosts = mutableMapOf<String, Map<String, FeedParsers.FeedIocMeta>>()
            val ips = mutableMapOf<String, Map<String, FeedParsers.FeedIocMeta>>()
            for (feed in FeedCatalog.ALL) {
                ranges[feed.id] = runCatching { db.loadRanges(feed.id) }.getOrDefault(emptyList())
                ranges6[feed.id] = runCatching { db.loadRanges6(feed.id) }.getOrDefault(emptyList())
                hosts[feed.id] = runCatching { db.loadHosts(feed.id) }.getOrDefault(emptyMap())
                ips[feed.id] = runCatching { db.loadIps(feed.id) }.getOrDefault(emptyMap())
            }
            index = FeedIndex(ranges, ranges6, hosts, ips)
        }
    }

    /** Drops the snapshot; the next [ensureLoaded] re-reads the database. */
    fun invalidate() {
        index = null
    }

    /** Indicators currently held in memory (0 before first load). */
    fun loadedEntryCount(): Int = index?.entryCount ?: 0

    val isLoaded: Boolean get() = index != null

    /**
     * Matches from the loaded snapshot. Returns no hits when the index has
     * not been loaded yet — callers that need matches must [ensureLoaded]
     * first (the network-suspicion engine does).
     */
    override fun match(ip: String?, host: String?): List<FeedHit> =
        index?.match(ip, host) ?: emptyList()

    companion object {
        @Volatile
        private var instance: FeedMatcher? = null

        fun get(context: Context): FeedMatcher =
            instance ?: synchronized(this) {
                instance ?: FeedMatcher(FeedDb.get(context)).also { instance = it }
            }
    }
}
