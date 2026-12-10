package com.appcontrol.pro.v2.network

import com.appcontrol.pro.v2.domain.FlowRecord
import org.json.JSONArray
import org.json.JSONObject

/**
 * Pure, Android-free tracking logic (unit-tested on the JVM):
 * drain-JSON parsing, GeoIP response parsing, UID→package resolution
 * with fallbacks, and flagged-destination event dedupe.
 */

/** One aggregated flow as drained from the Rust engine. */
data class DrainedFlow(
    val uid: Int,
    val host: String?,
    val ip: String,
    val protocol: String,
    val txBytes: Long,
    val rxBytes: Long,
    val firstMs: Long,
    val lastMs: Long,
    /** Rust firewall: destination matched a threat indicator. */
    val threatMatch: Boolean = false,
    /** Rust firewall: destination was blocked by policy. */
    val blocked: Boolean = false,
    /** Rust firewall: blocked by the flagged-country rule. */
    val flaggedBlocked: Boolean = false,
    /** Unified engine: flow egressed through the Global VPN tunnel. */
    val viaTunnel: Boolean = false,
)

/**
 * Parse `nativeDrainFlows()` output: a bare JSON array of
 * `{uid, host, ip, protocol, tx, rx, first_ms, last_ms, threat,
 * blocked, tunnel}`.
 * Malformed input yields an empty list; malformed entries are skipped.
 */
fun parseDrainJson(json: String): List<DrainedFlow> {
    val arr = runCatching { JSONArray(json) }.getOrNull() ?: return emptyList()
    val out = ArrayList<DrainedFlow>(arr.length())
    for (i in 0 until arr.length()) {
        val obj = arr.optJSONObject(i) ?: continue
        val ip = obj.optString("ip").takeIf { it.isNotBlank() } ?: continue
        out += DrainedFlow(
            uid = obj.optInt("uid", -1),
            host = if (obj.isNull("host")) null else obj.optString("host").takeIf { it.isNotBlank() },
            ip = ip,
            protocol = obj.optString("protocol", "OTHER").uppercase(),
            txBytes = obj.optLong("tx", 0L).coerceAtLeast(0L),
            rxBytes = obj.optLong("rx", 0L).coerceAtLeast(0L),
            firstMs = obj.optLong("first_ms", 0L),
            lastMs = obj.optLong("last_ms", 0L),
            threatMatch = obj.optBoolean("threat", false),
            blocked = obj.optBoolean("blocked", false),
            flaggedBlocked = obj.optBoolean("flagged", false),
            viaTunnel = obj.optBoolean("tunnel", false),
        )
    }
    return out
}

/**
 * Parse `nativeGeoipCountry()` output: `{"country":"CN"}` or
 * `{"country":null}`. Returns the uppercase ISO code, or null.
 */
fun parseGeoipCountry(json: String): String? {
    val obj = runCatching { JSONObject(json) }.getOrNull() ?: return null
    if (obj.isNull("country")) return null
    val cc = obj.optString("country").trim().uppercase()
    return cc.takeIf { it.length == 2 && it.all { c -> c in 'A'..'Z' } }
}

/**
 * Pre-aggregate one drain batch by the FlowStore merge key
 * (uid, ip, host, protocol) before any database work (v2.1.3
 * Worker F): repeated rows for one destination collapse into a
 * single row whose merge result is identical to applying the
 * store's per-row merge sequentially — byte counters sum, the
 * seen window widens (min first / max last), flags OR together,
 * and package/country take the last non-null observation in
 * batch order (the store's COALESCE semantics). Pure.
 */
fun preAggregateFlows(flows: List<FlowRecord>): List<FlowRecord> {
    if (flows.size <= 1) return flows
    val byKey = LinkedHashMap<FlowBatchKey, FlowRecord>()
    for (flow in flows) {
        val key = FlowBatchKey(flow.uid, flow.ip, flow.host, flow.protocol)
        val existing = byKey[key]
        byKey[key] = if (existing == null) {
            flow
        } else {
            existing.copy(
                packageName = flow.packageName ?: existing.packageName,
                country = flow.country ?: existing.country,
                txBytes = existing.txBytes + flow.txBytes,
                rxBytes = existing.rxBytes + flow.rxBytes,
                firstSeenMs = minOf(existing.firstSeenMs, flow.firstSeenMs),
                lastSeenMs = maxOf(existing.lastSeenMs, flow.lastSeenMs),
                blocked = existing.blocked || flow.blocked,
                threatMatch = existing.threatMatch || flow.threatMatch,
                flaggedBlocked = existing.flaggedBlocked || flow.flaggedBlocked,
                viaTunnel = existing.viaTunnel || flow.viaTunnel,
            )
        }
    }
    return byKey.values.toList()
}

private data class FlowBatchKey(
    val uid: Int,
    val ip: String,
    val host: String?,
    val protocol: String,
)

fun DrainedFlow.toFlowRecord(packageName: String?, country: String?): FlowRecord = FlowRecord(
    uid = uid,
    packageName = packageName,
    host = host,
    ip = ip,
    country = country,
    protocol = protocol,
    txBytes = txBytes,
    rxBytes = rxBytes,
    firstSeenMs = firstMs,
    lastSeenMs = lastMs,
    blocked = blocked,
    threatMatch = threatMatch,
    flaggedBlocked = flaggedBlocked,
    viaTunnel = viaTunnel,
)

/**
 * UID → package resolution with layered fallbacks:
 * 1. `PackageManager.getPackagesForUid` (first package for shared UIDs),
 * 2. `PackageManager.getNameForUid` (covers UIDs whose packages list is
 *    empty, e.g. some system UIDs),
 * 3. null (unknown owner — the flow is still stored with uid only).
 *
 * Hits are cached for [cacheTtlMs] so a 10-second drain loop does not
 * hammer PackageManager. Misses are cached only briefly
 * ([MISS_CACHE_TTL_MS], v2.1.9): a transient lookup failure must not
 * strip an app's identity off the island for five minutes.
 */
class UidPackageResolver(
    private val packagesForUid: (Int) -> Array<String>?,
    private val nameForUid: (Int) -> String?,
    private val cacheTtlMs: Long = 300_000L,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    private data class Entry(val pkg: String?, val atMs: Long)

    private val cache = HashMap<Int, Entry>()

    @Synchronized
    fun resolve(uid: Int): String? {
        if (uid < 0) return null
        val now = clock()
        cache[uid]?.let { entry ->
            val ttl = if (entry.pkg != null) cacheTtlMs else MISS_CACHE_TTL_MS
            if (now - entry.atMs < ttl) return entry.pkg
        }
        val resolved = resolveUncached(uid)
        if (cache.size >= MAX_CACHE_ENTRIES) cache.clear()
        cache[uid] = Entry(resolved, now)
        return resolved
    }

    private fun resolveUncached(uid: Int): String? {
        runCatching { packagesForUid(uid) }.getOrNull()
            ?.firstOrNull { it.isNotBlank() }
            ?.let { return it }
        val name = runCatching { nameForUid(uid) }.getOrNull()?.trim().orEmpty()
        // getNameForUid may return "package:process" style names or bare
        // system labels; only accept plausible package names.
        val pkg = name.substringBefore(':')
        return pkg.takeIf { it.contains('.') && it.none { c -> c.isWhitespace() } }
    }

    @Synchronized
    fun invalidate() = cache.clear()

    companion object {
        const val MAX_CACHE_ENTRIES = 2048

        /** Misses retry soon: transient failures must not stick. */
        const val MISS_CACHE_TTL_MS: Long = 15_000L
    }
}

/**
 * Dedupes flagged-destination events so Smart Run is triggered at most
 * once per (app, IP, country) per [windowMs] — a chatty app reconnecting
 * every few seconds must not enqueue a scan storm.
 */
class FlaggedEventDeduper(
    private val windowMs: Long = 3_600_000L,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {
    private val lastEmitMs = LinkedHashMap<String, Long>()

    @Synchronized
    fun shouldEmit(flow: FlowRecord): Boolean {
        val key = keyOf(flow)
        val now = clock()
        val last = lastEmitMs[key]
        if (last != null && now - last < windowMs) return false
        if (lastEmitMs.size >= MAX_ENTRIES) {
            // Evict the oldest entry (insertion-ordered map).
            lastEmitMs.keys.firstOrNull()?.let { lastEmitMs.remove(it) }
        }
        lastEmitMs[key] = now
        return true
    }

    @Synchronized
    fun reset() = lastEmitMs.clear()

    companion object {
        const val MAX_ENTRIES = 2048

        fun keyOf(flow: FlowRecord): String {
            val app = flow.packageName ?: "uid:${flow.uid}"
            return "$app|${flow.ip}|${flow.country ?: ""}"
        }

        fun isFlagged(country: String?, flaggedCountries: Set<String>): Boolean =
            country != null && country.uppercase() in flaggedCountries
    }
}
