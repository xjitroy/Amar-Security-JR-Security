package com.appcontrol.pro.v2.feeds

import android.content.Context
import android.util.Log
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.zip.GZIPInputStream

/**
 * Downloads, parses, validates, and atomically stores the bundled threat
 * feeds (strategy finalized against `feasibility-feeds.md` §7).
 *
 * Discipline:
 * - Conditional GET (`If-None-Match` / `If-Modified-Since`) with stored
 *   validators; HTTP 304 records a check without touching indicators.
 *   Bodies are SHA-256-compared so identical content skips re-indexing
 *   even when a CDN mints fresh ETags.
 * - Sanity validation before swap: parsed count must reach the feed's
 *   absolute floor AND at least 50% of the previous count. A broken or
 *   truncated download can never replace good data.
 * - Spamhaus: at most one download per 24 h per device (its terms) —
 *   enforced for periodic AND manual refreshes ([SkippedTooSoon]).
 * - Every feed is keyless (v2.1.1): no accounts, no API keys.
 * - Offline / transport failure keeps the last good data and records the
 *   error in `feed_meta`; staleness is exposed for the UI, never hidden.
 * - Every attempt persists DOWNLOADING + start time first and ends in a
 *   terminal write (v2.1.3); an attempt interrupted by process death is
 *   resolved to an honest failure on next open — no feed can display
 *   "Downloading…" indefinitely.
 * - Responses stream with a hard size cap; gzip transport is handled
 *   explicitly.
 */
class FeedUpdater(
    context: Context,
    private val db: FeedDb = FeedDb.get(context),
    private val matcher: FeedMatcher = FeedMatcher.get(context),
    private val io: CoroutineDispatcher = Dispatchers.IO,
    private val clock: () -> Long = { System.currentTimeMillis() },
) {

    /** Outcome of one feed update attempt. */
    sealed interface FeedUpdateResult {
        val feedId: String

        data class Updated(override val feedId: String, val entryCount: Int) : FeedUpdateResult
        data class NotModified(override val feedId: String) : FeedUpdateResult
        data class SkippedTooSoon(override val feedId: String, val nextAllowedMs: Long) : FeedUpdateResult
        data class Failed(override val feedId: String, val reason: String) : FeedUpdateResult
    }

    /** Updates every catalog feed in order; one failure never stops the rest. */
    suspend fun updateAll(): List<FeedUpdateResult> {
        // v2.1.3: a previous process may have died mid-download.
        // Resolve those rows to honest interrupted failures first,
        // so no feed can sit in DOWNLOADING across runs.
        runCatching { db.resolveStaleDownloading(clock()) }
        return FeedCatalog.ALL.map { definition ->
            runCatching { updateFeed(definition) }
                .getOrElse { err ->
                    FeedUpdateResult.Failed(definition.id, err.message ?: "update failed")
                }
        }
    }

    /** Manual-refresh entry point (Settings → Threat feeds → Refresh). */
    suspend fun refreshNow(): List<FeedUpdateResult> = updateAll()

    suspend fun updateFeed(definition: FeedDefinition): FeedUpdateResult = withContext(io) {
        val nowMs = clock()
        try {
            // Spamhaus 1-download-per-day gate (applies to manual refresh too).
            if (definition.minFetchIntervalMs > 0) {
                val meta = runCatching { db.meta(definition.id) }.getOrNull()
                val lastFetch = maxOf(meta?.updatedAtMs ?: 0L, meta?.lastCheckedMs ?: 0L)
                if (lastFetch > 0 && nowMs - lastFetch < definition.minFetchIntervalMs) {
                    return@withContext FeedUpdateResult.SkippedTooSoon(
                        definition.id, lastFetch + definition.minFetchIntervalMs,
                    )
                }
            }
            // v2.1.3: persist the in-flight attempt before any
            // network work. Every path below ends in a terminal
            // write (replaceFeed / markChecked / markError); if
            // the process dies first, stale-download resolution
            // turns this row into an interrupted failure.
            runCatching { db.markDownloading(definition.id, nowMs) }
            when (definition.format) {
                FeedFormat.SPAMHAUS_DROP_V4 -> updateSpamhaus(definition, nowMs, v6 = false)
                FeedFormat.SPAMHAUS_DROP_V6 -> updateSpamhaus(definition, nowMs, v6 = true)
                FeedFormat.DOMAIN_LIST -> updateDomainList(definition, nowMs)
            }
        } catch (e: Exception) {
            val message = e.message ?: "network error"
            Log.w(TAG, "Feed ${definition.id} update failed: $message")
            runCatching { db.markError(definition.id, nowMs, FeedDb.Status.ERROR, message) }
            FeedUpdateResult.Failed(definition.id, message)
        }
    }

    // -----------------------------------------------------------------------
    // Spamhaus DROP / DROPv6 (JSONL primary, legacy txt fallback)
    // -----------------------------------------------------------------------

    private suspend fun updateSpamhaus(
        definition: FeedDefinition,
        nowMs: Long,
        v6: Boolean,
    ): FeedUpdateResult {
        val meta = runCatching { db.meta(definition.id) }.getOrNull()
        val primary = httpGetText(definition.url, meta)
        return when (val primaryOutcome = handleTextResponse(definition, primary, nowMs) { text ->
            if (v6) FeedParsers.parseSpamhausDropV6Json(text) else FeedParsers.parseSpamhausDropJson(text)
        }) {
            is TextOutcome.Done -> primaryOutcome.result
            is TextOutcome.TryFallback -> {
                // Primary failed or parsed empty: try the legacy txt file.
                val fallbackUrl = definition.fallbackUrl
                    ?: return failFeed(definition, nowMs, primaryOutcome.reason)
                val fallback = httpGetText(fallbackUrl, null)
                when (val fallbackOutcome = handleTextResponse(definition, fallback, nowMs) { text ->
                    if (v6) FeedParsers.parseSpamhausDropV6Txt(text) else FeedParsers.parseSpamhausDropTxt(text)
                }) {
                    is TextOutcome.Done -> fallbackOutcome.result
                    is TextOutcome.TryFallback ->
                        failFeed(definition, nowMs, fallbackOutcome.reason)
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Phishing.Database domain/IP lists (CDN primary, GitHub fallback)
    // -----------------------------------------------------------------------

    private suspend fun updateDomainList(
        definition: FeedDefinition,
        nowMs: Long,
    ): FeedUpdateResult {
        val meta = runCatching { db.meta(definition.id) }.getOrNull()
        val primary = httpGetText(definition.url, meta)
        return when (val primaryOutcome = handleTextResponse(definition, primary, nowMs) { text ->
            FeedParsers.parsePhishingDomains(text)
        }) {
            is TextOutcome.Done -> primaryOutcome.result
            is TextOutcome.TryFallback -> {
                val fallbackUrl = definition.fallbackUrl
                    ?: return failFeed(definition, nowMs, primaryOutcome.reason)
                val fallback = httpGetText(fallbackUrl, null)
                when (val fallbackOutcome = handleTextResponse(definition, fallback, nowMs) { text ->
                    FeedParsers.parsePhishingDomains(text)
                }) {
                    is TextOutcome.Done -> fallbackOutcome.result
                    is TextOutcome.TryFallback ->
                        failFeed(definition, nowMs, fallbackOutcome.reason)
                }
            }
        }
    }

    /** Outcome of handling one text-feed response. */
    private sealed interface TextOutcome {
        /** Terminal result (already persisted). */
        data class Done(val result: FeedUpdateResult) : TextOutcome

        /** Transport/HTTP failure or empty parse: try the fallback URL. */
        data class TryFallback(val reason: String) : TextOutcome
    }

    /**
     * Persists a terminal failure and returns it (v2.1.3). Before
     * this, fallback-exhausted failures returned [FeedUpdateResult.Failed]
     * without writing `feed_meta`, leaving the row at NEVER_UPDATED
     * with zero entries — which the UI rendered as "Downloading
     * automatically…" forever.
     */
    private suspend fun failFeed(
        definition: FeedDefinition,
        nowMs: Long,
        reason: String,
    ): FeedUpdateResult {
        Log.w(TAG, "Feed ${definition.id} update failed: $reason")
        runCatching { db.markError(definition.id, nowMs, FeedDb.Status.ERROR, reason) }
        return FeedUpdateResult.Failed(definition.id, reason)
    }

    /**
     * Shared text-feed handling. [TextOutcome.TryFallback] only for
     * transport/HTTP failures or empty parses; NOT_MODIFIED, sanity
     * failures and successful stores are terminal ([TextOutcome.Done]).
     */
    private suspend fun handleTextResponse(
        definition: FeedDefinition,
        response: HttpResult,
        nowMs: Long,
        parse: (String) -> FeedParsers.ParsedFeed,
    ): TextOutcome {
        return when (response) {
            is HttpResult.NotModified -> {
                db.markChecked(definition.id, nowMs)
                TextOutcome.Done(FeedUpdateResult.NotModified(definition.id))
            }
            is HttpResult.HttpError -> {
                Log.w(TAG, "Feed ${definition.id} HTTP ${response.code}; trying fallback")
                TextOutcome.TryFallback("Server returned HTTP ${response.code}")
            }
            is HttpResult.Body -> {
                val sha = sha256Hex(response.bytes)
                val meta = runCatching { db.meta(definition.id) }.getOrNull()
                if (meta?.bodySha256 != null && meta.bodySha256 == sha && meta.hasData) {
                    db.markChecked(definition.id, nowMs)
                    return TextOutcome.Done(FeedUpdateResult.NotModified(definition.id))
                }
                val parsed = parse(response.text())
                if (parsed.isEmpty) {
                    Log.w(TAG, "Feed ${definition.id} parsed empty; trying fallback")
                    return TextOutcome.TryFallback("Downloaded list was empty")
                }
                TextOutcome.Done(
                    storeParsed(definition, parsed, response.etag, response.lastModified, sha, nowMs),
                )
            }
        }
    }

    // -----------------------------------------------------------------------
    // Validation + storage
    // -----------------------------------------------------------------------

    /**
     * Sanity-checks [parsed] (absolute floor + ≥50% of previous count),
     * then atomically replaces the feed. Rejection keeps last good data.
     */
    private suspend fun storeParsed(
        definition: FeedDefinition,
        parsed: FeedParsers.ParsedFeed,
        etag: String?,
        lastModified: String?,
        bodySha256: String?,
        nowMs: Long,
    ): FeedUpdateResult {
        val previous = runCatching { db.meta(definition.id) }.getOrNull()
        val previousCount = previous?.entryCount ?: 0
        val sanityFailure = when {
            parsed.entryCount < definition.minEntries ->
                "only ${parsed.entryCount} entries (floor ${definition.minEntries})"
            previousCount > 0 && parsed.entryCount * 2 < previousCount ->
                "entry count dropped from $previousCount to ${parsed.entryCount} (>50% loss)"
            else -> null
        }
        if (sanityFailure != null) {
            val reason = "Sanity check failed: $sanityFailure — keeping previous data"
            Log.w(TAG, "Feed ${definition.id}: $reason")
            db.markError(definition.id, nowMs, FeedDb.Status.ERROR, reason)
            return FeedUpdateResult.Failed(definition.id, reason)
        }
        db.replaceFeed(
            definition.id, parsed, etag, lastModified, bodySha256, nowMs,
            status = FeedDb.Status.OK,
        )
        matcher.invalidate()
        return FeedUpdateResult.Updated(definition.id, parsed.entryCount)
    }

    // -----------------------------------------------------------------------
    // HTTP plumbing (HttpURLConnection; gzip handled explicitly)
    // -----------------------------------------------------------------------

    private sealed interface HttpResult {
        class Body(val bytes: ByteArray, val etag: String?, val lastModified: String?) : HttpResult {
            fun text(): String = bytes.toString(Charsets.UTF_8)
        }

        data object NotModified : HttpResult
        data class HttpError(val code: Int) : HttpResult
    }

    private fun httpGetText(url: String, meta: FeedDb.FeedMeta?): HttpResult {
        val connection = openConnection(url)
        try {
            connection.requestMethod = "GET"
            meta?.etag?.takeIf { it.isNotBlank() }?.let {
                connection.setRequestProperty("If-None-Match", it)
            }
            meta?.lastModified?.takeIf { it.isNotBlank() }?.let {
                connection.setRequestProperty("If-Modified-Since", it)
            }
            return readResponse(connection)
        } finally {
            connection.disconnect()
        }
    }

    private fun openConnection(url: String): HttpURLConnection {
        val connection = URL(url).openConnection() as HttpURLConnection
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.instanceFollowRedirects = true
        connection.setRequestProperty("User-Agent", USER_AGENT)
        connection.setRequestProperty("Accept", "text/plain, application/json, */*")
        connection.setRequestProperty("Accept-Encoding", "gzip")
        return connection
    }

    private fun readResponse(connection: HttpURLConnection): HttpResult {
        val code = connection.responseCode
        return when {
            code == HttpURLConnection.HTTP_NOT_MODIFIED -> HttpResult.NotModified
            code in 200..299 -> HttpResult.Body(
                bytes = readBodyCapped(connection),
                etag = connection.getHeaderField("ETag"),
                lastModified = connection.getHeaderField("Last-Modified"),
            )
            else -> HttpResult.HttpError(code)
        }
    }

    /** Reads the body (gzip-aware) with a hard cap so a broken feed cannot OOM the app. */
    private fun readBodyCapped(connection: HttpURLConnection): ByteArray {
        val raw: InputStream = connection.inputStream
        val stream: InputStream =
            if (connection.contentEncoding?.contains("gzip", ignoreCase = true) == true) {
                GZIPInputStream(raw)
            } else {
                raw
            }
        return stream.use { input ->
            val out = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(32_768)
            var total = 0
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                total += read
                if (total > MAX_BODY_BYTES) {
                    throw IllegalStateException(
                        "Feed response exceeds ${MAX_BODY_BYTES / (1024 * 1024)} MB cap",
                    )
                }
                out.write(buffer, 0, read)
            }
            out.toByteArray()
        }
    }

    companion object {
        private const val TAG = "FeedUpdater"
        const val USER_AGENT = "AmarSecurity/2.0 (Android; threat-feed updater)"
        const val CONNECT_TIMEOUT_MS = 15_000
        const val READ_TIMEOUT_MS = 30_000
        /** 64 MB cap — Phishing.Database ACTIVE is the largest feed. */
        const val MAX_BODY_BYTES = 64 * 1024 * 1024

        /** SHA-256 hex of [bytes] (identical-content skip). Pure. */
        fun sha256Hex(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes)
                .joinToString("") { "%02x".format(it) }
    }
}
