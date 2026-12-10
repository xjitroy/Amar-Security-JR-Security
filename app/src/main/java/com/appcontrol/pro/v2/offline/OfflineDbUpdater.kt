package com.appcontrol.pro.v2.offline

import android.content.Context
import com.appcontrol.pro.v2.data.ApkHashing
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.zip.GZIPInputStream

/**
 * Content digest over everything that goes into a pack (v2.1.7).
 *
 * Two fetches with identical detection content produce the same
 * digest regardless of collection order, fetch time, or commit
 * labels — so a source answering HTTP 200 with unchanged content
 * (GitHub codeload tarballs rarely return 304) no longer counts
 * as an "update" and never triggers a rescan. Pure; unit-tested.
 */
object OfflineContentDigest {

    fun digest(
        contributions: List<SourceContribution>,
        amarRulesText: String,
        trustedAppsJson: String?,
    ): String {
        val md = MessageDigest.getInstance("SHA-256")
        fun feed(text: String) {
            md.update(text.toByteArray(Charsets.UTF_8))
            md.update(0)
        }
        feed("amar-rules")
        feed(amarRulesText)
        feed("trusted-apps")
        feed(trustedAppsJson ?: "")
        for (c in contributions.sortedBy { it.sourceId }) {
            feed("source:${c.sourceId}")
            feed(c.rulesText ?: "")
            feed(c.sha256Hashes.sorted().joinToString(","))
            feed(c.sha1Hashes.sorted().joinToString(","))
            feed(c.md5Hashes.sorted().joinToString(","))
            feed(entries(c.packages))
            feed(entries(c.certs))
            feed(entries(c.domains))
            feed(entries(c.ips))
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    private fun entries(list: List<IndicatorEntry>): String =
        list.map { "${it.value}|${it.source}|${it.label}|${it.severity}" }
            .sorted()
            .joinToString(",")

    /**
     * Rebuild decision (v2.1.7): rebuild only when the live pack
     * is broken (repair path) or the content digest changed.
     */
    fun shouldRebuild(packReady: Boolean, digestChanged: Boolean): Boolean =
        !packReady || digestChanged
}

/**
 * Automatic offline-DB updates (Jit's requirement: check on every app open,
 * update twice a day in the background, verify before applying, safe rollback).
 *
 * Flow: conditional GET per source (ETag) → convert to a per-source
 * intermediate → merge intermediates + bundled Amar rules into a staging
 * pack → SHA-256 verify every file → atomic swap via [OfflineDbManager].
 * Any failure leaves the working DB untouched.
 *
 * Sources:
 *  - ESET malware-ioc tarball (BSD-2-Clause)
 *  - Amnesty investigations tarball (STIX2; Android-relevant dirs)
 *  - Échap stalkerware-indicators raw files (CC BY 4.0)
 *
 * Downloads only — no user data is ever uploaded.
 */
class OfflineDbUpdater(
    private val context: Context,
    private val manager: OfflineDbManager,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    private val mutex = Mutex()

    private val sourcesDir: File get() = File(context.filesDir, "offline-db/sources")

    /**
     * Runs one update check. Coalesced: concurrent calls share one run.
     * [force] bypasses the minimum interval between checks (used by the
     * twice-daily worker and first launch).
     */
    suspend fun checkAndUpdate(force: Boolean = false): OfflineUpdateOutcome {
        if (!mutex.tryLock()) return OfflineUpdateOutcome.SkippedTooSoon
        try {
            return withContext(io) { runUpdate(force) }
        } finally {
            mutex.unlock()
        }
    }

    private suspend fun runUpdate(force: Boolean): OfflineUpdateOutcome {
        val outcome = runUpdateInternal(force)
        applyIntegrityOutcome(outcome)
        return outcome
    }

    /**
     * Integrity verdict after one update attempt (v2.1.2): the
     * database warning appears only when the pack cannot be
     * verified AND this re-download failed to repair it. A verified
     * pack — including one silently restored by rollback/seed —
     * clears the warning. Ordinary update failures with a healthy
     * live pack never warn.
     */
    private suspend fun applyIntegrityOutcome(outcome: OfflineUpdateOutcome) {
        if (outcome is OfflineUpdateOutcome.SkippedTooSoon) return
        val state = manager.state.value
        val decision = DbIntegrityPolicy.decide(
            liveVerified = state.ready,
            recoveredByRollbackOrSeed = state.recoveredSilently,
            redownloadFailed = outcome is OfflineUpdateOutcome.Failed,
        )
        runCatching { manager.setUnrecoverable(DbIntegrityPolicy.shouldWarn(decision)) }
        ProtectionDbWarningSurfacing.apply(context)
    }

    private suspend fun runUpdateInternal(force: Boolean): OfflineUpdateOutcome {
        val nowMs = System.currentTimeMillis()
        val state = manager.state.value
        if (!force && state.lastCheckedMs > 0 && nowMs - state.lastCheckedMs < MIN_CHECK_INTERVAL_MS) {
            return OfflineUpdateOutcome.SkippedTooSoon
        }
        manager.setUpdating(true)
        try {
            manager.ensureSeeded()

            val eset = fetchEset(nowMs)
            val amnesty = fetchAmnesty(nowMs)
            val echap = fetchEchap(nowMs)

            // Any hard failure aborts the update; the live DB stays as-is
            // and the next open/daily run retries.
            val failures = listOf(eset, amnesty, echap).filterIsInstance<FetchResult.Failed>()
            if (failures.isNotEmpty()) {
                val reason = failures.joinToString("; ") { it.reason }
                manager.setError("Database update will retry: $reason")
                manager.markChecked(nowMs)
                return OfflineUpdateOutcome.Failed(reason)
            }

            val anyFresh = listOf(eset, amnesty, echap).any { it is FetchResult.Fresh }
            manager.markChecked(nowMs)
            // "Up to date" requires a verified live pack: when the
            // pack is broken, unchanged sources still rebuild from
            // the stored intermediates so the re-download repairs it.
            if (!anyFresh && manager.state.value.ready) {
                manager.setError(null)
                return OfflineUpdateOutcome.UpToDate
            }

            val contributions = listOf(eset, amnesty, echap).mapNotNull { result ->
                when (result) {
                    is FetchResult.Fresh -> result.contribution
                    is FetchResult.Unchanged -> loadIntermediate(result.sourceId)
                    is FetchResult.Failed -> null
                }
            }
            if (contributions.size < 3) {
                // A source claims unchanged but has no intermediate yet
                // (first update race) — keep the seed pack and retry later.
                return OfflineUpdateOutcome.Failed("Waiting for a complete database download.")
            }

            val amarRules = readAssetText("offline-db/amar-rules.yar")
                ?: extractAmarRulesFromCurrentPack()
                ?: return OfflineUpdateOutcome.Failed("Bundled rules unavailable.")
            val notices = readAssetText("offline-db/NOTICES.txt")
                ?: File(manager.packDir(), "NOTICES.txt").takeIf { it.exists() }?.readText()
                ?: DEFAULT_NOTICES
            // Trusted-apps list (v2.1.2): bundled asset first (app
            // updates carry list revisions), else the live pack's
            // copy, so every rebuilt pack stays manifest-covered.
            val trustedApps = readAssetText("offline-db/trusted-apps.json")
                ?: File(manager.packDir(), "trusted-apps.json")
                    .takeIf { it.exists() }?.readText()

            // Content gate (v2.1.7, Jit's repeat-scan loop): a
            // source answering HTTP 200 with identical content
            // (codeload tarballs rarely 304) must not rebuild the
            // pack or trigger a full rescan. Only a real content
            // change promotes a pack and rescans.
            val contentDigest = OfflineContentDigest.digest(
                contributions = contributions,
                amarRulesText = amarRules,
                trustedAppsJson = trustedApps,
            )
            if (!OfflineContentDigest.shouldRebuild(
                    packReady = manager.state.value.ready,
                    digestChanged = contentDigest != manager.contentDigest(),
                )
            ) {
                manager.setError(null)
                return OfflineUpdateOutcome.UpToDate
            }

            val staging = manager.stagingDir()
            val version = "u$nowMs"
            PackBuilder.writePack(
                dir = staging,
                packVersion = version,
                builtMs = nowMs,
                amarRulesText = amarRules,
                contributions = contributions,
                noticesText = notices,
                sha256Hex = { bytes -> sha256Hex(bytes) },
                trustedAppsJson = trustedApps,
            )

            val verified = manager.verifyPack(staging)
            if (verified == null) {
                staging.deleteRecursively()
                manager.setError("Downloaded database failed verification; kept the previous database.")
                return OfflineUpdateOutcome.Failed("verification failed")
            }
            val promoted = manager.promoteStaging(nowMs)
            return if (promoted) {
                manager.saveContentDigest(contentDigest)
                manager.setError(null)
                OfflineUpdateOutcome.Updated(version)
            } else {
                OfflineUpdateOutcome.Failed("database swap failed; previous database kept")
            }
        } catch (err: Exception) {
            manager.setError("Database update will retry: ${err.message ?: "network error"}")
            // v2.1.3: record the completed (failed) check so the
            // last-checked / next-due times shown in Settings stay
            // truthful after unexpected failures too.
            runCatching { manager.markChecked(nowMs) }
            return OfflineUpdateOutcome.Failed(err.message ?: "network error")
        } finally {
            manager.setUpdating(false)
        }
    }

    // -----------------------------------------------------------------------
    // Source fetching
    // -----------------------------------------------------------------------

    private sealed interface FetchResult {
        data class Fresh(val contribution: SourceContribution) : FetchResult
        data class Unchanged(val sourceId: String) : FetchResult
        data class Failed(val reason: String) : FetchResult
    }

    private suspend fun fetchEset(nowMs: Long): FetchResult {
        val stored = manager.sourceState("eset")
        return try {
            val response = httpGetConditional(ESET_TARBALL_URL, stored.etag)
            when (response) {
                is HttpResult.NotModified -> FetchResult.Unchanged("eset")
                is HttpResult.Failed -> FetchResult.Failed("ESET: ${response.reason}")
                is HttpResult.Body -> {
                    val files = extractTarGz(response.stream) { path ->
                        val name = path.substringAfterLast('/').lowercase()
                        name.endsWith(".adoc") || name.endsWith(".json") ||
                            name.endsWith(".sha256") || name.endsWith(".sha1") ||
                            name.endsWith(".md5") || name.endsWith(".ioc")
                    }
                    val result = EsetConverter.extract(files, loadTlds())
                    if (result.sha256Hashes.isEmpty() && result.sha1Hashes.isEmpty() &&
                        result.md5Hashes.isEmpty()
                    ) {
                        return FetchResult.Failed("ESET: no Android hashes found in download")
                    }
                    val contribution = SourceContribution(
                        sourceId = "eset",
                        sourceName = "ESET Research malware-ioc",
                        license = "BSD-2-Clause",
                        commit = response.etag ?: "master",
                        fetchedMs = nowMs,
                        sha256Hashes = result.sha256Hashes,
                        sha1Hashes = result.sha1Hashes,
                        md5Hashes = result.md5Hashes,
                        domains = result.domains,
                        ips = result.ips,
                    )
                    saveIntermediate(contribution)
                    manager.saveSourceState("eset", OfflineDbManager.SourceFetchState(etag = response.etag))
                    FetchResult.Fresh(contribution)
                }
            }
        } catch (err: Exception) {
            FetchResult.Failed("ESET: ${err.message ?: "download failed"}")
        }
    }

    private suspend fun fetchAmnesty(nowMs: Long): FetchResult {
        val stored = manager.sourceState("amnesty")
        return try {
            val response = httpGetConditional(AMNESTY_TARBALL_URL, stored.etag)
            when (response) {
                is HttpResult.NotModified -> FetchResult.Unchanged("amnesty")
                is HttpResult.Failed -> FetchResult.Failed("Amnesty: ${response.reason}")
                is HttpResult.Body -> {
                    // Any dated investigation dir is picked up automatically.
                    val files = extractTarGz(response.stream) { path ->
                        val dir = path.split('/').getOrNull(1) ?: ""
                        val name = path.substringAfterLast('/').lowercase()
                        dir.matches(Regex("""\d{4}-\d{2}-\d{2}_.*""")) &&
                            (name.endsWith(".txt") || name.endsWith(".csv") || name.endsWith(".stix2"))
                    }
                    val result = AmnestyConverter.extract(files, loadTlds())
                    if (result.domains.isEmpty() && result.sha256Hashes.isEmpty() &&
                        result.packages.isEmpty() && result.certs.isEmpty()
                    ) {
                        return FetchResult.Failed("Amnesty: no indicators found in download")
                    }
                    val contribution = SourceContribution(
                        sourceId = "amnesty",
                        sourceName = "Amnesty International spyware indicators",
                        license = "CC BY 2.0",
                        commit = response.etag ?: "master",
                        fetchedMs = nowMs,
                        sha256Hashes = result.sha256Hashes,
                        sha1Hashes = result.sha1Hashes,
                        md5Hashes = result.md5Hashes,
                        packages = result.packages,
                        certs = result.certs,
                        domains = result.domains,
                        ips = result.ips,
                    )
                    saveIntermediate(contribution)
                    manager.saveSourceState("amnesty", OfflineDbManager.SourceFetchState(etag = response.etag))
                    FetchResult.Fresh(contribution)
                }
            }
        } catch (err: Exception) {
            FetchResult.Failed("Amnesty: ${err.message ?: "download failed"}")
        }
    }

    private suspend fun fetchEchap(nowMs: Long): FetchResult {
        val stored = manager.sourceState("echap")
        return try {
            // ioc.yaml is the change token; fetch all three files when it moves.
            val iocResponse = httpGetConditional(ECHAP_IOC_URL, stored.etag)
            when (iocResponse) {
                is HttpResult.NotModified -> FetchResult.Unchanged("echap")
                is HttpResult.Failed -> FetchResult.Failed("Échap: ${iocResponse.reason}")
                is HttpResult.Body -> {
                    val iocText = iocResponse.stream.readBytes().toString(Charsets.UTF_8)
                    val watchwareText = fetchTextOrNull(ECHAP_WATCHWARE_URL)
                    val samplesCsv = fetchTextOrNull(ECHAP_SAMPLES_URL)
                    val rulesText = fetchTextOrNull(ECHAP_RULES_URL)

                    val result = EchapConverter.extract(
                        iocYaml = iocText,
                        watchwareYaml = watchwareText,
                        samplesCsv = samplesCsv,
                        tlds = loadTlds(),
                    )
                    if (result.packages.isEmpty() && result.certs.isEmpty()) {
                        return FetchResult.Failed("Échap: no indicators found in download")
                    }
                    val contribution = SourceContribution(
                        sourceId = "echap",
                        sourceName = "Échap stalkerware indicators",
                        license = "CC BY 4.0",
                        commit = iocResponse.etag ?: "master",
                        fetchedMs = nowMs,
                        rulesText = rulesText?.let { EchapConverter.rulesWithMeta(it) },
                        sha256Hashes = result.sha256Hashes,
                        packages = result.packages,
                        certs = result.certs,
                        domains = result.domains,
                        ips = result.ips,
                    )
                    saveIntermediate(contribution)
                    manager.saveSourceState("echap", OfflineDbManager.SourceFetchState(etag = iocResponse.etag))
                    FetchResult.Fresh(contribution)
                }
            }
        } catch (err: Exception) {
            FetchResult.Failed("Échap: ${err.message ?: "download failed"}")
        }
    }

    // -----------------------------------------------------------------------
    // HTTP + tar helpers
    // -----------------------------------------------------------------------

    private sealed interface HttpResult {
        data class Body(val stream: InputStream, val etag: String?) : HttpResult
        data object NotModified : HttpResult
        data class Failed(val reason: String) : HttpResult
    }

    private fun httpGetConditional(url: String, etag: String?): HttpResult {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 20_000
            readTimeout = 60_000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", USER_AGENT)
            setRequestProperty("Accept", "*/*")
            etag?.let { setRequestProperty("If-None-Match", it) }
        }
        return try {
            when (val code = connection.responseCode) {
                HttpURLConnection.HTTP_NOT_MODIFIED -> {
                    connection.disconnect()
                    HttpResult.NotModified
                }
                HttpURLConnection.HTTP_OK ->
                    HttpResult.Body(BufferedInputStream(connection.inputStream), connection.getHeaderField("ETag"))
                else -> {
                    connection.disconnect()
                    HttpResult.Failed("HTTP $code")
                }
            }
        } catch (err: Exception) {
            runCatching { connection.disconnect() }
            HttpResult.Failed(err.message ?: "network error")
        }
    }

    private fun fetchTextOrNull(url: String): String? = try {
        when (val result = httpGetConditional(url, null)) {
            is HttpResult.Body -> result.stream.use { it.readBytes().toString(Charsets.UTF_8) }
            else -> null
        }
    } catch (_: Exception) {
        null
    }

    /**
     * Streams a .tar.gz, returning path → text for entries accepted by
     * [accept]. Paths are normalized to "<top>/<rest>" (the codeload prefix
     * directory is kept as segment 0).
     */
    private fun extractTarGz(stream: InputStream, accept: (String) -> Boolean): Map<String, String> {
        val out = linkedMapOf<String, String>()
        GZIPInputStream(stream).use { gz ->
            val header = ByteArray(512)
            while (true) {
                if (!readFully(gz, header)) break
                if (header.all { it == 0.toByte() }) break
                val name = tarString(header, 0, 100)
                val prefix = tarString(header, 345, 155)
                val fullName = if (prefix.isNotBlank()) "$prefix/$name" else name
                val size = tarOctal(header, 124, 12)
                val type = header[156].toInt().toChar()
                val data = ByteArray(size.toInt())
                if (size > 0 && !readFully(gz, data)) break
                val padding = ((512 - (size % 512)) % 512).toInt()
                if (padding > 0) skipFully(gz, padding.toLong())
                if ((type == '0' || type == '\u0000') && accept(fullName)) {
                    out[fullName] = data.toString(Charsets.UTF_8)
                }
            }
        }
        return out
    }

    private fun readFully(stream: InputStream, buffer: ByteArray): Boolean {
        var offset = 0
        while (offset < buffer.size) {
            val read = stream.read(buffer, offset, buffer.size - offset)
            if (read < 0) return offset > 0
            offset += read
        }
        return true
    }

    private fun skipFully(stream: InputStream, count: Long) {
        var remaining = count
        val scratch = ByteArray(8192)
        while (remaining > 0) {
            val read = stream.read(scratch, 0, minOf(remaining, scratch.size.toLong()).toInt())
            if (read < 0) return
            remaining -= read
        }
    }

    private fun tarString(header: ByteArray, offset: Int, length: Int): String {
        val end = (offset until offset + length).firstOrNull { header[it] == 0.toByte() }
            ?: (offset + length)
        return String(header, offset, end - offset, Charsets.UTF_8).trim()
    }

    private fun tarOctal(header: ByteArray, offset: Int, length: Int): Long {
        val text = String(header, offset, length, Charsets.US_ASCII).trim { it == '\u0000' || it == ' ' }
        return text.toLongOrNull(8) ?: 0L
    }

    // -----------------------------------------------------------------------
    // Intermediates + assets
    // -----------------------------------------------------------------------

    private fun saveIntermediate(contribution: SourceContribution) {
        runCatching {
            sourcesDir.mkdirs()
            File(sourcesDir, "${contribution.sourceId}.json")
                .writeText(contribution.toJson().toString())
        }
    }

    private fun loadIntermediate(sourceId: String): SourceContribution? = runCatching {
        val file = File(sourcesDir, "$sourceId.json")
        if (!file.exists()) return null
        SourceContribution.fromJson(JSONObject(file.readText()))
    }.getOrNull()

    private fun readAssetText(path: String): String? = runCatching {
        context.assets.open(path).use { it.readBytes().toString(Charsets.UTF_8) }
    }.getOrNull()

    /**
     * Fallback when the standalone amar-rules.yar asset is absent: recover
     * Amar rules (meta source="amar") from the live pack's merged rules.yar.
     */
    private fun extractAmarRulesFromCurrentPack(): String? {
        val rulesFile = File(manager.packDir(), "rules.yar")
        if (!rulesFile.exists()) return null
        val text = runCatching { rulesFile.readText() }.getOrNull() ?: return null
        val amarSection = text.substringBefore("// ----", text)
        return amarSection.takeIf { it.contains("source = \"amar\"") || it.contains("source=\"amar\"") }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }

    /** IANA TLD set for free-text domain plausibility (bundled asset). */
    private fun loadTlds(): Set<String> {
        val text = readAssetText("offline-db/iana-tlds.txt") ?: return IndicatorFilters.FALLBACK_TLDS
        val tlds = text.lineSequence()
            .map { it.trim().lowercase() }
            .filter { it.isNotBlank() && !it.startsWith("#") }
            .toSet()
        return if (tlds.isEmpty()) IndicatorFilters.FALLBACK_TLDS else tlds + IndicatorFilters.FALLBACK_TLDS
    }

    companion object {
        /** Minimum gap between automatic checks (on-open calls coalesce). */
        const val MIN_CHECK_INTERVAL_MS = 24L * 60 * 60 * 1000

        private const val USER_AGENT = "AmarSecurity/2.1 (offline-db-updater)"
        private const val ESET_TARBALL_URL =
            "https://codeload.github.com/eset/malware-ioc/tar.gz/refs/heads/master"
        private const val AMNESTY_TARBALL_URL =
            "https://codeload.github.com/AmnestyTech/investigations/tar.gz/refs/heads/master"
        private const val ECHAP_IOC_URL =
            "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"
        private const val ECHAP_WATCHWARE_URL =
            "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/watchware.yaml"
        private const val ECHAP_RULES_URL =
            "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/rules.yar"
        private const val ECHAP_SAMPLES_URL =
            "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/samples.csv"

        private const val DEFAULT_NOTICES = """
Amar Security offline detection database — sources and licenses

- ESET Research malware-ioc — BSD-2-Clause. Copyright ESET.
- Amnesty International spyware indicators — CC BY 2.0.
- Échap stalkerware indicators — CC BY 4.0.
- YARA-X engine — BSD-3-Clause.
- Amar heuristic rules — bundled with Amar Security.
"""
    }
}
