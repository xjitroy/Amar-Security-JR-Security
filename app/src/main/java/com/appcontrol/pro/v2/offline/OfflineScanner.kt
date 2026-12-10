package com.appcontrol.pro.v2.offline

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.BatteryManager
import android.os.Build
import com.appcontrol.pro.jni.NativeBridge
import com.appcontrol.pro.v2.data.ApkHashing
import com.appcontrol.pro.v2.data.db.OfflineVerdictStore
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.platform.AndroidApkHasher
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

/**
 * Runs the offline engine over installed apps and turns verdicts into
 * [Danger]s for the Smart Scan pipeline.
 *
 * Performance discipline:
 *  - Verdicts are cached by APK SHA-256 + pack version; unchanged apps are
 *    never rescanned deeply.
 *  - Engine calls run in small batches with bounded parallelism (2).
 *  - Per-target time budget is enforced inside the engine.
 *  - On low battery (not charging), uncached apps get hash/indicator
 *    matching only and the deep YARA pass is deferred to the next scan —
 *    recorded honestly in the outcome notes, never silently skipped.
 */
class OfflineScanner(
    private val context: Context,
    private val manager: OfflineDbManager,
    private val verdictStore: OfflineVerdictStore,
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {

    /**
     * Memoized base-APK hasher (Worker M): an unchanged APK
     * (same lastUpdateTime + length + mtime) is never re-hashed
     * just to look up its cached verdict.
     */
    private val apkHasher = AndroidApkHasher(context, io)

    // Thermal pacing (Jit, 19:20 IST): full scans must not heat
    // the phone. Heavy batches wait out heat; coverage unchanged.
    private val thermalPacer =
        com.appcontrol.pro.v2.engine.ThermalPacer.android(context)

    /** Result of one offline pass over a set of apps. */
    data class Outcome(
        val dangers: List<Danger>,
        val appsChecked: Int,
        val appsDeepScanned: Int,
        val deferredPackages: List<String>,
        val dbVersion: String?,
        val notes: List<String>,
    )

    private data class Target(
        val app: AppRef,
        val paths: List<String>,
        val sha256: String,
        val certSha256: String?,
        val certSha1: String?,
    )

    /**
     * Scans [apps] with the offline engine. Returns dangers for matched
     * apps. Never throws: engine problems surface as notes.
     *
     * [onDangers] fires per cache hit and per completed engine batch, so
     * a known-malware hash/YARA match alerts in real time instead of
     * waiting for the whole pass (Jit 22:14). Batching, parallelism and
     * verdict caching are unchanged; the returned [Outcome] is identical
     * to the non-streaming behavior.
     */
    suspend fun scanApps(
        apps: List<AppRef>,
        onDangers: (List<Danger>) -> Unit = {},
        onProgress: (checked: Int, total: Int) -> Unit = { _, _ -> },
        /**
         * v2.1.8: fires per package whose verdict completed
         * (cache hit or engine verdict). Deferred/error
         * packages never fire, so a resumed scan retries
         * them. Drives the full-scan checkpoint.
         */
        onAppChecked: (String) -> Unit = {},
    ): Outcome = withContext(io) {
        val state = manager.state.value
        if (!state.ready) {
            manager.ensureSeeded()
        }
        val pack = manager.state.value.pack
        if (pack == null) {
            return@withContext Outcome(
                dangers = emptyList(),
                appsChecked = 0,
                appsDeepScanned = 0,
                deferredPackages = emptyList(),
                dbVersion = null,
                notes = listOf("Offline database is not ready yet; offline checks will run on the next scan."),
            )
        }

        val deepAllowed = !isLowBattery()
        // Target building hashes changed APKs (unchanged ones hit
        // the persistent hash cache). Pace lightly every few apps
        // so a cold cache cannot pin the CPU without a breather.
        val targets = mutableListOf<Target>()
        apps.forEachIndexed { index, app ->
            if (index % TARGET_PACE_EVERY == TARGET_PACE_EVERY - 1) {
                thermalPacer.paceLight()
            }
            buildTarget(app)?.let { targets += it }
        }
        val dangers = mutableListOf<Danger>()
        val deferred = mutableListOf<String>()
        var deepScanned = 0

        // Split into cache hits and engine work. Cache-hit dangers stream
        // out immediately — a known-malware fingerprint must not wait.
        // Progress counts one app at a time (Jit 23:42: 50, 51, 52…).
        val checkedCount = java.util.concurrent.atomic.AtomicInteger(0)
        fun reportProgress() {
            runCatching { onProgress(checkedCount.get(), targets.size) }
        }
        reportProgress()
        val pending = mutableListOf<Target>()
        for (target in targets) {
            val cached = verdictStore.get(target.sha256, pack.version)
            if (cached != null) {
                val verdict = verdictFromCache(target, cached)
                val cachedDangers = dangersFor(target.app, verdict)
                dangers += cachedDangers
                if (cachedDangers.isNotEmpty()) runCatching { onDangers(cachedDangers) }
                runCatching { onAppChecked(target.app.packageName) }
                checkedCount.incrementAndGet()
                reportProgress()
            } else {
                pending += target
            }
        }

        if (pending.isNotEmpty()) {
            // Parallelism follows temperature: 2 batches when
            // cool, serial when warm or hotter.
            val semaphore = Semaphore(thermalPacer.parallelism())
            val batches = pending.chunked(BATCH_SIZE)
            // Each batch reports its dangers the moment it completes
            // (streaming), instead of after every batch finishes.
            data class BatchResult(
                val dangers: List<Danger>,
                val deferredPackages: List<String>,
                val deepScanned: Int,
            )
            val results = coroutineScope {
                batches.map { batch ->
                    async {
                        semaphore.withPermit {
                            thermalPacer.paceBeforeHeavyWork()
                            val verdicts = runEngineBatch(batch, deepAllowed)
                            val batchDangers = mutableListOf<Danger>()
                            val batchDeferred = mutableListOf<String>()
                            var batchDeep = 0
                            for ((target, verdict) in batch.zip(verdicts)) {
                                checkedCount.incrementAndGet()
                                reportProgress()
                                if (verdict.error != null) {
                                    batchDeferred += target.app.packageName
                                    continue
                                }
                                runCatching { onAppChecked(target.app.packageName) }
                                if (deepAllowed) batchDeep++
                                cacheVerdict(target, verdict, pack.version)
                                batchDangers += dangersFor(target.app, verdict)
                            }
                            if (batchDangers.isNotEmpty()) {
                                runCatching { onDangers(batchDangers.toList()) }
                            }
                            BatchResult(batchDangers, batchDeferred, batchDeep)
                        }
                    }
                }.awaitAll()
            }
            for (result in results) {
                dangers += result.dangers
                deferred += result.deferredPackages
                deepScanned += result.deepScanned
            }
            if (!deepAllowed && deferred.isEmpty()) {
                // Shallow pass ran; deep pass still owed for pending apps.
                deferred += pending.map { it.app.packageName }
            }
        }

        val notes = mutableListOf<String>()
        if (deferred.isNotEmpty()) {
            notes += "Deep offline scan deferred for ${deferred.size} app(s) " +
                "(low battery or scan timeout); hash and known-spyware checks still ran. " +
                "The deep scan will run on the next Smart Scan."
        }
        if (!pack.engineAvailable) {
            notes += "YARA deep scanning is unavailable on this device architecture; " +
                "hash and known-spyware checks still ran."
        }

        Outcome(
            dangers = dangers,
            appsChecked = targets.size,
            appsDeepScanned = deepScanned,
            deferredPackages = deferred,
            dbVersion = pack.version,
            notes = notes,
        )
    }

    /** Offline check for one package (install/update trigger path), streamed. */
    suspend fun scanPackage(
        app: AppRef,
        onDangers: (List<Danger>) -> Unit = {},
    ): List<Danger> {
        val outcome = scanApps(listOf(app), onDangers)
        return outcome.dangers
    }

    /** One file-scan target: a file on disk under a package name. */
    data class FileScanTarget(val packageName: String, val file: File)

    /**
     * File-scan path: runs files on disk (downloaded APKs) through
     * the REAL engine batch ([runEngineBatch] — same JNI scan, same
     * pack, same budgets as [scanApps]) without touching the
     * verdict cache, the danger pipeline, or PackageManager.
     * Returns one verdict per target; a missing DB yields error
     * verdicts, never a throw.
     */
    suspend fun scanFiles(
        targets: List<FileScanTarget>,
        timeoutMs: Int = FILE_SCAN_TIMEOUT_MS,
        deep: Boolean = true,
    ): List<OfflineVerdict> =
        withContext(io) {
            if (!manager.state.value.ready) {
                manager.ensureSeeded()
            }
            if (manager.state.value.pack == null) {
                return@withContext targets.map { target ->
                    OfflineVerdict(
                        target.packageName, "", emptyList(), 0L,
                        "offline database is not ready",
                    )
                }
            }
            val engineTargets = targets.mapNotNull { target ->
                val sha256 = runCatching { ApkHashing.sha256Hex(target.file) }.getOrNull()
                    ?: return@mapNotNull null
                Target(
                    app = AppRef(
                        packageName = target.packageName,
                        label = target.packageName,
                        uid = 0,
                        isSystem = false,
                        versionCode = 0L,
                        installer = null,
                        firstInstallMs = 0L,
                        lastUpdateMs = 0L,
                        hasLauncher = false,
                    ),
                    paths = listOf(target.file.absolutePath),
                    sha256 = sha256,
                    certSha256 = null,
                    certSha1 = null,
                )
            }
            if (engineTargets.isEmpty()) return@withContext emptyList()
            runEngineBatch(engineTargets, deep = deep, timeoutMs = timeoutMs)
        }

    /**
     * Matches a network destination against offline domain/IP indicators.
     * Used by the behavior engine; returns matches (possibly empty).
     */
    suspend fun matchDestination(host: String?, ip: String): List<OfflineMatch> = withContext(io) {
        if (!manager.state.value.ready) return@withContext emptyList()
        val request = JSONObject().apply {
            if (host != null) put("host", host) else put("host", JSONObject.NULL)
            put("ip", ip)
        }
        val response = runCatching { NativeBridge.nativeOfflineMatchDestination(request.toString()) }
            .getOrNull() ?: return@withContext emptyList()
        val json = runCatching { JSONObject(response) }.getOrNull() ?: return@withContext emptyList()
        if (!json.optBoolean("ok", false)) return@withContext emptyList()
        parseMatches(json.optJSONArray("matches"))
    }

    // -----------------------------------------------------------------------
    // Engine batching
    // -----------------------------------------------------------------------

    private fun runEngineBatch(
        batch: List<Target>,
        deep: Boolean,
        timeoutMs: Int = if (deep) DEEP_TIMEOUT_MS else SHALLOW_TIMEOUT_MS,
    ): List<OfflineVerdict> {
        val request = JSONObject().apply {
            put("targets", JSONArray().apply {
                batch.forEach { target ->
                    put(JSONObject().apply {
                        put("package", target.app.packageName)
                        put("paths", JSONArray(if (deep) target.paths else emptyList<String>()))
                        put("sha256", target.sha256)
                        target.certSha256?.let { put("certSha256", it) }
                        target.certSha1?.let { put("certSha1", it) }
                    })
                }
            })
            put("timeoutMs", timeoutMs)
        }
        val response = runCatching { NativeBridge.nativeOfflineScan(request.toString()) }
            .getOrElse { err ->
                return batch.map { target ->
                    OfflineVerdict(target.app.packageName, target.sha256, emptyList(), 0L,
                        "engine call failed: ${err.message}")
                }
            }
        val json = runCatching { JSONObject(response) }.getOrNull()
            ?: return batch.map { target ->
                OfflineVerdict(target.app.packageName, target.sha256, emptyList(), 0L, "bad engine response")
            }
        if (!json.optBoolean("ok", false)) {
            val error = json.optString("error", "offline engine error")
            return batch.map { target ->
                OfflineVerdict(target.app.packageName, target.sha256, emptyList(), 0L, error)
            }
        }
        val verdictsJson = json.optJSONArray("verdicts")
        val byPackage = mutableMapOf<String, OfflineVerdict>()
        if (verdictsJson != null) {
            for (i in 0 until verdictsJson.length()) {
                val entry = verdictsJson.optJSONObject(i) ?: continue
                val verdict = OfflineVerdict(
                    packageName = entry.optString("package"),
                    sha256 = entry.optString("sha256"),
                    matches = parseMatches(entry.optJSONArray("matches")),
                    scannedMs = entry.optLong("scannedMs"),
                    error = entry.optString("error").ifBlank { null },
                )
                byPackage[verdict.packageName] = verdict
            }
        }
        return batch.map { target ->
            byPackage[target.app.packageName]
                ?: OfflineVerdict(target.app.packageName, target.sha256, emptyList(), 0L, "missing verdict")
        }
    }

    private fun parseMatches(array: JSONArray?): List<OfflineMatch> {
        if (array == null) return emptyList()
        val out = mutableListOf<OfflineMatch>()
        for (i in 0 until array.length()) {
            val entry = array.optJSONObject(i) ?: continue
            out += OfflineMatch(
                source = entry.optString("source"),
                matchKind = entry.optString("matchKind"),
                ruleOrIndicator = entry.optString("ruleOrIndicator"),
                severity = parseSeverity(entry.optString("severity")),
                evidence = entry.optString("evidence"),
            )
        }
        return out
    }

    private fun parseSeverity(text: String): DangerSeverity = when (text.uppercase()) {
        "CRITICAL" -> DangerSeverity.CRITICAL
        "HIGH" -> DangerSeverity.HIGH
        "MEDIUM" -> DangerSeverity.MEDIUM
        else -> DangerSeverity.LOW
    }

    // -----------------------------------------------------------------------
    // Targets + cache
    // -----------------------------------------------------------------------

    private suspend fun buildTarget(app: AppRef): Target? {
        val pm = context.packageManager
        val info = runCatching {
            pm.getApplicationInfo(app.packageName, 0)
        }.getOrNull() ?: return null
        val sourceDir = info.sourceDir ?: return null
        val paths = mutableListOf(sourceDir)
        info.splitSourceDirs?.let { paths += it }
        // Memoized hash first (unchanged APKs skip the full
        // re-read); direct hash only as the fallback.
        val sha256 = apkHasher.sha256OfBaseApk(app.packageName)
            ?: runCatching { ApkHashing.sha256Hex(File(sourceDir)) }.getOrNull()
            ?: return null
        val (certSha256, certSha1) = certDigests(app.packageName)
        return Target(app, paths, sha256, certSha256, certSha1)
    }

    /** First signer cert digests (SHA-256 + SHA-1); multi-signer apps check signer 1. */
    private fun certDigests(packageName: String): Pair<String?, String?> {
        val pm = context.packageManager
        val pi = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            }
        }.getOrNull() ?: return null to null
        val signingInfo = pi.signingInfo ?: return null to null
        val certs = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory
        }
        val first = certs?.firstOrNull() ?: return null to null
        val bytes = first.toByteArray()
        val sha256 = MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
        val sha1 = MessageDigest.getInstance("SHA-1").digest(bytes)
            .joinToString("") { "%02x".format(it) }
        return sha256 to sha1
    }

    private suspend fun cacheVerdict(target: Target, verdict: OfflineVerdict, packVersion: String) {
        val matchesJson = JSONArray().apply {
            verdict.matches.forEach { match ->
                put(JSONObject().apply {
                    put("source", match.source)
                    put("matchKind", match.matchKind)
                    put("ruleOrIndicator", match.ruleOrIndicator)
                    put("severity", match.severity.name)
                    put("evidence", match.evidence)
                })
            }
        }.toString()
        runCatching {
            verdictStore.put(
                OfflineVerdictStore.Entry(
                    sha256 = target.sha256,
                    packVersion = packVersion,
                    packageName = target.app.packageName,
                    matchesJson = matchesJson,
                    scannedAtMs = System.currentTimeMillis(),
                ),
            )
        }
    }

    private fun verdictFromCache(target: Target, cached: OfflineVerdictStore.Entry): OfflineVerdict {
        val matches = runCatching { parseMatches(JSONArray(cached.matchesJson)) }
            .getOrDefault(emptyList())
        return OfflineVerdict(
            packageName = target.app.packageName,
            sha256 = target.sha256,
            matches = matches,
            scannedMs = cached.scannedAtMs,
            error = null,
        )
    }

    private fun isLowBattery(): Boolean {
        val intent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            ?: return false
        val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
        val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        if (charging || level < 0 || scale <= 0) return false
        return level * 100 / scale < LOW_BATTERY_PERCENT
    }

    // -----------------------------------------------------------------------
    // Danger mapping (pure; see OfflineDangerMapping)
    // -----------------------------------------------------------------------

    fun dangersFor(app: AppRef, verdict: OfflineVerdict): List<Danger> =
        OfflineDangerMapping.dangersFor(app, verdict)

    /**
     * The plain protection-database warning when the DB is in the
     * unrecoverable state (cannot verify AND rollback/re-download
     * failed), else null. Full scans include it so the warning
     * survives report rebuilds until a retry update repairs the
     * database; silent recoveries never produce it.
     */
    fun protectionDbDanger(nowMs: Long = System.currentTimeMillis()): Danger? =
        ProtectionDbWarning.dangerFor(manager.state.value, nowMs)

    companion object {
        const val BATCH_SIZE = 8
        const val TARGET_PACE_EVERY = 12
        const val DEEP_TIMEOUT_MS = 2_000
        const val SHALLOW_TIMEOUT_MS = 500

        /**
         * File-scan budget: a downloaded APK is scanned on its own
         * (not in a Smart-Scan batch), so it gets a generous budget
         * — a cold YARA scanner under load must not time out the
         * one file the user is about to install.
         */
        const val FILE_SCAN_TIMEOUT_MS = 15_000
        const val LOW_BATTERY_PERCENT = 15
    }
}

/**
 * Pure verdict → danger mapping for offline findings (unit-tested).
 *
 * Identity matches (known spyware/stalkerware package or cert) and exact
 * hash matches are CRITICAL; YARA rule matches carry the rule's severity.
 * One danger per app per kind, with all matches listed as evidence and
 * source attribution in the reason.
 */
object OfflineDangerMapping {

    fun dangersFor(app: AppRef, verdict: OfflineVerdict): List<Danger> {
        if (verdict.error != null || verdict.matches.isEmpty()) return emptyList()

        val spyware = verdict.matches.filter { it.source == "amnesty" }
        val stalkerware = verdict.matches.filter { it.source == "echap" }
        val malware = verdict.matches.filter { it.source != "amnesty" && it.source != "echap" }

        val dangers = mutableListOf<Danger>()
        if (spyware.isNotEmpty()) {
            dangers += danger(
                app = app,
                kind = DangerKind.KNOWN_SPYWARE,
                severity = worstSeverity(spyware),
                title = "Known spyware found",
                reason = "This app matches spyware indicators published by Amnesty International " +
                    "(${spyware.first().ruleOrIndicator}). Spyware can secretly read messages, " +
                    "track location, and record calls.",
                matches = spyware,
                apkSha256 = verdict.sha256,
            )
        }
        if (stalkerware.isNotEmpty()) {
            // Stalkerware indicators are CRITICAL; Échap watchware (overt
            // parental-control tools) carries HIGH and must not be forced
            // to CRITICAL — the worst match severity decides.
            val severity = worstSeverity(stalkerware)
            dangers += danger(
                app = app,
                kind = DangerKind.KNOWN_STALKERWARE,
                severity = severity,
                title = if (severity == DangerSeverity.CRITICAL) {
                    "Known stalkerware found"
                } else {
                    "Monitoring app found — check consent"
                },
                reason = if (severity == DangerSeverity.CRITICAL) {
                    "This app matches the Échap stalkerware database " +
                        "(${stalkerware.first().ruleOrIndicator}). Stalkerware secretly monitors " +
                        "the phone's owner — location, messages, and calls."
                } else {
                    "This app is a known monitoring (watchware) tool in the Échap database " +
                        "(${stalkerware.first().ruleOrIndicator}). Such tools can be legitimate " +
                        "parental controls, but only with the phone owner's knowledge and consent."
                },
                matches = stalkerware,
                apkSha256 = verdict.sha256,
            )
        }
        if (malware.isNotEmpty()) {
            val worst = worstSeverity(malware)
            val hashMatch = malware.any { it.matchKind == "hash" }
            dangers += danger(
                app = app,
                kind = DangerKind.OFFLINE_MALWARE,
                severity = if (hashMatch) DangerSeverity.CRITICAL else worst,
                title = if (hashMatch) "Known malware found" else "Malware pattern detected",
                reason = if (hashMatch) {
                    "This app's file exactly matches a known malware sample in the offline " +
                        "database."
                } else {
                    "The offline scanner found a malware pattern in this app " +
                        "(${malware.first().ruleOrIndicator})."
                },
                matches = malware,
                apkSha256 = verdict.sha256,
            )
        }
        return dangers
    }

    private fun worstSeverity(matches: List<OfflineMatch>): DangerSeverity =
        matches.minByOrNull { it.severity.ordinal }?.severity ?: DangerSeverity.HIGH

    private fun danger(
        app: AppRef,
        kind: DangerKind,
        severity: DangerSeverity,
        title: String,
        reason: String,
        matches: List<OfflineMatch>,
        apkSha256: String,
    ): Danger {
        // Evidence always carries source DB + match kind + rule/indicator
        // + the matched APK's SHA-256, so the Threat Details sheet can
        // show exactly what was found (Jit 22:14 evidence requirement).
        // Framed in plain words (v2.1.4); the exact identifiers stay.
        val evidence = matches.joinToString(" ") { match ->
            val how = when (match.matchKind) {
                "hash" -> "exact file match"
                "yara" -> "pattern match"
                "ip" -> "server address match"
                "host" -> "server name match"
                else -> "match"
            }
            "Matched ${sourceLabel(match.source)} ($how: ${match.ruleOrIndicator})." +
                if (match.evidence.isNotBlank()) " ${match.evidence}" else ""
        } + " App file fingerprint (SHA-256): $apkSha256."
        return Danger(
            id = "offline:${kind.name}:${app.packageName}",
            app = app,
            kind = kind,
            severity = severity,
            title = title,
            reason = reason,
            evidence = evidence,
            action = DangerAction.DISABLE_APP,
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                offlineMatches = matches.map { match ->
                    com.appcontrol.pro.v2.domain.OfflineMatchFact(
                        source = sourceLabel(match.source),
                        matchKind = match.matchKind,
                        ruleOrIndicator = match.ruleOrIndicator,
                        note = match.evidence,
                    )
                },
                apkSha256 = apkSha256,
            ),
        )
    }

    private fun sourceLabel(source: String): String = when (source) {
        "eset" -> "ESET"
        "amnesty" -> "Amnesty"
        "echap" -> "Échap"
        "amar" -> "Amar rules"
        "offline-db" -> "Offline database"
        else -> source
    }
}
