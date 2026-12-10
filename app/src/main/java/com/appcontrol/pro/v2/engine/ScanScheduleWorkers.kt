package com.appcontrol.pro.v2.engine

import android.content.Context
import android.os.Environment
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.offline.OfflineScanner
import com.appcontrol.pro.v2.offline.OfflineVerdict
import com.appcontrol.pro.v2.platform.ScanScheduleStore
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Automatic full-scan due check (Jit, 8 Dec 00:13; v2.1.7
 * 19:20 IST): runs the full scan (foreground service, per-app
 * progress) only when the configured interval elapsed and
 * battery is OK. Low battery / recent stop / recent failure
 * defer to the next check. The scan is awaited so its
 * run-history entry and auto-removal complete even when no UI
 * is alive (v2.1.3).
 *
 * v2.1.7: this check no longer has its own 12 h periodic
 * worker — the daily offline-DB wakeup calls [FullScanDueCheck]
 * after the DB check, so an idle phone has exactly one routine
 * background job. [FullScanScheduleWorker.enqueue] now cancels
 * the legacy periodic work.
 */
object FullScanDueCheck {

    private const val TAG = "FullScanDueCheck"

    /** Runs the due check once; scans only when the schedule says RUN. */
    suspend fun run(context: Context) {
        val appContext = context.applicationContext
        AppGraph.init(appContext)
        val store = ScanScheduleStore(appContext)
        val (pct, charging) = ScanScheduleStore.batteryState(appContext)
        val decision = ScanSchedule.automaticScanDecision(
            lastFullScanMs = store.lastFullScanMs.takeIf { it > 0L },
            nowMs = System.currentTimeMillis(),
            intervalDays = store.intervalDays,
            batteryPct = pct,
            charging = charging,
            lastStoppedMs = store.lastStoppedMs,
            lastFailedMs = store.lastFailedMs,
        )
        android.util.Log.i(TAG, "Automatic full-scan check: $decision")
        if (decision != ScanSchedule.AutomaticScanDecision.RUN) return
        // No retry chain (v2.1.7): a failed scan ends this run;
        // the coordinator recorded the failed attempt and the
        // next daily due check (after the failure backoff) is
        // the retry. Retrying here looped scans on Jit's phone
        // and drained battery.
        FullScanExecution.execute(
            appContext, ScanCoordinator.Trigger.SCHEDULED, manual = false,
        )
    }
}

class FullScanScheduleWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        // Legacy shell: the due check lives in [FullScanDueCheck]
        // (called by the daily DB wakeup). Kept so any already-
        // scheduled instance still behaves correctly.
        FullScanDueCheck.run(applicationContext)
        return Result.success()
    }

    companion object {
        private const val TAG = "FullScanScheduleWorker"
        private const val UNIQUE_NAME = "full-scan-schedule"

        /**
         * v2.1.7: cancels the legacy 12 h periodic due-check.
         * The daily offline-DB wakeup runs [FullScanDueCheck]
         * instead — one routine background job, not two.
         */
        fun enqueue(context: Context) {
            WorkManager.getInstance(context.applicationContext)
                .cancelUniqueWork(UNIQUE_NAME)
        }
    }
}

/** Pure builder for a downloaded-APK danger (unit-tested). */
object DownloadDanger {

    fun build(
        packageName: String,
        appLabel: String,
        fileName: String,
        verdict: OfflineVerdict,
    ): Danger? {
        if (verdict.matches.isEmpty()) return null
        val severity = verdict.matches.maxByOrNull { it.severity.ordinal }?.severity
            ?: DangerSeverity.HIGH
        val evidence = verdict.matches.joinToString("; ") { match ->
            "${match.source} ${match.matchKind}: ${match.ruleOrIndicator}" +
                if (match.evidence.isNotBlank()) " — ${match.evidence}" else ""
        } + "; file $fileName; SHA-256 ${verdict.sha256}"
        return Danger(
            id = "download-$packageName",
            app = AppRef(
                packageName = packageName,
                label = appLabel,
                uid = 0,
                isSystem = false,
                versionCode = 0L,
                installer = null,
                firstInstallMs = 0L,
                lastUpdateMs = 0L,
                hasLauncher = false,
            ),
            kind = DangerKind.OFFLINE_MALWARE,
            severity = severity,
            title = "Downloaded file is malicious",
            reason = "The downloaded file $fileName ($appLabel) matches " +
                "known-malware fingerprints. Do not install it. " +
                "Delete the file to stay safe.",
            evidence = evidence,
            action = com.appcontrol.pro.v2.domain.DangerAction.OPEN_SETTINGS,
            // Checker D-7 residual round 2: structured facts
            // (same shape OfflineScanner sets for scanned apps,
            // plus the downloaded file name) so BN Technical
            // details compose from facts instead of falling
            // back to the English evidence string above.
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                offlineMatches = verdict.matches.map { match ->
                    com.appcontrol.pro.v2.domain.OfflineMatchFact(
                        source = sourceLabel(match.source),
                        matchKind = match.matchKind,
                        ruleOrIndicator = match.ruleOrIndicator,
                        note = match.evidence,
                    )
                },
                apkSha256 = verdict.sha256,
                downloadFileName = fileName,
            ),
        )
    }

    /** Display label for an offline source id (mirrors OfflineScanner). */
    private fun sourceLabel(source: String): String = when (source) {
        "eset" -> "ESET"
        "amnesty" -> "Amnesty"
        "echap" -> "Échap"
        "amar" -> "Amar rules"
        "offline-db" -> "Offline database"
        else -> source
    }
}

/**
 * Targeted download scanning (Jit, 8 Dec 00:13; v2.1.7
 * 19:20 IST): each new downloaded file is scanned individually
 * with the offline engine — never a full scan. Seen files (by
 * SHA-256) are not rescanned. Detection is event-driven
 * ([DownloadWatcher] while the process lives) plus one
 * app-open catch-up; there is no periodic sweep. Clean files
 * get a calm Safe report; malware alarms like any detection.
 */
class DownloadScanWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        return try {
            AppGraph.init(applicationContext)
            val explicitPath = inputData.getString(INPUT_PATH)
            val files = if (explicitPath != null) {
                listOf(File(explicitPath)).filter { it.isFile }
            } else {
                downloadsTargets()
            }
            for (file in files) {
                scanOne(file)
            }
            Result.success()
        } catch (e: Exception) {
            // v2.1.7: no retry chain; the next app-open check
            // (seen-set filtered) covers anything missed.
            Result.success()
        }
    }

    /**
     * New-download candidates (Jit, 19:20 IST): APK-family
     * files get the deep check; other downloaded files get a
     * hash-only check against known-malware fingerprints
     * (capped size so a huge video is never read end to end).
     * Sources: the public Downloads folder listing plus
     * MediaStore Downloads (API 29+), newest first, capped —
     * the SHA-256 seen-set stops any rescan of known files.
     */
    private fun downloadsTargets(): List<File> {
        val found = LinkedHashMap<String, File>()
        val dir = runCatching {
            Environment.getExternalStoragePublicDirectory(
                Environment.DIRECTORY_DOWNLOADS,
            )
        }.getOrNull()
        if (dir != null) {
            runCatching {
                dir.listFiles { f -> f.isFile && isScannableDownload(f) }
                    ?.sortedByDescending { it.lastModified() }
                    ?.forEach { found[it.absolutePath] = it }
            }
        }
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            runCatching {
                val resolver = applicationContext.contentResolver
                val uri = android.provider.MediaStore.Downloads.EXTERNAL_CONTENT_URI
                val projection = arrayOf(android.provider.MediaStore.MediaColumns.DATA)
                resolver.query(
                    uri, projection, null, null,
                    "${android.provider.MediaStore.MediaColumns.DATE_ADDED} DESC",
                )?.use { cursor ->
                    val dataIdx = cursor.getColumnIndex(
                        android.provider.MediaStore.MediaColumns.DATA,
                    )
                    var count = 0
                    while (cursor.moveToNext() && count < MEDIASTORE_SCAN_CAP) {
                        count++
                        if (dataIdx < 0) break
                        val path = cursor.getString(dataIdx) ?: continue
                        val file = File(path)
                        if (file.isFile && isScannableDownload(file)) {
                            found[file.absolutePath] = file
                        }
                    }
                }
            }
        }
        return found.values.take(MAX_FILES_PER_RUN)
    }

    private fun isScannableDownload(file: File): Boolean {
        if (file.length() <= 0L) return false
        val name = file.name.lowercase()
        if (name.startsWith(".")) return false
        if (PARTIAL_SUFFIXES.any { name.endsWith(it) }) return false
        return isApkFamily(file) || file.length() <= HASH_ONLY_MAX_BYTES
    }

    private fun isApkFamily(file: File): Boolean =
        file.extension.lowercase() in APK_FAMILY_EXTENSIONS

    private suspend fun scanOne(file: File) {
        val sha256 = runCatching {
            com.appcontrol.pro.v2.data.ApkHashing.sha256Hex(file)
        }.getOrNull() ?: return
        val seen = SeenDownloads(applicationContext)
        if (seen.contains(sha256)) return

        val pm = applicationContext.packageManager
        val archive = runCatching {
            pm.getPackageArchiveInfo(file.absolutePath, 0)
        }.getOrNull()
        val packageName = archive?.packageName ?: "download.${file.nameWithoutExtension}"
        val label = archive?.applicationInfo?.let { info ->
            runCatching {
                info.sourceDir = file.absolutePath
                info.publicSourceDir = file.absolutePath
                pm.getApplicationLabel(info).toString()
            }.getOrNull()
        } ?: file.name

        // APK-family files get the deep engine check; other
        // downloads get the hash-only fingerprint check.
        val verdicts = AppGraph.offlineScanner.scanFiles(
            listOf(OfflineScanner.FileScanTarget(packageName, file)),
            deep = isApkFamily(file),
        )
        seen.add(sha256)
        val verdict = verdicts.firstOrNull() ?: return
        val danger = DownloadDanger.build(packageName, label, file.name, verdict)
        // Record every targeted download check (v2.1.3), clean or
        // malicious — run history must show the check happened.
        runCatching {
            com.appcontrol.pro.v2.platform.RunHistoryStore(applicationContext).record(
                RunHistoryEntry.targeted(
                    finishedMs = System.currentTimeMillis(),
                    packageName = packageName,
                    detail = file.name,
                    threatsFound = if (danger != null) 1 else 0,
                ),
            )
        }.onFailure {
            android.util.Log.w(TAG, "Could not record download run", it)
        }
        if (danger == null) {
            // Clean download (Jit, 19:20 IST): always report —
            // a calm island "Safe" plus a silent notification
            // entry saying everything is OK. No sound, no
            // vibration, no alarm.
            runCatching {
                com.appcontrol.pro.v2.platform.SmartRunNotifications
                    .notifyDownloadSafe(applicationContext, file.name, label)
            }
            runCatching {
                com.appcontrol.pro.v2.platform.InstallIslandEvents.emit(
                    applicationContext,
                    com.appcontrol.pro.v2.engine.InstallScanLogic.islandEvent(
                        packageName = packageName,
                        appLabel = label,
                        kind = com.appcontrol.pro.v2.engine.InstallKind.UNKNOWN,
                        visibleDangers = emptyList(),
                        checkedAtMs = System.currentTimeMillis(),
                    ),
                    primaryDanger = null,
                )
            }
            return
        }
        // DB-matched malware in a download alarms exactly like an
        // installed-app detection (island + vibration + sound via
        // DangerNotifier's malware routing).
        com.appcontrol.pro.v2.platform.DangerNotifier.onDangers(
            applicationContext,
            listOf(danger),
            DangerSource.INSTALL_SCAN,
        )
    }

    /** SHA-256 set of downloads already scanned (capped). */
    private class SeenDownloads(context: Context) {
        private val prefs = context.applicationContext
            .getSharedPreferences("download_scan_seen", Context.MODE_PRIVATE)

        fun contains(sha256: String): Boolean =
            prefs.getStringSet(KEY, emptySet())?.contains(sha256) == true

        fun add(sha256: String) {
            val current = (prefs.getStringSet(KEY, emptySet()) ?: emptySet())
                .toMutableSet()
            current += sha256
            val capped = if (current.size > 200) {
                current.toList().takeLast(200).toSet()
            } else {
                current
            }
            prefs.edit().putStringSet(KEY, capped).apply()
        }

        companion object {
            private const val KEY = "seen_sha256"
        }
    }

    companion object {
        const val INPUT_PATH = "path"
        private const val TAG = "DownloadScanWorker"
        private const val UNIQUE_PERIODIC = "download-scan-sweep"
        private const val UNIQUE_ON_OPEN = "download-scan-on-open"
        private const val MEDIASTORE_SCAN_CAP = 60
        private const val MAX_FILES_PER_RUN = 40
        private const val HASH_ONLY_MAX_BYTES = 100L * 1024 * 1024
        private val APK_FAMILY_EXTENSIONS = setOf("apk", "xapk", "apks")
        private val PARTIAL_SUFFIXES = listOf(
            ".tmp", ".part", ".crdownload", ".download", ".partial",
        )

        fun enqueueOne(context: Context, path: String) {
            val request = OneTimeWorkRequestBuilder<DownloadScanWorker>()
                .setInputData(workDataOf(INPUT_PATH to path))
                .build()
            WorkManager.getInstance(context.applicationContext).enqueue(request)
        }

        /**
         * App-open catch-up (Jit, 19:20 IST): cancels the
         * legacy 6 h periodic sweep and runs one seen-set-
         * filtered check for downloads that finished while
         * the app process was dead. Real-time detection while
         * the process lives is [DownloadWatcher]'s job.
         */
        fun enqueueOnOpen(context: Context) {
            val workManager = WorkManager.getInstance(context.applicationContext)
            workManager.cancelUniqueWork(UNIQUE_PERIODIC)
            val request = OneTimeWorkRequestBuilder<DownloadScanWorker>().build()
            workManager.enqueueUniqueWork(
                UNIQUE_ON_OPEN,
                androidx.work.ExistingWorkPolicy.KEEP,
                request,
            )
        }
    }
}

/**
 * Watches the public Downloads folder for finished downloads
 * and enqueues a targeted scan of that file only. Best-effort
 * under scoped storage; the app-open catch-up is the safety net.
 */
object DownloadWatcher {

    private var observer: android.os.FileObserver? = null

    fun start(context: Context) {
        if (observer != null) return
        val appContext = context.applicationContext
        val dir = runCatching {
            Environment.getExternalStoragePublicDirectory(
                Environment.DIRECTORY_DOWNLOADS,
            )
        }.getOrNull() ?: return
        observer = object : android.os.FileObserver(
            dir,
            android.os.FileObserver.CLOSE_WRITE or
                android.os.FileObserver.MOVED_TO,
        ) {
            override fun onEvent(event: Int, path: String?) {
                if (path == null) return
                // Every finished download is checked (Jit,
                // 19:20 IST) — partial-download temp files and
                // hidden files are skipped; the worker applies
                // the same filter plus the seen-set.
                val lower = path.lowercase()
                if (lower.startsWith(".")) return
                if (lower.endsWith(".tmp") || lower.endsWith(".part") ||
                    lower.endsWith(".crdownload") ||
                    lower.endsWith(".download") ||
                    lower.endsWith(".partial")
                ) return
                DownloadScanWorker.enqueueOne(
                    appContext, File(dir, path).absolutePath,
                )
            }
        }.also { it.startWatching() }
    }
}
