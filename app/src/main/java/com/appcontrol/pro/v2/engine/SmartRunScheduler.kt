package com.appcontrol.pro.v2.engine

import android.content.Context
import android.os.Build
import android.util.Log
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.Data
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.data.db.V2Db
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.ScanReport
import com.appcontrol.pro.v2.platform.AndroidAppSignalsProvider
import com.appcontrol.pro.v2.platform.PackageChangeRegistration
import com.appcontrol.pro.v2.platform.RemovalActions
import com.appcontrol.pro.v2.platform.RunHistoryStore
import com.appcontrol.pro.v2.platform.ScanScheduleStore
import com.appcontrol.pro.v2.platform.SmartRunNotifications
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.text.DateFormat
import java.util.Date
import java.util.concurrent.TimeUnit

/**
 * Automatic-protection scheduling + workers (v2.1.3 unified system).
 *
 * ONE schedule: automatic FULL scans run every 7/14/30 days
 * (default 14, [ScanSchedule]) via [FullScanScheduleWorker]'s
 * due-check; targeted scans cover installs, updates, downloads
 * and permission changes; manual Smart Scan runs any time through
 * [ScanCoordinator]. The legacy Smart Run periodic/monthly workers
 * are cancelled on arm and never re-created.
 *
 * Every completed run is recorded in [RunHistoryStore] (manual,
 * scheduled, targeted, auto-removal), so run history is complete
 * in-session and after process death.
 */
class SmartRunScheduler(
    context: Context,
    private val scanEngine: SmartScanEngine,
    private val gateway: com.appcontrol.pro.v2.data.PrivilegedGateway,
    private val db: V2Db,
) {
    private val appContext = context.applicationContext
    private val store = SmartRunSettingsStore(appContext)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    init {
        scope.launch {
            runCatching {
                val settings = store.settings()
                // Arm background security on every process start (fresh
                // install, force-stop relaunch, listener reconnect): the
                // diff poll + receiver must not wait for the user to open
                // settings or for a reboot (Jit 22:12).
                armWork(settings, keepExisting = true)
                enqueueDiffCatchUp()
            }
            PackageChangeRegistration.register(appContext)
        }
    }

    /**
     * One-time package-diff catch-up: checks installs/updates made while
     * Amar's process was dead or force-stopped (WorkManager cannot run
     * after force-stop until the next launch — this launch is that
     * moment). Unique KEEP work, so repeated calls coalesce.
     */
    fun enqueueDiffCatchUp() {
        enqueueDiffCatchUpNow(appContext)
    }

    suspend fun settings(): SmartRunSettings = store.settings()

    /** Persists [settings] and (re)arms automatic-protection work. */
    suspend fun apply(settings: SmartRunSettings) {
        store.save(settings)
        armWork(settings)
    }

    /** Re-arms work after boot/update without changing settings (BootReceiver). */
    fun rearm() {
        // Boot catch-up (Worker M): installs/updates made while
        // the phone was off or Amar's process was dead must be
        // checked promptly after boot, not at the next 15-min
        // poll. Enqueued synchronously so a reaped boot process
        // cannot lose it; the worker itself is settings-gated.
        enqueueDiffCatchUp()
        scope.launch {
            runCatching {
                val settings = store.settings()
                armWork(settings, keepExisting = true)
            }
            PackageChangeRegistration.register(appContext)
        }
    }

    /**
     * Unified next-full-scan status line for the Automatic
     * protection screen, e.g. "Full scan every 14 days · Next:
     * 22 Dec 2026" or the due-now variant.
     */
    fun nextRunLabel(context: Context = appContext): String {
        val schedule = ScanScheduleStore(appContext)
        val days = schedule.intervalDays
        val nextMs = ScanSchedule.nextAutoScanMs(
            schedule.lastFullScanMs.takeIf { it > 0L }, days,
        )
        return if (nextMs == null) {
            context.getString(R.string.v213_full_scan_due_fmt, days)
        } else {
            context.getString(
                R.string.v213_next_full_scan_fmt, days, formatDate(nextMs),
            )
        }
    }

    /**
     * Short dashboard summary for the Automatic protection tile
     * (read by DashboardViewModel into smartRunSummary). Pass the
     * in-app-language context so the tile follows the UI language.
     */
    fun summaryLabel(context: Context = appContext): String {
        val schedule = ScanScheduleStore(appContext)
        val nextMs = ScanSchedule.nextAutoScanMs(
            schedule.lastFullScanMs.takeIf { it > 0L }, schedule.intervalDays,
        )
        return if (nextMs == null) {
            context.getString(R.string.v213_dashboard_summary_due)
        } else {
            context.getString(
                R.string.v213_dashboard_summary_next_fmt, formatDate(nextMs),
            )
        }
    }

    private fun formatDate(ms: Long): String =
        DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(ms))

    private fun armWork(settings: SmartRunSettings, keepExisting: Boolean = false) {
        val workManager = WorkManager.getInstance(appContext)
        // v2.1.3 unification: cancel every legacy Smart Run schedule
        // (periodic daily/weekly, monthly chain, run-now, diff-triggered
        // full runs). The unified due-check worker below is the only
        // automatic full-scan driver. Idempotent; safe on every arm.
        workManager.cancelUniqueWork(WORK_PERIODIC)
        workManager.cancelUniqueWork(WORK_MONTHLY)
        workManager.cancelUniqueWork(WORK_NOW)
        workManager.cancelUniqueWork(WORK_DIFF_TRIGGER)
        // Unified automatic full scans: 12 h due-check (7/14/30 days).
        FullScanScheduleWorker.enqueue(appContext)
        // Background install checks follow scan-on-new-app only.
        armDiffPoll(settings, keepExisting)
    }

    /**
     * Arms the runtime package receiver (event-driven install
     * checks). Targeted checks (installs, updates, permission
     * changes) run whenever scan-on-new-app is on — independent
     * of the full-scan schedule. No periodic poll (v2.1.7).
     */
    private fun armDiffPoll(settings: SmartRunSettings, keepExisting: Boolean) {
        val workManager = WorkManager.getInstance(appContext)
        // v2.1.7 (Jit, 19:20 IST): no 15-min periodic diff poll.
        // Installs/updates are caught by the runtime package
        // receiver (event-driven) and by one diff catch-up on
        // app open / boot — an idle phone does no scan work.
        workManager.cancelUniqueWork(WORK_DIFF_POLL)
        if (BackgroundSecurityGating.diffPollArmed(settings)) {
            PackageChangeRegistration.register(appContext)
        }
    }

    private fun scheduledConstraints(): Constraints =
        Constraints.Builder().setRequiresBatteryNotLow(true).build()

    companion object {
        // Legacy unique-work names, cancelled on arm (v2.1.3).
        const val WORK_PERIODIC = "smart_run_periodic"
        const val WORK_MONTHLY = "smart_run_monthly_chain"
        const val WORK_NOW = "smart_run_now"
        const val WORK_DIFF_TRIGGER = "smart_run_diff_trigger"

        const val WORK_DIFF_POLL = "smart_run_diff_poll"
        const val WORK_DIFF_CATCHUP = "smart_run_diff_catchup"
        const val INPUT_MANUAL = "manual"
        const val INPUT_PACKAGE = "package_name"
        const val INPUT_KIND = "install_kind"
        const val INPUT_SUPPRESS_SAFE = "suppress_safe_report"

        /** WorkManager tag on every targeted package check (v2.1.7). */
        const val PACKAGE_SCAN_TAG = "package_scan"

        /**
         * Synchronous diff catch-up enqueue (BootReceiver calls
         * this directly in onReceive, before any deferred
         * startup work, so installs made while the phone was
         * off are checked promptly). Unique KEEP: repeats
         * coalesce into the pending check.
         */
        fun enqueueDiffCatchUpNow(context: Context) {
            val request = OneTimeWorkRequestBuilder<PackageDiffWorker>().build()
            WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
                WORK_DIFF_CATCHUP, ExistingWorkPolicy.KEEP, request,
            )
        }

        /**
         * Expedited single-package scan triggered by the runtime
         * receiver / diff poll / flagged destination.
         *
         * KEEP, not REPLACE (Worker M): an update fires ADDED +
         * REPLACED back to back, and REPLACE would cancel a
         * scan already running and restart it from zero —
         * wasted battery and a lost mid-scan alarm. KEEP lets
         * the pending/running check finish; it reads the
         * package state at execution time, and the worker
         * re-enqueues itself when the version moved mid-scan,
         * so no update is ever missed.
         */
        fun enqueuePackageScan(
            context: Context,
            packageName: String,
            kind: InstallKind = InstallKind.UNKNOWN,
            /**
             * v2.1.8 Problem 4: mass-diff batches suppress
             * the per-app Safe notification (danger alerts
             * still post). Single checks keep theirs.
             */
            suppressSafeReport: Boolean = false,
        ) {
            val builder = OneTimeWorkRequestBuilder<PackageScanWorker>()
                // v2.1.7: tagged so the dashboard can show the
                // running targeted check with a Stop control.
                .addTag(PACKAGE_SCAN_TAG)
                .setInputData(
                    Data.Builder()
                        .putString(INPUT_PACKAGE, packageName)
                        .putString(INPUT_KIND, kind.name)
                        .putBoolean(INPUT_SUPPRESS_SAFE, suppressSafeReport)
                        .build(),
                )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                builder.setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
            }
            WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
                "package_scan_$packageName", ExistingWorkPolicy.KEEP, builder.build(),
            )
        }

        /** Waits briefly for Shizuku to connect (removal needs it; scans do not). */
        suspend fun awaitShizuku(timeoutMs: Long = 8_000): Boolean {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < deadline) {
                if (AppGraph.shizukuManager.status.value is ShizukuStatus.Connected) return true
                delay(250)
            }
            return AppGraph.shizukuManager.status.value is ShizukuStatus.Connected
        }

        fun removalActions(context: Context): RemovalActions = RemovalActions(
            gateway = AppGraph.gateway,
            removalStore = AppGraph.db.removalStore,
            signalsProvider = AndroidAppSignalsProvider(context, AppGraph.db.snapshotStore),
        )
    }
}

// ---------------------------------------------------------------------------
// Full-scan execution + recording (shared by workers and the UI observer)
// ---------------------------------------------------------------------------

/**
 * Runs one full scan through [ScanCoordinator], records it in run
 * history, and runs guarded auto-removal. Used by the scheduled
 * workers; the Smart Run ViewModel records UI-triggered scans from
 * the coordinator state flow through the same recording helpers,
 * and [RunHistoryLogic] dedupes by report timestamp so a scan
 * recorded twice still appears once.
 */
object FullScanExecution {

    sealed interface Outcome {
        data class Completed(val report: ScanReport) : Outcome
        data class Failed(val kind: ScanCoordinator.FailureKind) : Outcome
        data object Suppressed : Outcome
        data object StillRunning : Outcome
    }

    /** Worker-side wait for the coordinator scan (WorkManager caps ~10 min). */
    const val AWAIT_MS: Long = 9L * 60 * 1000

    suspend fun execute(
        context: Context,
        trigger: ScanCoordinator.Trigger,
        manual: Boolean,
    ): Outcome {
        val runId = ScanCoordinator.requestScan(trigger)
        if (runId == ScanCoordinator.SUPPRESSED) return Outcome.Suppressed
        val terminal = withTimeoutOrNull(AWAIT_MS) {
            ScanCoordinator.awaitTerminal(runId)
        }
        return when (terminal) {
            is ScanCoordinator.RunState.Done -> {
                recordCompleted(context, terminal.report, manual)
                runAutoRemovalIfEnabled(context, terminal.report)
                Outcome.Completed(terminal.report)
            }
            is ScanCoordinator.RunState.Failed -> {
                recordFailed(context, terminal)
                Outcome.Failed(terminal.kind)
            }
            else -> Outcome.StillRunning
        }
    }

    /** Records a completed full scan (idempotent by report timestamp). */
    fun recordCompleted(context: Context, report: ScanReport, manual: Boolean) {
        runCatching {
            RunHistoryStore(context).record(
                RunHistoryEntry.fullScan(
                    type = if (manual) RunType.MANUAL_FULL else RunType.AUTOMATIC_FULL,
                    reportMs = report.scannedAtMs,
                    finishedMs = System.currentTimeMillis(),
                    appsChecked = report.appsScanned,
                    threatsFound = report.dangers.size,
                    score = report.score,
                ),
            )
        }.onFailure { Log.w(TAG, "Could not record full-scan run", it) }
    }

    /** Records a failed/cancelled full scan so history stays honest. */
    fun recordFailed(context: Context, failed: ScanCoordinator.RunState.Failed) {
        runCatching {
            RunHistoryStore(context).record(
                RunHistoryEntry.failed(
                    finishedMs = System.currentTimeMillis(),
                    cancelled = failed.kind == ScanCoordinator.FailureKind.CANCELLED,
                    detail = failed.message,
                ),
            )
        }.onFailure { Log.w(TAG, "Could not record failed run", it) }
    }

    /**
     * Auto-removal after a full scan: critical dangers only,
     * disable-first, always notified + recorded. Guards make it
     * idempotent across the worker/UI-observer pair and across
     * rescans: a package with an active removal record, or one
     * already auto-removed for this report, is never acted on
     * twice. Runs under [ScanGate] so the check-and-act is atomic.
     */
    suspend fun runAutoRemovalIfEnabled(context: Context, report: ScanReport) {
        val settings = runCatching { AppGraph.smartRunScheduler.settings() }
            .getOrNull() ?: return
        if (!settings.autoRemoval) return
        val critical = report.dangers.filter {
            it.severity == DangerSeverity.CRITICAL && it.app != null
        }
        if (critical.isEmpty()) return
        SmartRunScheduler.awaitShizuku()
        ScanGate.withLock {
            val store = RunHistoryStore(context)
            val activeRemovals = runCatching { AppGraph.db.activeRemovals() }
                .getOrDefault(emptyList())
            val actionable = critical.filter { danger ->
                val pkg = danger.app!!.packageName
                val alreadyRemoved = activeRemovals.any {
                    it.packageName == pkg &&
                        (it.kind == RemovalActions.KIND_DISABLED ||
                            it.kind == RemovalActions.KIND_CONTAINED)
                }
                !alreadyRemoved && !store.hasAutoRemovalFor(report.scannedAtMs, pkg)
            }
            if (actionable.isEmpty()) return@withLock
            val results = SmartRunScheduler.removalActions(context)
                .autoRemoveCritical(actionable)
            for (result in results) {
                recordAutoRemoval(context, report.scannedAtMs, result)
                SmartRunNotifications.notifyRemoval(context, result)
            }
        }
    }

    /**
     * Auto-removal after a targeted check (install/permission):
     * same guards, keyed to the active-removal state (targeted
     * checks have no full-scan report timestamp).
     */
    suspend fun runTargetedAutoRemoval(
        context: Context,
        dangers: List<com.appcontrol.pro.v2.domain.Danger>,
    ) {
        val settings = runCatching { AppGraph.smartRunScheduler.settings() }
            .getOrNull() ?: return
        if (!settings.autoRemoval) return
        val critical = dangers.filter {
            it.severity == DangerSeverity.CRITICAL && it.app != null
        }
        if (critical.isEmpty()) return
        SmartRunScheduler.awaitShizuku()
        ScanGate.withLock {
            val activeRemovals = runCatching { AppGraph.db.activeRemovals() }
                .getOrDefault(emptyList())
            val actionable = critical.filter { danger ->
                val pkg = danger.app!!.packageName
                activeRemovals.none {
                    it.packageName == pkg &&
                        (it.kind == RemovalActions.KIND_DISABLED ||
                            it.kind == RemovalActions.KIND_CONTAINED)
                }
            }
            if (actionable.isEmpty()) return@withLock
            val results = SmartRunScheduler.removalActions(context)
                .autoRemoveCritical(actionable)
            for (result in results) {
                recordAutoRemoval(context, null, result)
                SmartRunNotifications.notifyRemoval(context, result)
            }
        }
    }

    /** Records one auto-removal result as a run-history entry. */
    fun recordAutoRemoval(
        context: Context,
        reportMs: Long?,
        result: RemovalActions.AutoRemovalResult,
    ) {
        val app = result.danger.app ?: return
        runCatching {
            RunHistoryStore(context).record(
                RunHistoryEntry.autoRemoval(
                    reportMs = reportMs,
                    finishedMs = System.currentTimeMillis(),
                    packageName = app.packageName,
                    appLabel = app.label,
                    outcome = RunHistoryLogic.outcomeForRemovalKind(result.outcome),
                    restorable = result.outcome == RemovalActions.KIND_DISABLED,
                ),
            )
        }.onFailure { Log.w(TAG, "Could not record auto-removal run", it) }
    }

    private const val TAG = "FullScanExecution"
}

// ---------------------------------------------------------------------------
// Workers
// ---------------------------------------------------------------------------

/**
 * Legacy Smart Run worker, retained so WorkManager requests queued
 * by older versions still resolve. Manual input runs a manual full
 * scan; scheduled input runs only when the unified schedule is
 * due. New automatic scans are driven by [FullScanScheduleWorker].
 */
class SmartRunWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        return try {
            AppGraph.init(applicationContext)
            val manual = inputData.getBoolean(SmartRunScheduler.INPUT_MANUAL, false)
            if (!manual && !automaticDue()) return Result.success()
            val trigger = if (manual) {
                ScanCoordinator.Trigger.MANUAL
            } else {
                ScanCoordinator.Trigger.SCHEDULED
            }
            when (val outcome = FullScanExecution.execute(applicationContext, trigger, manual)) {
                is FullScanExecution.Outcome.Failed ->
                    // v2.1.7: no retry chain (see FullScanScheduleWorker).
                    Result.success()
                else -> Result.success()
            }
        } catch (e: Exception) {
            Result.success()
        }
    }

    private fun automaticDue(): Boolean {
        val store = ScanScheduleStore(applicationContext)
        val (pct, charging) = ScanScheduleStore.batteryState(applicationContext)
        val decision = ScanSchedule.automaticScanDecision(
            lastFullScanMs = store.lastFullScanMs.takeIf { it > 0L },
            nowMs = System.currentTimeMillis(),
            intervalDays = store.intervalDays,
            batteryPct = pct,
            charging = charging,
            lastStoppedMs = store.lastStoppedMs,
            lastFailedMs = store.lastFailedMs,
        )
        Log.i(TAG, "Legacy scheduled Smart Run check: $decision")
        return decision == ScanSchedule.AutomaticScanDecision.RUN
    }

    private companion object {
        const val TAG = "SmartRunWorker"
    }
}

/**
 * 15-minute package-diff poll + launch catch-up: catches installs made
 * while Amar's process was dead or force-stopped. Gated ONLY by
 * scan-on-new-app — never by the full-scan schedule. Each changed
 * package gets its own targeted background check (recorded in run
 * history by [PackageScanWorker]); full scans run only when the
 * unified schedule is due. Removed packages clear their
 * notification dedupe state (recurrence after reinstall notifies
 * again) and leave the snapshot.
 */
class PackageDiffWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        return try {
            AppGraph.init(applicationContext)
            val settings = AppGraph.smartRunScheduler.settings()
            val apps = AppGraph.inventory.listApps()
            // Targeted change detection (Jit, 8 Dec 00:13): permission
            // grants / admin activation re-check ONLY that app.
            // Lightweight digests (Worker M): the 15-min poll reads
            // only granted-permission + special-access digests, not
            // the full signal harvest (certificates, roles, AppOps
            // enumeration) — identical digest values for a fraction
            // of the PackageManager work. Full signals are read only
            // by the targeted scan of a package that changed.
            val digests = runCatching {
                AndroidAppSignalsProvider(
                    applicationContext, AppGraph.db.snapshotStore,
                ).lightweightDigests(apps)
            }.getOrDefault(emptyMap())
            val diff = AppGraph.db.snapshotStore.diffWithDigests(apps, digests)
            val plan = BackgroundSecurityGating.diffPlan(
                diff.newPackages, diff.updatedPackages, diff.removedPackages, settings,
            )
            if (plan.removedPackages.isNotEmpty()) {
                com.appcontrol.pro.v2.platform.DangerNotifier.onPackagesRemoved(
                    applicationContext, plan.removedPackages.toSet(),
                )
                ScanGate.withLock {
                    val remaining = AppGraph.db.snapshotStore.loadAll()
                        .filterKeys { it !in plan.removedPackages }
                    AppGraph.db.snapshotStore.replaceAll(remaining.values.toList())
                }
            }
            // Each targeted check carries its kind so the result
            // notification and history distinguish a fresh install
            // from an update and a permission change (Worker M).
            // Permission-changed packages respect the same
            // scan-on-new-app gate as installs (diffPlan covers
            // new/updated; permission re-checks join only when
            // install checks are active).
            //
            // v2.1.8 Problem 4 (Jit, 22:32 IST): while a full
            // scan runs, per-app targeted checks must not
            // fire at all — the full scan covers every package
            // and refreshes the snapshot at completion, so the
            // next diff is clean. A mass diff (baseline drift,
            // not dozens of installs) still gets its danger
            // checks, but Safe reports are suppressed so the
            // shade never floods with "X is safe" cards.
            val changedCount = diff.newPackages.size +
                diff.updatedPackages.size + diff.permissionChangedPackages.size
            val fullScanActive = ScanCoordinator.isActive()
            if (BackgroundSecurityGating.installChecksActive(settings) &&
                !fullScanActive
            ) {
                val suppressSafe = SafeReportPolicy.suppressSafeReports(
                    changedCount, fullScanActive,
                )
                for (pkg in diff.newPackages) {
                    SmartRunScheduler.enqueuePackageScan(
                        applicationContext, pkg, InstallKind.FRESH_INSTALL,
                        suppressSafeReport = suppressSafe,
                    )
                }
                for (pkg in diff.updatedPackages) {
                    SmartRunScheduler.enqueuePackageScan(
                        applicationContext, pkg, InstallKind.UPDATE,
                        suppressSafeReport = suppressSafe,
                    )
                }
                for (pkg in diff.permissionChangedPackages) {
                    SmartRunScheduler.enqueuePackageScan(
                        applicationContext, pkg, InstallKind.PERMISSION_CHANGE,
                        suppressSafeReport = suppressSafe,
                    )
                }
            }
            // Refresh digests for permission-changed packages so the
            // same change never re-triggers.
            if (diff.permissionChangedPackages.isNotEmpty()) {
                ScanGate.withLock {
                    val previous = AppGraph.db.snapshotStore.loadAll().toMutableMap()
                    for (pkg in diff.permissionChangedPackages) {
                        val entry = previous[pkg] ?: continue
                        val digest = digests[pkg] ?: continue
                        previous[pkg] = entry.copy(
                            permDigest = digest.first,
                            flagsDigest = digest.second,
                        )
                    }
                    AppGraph.db.snapshotStore.replaceAll(previous.values.toList())
                }
            }
            Result.success()
        } catch (e: Exception) {
            // v2.1.7: no retry chain; the 15 min poll retries.
            Result.success()
        }
    }
}

/**
 * Complete single-package check for installs, updates and
 * permission changes (Worker M): malware DB + intelligent
 * permission verification + behavior signals, then ALWAYS a
 * result — Safe notification, danger alert(s), or a calm
 * still-needs-attention summary — plus run history, Threat
 * History (Safe record), and an island result event.
 */
class PackageScanWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        return try {
            AppGraph.init(applicationContext)
            val pkg = inputData.getString(SmartRunScheduler.INPUT_PACKAGE)
                ?: return Result.failure()
            val settings = AppGraph.smartRunScheduler.settings()
            // Install checks depend only on scan-on-new-app, never on
            // the full-scan schedule. notifyOnDanger gates only the
            // notification, never this scan or its history record.
            if (!BackgroundSecurityGating.installChecksActive(settings)) return Result.success()
            if (pkg == applicationContext.packageName) return Result.success()
            com.appcontrol.pro.v2.platform.DangerNotifier.beginInstallScan(pkg)
            val installedApp = AppGraph.inventory.listApps()
                .firstOrNull { it.packageName == pkg }
            // Fresh-install vs update vs permission-change: the
            // trigger's kind wins; UNKNOWN derives from the
            // snapshot (unseen = fresh, moved version = update).
            val previousEntry = runCatching {
                AppGraph.db.snapshotStore.loadAll()[pkg]
            }.getOrNull()
            val requestedKind = InstallKind.fromStored(
                inputData.getString(SmartRunScheduler.INPUT_KIND),
            )
            val kind = if (requestedKind != InstallKind.UNKNOWN) {
                requestedKind
            } else {
                InstallScanLogic.deriveKind(
                    hadPreviousSnapshot = previousEntry != null,
                    versionChanged = previousEntry != null && installedApp != null &&
                        (previousEntry.versionCode != installedApp.versionCode ||
                            previousEntry.lastUpdateMs != installedApp.lastUpdateMs),
                    permissionOnly = false,
                )
            }
            val appLabel = installedApp?.label ?: runCatching {
                val pm = applicationContext.packageManager
                pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
            }.getOrDefault(pkg)
            val scannedVersionCode = installedApp?.versionCode ?: 0L
            val scannedLastUpdateMs = installedApp?.lastUpdateMs ?: 0L

            val visible = ScanGate.withLock {
                val found = AppGraph.scanEngine.scanPackage(pkg) { streamed ->
                    com.appcontrol.pro.v2.platform.DangerNotifier.onDangersAsync(
                        applicationContext, streamed, DangerSource.INSTALL_SCAN,
                    )
                }
                // Merge only policy-visible dangers (Worker M):
                // trusted / safe-listed / non-threat-marked
                // findings must never re-enter the report or
                // score through the install path.
                val visibleDangers = com.appcontrol.pro.v2.platform.DangerNotifier
                    .visibleDangers(applicationContext, found)
                DangerReportMerger.replacePackage(
                    AppGraph.db, pkg, visibleDangers,
                    safeListed = runCatching {
                        com.appcontrol.pro.v2.platform.SafeListStore(applicationContext)
                            .packages()
                    }.getOrDefault(emptySet()),
                )
                visibleDangers
            }
            // Final notify pass (dedupe vs the stream) + resolve this
            // package's dangers that are gone (clean update → no alarm,
            // and a future recurrence notifies again). The
            // package-scoped pass also completes the install
            // check inside DangerNotifier: the always-sent
            // result notification (Safe / danger alerts /
            // still-needs-attention, session-counted against the
            // stream) and the island result event.
            // v2.1.8 Problem 4: suppress the per-app Safe
            // card when this check came from a mass-diff
            // batch or a full scan is running (its progress
            // + completion summary cover the result). Danger
            // alerts always post.
            val suppressSafe = inputData.getBoolean(
                SmartRunScheduler.INPUT_SUPPRESS_SAFE, false,
            ) || ScanCoordinator.isActive()
            com.appcontrol.pro.v2.platform.DangerNotifier.onDangers(
                applicationContext, visible, DangerSource.INSTALL_SCAN,
                ResolveScope.Package(pkg),
                suppressSafeReport = suppressSafe,
            )
            // Record the targeted check ALWAYS (Worker M): even
            // when the app vanished mid-check, history shows the
            // check ran with its visible-threat count and kind.
            runCatching {
                RunHistoryStore(applicationContext).record(
                    RunHistoryEntry.targeted(
                        finishedMs = System.currentTimeMillis(),
                        packageName = pkg,
                        detail = appLabel,
                        threatsFound = visible.size,
                        installKind = kind,
                    ),
                )
            }.onFailure { Log.w(TAG, "Could not record targeted run", it) }
            // v2.1.4 (Workers I+M): a clean install/update
            // check also lands in Threat History as one
            // calm "checked · Safe" info record per
            // package. Dangers found by the check record
            // as normal danger rows via the notifier above.
            if (visible.isEmpty() && installedApp != null) {
                runCatching {
                    com.appcontrol.pro.v2.platform.DangerHistoryStore(
                        applicationContext,
                    ).recordInstallCheck(
                        packageName = pkg,
                        appLabel = appLabel,
                        versionCode = installedApp.versionCode,
                        isUpdate = kind == InstallKind.UPDATE ||
                            installedApp.lastUpdateMs > installedApp.firstInstallMs,
                        nowMs = System.currentTimeMillis(),
                    )
                }.onFailure {
                    Log.w(TAG, "Could not record install check", it)
                }
            }
            if (visible.isNotEmpty()) {
                FullScanExecution.runTargetedAutoRemoval(applicationContext, visible)
            }
            // Refresh the snapshot entry so the diff poll does not
            // re-trigger — including the permission/flag digests
            // (Worker M: dropping them blinded the next poll's
            // permission-change detection). Under ScanGate: a
            // concurrent full scan replaces the whole snapshot and
            // must not lose this entry (or vice versa).
            runCatching {
                ScanGate.withLock {
                    val apps = AppGraph.inventory.listApps()
                    val target = apps.filter { it.packageName == pkg }
                    val signals = AndroidAppSignalsProvider(
                        applicationContext, AppGraph.db.snapshotStore,
                    ).signalsFor(target)
                    val previous = AppGraph.db.snapshotStore.loadAll().toMutableMap()
                    for (app in target) {
                        val sig = signals[pkg]
                        previous[pkg] = com.appcontrol.pro.v2.domain.PackageSnapshotEntry(
                            packageName = pkg,
                            versionCode = app.versionCode,
                            firstInstallMs = app.firstInstallMs,
                            lastUpdateMs = app.lastUpdateMs,
                            signingDigest = sig?.signingDigest
                                ?: previous[pkg]?.signingDigest ?: "",
                            permDigest = sig?.let {
                                com.appcontrol.pro.v2.domain.SnapshotDigests
                                    .permDigest(it.grantedPermissions)
                            } ?: previous[pkg]?.permDigest ?: "",
                            flagsDigest = sig?.let {
                                com.appcontrol.pro.v2.domain.SnapshotDigests.flagsDigest(it)
                            } ?: previous[pkg]?.flagsDigest ?: "",
                        )
                    }
                    AppGraph.db.snapshotStore.replaceAll(previous.values.toList())
                }
            }
            // The package updated again while this check ran:
            // KEEP coalescing dropped that trigger, so re-check
            // the new version now (Worker M).
            val currentApp = runCatching {
                AppGraph.inventory.listApps().firstOrNull { it.packageName == pkg }
            }.getOrNull()
            if (currentApp != null &&
                (currentApp.versionCode != scannedVersionCode ||
                    currentApp.lastUpdateMs != scannedLastUpdateMs)
            ) {
                SmartRunScheduler.enqueuePackageScan(
                    applicationContext, pkg, InstallKind.UPDATE,
                )
            }
            Result.success()
        } catch (e: Exception) {
            // v2.1.7: at most one retry for a targeted check;
            // the diff poll re-triggers if the change persists.
            if (runAttemptCount < 1) Result.retry() else Result.failure()
        }
    }

    private companion object {
        const val TAG = "PackageScanWorker"
    }
}
