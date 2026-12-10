package com.appcontrol.pro.v2.platform

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.appcontrol.pro.R
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.v2.AppGraph
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.OpResult
import com.appcontrol.pro.v2.engine.DangerModeAppInput
import com.appcontrol.pro.v2.engine.DangerModeExecutor
import com.appcontrol.pro.v2.engine.DangerModeMalwareStatus
import com.appcontrol.pro.v2.engine.DangerModeOps
import com.appcontrol.pro.v2.engine.DangerModePlan
import com.appcontrol.pro.v2.engine.DangerModePlanner
import com.appcontrol.pro.v2.engine.DangerModeProgress
import com.appcontrol.pro.v2.engine.DangerModeReport
import com.appcontrol.pro.v2.engine.DangerModeRestoreReport
import com.appcontrol.pro.v2.engine.DangerModeSnapshot
import com.appcontrol.pro.v2.engine.DangerModeSnapshotBuilder
import com.appcontrol.pro.v2.engine.RunHistoryEntry
import com.appcontrol.pro.v2.engine.ScanCoordinator
import com.appcontrol.pro.v2.engine.SystemAppClassifier
import com.appcontrol.pro.v2.engine.ThreatCategoryClassifier
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

/**
 * Android orchestration for Danger Mode (v2.1.4): prepares the
 * exact plan (fresh scan for a current malware list, inventory
 * + signals + background-data state), persists the snapshot
 * before anything changes, executes through the verified
 * Shizuku gateway, and records everything in History
 * ([DangerHistoryStore] outcomes, removal records, run
 * history). All heavy work runs on IO; the ViewModel only
 * mirrors progress into UI state.
 */
class DangerModeRunner(private val context: Context) {

    companion object {
        /** Connected must hold this long before a run may start. */
        const val STABLE_WINDOW_MS = 1_500L

        /** How long the start gate waits through Connecting. */
        const val STABLE_TIMEOUT_MS = 12_000L

        const val STABLE_POLL_MS = 150L

        /** Mid-run flap grace before declaring disconnection. */
        const val FLAP_GRACE_MS = 1_500L
    }

    private val appContext: Context = context.applicationContext
    private val store = DangerModeStore(appContext)
    private val executor = DangerModeExecutor(GatewayDangerModeOps(appContext))

    /** A prepared plan + its snapshot, ready for confirmation. */
    data class Prepared(
        val plan: DangerModePlan,
        val snapshot: DangerModeSnapshot,
        val malwareDangers: List<Danger>,
        /** True when the fresh scan failed and the malware list is older. */
        val malwareListStale: Boolean,
    )

    sealed interface PrepareResult {
        data class Ready(val prepared: Prepared) : PrepareResult
        data class Failed(val reason: String) : PrepareResult
    }

    fun shizukuConnected(): Boolean =
        AppGraph.shizukuManager.isServiceBound()

    /**
     * Stable-connection gate (Worker L coordination): Danger
     * Mode never starts on a flapping/uncertain connection.
     * Requires the UserService to be actually bound
     * ([com.appcontrol.pro.privileged.ShizukuManager.isServiceBound])
     * continuously for [STABLE_WINDOW_MS]. The published UI
     * status deliberately holds Connected through the
     * flap-grace window, so it must not gate this: a held
     * Connected with no bound service resets the window and
     * keeps waiting (the UI shows the connecting treatment
     * meanwhile) up to [STABLE_TIMEOUT_MS]; any settled
     * non-connected state fails at once.
     */
    suspend fun awaitStableShizuku(): Boolean {
        val deadline = System.currentTimeMillis() + STABLE_TIMEOUT_MS
        var connectedSince: Long? = null
        while (System.currentTimeMillis() < deadline) {
            val manager = AppGraph.shizukuManager
            when {
                manager.isServiceBound() -> {
                    val since = connectedSince
                        ?: System.currentTimeMillis().also { connectedSince = it }
                    if (System.currentTimeMillis() - since >= STABLE_WINDOW_MS) {
                        return true
                    }
                }
                manager.status.value is ShizukuStatus.Connecting ||
                    manager.status.value is ShizukuStatus.Connected ->
                    connectedSince = null
                else -> return false
            }
            kotlinx.coroutines.delay(STABLE_POLL_MS)
        }
        return AppGraph.shizukuManager.isServiceBound() &&
            connectedSince != null
    }

    fun activeSnapshot(): DangerModeSnapshot? = store.loadSnapshot()

    fun lastReport(): DangerModeReport? = store.loadReport()

    fun lastRestoreReport(): DangerModeRestoreReport? = store.loadRestoreReport()

    /**
     * Builds the exact plan. Runs a fresh full scan first (via
     * [ScanCoordinator], single-flight) so the malware list is
     * current; if that scan fails, the previous report's list
     * is used and flagged stale in the confirmation.
     */
    suspend fun prepare(): PrepareResult = withContext(Dispatchers.IO) {
        if (!awaitStableShizuku()) {
            return@withContext PrepareResult.Failed(
                appContext.getString(R.string.v214h_shizuku_required),
            )
        }
        var malwareListStale = false
        val runId = ScanCoordinator.requestScan(ScanCoordinator.Trigger.MANUAL)
        val terminal = ScanCoordinator.awaitTerminal(runId)
        if (terminal is ScanCoordinator.RunState.Failed) {
            malwareListStale = true
        }
        val report = runCatching { AppGraph.db.latestScanReport() }.getOrNull()
        if (report == null) malwareListStale = true
        val malwareDangers = report?.dangers.orEmpty().filter { danger ->
            danger.app != null && ThreatCategoryClassifier.isMalware(danger)
        }
        val malwareByPkg = malwareDangers.groupBy { it.app!!.packageName }
            .mapValues { (_, dangers) -> dangers.first() }

        val apps = runCatching { AppGraph.inventory.listApps() }.getOrElse {
            return@withContext PrepareResult.Failed(
                appContext.getString(R.string.v214h_prepare_failed),
            )
        }
        val signals = runCatching {
            AndroidAppSignalsProvider(appContext, AppGraph.db.snapshotStore)
                .signalsFor(apps)
        }.getOrDefault(emptyMap())
        // Background-data state must be known exactly, or the
        // snapshot could unrestrict apps that were restricted
        // before Danger Mode. Unknown → prepare fails honestly.
        val restrictedUids = runCatching {
            AppGraph.gateway.readBgDataRestrictedUids()
        }.getOrNull() ?: return@withContext PrepareResult.Failed(
            appContext.getString(R.string.v214h_prepare_failed),
        )
        val adminByPkg = activeAdminComponentsByPackage()
        // Every other permission surface (Jit 10:08): app-links
        // state, accessibility / notification-listener bindings,
        // and the curated app-op set — read exactly, or the
        // planner marks the surface unreadable instead of
        // guessing.
        val accessibilityByPkg = secureComponentsByPackage(
            android.provider.Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
        )
        val listenersByPkg = secureComponentsByPackage("enabled_notification_listeners")
        val supportedOps = probeSupportedOps()
        val appOpsByPkg = readAppOpsAllowed(apps, supportedOps)
        val appOpsExplicitByPkg = readAppOpsExplicitlyAllowed(apps, supportedOps)
        val pipPackages = pictureInPicturePackages(apps)
        val appLinksByPkg = readAppLinksStates(apps)
        val inputs = apps.map { app ->
            val links = appLinksByPkg[app.packageName]
            DangerModeAppInput(
                app = app,
                signals = signals[app.packageName],
                systemClass = SystemAppClassifier.classOf(app, signals[app.packageName]),
                malwareDanger = malwareByPkg[app.packageName],
                bgDataRestricted = app.uid in restrictedUids,
                adminComponents = adminByPkg[app.packageName].orEmpty(),
                appLinksAllowed = links?.allowed,
                appLinksReadable = links?.readable ?: true,
                accessibilityComponents = accessibilityByPkg[app.packageName].orEmpty(),
                notificationListenerComponents = listenersByPkg[app.packageName].orEmpty(),
                appOpsAllowed = appOpsByPkg[app.packageName].orEmpty(),
                appOpsExplicitlyAllowed = appOpsExplicitByPkg[app.packageName].orEmpty(),
                supportsPip = app.packageName in pipPackages,
            )
        }
        val nowMs = System.currentTimeMillis()
        val plan = DangerModePlanner.plan(
            inputs = inputs,
            trustedList = TrustedAppsStore.list(appContext),
            shizukuConnected = shizukuConnected(),
            malwareScanMs = report?.scannedAtMs,
            nowMs = nowMs,
            // Safe List (Worker J): safe-listed apps are fully
            // exempt unless malware-matched (planner enforces).
            safeList = SafeListStore(appContext).packages(),
            supportedOps = supportedOps,
        )
        val snapshot = DangerModeSnapshotBuilder.build(plan, inputs, nowMs)
        PrepareResult.Ready(
            Prepared(
                plan = plan,
                snapshot = snapshot,
                malwareDangers = malwareDangers,
                malwareListStale = malwareListStale,
            ),
        )
    }

    /**
     * Executes a confirmed plan. The snapshot is persisted
     * first; if that write fails, nothing executes. Malware
     * detections are recorded in History before execution and
     * their outcomes (Deleted / Contained) after it.
     */
    suspend fun execute(
        prepared: Prepared,
        onProgress: (DangerModeProgress) -> Unit,
        isCancelled: () -> Boolean,
        onItemResult: (com.appcontrol.pro.v2.engine.DangerModeItemResult) -> Unit = {},
        onMalwareOutcome: (com.appcontrol.pro.v2.engine.DangerModeMalwareOutcome) -> Unit = {},
        resume: com.appcontrol.pro.v2.engine.DangerModeResume? = null,
        resumeSnapshot: DangerModeSnapshot? = null,
    ): DangerModeReport = withContext(Dispatchers.IO) {
        val plan = prepared.plan
        // Resume after a kill (Jit, 9 Dec 2026): the
        // ORIGINAL snapshot stays the restore truth; the
        // re-prepared snapshot (post-partial state) is never
        // written over it.
        val snapshot = resumeSnapshot ?: prepared.snapshot
        // Re-gate on the stable connection at run start: the
        // plan may have been prepared minutes ago, and a run
        // must never start on a flapping connection.
        if (!awaitStableShizuku()) {
            val report = DangerModeReport(
                snapshotId = snapshot.id,
                startedMs = System.currentTimeMillis(),
                finishedMs = System.currentTimeMillis(),
                cancelled = false,
                interrupted = false,
                blockedNoShizuku = true,
                counts = plan.counts,
                items = emptyList(),
                malware = emptyList(),
                exemptions = plan.exemptions,
                skipSummaries = plan.skipSummaries,
            )
            store.saveReport(report)
            return@withContext report
        }
        if (resumeSnapshot == null && !store.saveSnapshot(snapshot)) {
            // Without a durable snapshot the lockdown would not
            // be reversible — refuse to run.
            val report = DangerModeReport(
                snapshotId = snapshot.id,
                startedMs = System.currentTimeMillis(),
                finishedMs = System.currentTimeMillis(),
                cancelled = false,
                interrupted = false,
                blockedNoShizuku = false,
                snapshotFailed = true,
                counts = plan.counts,
                items = emptyList(),
                malware = emptyList(),
                exemptions = plan.exemptions,
                skipSummaries = plan.skipSummaries,
            )
            store.saveReport(report)
            return@withContext report
        }
        val history = DangerHistoryStore(appContext)
        if (prepared.malwareDangers.isNotEmpty()) {
            history.record(prepared.malwareDangers, System.currentTimeMillis())
        }
        val report = executor.execute(
            plan, snapshot, onProgress, isCancelled,
            onItemResult, onMalwareOutcome, resume,
        )
        recordOutcomes(report, prepared.malwareDangers)
        store.saveReport(report)
        report
    }

    /** Restores from the active snapshot with readback verification. */
    suspend fun restore(
        onProgress: (DangerModeProgress) -> Unit,
        isCancelled: () -> Boolean,
        onItemResult: (com.appcontrol.pro.v2.engine.DangerModeItemResult) -> Unit = {},
        resume: com.appcontrol.pro.v2.engine.DangerModeResume? = null,
    ): DangerModeRestoreReport? = withContext(Dispatchers.IO) {
        val snapshot = store.loadSnapshot() ?: return@withContext null
        if (!awaitStableShizuku()) {
            val blocked = DangerModeRestoreReport(
                snapshotId = snapshot.id,
                startedMs = System.currentTimeMillis(),
                finishedMs = System.currentTimeMillis(),
                cancelled = false,
                blockedNoShizuku = true,
                items = emptyList(),
                deletedApps = emptyList(),
                manualSteps = emptyList(),
            )
            store.saveRestoreReport(blocked)
            return@withContext blocked
        }
        val report = executor.restore(
            snapshot, onProgress, isCancelled, onItemResult, resume,
        )
        store.saveRestoreReport(report)
        if (report.fullyRestored) {
            store.clearSnapshot()
            // Contained malware is live again once re-enabled:
            // its history outcome returns to Active honestly.
            val containedIds = snapshot.entries
                .filter {
                    it.malwareAction ==
                        com.appcontrol.pro.v2.engine.DangerModeMalwareAction.CONTAIN
                }
                .mapNotNull { it.malwareDangerId }
            if (containedIds.isNotEmpty()) {
                DangerHistoryStore(appContext)
                    .markReactivated(containedIds, System.currentTimeMillis())
            }
        } else {
            store.saveSnapshot(snapshot.copy(restoredMs = report.finishedMs))
        }
        RunHistoryStore(appContext).record(
            RunHistoryEntry.dangerModeRestore(
                finishedMs = report.finishedMs,
                appsChecked = snapshot.entries.size,
                fullyRestored = report.fullyRestored,
                detail = restoreDetail(report),
            ),
        )
        report
    }

    private suspend fun recordOutcomes(
        report: DangerModeReport,
        malwareDangers: List<Danger>,
    ) {
        val history = DangerHistoryStore(appContext)
        val nowMs = report.finishedMs
        val deletedIds = report.malware
            .filter { it.status == DangerModeMalwareStatus.DELETED }
            .mapNotNull { it.dangerId }
        val containedIds = report.malware
            .filter { it.status == DangerModeMalwareStatus.CONTAINED }
            .mapNotNull { it.dangerId }
        if (deletedIds.isNotEmpty()) history.markDeleted(deletedIds, nowMs)
        if (containedIds.isNotEmpty()) history.markContained(containedIds, nowMs)

        val dangersByPkg = malwareDangers.associateBy { it.app!!.packageName }
        for (outcome in report.malware) {
            val danger = dangersByPkg[outcome.packageName]
            val detection = danger?.let { "${it.title}. ${it.evidence}" }
                ?: outcome.detectionTitle.orEmpty()
            val whenLabel = DateFormat.getDateTimeInstance(
                DateFormat.MEDIUM, DateFormat.SHORT,
            ).format(Date(outcome.atMs))
            val (kind, detail) = when (outcome.status) {
                DangerModeMalwareStatus.DELETED -> RemovalActions.KIND_UNINSTALLED to
                    "Danger Mode deleted this app. Detection: $detection " +
                    "Deleted: $whenLabel."
                DangerModeMalwareStatus.CONTAINED -> RemovalActions.KIND_CONTAINED to
                    "Danger Mode contained this system malware (cannot be removed): " +
                    "${outcome.detail}. Detection: $detection Contained: $whenLabel."
                DangerModeMalwareStatus.FAILED -> RemovalActions.KIND_FAILED to
                    "Danger Mode could not delete or contain this malware: " +
                    "${outcome.detail}. Detection: $detection"
                DangerModeMalwareStatus.NOTICE_ONLY -> RemovalActions.KIND_SKIPPED to
                    "Danger Mode left this app in place: ${outcome.detail}. " +
                    "Detection: $detection"
            }
            runCatching {
                AppGraph.db.removalStore.record(
                    packageName = outcome.packageName,
                    label = outcome.label,
                    kind = kind,
                    detail = detail,
                    removedAtMs = outcome.atMs,
                )
            }
        }
        RunHistoryStore(appContext).record(
            RunHistoryEntry.dangerMode(
                finishedMs = report.finishedMs,
                appsChecked = report.counts.totalApps,
                malwareFound = report.malware.size,
                partial = report.isPartial || report.blockedNoShizuku,
                detail = lockdownDetail(report),
            ),
        )
    }

    private fun lockdownDetail(report: DangerModeReport): String {
        val c = report.counts
        return appContext.getString(
            R.string.v214h_run_detail_fmt,
            report.doneCount(com.appcontrol.pro.v2.engine.DangerModeCategory.BACKGROUND_DATA),
            report.doneCount(com.appcontrol.pro.v2.engine.DangerModeCategory.PERMISSIONS),
            report.deletedMalware.size,
            report.containedMalware.size,
            c.exemptApps,
        )
    }

    private fun restoreDetail(report: DangerModeRestoreReport): String =
        appContext.getString(
            R.string.v214h_restore_run_detail_fmt,
            report.doneCount(com.appcontrol.pro.v2.engine.DangerModeCategory.PERMISSIONS),
            report.deletedApps.size,
            report.manualSteps.size,
        )

    /** Flattened components of one secure list setting, grouped by package. */
    private fun secureComponentsByPackage(listKey: String): Map<String, List<String>> =
        runCatching {
            android.provider.Settings.Secure.getString(appContext.contentResolver, listKey)
                ?.split(':')
                ?.mapNotNull { ComponentName.unflattenFromString(it.trim()) }
                ?.groupBy { it.packageName }
                ?.mapValues { (_, components) -> components.map { it.flattenToString() } }
                .orEmpty()
        }.getOrDefault(emptyMap())

    /**
     * Probes which curated app-ops this Android version
     * exposes: an unknown op string throws in strOpToOp, so a
     * clean check against our own package proves support.
     */
    private fun probeSupportedOps(): Set<String> {
        val appOps = appContext.getSystemService(android.app.AppOpsManager::class.java)
            ?: return emptySet()
        val ownUid = android.os.Process.myUid()
        val ownPkg = appContext.packageName
        return com.appcontrol.pro.v2.engine.DangerModeAppOps.ALL_OPS.filter { op ->
            runCatching {
                appOps.checkOpNoThrow(op, ownUid, ownPkg)
                true
            }.getOrDefault(false)
        }.toSet()
    }

    /** Effectively-allowed curated app-ops per package (local AppOps reads). */
    private fun readAppOpsAllowed(
        apps: List<com.appcontrol.pro.v2.domain.AppRef>,
        supportedOps: Set<String>,
    ): Map<String, Set<String>> {
        val appOps = appContext.getSystemService(android.app.AppOpsManager::class.java)
            ?: return emptyMap()
        return apps.associate { app ->
            app.packageName to supportedOps.filter { op ->
                runCatching {
                    appOps.checkOpNoThrow(op, app.uid, app.packageName) ==
                        android.app.AppOpsManager.MODE_ALLOWED
                }.getOrDefault(false)
            }.toSet()
        }
    }

    /** Explicitly-allowed (mode == ALLOW, not default) curated app-ops. */
    private fun readAppOpsExplicitlyAllowed(
        apps: List<com.appcontrol.pro.v2.domain.AppRef>,
        supportedOps: Set<String>,
    ): Map<String, Set<String>> {
        val appOps = appContext.getSystemService(android.app.AppOpsManager::class.java)
            ?: return emptyMap()
        return apps.associate { app ->
            app.packageName to supportedOps.filter { op ->
                runCatching {
                    appOps.unsafeCheckOpNoThrow(op, app.uid, app.packageName) ==
                        android.app.AppOpsManager.MODE_ALLOWED
                }.getOrDefault(false)
            }.toSet()
        }
    }

    /**
     * Packages declaring picture-in-picture support on any
     * activity. ActivityInfo.supportsPictureInPicture() is a
     * hidden API, so it is reached reflectively; when the
     * platform blocks it, the planner falls back to explicit
     * PiP app-op allows (see DangerModeAppInput).
     */
    private fun pictureInPicturePackages(
        apps: List<com.appcontrol.pro.v2.domain.AppRef>,
    ): Set<String> {
        val pm = appContext.packageManager
        val supportsPip = runCatching {
            android.content.pm.ActivityInfo::class.java
                .getMethod("supportsPictureInPicture")
        }.getOrNull() ?: return emptySet()
        return apps.mapNotNull { app ->
            runCatching {
                val flags = PackageManager.GET_ACTIVITIES
                val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(
                        app.packageName,
                        PackageManager.PackageInfoFlags.of(flags.toLong()),
                    )
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(app.packageName, flags)
                }
                if (info.activities?.any {
                        supportsPip.invoke(it) == true
                    } == true
                ) {
                    app.packageName
                } else {
                    null
                }
            }.getOrNull()
        }.toSet()
    }

    private data class AppLinksState(val allowed: Boolean?, val readable: Boolean)

    /**
     * App-links state per package. Android 12+: local
     * DomainVerificationManager reads (null = no app links).
     * Android 11: legacy shell reads, limited to apps that
     * declare domain URLs so prepare stays fast.
     */
    private suspend fun readAppLinksStates(
        apps: List<com.appcontrol.pro.v2.domain.AppRef>,
    ): Map<String, AppLinksState> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val manager = appContext.getSystemService(
                android.content.pm.verify.domain.DomainVerificationManager::class.java,
            )
            return apps.associate { app ->
                app.packageName to runCatching {
                    AppLinksState(
                        allowed = manager
                            ?.getDomainVerificationUserState(app.packageName)
                            ?.isLinkHandlingAllowed,
                        readable = manager != null,
                    )
                }.getOrElse { AppLinksState(allowed = null, readable = false) }
            }
        }
        // Android 11 legacy path: one shell read per app.
        // Apps without domain URLs read back "undefined"
        // (allowed=true by the legacy mapping), which would
        // over-plan; limit to apps whose VIEW/BROWSABLE
        // resolution proves domain handling is irrelevant —
        // instead, treat only explicit "always" as on and
        // "never"/"ask" as off via the gateway mapping, and
        // accept the legacy imprecision on API 30 only.
        return apps.associate { app ->
            val allowed = AppGraph.gateway.readAppLinksAllowed(app.packageName)
            app.packageName to AppLinksState(
                allowed = allowed,
                readable = allowed != null,
            )
        }
    }

    private fun activeAdminComponentsByPackage(): Map<String, List<String>> =
        runCatching {
            val dpm = appContext.getSystemService(DevicePolicyManager::class.java)
            dpm?.activeAdmins.orEmpty()
                .groupBy { it.packageName }
                .mapValues { (_, components) ->
                    components.map { it.flattenToString() }
                }
        }.getOrDefault(emptyMap())
}

/** [DangerModeOps] over the verified Shizuku gateway. */
private class GatewayDangerModeOps(
    private val context: Context,
) : DangerModeOps {

    private val gateway get() = AppGraph.gateway

    /**
     * Mid-run connection check with flap grace: a brief
     * service loss/rebind during execution must not abort
     * the run, so an unbound read waits up to
     * [FLAP_GRACE_MS] for the service to bind again before
     * reporting disconnected (the executor then stops
     * honestly at the category boundary). Reads the true
     * bound-service seam, not the grace-held UI status.
     */
    override suspend fun isShizukuConnected(): Boolean {
        if (AppGraph.shizukuManager.isServiceBound()) {
            return true
        }
        val deadline = System.currentTimeMillis() + DangerModeRunner.FLAP_GRACE_MS
        while (System.currentTimeMillis() < deadline) {
            kotlinx.coroutines.delay(150L)
            if (AppGraph.shizukuManager.isServiceBound()) {
                return true
            }
        }
        return false
    }

    override suspend fun setBgDataRestricted(uid: Int, restricted: Boolean): OpResult =
        gateway.setBgDataRestricted(uid, restricted)

    /** H-12 residual: report failure lines in the in-app language. */
    override suspend fun failureText(
        kind: com.appcontrol.pro.v2.engine.DangerModeFailureText,
    ): String = context.getString(
        when (kind) {
            com.appcontrol.pro.v2.engine.DangerModeFailureText.CHANGE_FAILED ->
                R.string.v214h_change_failed
            com.appcontrol.pro.v2.engine.DangerModeFailureText.CHANGE_UNCONFIRMED ->
                R.string.v214h_change_unconfirmed
            com.appcontrol.pro.v2.engine.DangerModeFailureText.DELETE_UNCONFIRMED ->
                R.string.v214h_delete_unconfirmed
        },
    )

    override suspend fun revokePermission(pkg: String, permission: String): OpResult =
        gateway.revokePermissions(pkg, listOf(permission))

    override suspend fun grantPermission(pkg: String, permission: String): OpResult =
        gateway.grantPermissions(pkg, listOf(permission))

    override suspend fun setSpecialAccess(
        pkg: String,
        permission: String,
        allowed: Boolean,
    ): OpResult = gateway.setSpecialAccess(pkg, permission, allowed)

    override suspend fun removeDeviceAdmin(component: String): OpResult {
        val parsed = ComponentName.unflattenFromString(component)
            ?: return OpResult.Failed("Invalid device-admin component: $component")
        return gateway.removeActiveAdmin(parsed)
    }

    override suspend fun uninstallApp(pkg: String): OpResult = gateway.uninstallApp(pkg)

    override suspend fun disableApp(pkg: String): OpResult = gateway.disableApp(pkg)

    override suspend fun enableApp(pkg: String): OpResult = gateway.enableApp(pkg)

    override suspend fun forceStop(pkg: String): OpResult = gateway.forceStop(pkg)

    override suspend fun isInstalled(pkg: String): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            context.packageManager.getPackageInfo(pkg, 0)
            true
        }.getOrDefault(false)
    }

    override suspend fun isEnabled(pkg: String): Boolean? = withContext(Dispatchers.IO) {
        runCatching {
            context.packageManager.getApplicationInfo(pkg, 0).enabled
        }.getOrNull()
    }

    override suspend fun readGrantedPermissions(pkg: String): Set<String>? =
        withContext(Dispatchers.IO) {
            runCatching {
                val pm = context.packageManager
                val flags = PackageManager.GET_PERMISSIONS
                val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags.toLong()))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, flags)
                }
                val requested = pi.requestedPermissions?.toList().orEmpty()
                val reqFlags = pi.requestedPermissionsFlags
                requested.filterIndexed { idx, _ ->
                    reqFlags != null && idx < reqFlags.size &&
                        (reqFlags[idx] and
                            android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
                }.toSet()
            }.getOrNull()
        }

    override suspend fun setAppLinksAllowed(pkg: String, allowed: Boolean): OpResult =
        gateway.setAppLinksAllowed(pkg, allowed)

    override suspend fun readAppLinksAllowed(pkg: String): Boolean? =
        gateway.readAppLinksAllowed(pkg)

    override suspend fun setAppOp(pkg: String, op: String, allowed: Boolean): OpResult =
        gateway.setAppOpMode(pkg, op, allowed)

    override suspend fun setAccessibilityEnabled(
        pkg: String,
        components: List<String>,
        enabled: Boolean,
    ): OpResult = gateway.setAccessibilityEnabled(pkg, components, enabled)

    override suspend fun setNotificationListenerEnabled(
        pkg: String,
        components: List<String>,
        enabled: Boolean,
    ): OpResult = gateway.setNotificationListenerEnabled(pkg, components, enabled)
}
