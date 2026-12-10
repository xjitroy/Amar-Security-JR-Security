package com.appcontrol.pro.v2

import android.content.Context
import com.appcontrol.pro.privileged.ShizukuManager
import com.appcontrol.pro.v2.data.AndroidUsageSignals
import com.appcontrol.pro.v2.data.AppInventory
import com.appcontrol.pro.v2.data.DnsManager
import com.appcontrol.pro.v2.data.ExtendedPrivilegedGateway
import com.appcontrol.pro.v2.data.FlowStore
import com.appcontrol.pro.v2.data.FlowStoreImpl
import com.appcontrol.pro.v2.data.PackageManagerAppInventory
import com.appcontrol.pro.v2.data.ShizukuPrivilegedGateway
import com.appcontrol.pro.v2.data.UsageSignals
import com.appcontrol.pro.v2.data.db.V2Db
import com.appcontrol.pro.v2.engine.SmartRunScheduler
import com.appcontrol.pro.v2.engine.SmartScanEngine
import com.appcontrol.pro.v2.network.TrackingController
import kotlinx.coroutines.launch

/**
 * Minimal manual dependency graph for v2. Initialized once from
 * [com.appcontrol.pro.AmarSecurityApp] and [com.appcontrol.pro.v2.platform.BootReceiver].
 */
object AppGraph {
    @Volatile
    private var initialized = false

    lateinit var appContext: Context
        private set
    lateinit var shizukuManager: ShizukuManager
        private set
    lateinit var gateway: ExtendedPrivilegedGateway
        private set
    lateinit var inventory: AppInventory
        private set
    lateinit var usageSignals: UsageSignals
        private set
    lateinit var db: V2Db
        private set
    lateinit var flowStore: FlowStore
        private set
    lateinit var dnsManager: DnsManager
        private set
    lateinit var scanEngine: SmartScanEngine
        private set
    lateinit var smartRunScheduler: SmartRunScheduler
        private set
    lateinit var tracking: TrackingController

    /** v2.1 unified engine: Global VPN egress over the same pipeline. */
    lateinit var egress: com.appcontrol.pro.v2.vpnmode.EgressController
        private set
    lateinit var tier0Reads: com.appcontrol.pro.v2.data.Tier0Reads
        private set
    lateinit var extendedUsage: com.appcontrol.pro.v2.platform.AndroidExtendedUsageSignals
        private set
    lateinit var offlineDbManager: com.appcontrol.pro.v2.offline.OfflineDbManager
        private set
    lateinit var offlineDbUpdater: com.appcontrol.pro.v2.offline.OfflineDbUpdater
        private set
    lateinit var offlineScanner: com.appcontrol.pro.v2.offline.OfflineScanner
        private set
    lateinit var permanentDelete: com.appcontrol.pro.v2.permanentdelete.PermanentDeleteController
        private set

    fun init(context: Context) {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            appContext = context.applicationContext
            shizukuManager = ShizukuManager(appContext)
            shizukuManager.register()
            gateway = ShizukuPrivilegedGateway(appContext, shizukuManager)
            inventory = PackageManagerAppInventory(appContext)
            db = V2Db(appContext)
            usageSignals = AndroidUsageSignals(appContext, gateway)
            flowStore = FlowStoreImpl(db)
            dnsManager = DnsManager(appContext, gateway)
            // v2.1 offline detection: DB manager/updater/scanner.
            offlineDbManager = com.appcontrol.pro.v2.offline.OfflineDbManager(appContext)
            offlineDbUpdater = com.appcontrol.pro.v2.offline.OfflineDbUpdater(appContext, offlineDbManager)
            offlineScanner = com.appcontrol.pro.v2.offline.OfflineScanner(
                appContext, offlineDbManager, db.offlineVerdictStore,
            )
            scanEngine = SmartScanEngine(
                appContext, inventory, usageSignals, gateway, flowStore, db,
                offlineScanner = offlineScanner,
            )
            smartRunScheduler = SmartRunScheduler(appContext, scanEngine, gateway, db)
            tracking = TrackingController(appContext, flowStore)
            // Monitoring auto-start is deferred to the IO launch
            // below (Worker M startup): the controller exists for
            // the first frame, the service start does not block it.
            egress = com.appcontrol.pro.v2.vpnmode.EgressController(appContext, tracking)
            // Wrong-country SECURITY ALERT (taxonomy): route the unified
            // engine's verification failures into the tiered notifier.
            com.appcontrol.pro.v2.vpnmode.VpnSecurityEvents.sink =
                com.appcontrol.pro.v2.vpnmode.VpnSecurityEvents.WrongCountrySink {
                    _, selectedName, detectedCode, ip, server ->
                    val actual = detectedCode?.let { code ->
                        java.util.Locale("", code).getDisplayCountry(java.util.Locale.ENGLISH)
                            .takeIf { it.isNotBlank() } ?: code
                    } ?: "an unknown country"
                    com.appcontrol.pro.v2.platform.DangerNotifier
                        .onVpnCountryMismatchAsync(
                            appContext,
                            expectedCountry = selectedName,
                            actualCountry = actual,
                            serverLabel = listOfNotNull(server, ip).joinToString(" · "),
                        )
                }
            com.appcontrol.pro.v2.vpnmode.VpnSecurityEvents.correctedSink = {
                com.appcontrol.pro.v2.platform.DangerNotifier
                    .onVpnCountryCorrectedAsync(appContext)
            }
            // Suspicious-activity trigger: a flagged-country destination from
            // Network Tracking queues an expedited scan of that app (Smart
            // Run Automatic mode + scan-on-suspicion, spec §7).
            tracking.onFlaggedDestination = { flow ->
                flow.packageName?.let { pkg ->
                    com.appcontrol.pro.v2.engine.SmartRunScheduler.enqueuePackageScan(appContext, pkg)
                }
            }
            // Live Monitoring Island wiring is deferred to the IO
            // launch below (Worker M startup); its toggle/state
            // machine stays separate from threat island alerts.
            tier0Reads = com.appcontrol.pro.v2.data.Tier0Reads(appContext, db)
            extendedUsage = com.appcontrol.pro.v2.platform.AndroidExtendedUsageSignals(
                appContext, db, shizukuProvider = { shizukuManager },
            )
            // Full-scan schedule (Jit, 8 Dec 00:13): arm the due-check
            // worker + targeted download scanning. Kept synchronous
            // (scan scheduling; the last-full-scan seeding below is
            // deferred, it only reads the stored report).
            // v2.1.7: cancel the legacy v1 automation periodic
            // work if an old install scheduled it (no v2 caller
            // arms it; an idle phone runs no such job).
            runCatching {
                androidx.work.WorkManager.getInstance(appContext)
                    .cancelUniqueWork("acp_automation_periodic")
            }
            runCatching {
                com.appcontrol.pro.v2.engine.FullScanScheduleWorker.enqueue(appContext)
            }
            runCatching {
                com.appcontrol.pro.v2.engine.DownloadScanWorker.enqueueOnOpen(appContext)
            }
            // DownloadWatcher.start is deferred to the IO launch
            // below (Worker M startup); the periodic download
            // scan above stays synchronous for boot reliability.
            // v2.1 Permanent Delete: free-space sanitization controller
            // (construction is synchronous; leftover cleanup deferred).
            permanentDelete =
                com.appcontrol.pro.v2.permanentdelete.PermanentDeleteController(appContext)
            initialized = true

            // v2.1.2 startup: everything below is periodic arming,
            // on-open update checks, seeding, and leftover cleanup —
            // none of it is needed for the first frame, and several
            // items touch disk (WorkManager, prefs, file cleanup).
            // Running them synchronously in Application.onCreate
            // delayed the first frame; they now run once on IO right
            // after init. Behavior is unchanged (same calls, same
            // runCatching isolation, still on every process start).
            kotlinx.coroutines.CoroutineScope(
                kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.IO,
            ).launch {
                // Monitoring defaults ON (Jit, 8 Dec 00:43):
                // auto-start when the user switch is on and VPN
                // consent exists (deferred off the first frame,
                // Worker M; same policy, same start call).
                runCatching {
                    if (com.appcontrol.pro.v2.platform.MonitoringPolicy.shouldAutoStart(
                            enabled = com.appcontrol.pro.v2.platform.MonitoringSettings
                                .isEnabled(appContext),
                            consentGranted = tracking.prepareIntent() == null,
                        )
                    ) {
                        tracking.start()
                    }
                }
                // Live Monitoring Island (v2.1.4 Worker K):
                // consumes the tracking observation stream +
                // live-traffic dangers.
                runCatching {
                    com.appcontrol.pro.v2.platform.LiveIsland.wire(appContext)
                }
                runCatching { com.appcontrol.pro.v2.engine.DownloadWatcher.start(appContext) }
                // v2.1.2: Self-Test was removed — cancel its jobs,
                // clear any persisted self-check danger, and delete
                // its stored runs/samples (idempotent upgrade cleanup).
                runCatching { LegacySelfTestCleanup.run(appContext) }
                // VPN server lists auto-update 2x daily (Jit, 8 Dec 00:39).
                runCatching {
                    com.appcontrol.pro.v2.vpnmode.EgressPoolRefreshWorker.enqueue(appContext)
                }
                // Seed the last full-scan time from the stored report
                // (upgrade path).
                runCatching {
                    val latest = db.latestScanReport()
                    if (latest != null) {
                        com.appcontrol.pro.v2.platform.ScanScheduleStore(appContext)
                            .seedLastFullScanIfAbsent(latest.scannedAtMs, latest.appsScanned)
                    }
                }
                // Behavior collection (6h) + threat-feed updates (24h).
                runCatching { com.appcontrol.pro.v2.behavior.BehaviorCollectScheduler.arm(appContext) }
                runCatching { com.appcontrol.pro.v2.feeds.FeedUpdateScheduler.arm(appContext) }
                runCatching { com.appcontrol.pro.v2.feeds.FeedUpdateScheduler.checkOnOpen(appContext) }
                // v2.1 offline DB: seed the starter pack, arm the daily
                // update, and check for updates on this app open.
                runCatching { com.appcontrol.pro.v2.offline.OfflineDbUpdateScheduler.arm(appContext) }
                runCatching { com.appcontrol.pro.v2.offline.OfflineDbUpdateScheduler.checkOnOpen(appContext) }
                runCatching { offlineDbManager.ensureSeeded() }
                // Permanent Delete cleanup-on-next-launch: removes temp
                // files if a previous process died mid-wipe
                // (prefix-guarded, Tier 0).
                runCatching { permanentDelete.cleanupLeftoversOnLaunch() }
            }
        }
    }
}
