package com.appcontrol.pro.v2.engine

import android.content.Context
import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.v2.data.AppInventory
import com.appcontrol.pro.v2.data.AppSignalsProvider
import com.appcontrol.pro.v2.data.ApkHasher
import com.appcontrol.pro.v2.data.Clock
import com.appcontrol.pro.v2.data.DevicePostureProvider
import com.appcontrol.pro.v2.data.FlowStore
import com.appcontrol.pro.v2.data.PrivilegedGateway
import com.appcontrol.pro.v2.data.RustFinding
import com.appcontrol.pro.v2.data.RustScanner
import com.appcontrol.pro.v2.data.SystemClock
import com.appcontrol.pro.v2.data.UsageSignals
import com.appcontrol.pro.v2.data.db.ScanStore
import com.appcontrol.pro.v2.data.db.SnapshotStore
import com.appcontrol.pro.v2.data.db.V2Db
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.DevicePosture
import com.appcontrol.pro.v2.domain.PackageSnapshotEntry
import com.appcontrol.pro.v2.domain.ScanReport
import com.appcontrol.pro.v2.offline.OfflineScanner
import com.appcontrol.pro.v2.platform.AndroidAppSignalsProvider
import com.appcontrol.pro.v2.platform.AndroidDevicePostureProvider
import com.appcontrol.pro.v2.platform.AndroidExtendedUsageSignals
import com.appcontrol.pro.v2.platform.RustScannerImpl
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.withContext

/** Extended usage detail seam (feasibility §7); faked in unit tests. */
interface ExtendedUsageSignals {
    suspend fun dataBytes7d(uid: Int): Pair<Long?, Long?>
    suspend fun lastUsedMs(pkg: String): Long?
    suspend fun notificationRates(pkg: String): Pair<Double?, Double?>

    /** Batch form of [notificationRates]: one store query for all packages. */
    suspend fun notificationRatesFor(
        packages: List<String>,
    ): Map<String, Pair<Double?, Double?>> =
        packages.associateWith { notificationRates(it) }

    suspend fun wakelockMinutesPer24h(uid: Int): Double?
    suspend fun alarmWakeupsPerDay(pkg: String): Double?
    fun isBatteryWhitelisted(pkg: String): Boolean
    fun hasUsageAccess(): Boolean
}

enum class ScanPhase { HEURISTICS, DONE }

/** One progressive scan emission (heuristic report first, offline findings stream in). */
data class ScanUpdate(
    val report: ScanReport,
    val phase: ScanPhase,
    val progressLabel: String,
    /** Apps checked so far / total apps (per-app progress, Jit 23:42). */
    val checkedCount: Int = 0,
    val totalCount: Int = 0,
    /** App being checked right now (v2.1.2 live progress); null between stages. */
    val currentApp: String? = null,
)

/**
 * Smart Scan engine (v2-spec.md, contracts.md §4).
 *
 * Orchestration: inventory → per-app signals (local rules + Rust scanner
 * JSON) → flagged-country destinations (FlowStore) → excess-usage checks
 * (feasibility §7 thresholds) → device posture → offline malware engine
 * (YARA-X + hash/indicator databases) → behavior engine → dangers-only
 * [ScanReport] scored by [ScoreEngine].
 *
 * Robustness (v1 audit): all heavy work runs on Dispatchers.IO/Default
 * (B16); every signal source is wrapped so failures degrade to a partial
 * report with an honest note instead of crashing (B17); has_launcher and
 * previous signing digests come from direct computation + the persisted
 * snapshot (B18). Detection is fully on-device (v2.1.1: no external
 * lookup service, no API keys) — the scan completes fully offline.
 */
class SmartScanEngine internal constructor(private val deps: Deps) {

    // Thermal pacing (Jit, 19:20 IST): full scans complete
    // without heating problems. Built from the app context when
    // present; unit tests without one get a cool no-op pacer.
    private val thermalPacer: ThermalPacer = deps.appContext
        ?.let { ThermalPacer.android(it) }
        ?: ThermalPacer(statusProvider = { ThermalPacer.STATUS_NONE })

    data class Deps(
        val inventory: AppInventory,
        val usageSignals: UsageSignals,
        val gateway: PrivilegedGateway?,
        val flowStore: FlowStore,
        val signalsProvider: AppSignalsProvider,
        val postureProvider: DevicePostureProvider,
        val rustScanner: RustScanner?,
        val extendedUsage: ExtendedUsageSignals?,
        val flaggedCountries: suspend () -> Set<String>,
        /**
         * v2.1.6 per-app country exceptions (Always Allow):
         * (package, country) pairs the user allowed. Excepted
         * flows never raise flagged-country dangers.
         */
        val appCountryAllows: () -> Set<Pair<String, String>> = { emptySet() },
        val scanStore: ScanStore?,
        val snapshotStore: SnapshotStore?,
        val clock: Clock = SystemClock,
        val ownPackage: String = "com.appcontrol.pro",
        /** App context for behavior-engine merge; null in unit tests. */
        val appContext: Context? = null,
        /** v2.1 offline engine; null in unit tests without the native lib. */
        val offlineScanner: OfflineScanner? = null,
        /** v2.1.1 non-threat marks (false-positive suppression). */
        val nonThreatMarks: () -> List<NonThreatMark> = { emptyList() },
        /** v2.1.1 current APK SHA-256 per package (non-threat safeguard). */
        val apkSha256: suspend (String) -> String? = { null },
        /** v2.1.1 Shizuku connected → system apps are changeable. */
        val shizukuChangeable: () -> Boolean = { false },
        /**
         * v2.1.2 trusted-apps seam: verified trusted apps (official
         * signer list) keep their permission exemption in the OEM
         * policy. Kept for the OEM policy/tests; the full verdict
         * seam below drives the trusted pass.
         */
        val trustedPermissionExempt: (AppRef, AppSignals?) -> Boolean = { _, _ -> false },
        /**
         * v2.1.2 trusted-apps rule (Jit 8 Dec 2026 01:25): trust
         * verdict per app from the curated package + signer-cert
         * list ([TrustedList]). Defaults to UNTRUSTED (no
         * exemption) in unit tests that do not wire it.
         */
        val trustedVerdict: (AppRef, AppSignals?) -> TrustedVerdict =
            { _, _ -> TrustedVerdict.UNTRUSTED },
        /** Display name of the impersonated app for spoof wording. */
        val trustedName: (String) -> String? = { null },
        /**
         * v2.1.4 device capabilities for real-actionability
         * decisions (Shizuku state, per-app network toggles,
         * protection engine). Defaults to the conservative set.
         */
        val deviceCapabilities: () -> DeviceCapabilities = { DeviceCapabilities.DEFAULT },
        /**
         * v2.1.4 Safe List seam (Worker J owns the store/API):
         * packages the user safe-listed. Permission findings on
         * them become info records (no danger, no deduction, no
         * removal prompts); malware stays absolute
         * ([SafeListPolicy]). Defaults to empty until J wires
         * the store here.
         */
        val safeListedPackages: () -> Set<String> = { emptySet() },
        val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
        val defaultDispatcher: CoroutineDispatcher = Dispatchers.Default,
    )

    /** AppGraph wiring (contracts order). */
    constructor(
        context: Context,
        inventory: AppInventory,
        usageSignals: UsageSignals,
        gateway: PrivilegedGateway,
        flowStore: FlowStore,
        db: V2Db,
        offlineScanner: OfflineScanner? = null,
    ) : this(
        Deps(
            inventory = inventory,
            usageSignals = usageSignals,
            gateway = gateway,
            flowStore = flowStore,
            signalsProvider = AndroidAppSignalsProvider(context, db.snapshotStore),
            postureProvider = AndroidDevicePostureProvider(context),
            rustScanner = RustScannerImpl(),
            extendedUsage = ExtendedUsageAdapter(
                AndroidExtendedUsageSignals(
                    context, db,
                    shizukuProvider = ::appGraphShizukuManager,
                ),
            ),
            flaggedCountries = { SmartRunSettingsStore(context).flaggedCountries() },
            appCountryAllows = ::appGraphCountryAllows,
            scanStore = db.scanStore,
            snapshotStore = db.snapshotStore,
            appContext = context.applicationContext,
            offlineScanner = offlineScanner,
            nonThreatMarks = {
                com.appcontrol.pro.v2.platform.NonThreatStore(context).load()
            },
            // v2.1.4 Safe List (Worker J): permission findings on
            // safe-listed apps become info records; malware stays
            // absolute (SafeListPolicy, wired by Worker E).
            safeListedPackages = {
                com.appcontrol.pro.v2.platform.SafeListStore(context).packages()
            },
            apkSha256 = { pkg ->
                withContext(Dispatchers.IO) {
                    runCatching {
                        val sourceDir = context.packageManager
                            .getApplicationInfo(pkg, 0).sourceDir
                        com.appcontrol.pro.v2.data.ApkHashing
                            .sha256Hex(java.io.File(sourceDir))
                    }.getOrNull()
                }
            },
            shizukuChangeable = {
                appGraphShizukuManager()?.status?.value is ShizukuStatus.Connected
            },
            trustedVerdict = { app, sig ->
                com.appcontrol.pro.v2.platform.TrustedAppsStore.verdict(
                    context,
                    app.packageName,
                    sig?.signingCertSha256s.orEmpty(),
                    app.isSystem,
                )
            },
            trustedName = { pkg ->
                com.appcontrol.pro.v2.platform.TrustedAppsStore
                    .trustedName(context, pkg)
            },
            deviceCapabilities = {
                com.appcontrol.pro.v2.data.SettingsDeepLinks
                    .deviceCapabilities(
                        context,
                        shizukuConnected =
                            appGraphShizukuManager()?.status?.value is ShizukuStatus.Connected,
                        vpnProtectionRunning =
                            com.appcontrol.pro.network.LocalVpnService.isRunning,
                    )
            },
        ),
    )

    // -----------------------------------------------------------------------
    // Public API
    // -----------------------------------------------------------------------

    /** Contracts entry point: full scan with progress labels; returns the final report. */
    suspend fun scan(
        progress: (String) -> Unit = {},
        onDetection: (List<Danger>) -> Unit = {},
    ): ScanReport {
        var finalReport: ScanReport? = null
        scanFlow(onDetection = onDetection).collect { update ->
            progress(update.progressLabel)
            finalReport = update.report
        }
        return finalReport ?: emptyReport(listOf("Scan did not produce a report."))
    }

    /**
     * Progressive scan: heuristic report first, then offline-engine and
     * behavior findings stream in.
     *
     * [onDetection] fires the moment dangers are detected mid-scan
     * (per-app heuristics, flagged destinations, Rust findings, posture,
     * accessibility/admin, offline hash/YARA matches, behavior findings)
     * so threat notifications post in real time instead of waiting for
     * completion (Jit 22:14). Each (id, severity, evidence) combination
     * is emitted once per run; a mid-run escalation re-emits and the
     * notifier's dedupe decides.
     */
    fun scanFlow(
        /**
         * v2.1.8 checkpoint/resume (Jit, 22:18 IST): a resumable
         * checkpoint from an interrupted full scan. Checked
         * packages are skipped (their findings ride in the
         * checkpoint), apps installed meanwhile append to the
         * queue end, and [onCheckpoint] persists progress as
         * the scan runs so a kill never restarts from zero.
         * (Parameter order keeps [onDetection] last so the
         * trailing-lambda call sites keep binding to it.)
         */
        resume: FullScanCheckpoint? = null,
        onCheckpoint: (FullScanCheckpoint) -> Unit = {},
        onDetection: (List<Danger>) -> Unit = {},
    ): Flow<ScanUpdate> = flow {
        val notes = mutableListOf<String>()
        val nowMs = deps.clock.nowMs()
        val emittedDetections = mutableSetOf<String>()
        fun detect(dangers: List<Danger>) {
            if (dangers.isEmpty()) return
            val fresh = dangers.filter { danger ->
                emittedDetections.add("${danger.id}|${danger.severity}|${danger.evidence.hashCode()}")
            }
            if (fresh.isNotEmpty()) runCatching { onDetection(fresh) }
        }

        emit(progressUpdate(emptyReport(emptyList()), ScanPhase.HEURISTICS, "Listing apps…"))
        val apps = runCatching { deps.inventory.listApps() }
            .getOrElse { err ->
                notes += "App inventory unavailable (${err.message ?: "unknown error"}). Showing device checks only."
                emptyList()
            }
        val appsByPkg = apps.associateBy { it.packageName }

        // v2.1.8 resume queue: checked packages keep their
        // original slots (progress counts stay honest), the
        // remaining queue keeps its order, and apps that
        // appeared during the interruption append at the end.
        val heuristicCheckedSet = LinkedHashSet(resume?.heuristicChecked ?: emptyList())
        val queueOrder: List<String> = resume?.queueOrder ?: apps.map { it.packageName }
        val orderedApps: List<AppRef> = if (resume == null) {
            apps
        } else {
            val remaining = FullScanCheckpoint.remainingQueue(
                resume, apps.map { it.packageName }, heuristicCheckedSet,
            )
            val checkedInOrder = resume.queueOrder.filter {
                it in appsByPkg && it in heuristicCheckedSet
            }
            (checkedInOrder + remaining).mapNotNull { appsByPkg[it] }
        }
        val checkpointStartedAtMs = resume?.startedAtMs ?: nowMs
        var offlineCheckedSet = LinkedHashSet(resume?.offlineChecked ?: emptyList())
        var offlineDangersSeed: List<Danger> = resume?.offlineDangers
            ?.map { danger ->
                danger.app?.packageName?.let { pkg ->
                    appsByPkg[pkg]?.let { danger.copy(app = it) }
                } ?: danger
            } ?: emptyList()
        fun checkpointSnapshot(
            heuristicComplete: Boolean,
            heuristicDangers: List<Danger>,
            infoNotesNow: List<com.appcontrol.pro.v2.domain.InfoNote>,
        ) {
            // A checkpoint write failure never fails the scan,
            // but cancellation always propagates (a stopped
            // scan must actually stop).
            try {
                onCheckpoint(
                    FullScanCheckpoint(
                        startedAtMs = checkpointStartedAtMs,
                        updatedAtMs = deps.clock.nowMs(),
                        queueOrder = queueOrder,
                        heuristicChecked = heuristicCheckedSet.toList(),
                        heuristicDangers = heuristicDangers,
                        infoNotes = infoNotesNow,
                        heuristicComplete = heuristicComplete,
                        offlineChecked = offlineCheckedSet.toList(),
                        offlineDangers = offlineDangersSeed,
                    ),
                )
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (_: Throwable) {
                // Checkpoint persistence is best-effort.
            }
        }

        val diff = runCatching { deps.snapshotStore?.diff(apps) }.getOrNull()
        if (diff != null && diff.hasChanges) {
            notes += "${diff.newPackages.size} new and ${diff.updatedPackages.size} updated apps since the last scan."
        }

        emit(progressUpdate(emptyReport(emptyList()), ScanPhase.HEURISTICS, "Reading app permissions…"))
        val signals = runCatching { deps.signalsProvider.signalsFor(apps) }
            .getOrElse { err ->
                notes += "Permission detail unavailable (${err.message ?: "unknown error"}); permission-combo checks skipped."
                emptyMap()
            }
        val posture = runCatching { deps.postureProvider.posture() }
            .getOrElse { err ->
                notes += "Device posture unavailable (${err.message ?: "unknown error"})."
                DevicePosture(false, "", null, "", false, 0)
            }
        val rust = runCatching { deps.rustScanner?.scan(apps, signals, posture) }.getOrNull()
        if (rust?.error != null) {
            notes += "Rust scanner unavailable (${rust.error}); local rules still ran."
        }
        if (deps.gateway != null && deps.gateway.status.value !is ShizukuStatus.Connected) {
            notes += "Shizuku is not connected — standby-bucket and battery detail may be limited."
        }

        // v2.1.2 OEM actionability refinement: background data
        // already restricted → the bg-data fix is not effective.
        // One live read (Shizuku only); null = unknown, treated as
        // not restricted (the Settings deep link can still fix it).
        val bgRestrictedUids: Set<Int> = runCatching {
            deps.gateway?.readBgDataRestrictedUids()
        }.getOrNull() ?: emptySet()
        // OEM network evidence, filled at the flagged-country stage.
        var oemNetworkByPkg: Map<String, OemWarningPolicy.OemNetworkEvidence> = emptyMap()
        // Trusted-app info notes accumulated across stages
        // (v2.1.2): behavior findings on verified trusted apps.
        var infoNotes: List<com.appcontrol.pro.v2.domain.InfoNote> = emptyList()
        // Streaming detection through the trusted gate: an exempt
        // trusted finding never alerts; spoof dangers alert at
        // detection time. Info notes accumulate for the report.
        fun detectTrusted(batch: List<Danger>, candidates: List<AppRef>) {
            val outcome = trustedApply(batch, candidates, signals)
            infoNotes = mergeInfoNotes(infoNotes, outcome.infoNotes)
            detect(outcome.dangers)
        }

        // -- Heuristic dangers -------------------------------------------------
        // v2.1.3: context-aware permission verification — category,
        // roles and declared features feed each app's
        // PermissionContext so legitimate apps are judged against
        // their purpose, not a context-free combo list.
        val contextSignals = runCatching {
            deps.inventory.contextSignalsFor(apps)
        }.getOrDefault(emptyMap())
        val permissionContexts = mutableMapOf<String, PermissionContext>()
        fun permissionContextFor(app: AppRef, sig: AppSignals): PermissionContext =
            permissionContexts.getOrPut(app.packageName) {
                PermissionContext.of(
                    app, sig,
                    contextSignals[app.packageName] ?: AppContextSignals.EMPTY,
                )
            }
        val dangers = mutableListOf<Danger>()
        // v2.1.8 resume seed: loop findings from the
        // interrupted segment ride back in (app refs
        // re-resolved against the current inventory), so the
        // resumed run never rescans checked apps and never
        // duplicates their findings.
        if (resume != null) {
            dangers += resume.heuristicDangers.map { danger ->
                danger.app?.packageName?.let { pkg ->
                    appsByPkg[pkg]?.let { danger.copy(app = it) }
                } ?: danger
            }
            infoNotes = mergeInfoNotes(infoNotes, resume.infoNotes)
        }
        val dataByUid = mutableMapOf<Int, Pair<Long?, Long?>>()
        var anyBgData = false
        // One batch query for every app's notification rates
        // (v2.1.4): the per-app store query inside the loop
        // cost N round trips per full scan. Null batch (no
        // extended signals / query failure) keeps the per-app
        // path with identical fallback semantics.
        val notifRatesBatch = runCatching {
            deps.extendedUsage?.notificationRatesFor(apps.map { it.packageName })
        }.getOrNull()
        var index = 0
        var newlyCheckedSinceCheckpoint = 0
        if (resume != null && heuristicCheckedSet.isNotEmpty()) {
            // Honest resumed progress from the first frame:
            // the count starts where the interrupted run
            // stopped, never at zero.
            emit(
                progressUpdate(
                    emptyReport(emptyList()), ScanPhase.HEURISTICS,
                    "Resumed scan — ${heuristicCheckedSet.size}/${apps.size} apps",
                    checkedCount = heuristicCheckedSet.size, totalCount = apps.size,
                ),
            )
        }
        for (app in orderedApps) {
            index++
            // v2.1.8: packages checked before the interruption
            // are never rescanned.
            if (app.packageName in heuristicCheckedSet) continue
            // Thermal pacing (Jit, 19:20 IST): the per-app loop
            // yields regularly and slows when the phone is hot,
            // so a full scan completes without heating problems.
            if (index % THERMAL_PACE_EVERY == 0) {
                thermalPacer.paceLight()
            }
            // Per-app progress: the visible count increments by 1 each
            // app (50, 51, 52…) in the ring and the notification.
            emit(
                progressUpdate(
                    emptyReport(emptyList()), ScanPhase.HEURISTICS,
                    "Checking apps… $index/${apps.size}",
                    checkedCount = index, totalCount = apps.size,
                    currentApp = displayLabel(app),
                ),
            )
            if (app.packageName == deps.ownPackage || app.packageName == SHIZUKU_PACKAGE) {
                heuristicCheckedSet += app.packageName
                continue
            }
            val dangersBeforeApp = dangers.size
            val sig = signals[app.packageName]
            if (sig != null) {
                val permContext = permissionContextFor(app, sig)
                ScanThresholds.comboDanger(app, sig, permContext, deviceCaps())?.let(dangers::add)
                ScanThresholds.sideloadedDanger(app, sig, permContext, deviceCaps())?.let(dangers::add)
                ScanThresholds.permissionInfoNote(app, sig, permContext, deviceCaps())?.let { note ->
                    infoNotes = mergeInfoNotes(infoNotes, listOf(note))
                }
            }
            // hasLauncher from signals when present (direct computation), else inventory.
            val effectiveApp = if (sig != null) app.copy(hasLauncher = sig.hasLauncher) else app
            ScanThresholds.hiddenDanger(effectiveApp)?.let(dangers::add)

            // Excess usage (each source fails soft to null).
            val (newPerDay, eventsPerDay) = notificationRates(app, notifRatesBatch)
            ScanThresholds.excessNotificationsDanger(app, newPerDay, eventsPerDay)?.let(dangers::add)

            val (bgBytes, totalBytes) = dataByUid.getOrPut(app.uid) { dataBytes(app.uid) }
            if (bgBytes != null) anyBgData = true
            val lastUsed = lastUsedMs(app)
            ScanThresholds.excessBgDataDanger(app, bgBytes, totalBytes, lastUsed, nowMs)?.let(dangers::add)

            val wakelock = runCatching { deps.extendedUsage?.wakelockMinutesPer24h(app.uid) }.getOrNull()
            val alarms = runCatching { deps.extendedUsage?.alarmWakeupsPerDay(app.packageName) }.getOrNull()
            val whitelisted = runCatching {
                deps.extendedUsage?.isBatteryWhitelisted(app.packageName)
                    ?: deps.usageSignals.isBatteryWhitelisted(app.packageName)
            }.getOrDefault(false)
            val bucket = runCatching { deps.usageSignals.standbyBucket(app.packageName) }.getOrNull()
            ScanThresholds.excessBgBatteryDanger(app, wakelock, alarms, whitelisted, bucket, lastUsed, nowMs)
                ?.let(dangers::add)
            // Real-time: this app's heuristic dangers notify now, mid-scan.
            // OEM gate (v2.1.2): non-actionable OEM findings never alert.
            // Trusted gate: verified trusted apps never alert for
            // permissions; an impostor alerts immediately.
            if (dangers.size > dangersBeforeApp) {
                detectTrusted(
                    oemGate(
                        dangers.subList(dangersBeforeApp, dangers.size).toList(),
                        signals, oemNetworkByPkg, bgRestrictedUids, contextSignals,
                    ),
                    listOf(app),
                )
            }
            // v2.1.8 checkpoint: persist progress every few
            // apps so a kill mid-scan resumes here, not at 0.
            heuristicCheckedSet += app.packageName
            newlyCheckedSinceCheckpoint++
            if (newlyCheckedSinceCheckpoint >= CHECKPOINT_EVERY_APPS) {
                newlyCheckedSinceCheckpoint = 0
                checkpointSnapshot(false, dangers.toList(), infoNotes)
            }
        }
        // Loop finished: checkpoint the loop findings BEFORE
        // the derived stages run, so a resume re-runs only
        // the cheap derived stages — never the loop. Later
        // checkpoints reuse this exact loop snapshot (the
        // derived stages re-run on resume; storing their
        // findings too would duplicate them).
        val loopDangersSnapshot = dangers.toList()
        checkpointSnapshot(true, loopDangersSnapshot, infoNotes)
        if (apps.isNotEmpty() && !anyBgData) {
            notes += "Background-data detail unavailable (usage access may be off) — data-excess checks skipped."
        }

        // -- Flagged-country destinations --------------------------------------
        var trackingUsed = false
        val flaggedCountries = runCatching { deps.flaggedCountries() }
            .getOrDefault(ScanThresholds.DEFAULT_FLAGGED_COUNTRIES)
        val flaggedFlows = runCatching {
            deps.flowStore.flaggedDestinations(flaggedCountries, nowMs - ScanThresholds.FLAGGED_FLOW_WINDOW_MS)
        }.getOrElse { err ->
            notes += "Network tracking data unavailable (${err.message ?: "unknown error"})."
            emptyList()
        }
        if (flaggedFlows.isNotEmpty()) trackingUsed = true
        val uidToPkg = apps.associate { it.uid to it.packageName }
        // Per-app country exceptions: excepted (package,
        // country) flows never raise flagged dangers.
        val countryAllows = runCatching { deps.appCountryAllows() }
            .getOrDefault(emptySet())
        val effectiveFlows = flaggedFlows.filter { flow ->
            val pkg = flow.packageName ?: uidToPkg[flow.uid]
            val cc = flow.country?.uppercase()
            pkg == null || cc == null || (pkg to cc) !in countryAllows
        }
        val flowsByPkg = effectiveFlows.groupBy { flow -> flow.packageName ?: uidToPkg[flow.uid] }
        // v2.1.2: per-app flagged-country evidence for the OEM
        // "regularly" test (7-day sessions/days).
        oemNetworkByPkg = flowsByPkg.entries.mapNotNull { (pkg, flows) ->
            pkg?.let { it to OemWarningPolicy.OemNetworkEvidence.fromFlows(flows, nowMs) }
        }.toMap()
        for ((pkg, flows) in flowsByPkg) {
            if (pkg == null) continue
            val app = appsByPkg[pkg] ?: continue
            if (pkg == deps.ownPackage || pkg == SHIZUKU_PACKAGE) continue
            val countries = flows.mapNotNull { it.country?.uppercase() }.toSet()
            val destinations = flows.map { flow -> flow.host ?: flow.ip }.distinct()
            val bytes = flows.sumOf { it.txBytes + it.rxBytes }
            val lastSeenAgeDays = flows.maxOfOrNull { it.lastSeenMs }?.let { lastSeen ->
                ((nowMs - lastSeen) / 86_400_000L).toInt().coerceAtLeast(0)
            }
            val flagged = ScanThresholds.flaggedDanger(app, countries, destinations, bytes, lastSeenAgeDays)
            // OEM gate: a single stray connection never warns; the
            // rewritten OEM warning carries real counts.
            val gated = oemGate(listOf(flagged), signals, oemNetworkByPkg, bgRestrictedUids, contextSignals)
            dangers += gated
            detectTrusted(gated, listOf(app))
        }
        if (!trackingUsed) {
            val anyFlows = runCatching { deps.flowStore.destinationsByApp(nowMs - ScanThresholds.FLAGGED_FLOW_WINDOW_MS) }
                .getOrDefault(emptyMap())
            trackingUsed = anyFlows.isNotEmpty()
            if (!trackingUsed) {
                notes += "Network tracking has no data yet — flagged-country checks need tracking data."
            }
        }

        // -- Rust findings (deduped against local rules) ------------------------
        if (rust != null) {
            val rustDangers = oemGate(
                mapRustFindings(rust.findings, appsByPkg),
                signals, oemNetworkByPkg, bgRestrictedUids, contextSignals,
            )
            dangers += rustDangers
            detectTrusted(rustDangers, apps)
        }

        // -- Device posture ------------------------------------------------------
        val postureDangerList = ScanThresholds.postureDangers(posture)
        dangers += postureDangerList
        detect(postureDangerList)

        // -- Tier-0 extras: accessibility services + device-admin apps ----------
        runCatching {
            val accessibilityPkgs = signals.values
                .filter { it.isAccessibilityEnabled }.map { it.packageName }.toSet()
            val adminPkgs = signals.values
                .filter { it.isDeviceAdminEnabled }.map { it.packageName }.toSet()
            val overlayPkgs = signals.values
                .filter { it.hasOverlayAccess }.map { it.packageName }.toSet()
            val accessContexts = (accessibilityPkgs + adminPkgs).mapNotNull { pkg ->
                val app = appsByPkg[pkg] ?: return@mapNotNull null
                val sig = signals[pkg] ?: return@mapNotNull null
                pkg to permissionContextFor(app, sig)
            }.toMap()
            val accessDangers = ScanThresholds.accessibilityDangers(
                accessibilityPkgs, appsByPkg, overlayPkgs, accessContexts,
            )
            val adminDangers = ScanThresholds.deviceAdminDangers(
                adminPkgs, appsByPkg, accessContexts,
            ) { pkg ->
                appsByPkg[pkg]?.let { app ->
                    // The trusted-apps verdict (cert SHA-256) subsumes
                    // the allowlist's Google entries; OEM find-my-phone
                    // entries remain on the allowlist.
                    AdminAllowlist.isAllowlisted(app, signals[pkg]) ||
                        trustedVerdictOf(app, signals) == TrustedVerdict.TRUSTED
                } ?: false
            }
            // Accessibility/admin producers skip system apps; the
            // OEM gate still applies to anything they emit.
            val gatedAccess = oemGate(
                accessDangers + adminDangers, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals,
            )
            dangers += gatedAccess
            detectTrusted(gatedAccess, apps)
        }

        if (signals.values.any { it.splitCount > 0 } && deps.offlineScanner == null) {
            notes += "Split APKs are checked by base-APK hash only."
        }

        // Trusted pass BEFORE escalation: a verified trusted
        // app's dropped combo must not escalate its
        // flagged-country finding to CRITICAL.
        val preEscalation = trustedApply(dedupeDangers(dangers), apps, signals)
        infoNotes = mergeInfoNotes(infoNotes, preEscalation.infoNotes)
        var merged = withContext(deps.defaultDispatcher) {
            ScanThresholds.escalateFlaggedWithCombo(preEscalation.dangers)
        }
        // Escalation may have raised severities: re-emit (notifier dedupes).
        detectTrusted(oemGate(merged, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals), apps)

        val heuristicOutcome = applyThreatPolicies(
            merged, apps, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals,
        )
        merged = heuristicOutcome.dangers
        infoNotes = mergeInfoNotes(infoNotes, heuristicOutcome.infoNotes)
        val heuristicReport = buildReport(
            merged, apps.size, nowMs, trackingUsed, notes, infoNotes = infoNotes,
        )
        emit(ScanUpdate(heuristicReport, ScanPhase.HEURISTICS, "Heuristic scan complete"))

        // -- Offline engine (v2.1): YARA + hash + known-spyware checks ---------
        // Runs automatically with every Smart Scan; no quota, works offline.
        var offlineUsed = false
        var offlineDbVersion: String? = null
        val scanner = deps.offlineScanner
        if (scanner != null) {
            emit(
                progressUpdate(
                    heuristicReport, ScanPhase.HEURISTICS, "Offline malware scan…",
                    checkedCount = 0, totalCount = apps.size,
                ),
            )
            val outcome = runCatching {
                // Streaming: hash/YARA matches notify per batch, mid-scan;
                // progress counts one app at a time. The scanner reports
                // from its IO context into a conflated channel; this
                // coroutine suspends on the channel (no 30 ms poll,
                // Worker M) and emits each new count (50, 51, 52…).
                // The scan closes the channel when it finishes, so
                // the loop ends exactly at completion.
                coroutineScope {
                    val progressChannel =
                        Channel<Pair<Int, Int>>(Channel.CONFLATED)
                    // v2.1.8: the offline stage resumes too —
                    // packages with a completed verdict are
                    // skipped; progress counts include them.
                    val offlineBase = offlineCheckedSet.size
                    val offlineRemaining = apps.filter {
                        it.packageName !in offlineCheckedSet
                    }
                    var offlineSinceCheckpoint = 0
                    val scanDeferred = async {
                        try {
                            scanner.scanApps(
                                offlineRemaining,
                                onDangers = { batchDangers ->
                                    offlineDangersSeed =
                                        offlineDangersSeed + batchDangers
                                    detect(batchDangers)
                                },
                                onProgress = { checked, _ ->
                                    progressChannel.trySend(
                                        (offlineBase + checked) to apps.size,
                                    )
                                },
                                onAppChecked = { pkg ->
                                    offlineCheckedSet += pkg
                                    offlineSinceCheckpoint++
                                    if (offlineSinceCheckpoint >= CHECKPOINT_EVERY_APPS) {
                                        offlineSinceCheckpoint = 0
                                        checkpointSnapshot(true, loopDangersSnapshot, infoNotes)
                                    }
                                },
                            )
                        } finally {
                            progressChannel.close()
                        }
                    }
                    var lastEmitted = -1
                    for ((checked, total) in progressChannel) {
                        if (checked != lastEmitted) {
                            lastEmitted = checked
                            emit(
                                progressUpdate(
                                    heuristicReport, ScanPhase.HEURISTICS,
                                    "Offline malware scan… $checked/$total",
                                    checkedCount = checked, totalCount = total,
                                ),
                            )
                        }
                    }
                    scanDeferred.await()
                }
            }
                .getOrElse { err ->
                    notes += "Offline scan could not run (${err.message ?: "error"}); other checks still ran."
                    null
                }
            if (outcome != null) {
                offlineUsed = outcome.dbVersion != null
                offlineDbVersion = outcome.dbVersion
                notes += outcome.notes
                // Offline stage finished: checkpoint its full
                // verdict set (seeded + new) before merging.
                checkpointSnapshot(true, loopDangersSnapshot, infoNotes)
                if (offlineDangersSeed.isNotEmpty()) {
                    // Malware dangers pass the trusted gate untouched
                    // (absolute exception); the reorder only keeps a
                    // trusted combo from escalating other findings.
                    val preEscalation = trustedApply(
                        dedupeDangers(merged + offlineDangersSeed), apps, signals,
                    )
                    infoNotes = mergeInfoNotes(infoNotes, preEscalation.infoNotes)
                    merged = withContext(deps.defaultDispatcher) {
                        ScanThresholds.escalateFlaggedWithCombo(preEscalation.dangers)
                    }
                    detectTrusted(oemGate(merged, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals), apps)
                }
            }
            // Unrecoverable protection database (v2.1.2): the plain
            // retry-update warning rides every full scan until a
            // retry repairs the database. Silent recoveries and
            // ordinary update failures never produce it.
            scanner.protectionDbDanger(nowMs)?.let { dbDanger ->
                merged = dedupeDangers(merged + dbDanger)
                detect(listOf(dbDanger))
            }
        }

        val offlineOutcome = applyThreatPolicies(
            merged, apps, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals,
        )
        merged = offlineOutcome.dangers
        infoNotes = mergeInfoNotes(infoNotes, offlineOutcome.infoNotes)
        var finalReport = buildReport(
            merged, apps.size, nowMs, trackingUsed, notes,
            offlineUsed, offlineDbVersion, infoNotes,
        )
        if (offlineUsed) {
            emit(ScanUpdate(finalReport, ScanPhase.HEURISTICS, "Offline scan complete"))
        }

        // -- Behavior engine + network suspicion (Jit 18:51) ---------------------
        // Merged after the main dedupe: BEHAVIOR_ANOMALY / NETWORK_THREAT_FEED
        // findings are per-rule (unique ids) and must not collapse under the
        // (package, kind) dedupe; shared EXCESS_* kinds merge by severity.
        runCatching {
            val behaviorContext = deps.appContext ?: error("no app context")
            val purposes = permissionContexts.mapValues { (_, ctx) ->
                ctx.purpose to ctx.confidence
            }
            val (behaviorReport, networkDangers) =
                com.appcontrol.pro.v2.behavior.BehaviorEngine.create(behaviorContext)
                    .collectAnalyzeAll(purposes)
            val behaviorDangers = behaviorReport.dangers + networkDangers
            // OEM gate: behavior/network findings on OEM apps list
            // only with an effective action (v2.1.2). Trusted gate:
            // trusted behavior findings become info notes, never alerts.
            detectTrusted(oemGate(behaviorDangers, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals), apps)
            if (behaviorDangers.isNotEmpty()) {
                val perRule = behaviorDangers.filter {
                    it.kind == DangerKind.BEHAVIOR_ANOMALY || it.kind == DangerKind.NETWORK_THREAT_FEED
                }
                val shared = behaviorDangers - perRule.toSet()
                val existingIds = finalReport.dangers.map { it.id }.toSet()
                val merged = dedupeDangers(finalReport.dangers + shared) +
                    perRule.filter { it.id !in existingIds }
                val behaviorOutcome = applyThreatPolicies(
                    merged, apps, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals,
                )
                infoNotes = mergeInfoNotes(infoNotes, behaviorOutcome.infoNotes)
                finalReport = buildReport(
                    behaviorOutcome.dangers,
                    apps.size, nowMs, trackingUsed, notes,
                    offlineUsed, offlineDbVersion, infoNotes,
                )
            }
            notes += behaviorReport.coverage.notes
            if (!behaviorReport.coverage.hasUsageAccess) {
                notes += "Behavior checks are limited until Usage Access is granted."
            }
            if (behaviorReport.coverage.feedEntriesLoaded == 0) {
                notes += "Threat feeds not downloaded yet — network checks use country rules only."
            }
            finalReport = finalReport.copy(notes = notes.distinct())
        }.onFailure {
            notes += "Behavior checks could not run (${it.message ?: "error"})."
            finalReport = finalReport.copy(notes = notes.distinct())
        }

        // -- Persist (failures never fail the scan) --------------------------------
        runCatching { deps.scanStore?.saveReport(finalReport) }
            .onFailure { notes += "Could not save scan history (${it.message ?: "storage error"})." }
        runCatching { deps.snapshotStore?.replaceAll(snapshotEntries(apps, signals)) }
        finalReport = finalReport.copy(notes = notes.distinct())
        emit(ScanUpdate(finalReport, ScanPhase.DONE, "Scan complete"))
    }

    /**
     * Single-package background check for the install/update trigger
     * — the COMPLETE per-app scan (Worker M): intelligent
     * permission verification (combo / sideload / hidden),
     * accessibility + device-admin state, Rust findings (incl.
     * signing-cert drift), excess-usage signals that already have
     * history (notifications, background data, background
     * battery), flagged-country destinations, the offline
     * malware engine (hash/YARA/indicators), and behavior
     * signals (baseline anomalies + network suspicion) scoped to
     * this package. Device-posture findings are device-wide and
     * stay with the full scan.
     *
     * Honest limits for a brand-new app: excess-usage and behavior
     * signals need history a fresh install does not have yet (they read
     * null and produce no danger); the 6 h behavior worker and later
     * scans cover them as history accrues. [onDetection] fires per
     * danger group so alerts post at detection time.
     */
    suspend fun scanPackage(
        packageName: String,
        onDetection: (List<Danger>) -> Unit = {},
    ): List<Danger> {
        val apps = runCatching { deps.inventory.listApps() }.getOrDefault(emptyList())
        val app = apps.firstOrNull { it.packageName == packageName } ?: return emptyList()
        if (packageName == deps.ownPackage || packageName == SHIZUKU_PACKAGE) return emptyList()
        val nowMs = deps.clock.nowMs()
        val signals = runCatching { deps.signalsProvider.signalsFor(listOf(app)) }.getOrDefault(emptyMap())
        val sig = signals[packageName]
        val dangers = mutableListOf<Danger>()
        fun detect(newDangers: List<Danger>) {
            if (newDangers.isNotEmpty()) runCatching { onDetection(newDangers) }
        }
        // Trusted gate for streaming detections (info notes from a
        // single-package check surface at the next full scan /
        // behavior run; dangers are filtered here immediately).
        fun detectTrusted(batch: List<Danger>) {
            detect(trustedApply(batch, listOf(app), signals).dangers)
        }
        val contextSignals = runCatching { deps.inventory.contextSignalsFor(listOf(app)) }
            .getOrDefault(emptyMap())
        if (sig != null) {
            val permContext = PermissionContext.of(
                app, sig,
                contextSignals[packageName] ?: AppContextSignals.EMPTY,
            )
            val permContexts = mapOf(packageName to permContext)
            ScanThresholds.comboDanger(app, sig, permContext, deviceCaps())?.let(dangers::add)
            ScanThresholds.sideloadedDanger(app, sig, permContext, deviceCaps())?.let(dangers::add)
            ScanThresholds.hiddenDanger(app.copy(hasLauncher = sig.hasLauncher))?.let(dangers::add)
            // Accessibility / device-admin state of the new or updated app.
            val appsByPkg = mapOf(packageName to app)
            if (sig.isAccessibilityEnabled) {
                dangers += ScanThresholds.accessibilityDangers(
                    setOf(packageName), appsByPkg,
                    if (sig.hasOverlayAccess) setOf(packageName) else emptySet(),
                    permContexts,
                )
            }
            if (sig.isDeviceAdminEnabled) {
                dangers += ScanThresholds.deviceAdminDangers(
                    setOf(packageName), appsByPkg, permContexts,
                ) { pkg ->
                    AdminAllowlist.isAllowlisted(app, sig) ||
                        trustedVerdictOf(app, signals) == TrustedVerdict.TRUSTED
                }
            }
        } else {
            ScanThresholds.hiddenDanger(app)?.let(dangers::add)
        }
        val (newPerDay, eventsPerDay) = notificationRates(app)
        ScanThresholds.excessNotificationsDanger(app, newPerDay, eventsPerDay)?.let(dangers::add)
        val (bgBytes, totalBytes) = dataBytes(app.uid)
        val lastUsed = lastUsedMs(app)
        ScanThresholds.excessBgDataDanger(app, bgBytes, totalBytes, lastUsed, nowMs)?.let(dangers::add)
        // Excess background battery (full-scan parity, Worker M):
        // wakelock/alarm estimates for an updated app with history.
        val wakelock = runCatching { deps.extendedUsage?.wakelockMinutesPer24h(app.uid) }.getOrNull()
        val alarms = runCatching { deps.extendedUsage?.alarmWakeupsPerDay(app.packageName) }.getOrNull()
        val whitelisted = runCatching {
            deps.extendedUsage?.isBatteryWhitelisted(app.packageName)
                ?: deps.usageSignals.isBatteryWhitelisted(app.packageName)
        }.getOrDefault(false)
        val bucket = runCatching { deps.usageSignals.standbyBucket(app.packageName) }.getOrNull()
        ScanThresholds.excessBgBatteryDanger(app, wakelock, alarms, whitelisted, bucket, lastUsed, nowMs)
            ?.let(dangers::add)
        val bgRestrictedUids: Set<Int> = runCatching {
            deps.gateway?.readBgDataRestrictedUids()
        }.getOrNull() ?: emptySet()
        var oemNetworkByPkg: Map<String, OemWarningPolicy.OemNetworkEvidence> = emptyMap()
        detectTrusted(oemGate(dangers.toList(), signals, oemNetworkByPkg, bgRestrictedUids, contextSignals))

        // Rust findings for this package (cert drift needs the snapshot
        // digest the signals provider already resolved).
        runCatching {
            val posture = runCatching { deps.postureProvider.posture() }
                .getOrDefault(DevicePosture(false, "", null, "", false, 0))
            val rust = deps.rustScanner?.scan(listOf(app), signals, posture)
            if (rust != null) {
                val rustDangers = oemGate(
                    mapRustFindings(rust.findings, mapOf(packageName to app)),
                    signals, oemNetworkByPkg, bgRestrictedUids, contextSignals,
                )
                dangers += rustDangers
                detectTrusted(rustDangers)
            }
        }

        // Flagged-country destinations already in tracking data (updated
        // apps; a fresh install has no flows yet).
        runCatching {
            val flaggedCountries = runCatching { deps.flaggedCountries() }
                .getOrDefault(ScanThresholds.DEFAULT_FLAGGED_COUNTRIES)
            val countryAllows = runCatching { deps.appCountryAllows() }
                .getOrDefault(emptySet())
            val flows = deps.flowStore.flaggedDestinations(
                flaggedCountries, nowMs - ScanThresholds.FLAGGED_FLOW_WINDOW_MS,
            ).filter { it.packageName == packageName || (it.packageName == null && it.uid == app.uid) }
                .filter { flow ->
                    val cc = flow.country?.uppercase()
                    cc == null || (packageName to cc) !in countryAllows
                }
            if (flows.isNotEmpty()) {
                oemNetworkByPkg = mapOf(
                    packageName to OemWarningPolicy.OemNetworkEvidence.fromFlows(flows, nowMs),
                )
                val flagged = ScanThresholds.flaggedDanger(
                    app = app,
                    countries = flows.mapNotNull { it.country?.uppercase() }.toSet(),
                    destinations = flows.map { it.host ?: it.ip }.distinct(),
                    totalBytes = flows.sumOf { it.txBytes + it.rxBytes },
                    lastSeenAgeDays = flows.maxOfOrNull { it.lastSeenMs }?.let { lastSeen ->
                        ((nowMs - lastSeen) / 86_400_000L).toInt().coerceAtLeast(0)
                    },
                )
                val gated = oemGate(listOf(flagged), signals, oemNetworkByPkg, bgRestrictedUids, contextSignals)
                dangers += gated
                detectTrusted(gated)
            }
        }

        // v2.1: offline engine check for the new/updated app (install
        // trigger), streamed per batch like the full scan.
        deps.offlineScanner?.let { scanner ->
            val offlineDangers = runCatching {
                scanner.scanPackage(app) { batchDangers -> detect(batchDangers) }
            }.getOrDefault(emptyList())
            dangers += offlineDangers
        }

        // Behavior signals for this package (complete-scan parity,
        // Worker M): baseline anomalies + network suspicion scoped
        // to the one app. Per-rule findings keep their ids (the
        // (package, kind) dedupe would collapse distinct rules),
        // shared EXCESS_* kinds merge by severity — the full
        // scan's merge semantics.
        var behaviorPerRule: List<Danger> = emptyList()
        runCatching {
            val behaviorContext = deps.appContext ?: error("no app context")
            val purpose = if (sig != null) {
                val ctx = PermissionContext.of(
                    app, sig,
                    contextSignals[packageName] ?: AppContextSignals.EMPTY,
                )
                ctx.purpose to ctx.confidence
            } else {
                null
            }
            val behaviorDangers = com.appcontrol.pro.v2.behavior.BehaviorEngine
                .create(behaviorContext).analyzePackage(app, purpose)
            if (behaviorDangers.isNotEmpty()) {
                val gated = oemGate(
                    behaviorDangers, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals,
                )
                detectTrusted(gated)
                behaviorPerRule = gated.filter {
                    it.kind == DangerKind.BEHAVIOR_ANOMALY ||
                        it.kind == DangerKind.NETWORK_THREAT_FEED
                }
                dangers += gated - behaviorPerRule.toSet()
            }
        }

        // Trusted pass before escalation (same ordering as the
        // full scan): a trusted combo never escalates anything.
        // Per-rule behavior findings join before the trusted pass
        // (trusted behavior becomes info-only) but after the
        // (package, kind) dedupe, so distinct rules survive.
        val sharedIds = dedupeDangers(dangers).map { it.id }.toSet()
        val preEscalation = trustedApply(
            dedupeDangers(dangers) + behaviorPerRule.filter { it.id !in sharedIds },
            listOf(app), signals,
        )
        val result = applyThreatPolicies(
            ScanThresholds.escalateFlaggedWithCombo(preEscalation.dangers),
            listOf(app), signals, oemNetworkByPkg, bgRestrictedUids, contextSignals,
        ).dangers.sortedBy { it.severity.ordinal }
        detect(result)
        return result
    }

    private suspend fun notificationRates(app: AppRef): Pair<Double?, Double?> =
        notificationRates(app, batch = null)

    /**
     * Notification rates with an optional prefetched batch
     * (full scan): a batch hit with data wins; a batch miss
     * (app has no buckets) falls through to the usage-signals
     * fallback exactly like the per-app path; only a null
     * batch (no extended signals / batch failure) retries the
     * per-app extended query.
     */
    private suspend fun notificationRates(
        app: AppRef,
        batch: Map<String, Pair<Double?, Double?>>?,
    ): Pair<Double?, Double?> {
        val prefetched = batch?.get(app.packageName)
        if (prefetched != null && (prefetched.first != null || prefetched.second != null)) {
            return prefetched
        }
        if (batch == null) {
            val extended = runCatching { deps.extendedUsage?.notificationRates(app.packageName) }.getOrNull()
            if (extended != null && (extended.first != null || extended.second != null)) return extended
        }
        val perDay = runCatching { deps.usageSignals.notificationsPerDay(app.packageName) }.getOrNull()
        val events = runCatching { deps.usageSignals.notificationEventsPerDay(app.packageName) }.getOrNull()
        return perDay to events
    }

    private suspend fun dataBytes(uid: Int): Pair<Long?, Long?> {
        val extended = runCatching { deps.extendedUsage?.dataBytes7d(uid) }.getOrNull()
        if (extended != null && extended.first != null) return extended
        val bg = runCatching { deps.usageSignals.bgDataBytes7d(uid) }.getOrNull()
        val total = runCatching { deps.usageSignals.totalDataBytes7d(uid) }.getOrNull()
        return bg to total
    }

    private suspend fun lastUsedMs(app: AppRef): Long? =
        runCatching { deps.extendedUsage?.lastUsedMs(app.packageName) }.getOrNull()
            ?: runCatching { deps.usageSignals.lastUsedMs(app.packageName) }.getOrNull()

    private fun snapshotEntries(
        apps: List<AppRef>,
        signals: Map<String, AppSignals>,
    ): List<PackageSnapshotEntry> = apps.map { app ->
        PackageSnapshotEntry(
            packageName = app.packageName,
            versionCode = app.versionCode,
            firstInstallMs = app.firstInstallMs,
            lastUpdateMs = app.lastUpdateMs,
            signingDigest = signals[app.packageName]?.signingDigest ?: "",
            permDigest = signals[app.packageName]?.let {
                com.appcontrol.pro.v2.domain.SnapshotDigests
                    .permDigest(it.grantedPermissions)
            } ?: "",
            flagsDigest = signals[app.packageName]?.let {
                com.appcontrol.pro.v2.domain.SnapshotDigests.flagsDigest(it)
            } ?: "",
        )
    }

    /**
     * OEM gate (v2.1.2): classifies every danger's app, rewrites
     * OEM dangers through [OemWarningPolicy] (calm wording, real
     * action, actionability gate) and stamps [Danger.systemClass]
     * on the rest. Non-OEM dangers pass through unchanged apart
     * from the class stamp. Used for streaming detections (so a
     * suppressed OEM finding never alerts) and by
     * [applyThreatPolicies].
     */
    private fun oemGate(
        dangers: List<Danger>,
        signals: Map<String, AppSignals>,
        oemNetworkByPkg: Map<String, OemWarningPolicy.OemNetworkEvidence>,
        bgRestrictedUids: Set<Int>,
        contextSignals: Map<String, AppContextSignals> = emptyMap(),
    ): List<Danger> {
        if (dangers.isEmpty()) return dangers
        val out = mutableListOf<Danger>()
        for (danger in dangers) {
            val app = danger.app
            if (app == null) {
                out += danger
                continue
            }
            val systemClass = SystemAppClassifier.classOf(app, signals[app.packageName])
            if (systemClass != com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED) {
                out += danger.copy(systemClass = systemClass)
                continue
            }
            when (val decision = OemWarningPolicy.decide(
                danger,
                oemInputs(app, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals, danger),
            )) {
                is OemWarningPolicy.OemDecision.List -> out += decision.danger
                is OemWarningPolicy.OemDecision.Suppress -> Unit
            }
        }
        return out
    }

    /**
     * OEM policy inputs for one app (actionability refined by live
     * bg-data state; v2.1.4 real-actionability inputs from the
     * permission assessment + device capabilities).
     */
    private fun oemInputs(
        app: AppRef,
        signals: Map<String, AppSignals>,
        oemNetworkByPkg: Map<String, OemWarningPolicy.OemNetworkEvidence>,
        bgRestrictedUids: Set<Int>,
        contextSignals: Map<String, AppContextSignals> = emptyMap(),
        danger: Danger? = null,
    ): OemWarningPolicy.OemInputs {
        val sig = signals[app.packageName]
        val actionability = OemWarningPolicy.actionabilityOf(app, sig).copy(
            bgDataAlreadyRestricted = app.uid in bgRestrictedUids,
        )
        val device = runCatching { deps.deviceCapabilities() }
            .getOrDefault(DeviceCapabilities.DEFAULT)
        val assessment = sig?.let {
            val context = PermissionContext.of(
                app, it, contextSignals[app.packageName] ?: AppContextSignals.EMPTY,
            )
            ScanThresholds.assessPermissionRisk(app, it, context)
        }
        val availability = ActionAvailabilityResolver.resolve(
            app = app,
            signals = sig,
            systemClass = com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED,
            device = device,
            bgDataAlreadyRestricted = app.uid in bgRestrictedUids,
            hasRecordedDestination = danger?.let {
                !it.destinationIp.isNullOrBlank() || !it.destinationHost.isNullOrBlank()
            } ?: false,
        )
        return OemWarningPolicy.OemInputs(
            app = app,
            signals = sig,
            actionability = actionability,
            network = oemNetworkByPkg[app.packageName],
            trustedPermissionExempt = runCatching {
                deps.trustedVerdict(app, sig) == TrustedVerdict.TRUSTED ||
                    deps.trustedPermissionExempt(app, sig)
            }.getOrDefault(false),
            availability = availability,
            flaggedPermissions = assessment?.let {
                ScanThresholds.flaggedPermissionsOf(it)
            } ?: emptySet(),
            assessmentSupplied = assessment != null,
            hasComboHit = assessment?.comboHits?.isNotEmpty() == true,
            hasAnomalousRuntime = assessment?.let {
                ScanThresholds.hasAnomalousRuntime(it)
            } ?: false,
            device = device,
        )
    }

    /** Device capabilities for actionability decisions (fail-safe defaults). */
    private fun deviceCaps(): DeviceCapabilities =
        runCatching { deps.deviceCapabilities() }.getOrDefault(DeviceCapabilities.DEFAULT)

    /** Trust verdict for [app] from scan signals (fail-safe: UNTRUSTED). */
    private fun trustedVerdictOf(app: AppRef, signals: Map<String, AppSignals>): TrustedVerdict =
        runCatching { deps.trustedVerdict(app, signals[app.packageName]) }
            .getOrDefault(TrustedVerdict.UNTRUSTED)

    /**
     * Trusted-apps pass (v2.1.2): permission exemptions +
     * behavior→info conversion for verified trusted apps, spoof
     * dangers for impostors. Applied before escalation (a
     * trusted app's dropped combo must not escalate its
     * flagged-country finding), at every streaming detection
     * (so an exempt finding never alerts), and inside
     * [applyThreatPolicies]. Idempotent: re-applying to its own
     * output changes nothing.
     */
    private fun trustedApply(
        dangers: List<Danger>,
        spoofCandidates: List<AppRef>,
        signals: Map<String, AppSignals>,
    ): TrustedPolicy.Outcome {
        val outcome = TrustedPolicy.apply(
            dangers = dangers,
            spoofCandidates = spoofCandidates,
            verdictOf = { app -> trustedVerdictOf(app, signals) },
            trustedNameOf = { pkg -> runCatching { deps.trustedName(pkg) }.getOrNull() },
        )
        // Spoof dangers are generated after the OEM gate, so stamp
        // their origin class here (ThreatPolicy + guidance key on it).
        val stamped = outcome.copy(
            dangers = outcome.dangers.map { danger ->
                val app = danger.app
                if (app != null && danger.id.startsWith("spoof-")) {
                    danger.copy(
                        systemClass = SystemAppClassifier.classOf(app, signals[app.packageName]),
                    )
                } else {
                    danger
                }
            },
        )
        // Safe List pass (v2.1.4, Worker J): permission findings
        // on safe-listed apps become info records — no danger,
        // no deduction, no removal prompts; malware absolute.
        // Runs after the trusted pass so a spoof danger (an
        // impostor is not the safe-listed app) is never hidden:
        // spoof ids are SIDELOADED_RISK integrity signals, which
        // SafeListPolicy keeps as dangers.
        val safeListed = runCatching { deps.safeListedPackages() }
            .getOrDefault(emptySet())
        if (safeListed.isEmpty()) return stamped
        val safeOutcome = SafeListPolicy.apply(stamped.dangers) { it in safeListed }
        return TrustedPolicy.Outcome(
            dangers = safeOutcome.dangers,
            infoNotes = mergeInfoNotes(stamped.infoNotes, safeOutcome.infoNotes),
        )
    }

    /** Merges info notes across scan stages (stable ids, deduped). */
    private fun mergeInfoNotes(
        existing: List<com.appcontrol.pro.v2.domain.InfoNote>,
        added: List<com.appcontrol.pro.v2.domain.InfoNote>,
    ): List<com.appcontrol.pro.v2.domain.InfoNote> =
        (existing + added).distinctBy { it.id }

    /**
     * Threat policies, applied to every report-bound danger list
     * (score is computed from the filtered list):
     *  - OEM gate (v2.1.2): OEM dangers are rewritten/gated by
     *    [OemWarningPolicy]; OEM excessive-permission warnings are
     *    generated for OEM apps with no combo danger;
     *  - trusted-apps pass (v2.1.2): verified trusted apps lose
     *    permission dangers and gain info notes for behavior
     *    findings; impostors gain a spoof danger ([TrustedPolicy]);
     *  - system-app rule: non-actionable core system-app
     *    permission/behavior findings never list; malware-grade
     *    findings stay as system notices ([ThreatPolicy]);
     *  - non-threat marks: suppressed while package + detection +
     *    APK hash all still match ([NonThreatLogic]).
     * Streaming detections pass the OEM + trusted gates at
     * emission and are filtered again at the notifier, so a
     * suppressed danger never alerts mid-scan either.
     */
    private suspend fun applyThreatPolicies(
        dangers: List<Danger>,
        apps: List<AppRef>,
        signals: Map<String, AppSignals>,
        oemNetworkByPkg: Map<String, OemWarningPolicy.OemNetworkEvidence>,
        bgRestrictedUids: Set<Int>,
        contextSignals: Map<String, AppContextSignals> = emptyMap(),
    ): TrustedPolicy.Outcome {
        val changeable = runCatching { deps.shizukuChangeable() }.getOrDefault(false)
        var gated = oemGate(dangers, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals)
        // OEM excessive-permission warnings (no combo danger covers
        // the app): generated here so streaming and final lists agree.
        val comboPkgs = gated
            .filter { it.kind == DangerKind.SENSITIVE_COMBO }
            .mapNotNull { it.app?.packageName }
            .toSet()
        val generated = apps.mapNotNull { app ->
            if (app.packageName == deps.ownPackage || app.packageName == SHIZUKU_PACKAGE) {
                return@mapNotNull null
            }
            if (app.packageName in comboPkgs) return@mapNotNull null
            if (SystemAppClassifier.classOf(app, signals[app.packageName]) !=
                com.appcontrol.pro.v2.domain.SystemAppClass.OEM_PREINSTALLED
            ) {
                return@mapNotNull null
            }
            OemWarningPolicy.excessivePermissionsDanger(
                oemInputs(app, signals, oemNetworkByPkg, bgRestrictedUids, contextSignals),
            )
        }
        if (generated.isNotEmpty()) gated = gated + generated
        // One warning card per OEM app (multi-driver findings merge).
        gated = OemWarningPolicy.mergeWarnings(gated)
        // Trusted-apps pass: after the OEM gate (spoof dangers
        // must not be rewritten as OEM warnings), before the
        // system-app filter (a core system impostor stays a
        // suppressed non-malware finding there).
        val trustedOutcome = trustedApply(gated, apps, signals)
        gated = trustedOutcome.dangers
        var filtered = ThreatPolicy.filterWithOemDecisions(
            gated, changeable,
            systemClassOf = { it.systemClass },
            // OEM dangers reaching here already passed the gate.
            oemActionable = { true },
        )
        // v2.1.4 mitigation honesty (audit C): a finding whose
        // containment is verified active (background data already
        // restricted, read back from netpolicy) is stamped
        // mitigated — listed honestly as contained, deducting
        // half, never presented as resolved. The access itself
        // remains until a resolving action removes it.
        if (bgRestrictedUids.isNotEmpty()) {
            filtered = filtered.map { danger ->
                val uid = danger.app?.uid ?: -1
                if (uid in bgRestrictedUids && danger.kind in MITIGATABLE_KINDS) {
                    danger.copy(mitigated = true)
                } else {
                    danger
                }
            }
        }
        // #16 two-signal gate (Jit, 9 Dec 2026): a threat
        // needs at least two corroborating signals; single-
        // signal findings become info notes (no listing, no
        // deduction, no alert). Malware matches exempt.
        val corroborated = TwoSignalGate.apply(filtered)
        filtered = corroborated.dangers
        val gateNotes = trustedOutcome.infoNotes + corroborated.infoNotes
        val marks = runCatching { deps.nonThreatMarks() }.getOrDefault(emptyList())
        if (marks.isEmpty()) return TrustedPolicy.Outcome(filtered, gateNotes)
        val hashCache = mutableMapOf<String, String?>()
        val kept = mutableListOf<Danger>()
        for (danger in filtered) {
            if (!NonThreatLogic.hasMarkFor(danger, marks)) {
                kept += danger
                continue
            }
            val pkg = danger.app?.packageName
            val hash = if (pkg == null) {
                null
            } else {
                hashCache.getOrPut(pkg) {
                    runCatching { deps.apkSha256(pkg) }.getOrNull()
                }
            }
            if (!NonThreatLogic.isSuppressed(danger, marks, hash)) {
                kept += danger
            }
        }
        return TrustedPolicy.Outcome(kept, gateNotes)
    }

    /**
     * Friendly name for the "Now checking" line (v2.1.4): some
     * system components report their package name as their label
     * (e.g. com.google.android.federatedcompute) — never show a
     * raw package id to the user. Package-like labels collapse to
     * their last segment, camel-split and capitalized.
     */
    internal fun displayLabel(app: AppRef): String {
        val label = app.label.trim()
        val packageLike = label == app.packageName ||
            (label.contains('.') && !label.contains(' ') &&
                label.all { it.isLowerCase() || it.isDigit() || it == '.' || it == '_' })
        if (!packageLike) return label
        val last = app.packageName.substringAfterLast('.')
        val spaced = buildString {
            last.forEachIndexed { i, c ->
                if (i > 0 && c.isUpperCase()) append(' ')
                append(c)
            }
        }
        return spaced.replaceFirstChar { it.uppercase() }
    }

    private fun buildReport(
        dangers: List<Danger>,
        appsScanned: Int,
        scannedAtMs: Long,
        trackingUsed: Boolean,
        notes: List<String>,
        offlineUsed: Boolean = false,
        offlineDbVersion: String? = null,
        infoNotes: List<com.appcontrol.pro.v2.domain.InfoNote> = emptyList(),
    ): ScanReport {
        val sorted = dangers.sortedWith(
            compareBy<Danger>({ it.severity.ordinal }, { it.app?.label ?: "" }, { it.kind.ordinal }),
        )
        return ScanReport(
            score = ScoreEngine.score(sorted),
            dangers = sorted,
            appsScanned = appsScanned,
            scannedAtMs = scannedAtMs,
            trackingUsed = trackingUsed,
            notes = notes.distinct(),
            offlineUsed = offlineUsed,
            offlineDbVersion = offlineDbVersion,
            // Info notes never score (trusted-apps rule).
            infoNotes = infoNotes.sortedWith(
                compareBy({ it.appLabel }, { it.title }),
            ),
        )
    }

    private fun emptyReport(notes: List<String>): ScanReport = ScanReport(
        score = ScoreEngine.MAX_SCORE,
        dangers = emptyList(),
        appsScanned = 0,
        scannedAtMs = deps.clock.nowMs(),
        trackingUsed = false,
        notes = notes,
    )

    private fun progressUpdate(
        report: ScanReport,
        phase: ScanPhase,
        label: String,
        checkedCount: Int = 0,
        totalCount: Int = 0,
        currentApp: String? = null,
    ): ScanUpdate = ScanUpdate(report, phase, label, checkedCount, totalCount, currentApp)

    companion object {
        /** Apps between thermal-pacing checks in the per-app loop. */
        const val THERMAL_PACE_EVERY = 10
        /** v2.1.8: checkpoint cadence inside the per-app loop. */
        const val CHECKPOINT_EVERY_APPS = 10
        const val SHIZUKU_PACKAGE = "moe.shizuku.privileged.api"

        /** Finding kinds background-data containment mitigates (v2.1.4). */
        val MITIGATABLE_KINDS: Set<DangerKind> = setOf(
            DangerKind.SENSITIVE_COMBO,
            DangerKind.SIDELOADED_RISK,
            DangerKind.FLAGGED_COUNTRY,
            DangerKind.NETWORK_THREAT_FEED,
            DangerKind.BEHAVIOR_ANOMALY,
            DangerKind.EXCESS_BG_DATA,
        )
        /**
         * Dedupes by (package, kind), keeping the highest severity. Local
         * rules are inserted before Rust findings by the caller, so on ties
         * the local (plain-language) danger wins and Rust evidence is
         * appended instead of replacing it. Device-level dangers
         * (app == null: posture sub-cases, the protection-database
         * warning) key by danger id instead — distinct device
         * findings share the DEVICE_POSTURE kind and must never
         * collapse into one another.
         */
        fun dedupeDangers(dangers: List<Danger>): List<Danger> {
            val byKey = linkedMapOf<Pair<String?, DangerKind>, Danger>()
            for (danger in dangers) {
                val key = (danger.app?.packageName ?: danger.id) to danger.kind
                val existing = byKey[key]
                when {
                    existing == null -> byKey[key] = danger
                    danger.severity.ordinal < existing.severity.ordinal -> byKey[key] = danger
                    danger.severity == existing.severity &&
                        danger.evidence.isNotBlank() &&
                        !existing.evidence.contains(danger.evidence) -> {
                        byKey[key] = existing.copy(
                            evidence = existing.evidence + "; " + danger.evidence,
                        )
                    }
                }
            }
            return byKey.values.toList()
        }

        /**
         * Maps Rust `acp-security` findings to v2 dangers. Rust severities
         * top at HIGH; v2 CRITICAL comes from the offline engine / escalation.
         * Device findings are handled by local posture rules and skipped
         * here except test-keys/proxy/ADB (deduped by kind afterwards).
         */
        fun mapRustFindings(findings: List<RustFinding>, appsByPkg: Map<String, AppRef>): List<Danger> {
            val out = mutableListOf<Danger>()
            for (finding in findings) {
                val pkg = finding.packageName
                if (pkg == null) {
                    // Device-level: local posture rules cover ADB/patch/proxy/test-keys.
                    continue
                }
                val app = appsByPkg[pkg] ?: continue
                if (pkg == "com.appcontrol.pro" || pkg == SHIZUKU_PACKAGE) continue
                val mapped: Danger? = when (finding.category) {
                    "Signature Drift" -> Danger(
                        id = "certdrift-$pkg",
                        app = app,
                        kind = DangerKind.SIDELOADED_RISK,
                        severity = DangerSeverity.HIGH,
                        title = "App's identity changed",
                        reason = "${app.label} looks different from the version Amar saw " +
                            "before — its digital signature changed. That can happen when " +
                            "an app is replaced by a different build. Check where it came from.",
                        evidence = finding.evidence,
                        action = DangerAction.DISABLE_APP,
                    )
                    "Local Threat Indicator Match" -> Danger(
                        id = "threat-$pkg",
                        app = app,
                        kind = DangerKind.SIDELOADED_RISK,
                        severity = DangerSeverity.HIGH,
                        title = "On your threat list",
                        reason = "${app.label} matches an entry on the threat list stored " +
                            "on this phone. Review it, and uninstall it if you cannot verify it.",
                        evidence = finding.evidence,
                        action = DangerAction.DISABLE_APP,
                    )
                    "Debuggable App" -> Danger(
                        id = "debuggable-$pkg",
                        app = app,
                        kind = DangerKind.SIDELOADED_RISK,
                        severity = DangerSeverity.MEDIUM,
                        title = "Test build of an app",
                        reason = "${app.label} is a test (debuggable) build. Anyone who can " +
                            "plug this phone into a computer could read its data — avoid " +
                            "keeping sensitive information in it.",
                        evidence = finding.evidence,
                        action = DangerAction.OPEN_SETTINGS,
                    )
                    // v2.1.3: "Sensitive Permission Exposure" / "Elevated
                    // Special Access" are no longer emitted by the Rust
                    // scanner — the context-aware Kotlin permission
                    // model is the single source of truth.
                    "Hidden App" -> Danger(
                        id = "hidden-$pkg",
                        app = app,
                        kind = DangerKind.HIDDEN_APP,
                        severity = DangerSeverity.LOW,
                        title = "Hidden app",
                        reason = "${app.label} has no launcher icon. ${finding.remediation}",
                        evidence = finding.evidence,
                        action = DangerAction.OPEN_SETTINGS,
                    )
                    "Exported Components" -> if (ScanThresholds.isSideloaded(app)) {
                        Danger(
                            id = "exported-$pkg",
                            app = app,
                            kind = DangerKind.SIDELOADED_RISK,
                            severity = DangerSeverity.LOW,
                            title = "Other apps can reach inside this app",
                            reason = "${app.label} lets other apps use parts of it " +
                                "without asking permission first.",
                            evidence = finding.evidence,
                            action = DangerAction.OPEN_SETTINGS,
                        )
                    } else {
                        null
                    }
                    "Outdated Target SDK" -> Danger(
                        id = "oldsdk-$pkg",
                        app = app,
                        kind = DangerKind.SIDELOADED_RISK,
                        severity = DangerSeverity.LOW,
                        title = "Outdated app",
                        reason = "${app.label} targets an old Android version and misses newer security protections. " +
                            "Prefer actively maintained apps.",
                        evidence = finding.evidence,
                        action = DangerAction.OPEN_SETTINGS,
                    )
                    else -> null // Info-level (sideload source note, patch info) — local rules cover these.
                }
                mapped?.let(out::add)
            }
            return out
        }
    }
}

/** Adapter from the Android extended-usage implementation to the engine seam. */
private class ExtendedUsageAdapter(
    private val impl: AndroidExtendedUsageSignals,
) : ExtendedUsageSignals {
    override suspend fun dataBytes7d(uid: Int): Pair<Long?, Long?> = impl.dataBytes7d(uid)
    override suspend fun lastUsedMs(pkg: String): Long? = impl.lastUsedMs(pkg)
    override suspend fun notificationRates(pkg: String): Pair<Double?, Double?> = impl.notificationRates(pkg)
    override suspend fun notificationRatesFor(
        packages: List<String>,
    ): Map<String, Pair<Double?, Double?>> = impl.notificationRatesFor(packages)
    override suspend fun wakelockMinutesPer24h(uid: Int): Double? = impl.wakelockMinutesPer24h(uid)
    override suspend fun alarmWakeupsPerDay(pkg: String): Double? = impl.alarmWakeupsPerDay(pkg)
    override fun isBatteryWhitelisted(pkg: String): Boolean = impl.isBatteryWhitelisted(pkg)
    override fun hasUsageAccess(): Boolean = impl.hasUsageAccess()
}

/** Shizuku manager via AppGraph; null before init (delegation-safe). */
private fun appGraphShizukuManager(): com.appcontrol.pro.privileged.ShizukuManager? =
    runCatching { com.appcontrol.pro.v2.AppGraph.shizukuManager }.getOrNull()

/** Per-app country exceptions via AppGraph (delegation-safe). */
private fun appGraphCountryAllows(): Set<Pair<String, String>> =
    runCatching {
        com.appcontrol.pro.v2.AppGraph.egress.firewallPolicy.appCountryAllows()
    }.getOrDefault(emptySet())
