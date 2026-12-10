package com.appcontrol.pro.v2

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.DevicePosture
import com.appcontrol.pro.v2.engine.AlertTier
import com.appcontrol.pro.v2.engine.AppDetailsTarget
import com.appcontrol.pro.v2.engine.BackgroundSecurityGating
import com.appcontrol.pro.v2.engine.DangerDedupe
import com.appcontrol.pro.v2.engine.DangerNotificationPoster
import com.appcontrol.pro.v2.engine.DangerNotifierCore
import com.appcontrol.pro.v2.engine.DangerSource
import com.appcontrol.pro.v2.engine.DangerTierMapping
import com.appcontrol.pro.v2.engine.NotifiedRecord
import com.appcontrol.pro.v2.engine.NotifiedStore
import com.appcontrol.pro.v2.engine.ResolveScope
import com.appcontrol.pro.v2.engine.ScanThresholds
import com.appcontrol.pro.v2.engine.SmartRunSettings
import com.appcontrol.pro.v2.engine.ThreatDeepLink
import com.appcontrol.pro.v2.engine.ThreatNotificationContentBuilder
import com.appcontrol.pro.v2.engine.ThreatStrings
import com.appcontrol.pro.v2.engine.PackageChangeDecision
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

/**
 * Background security + immediate danger notifications (Jit 7 Dec 2026
 * 22:12–22:20): install-trigger gating, receiver decision, diff
 * catch-up, three-tier taxonomy, dedupe/escalation/resolution, group
 * composition, deep-link/content construction, patch-age + screen-lock
 * posture checks, own-VPN exclusion. Pure JVM (no Android).
 */
class BackgroundSecurityTest {

    private fun app(pkg: String = "com.example.bad", system: Boolean = false): AppRef =
        AppRef(pkg, "Bad App", 10123, system, 1, null, 0, 0, true)

    private fun danger(
        id: String = "offline:OFFLINE_MALWARE:com.example.bad",
        kind: DangerKind = DangerKind.OFFLINE_MALWARE,
        severity: DangerSeverity = DangerSeverity.CRITICAL,
        evidence: String = "ESET hash: Trojan.Android.Agent; APK SHA-256 abc123",
        app: AppRef? = app(),
        title: String = "Known malware found",
    ): Danger = Danger(id, app, kind, severity, title, "reason", evidence, DangerAction.DISABLE_APP)

    private fun settings(
        enabled: Boolean = false,
        scanOnNewApp: Boolean = true,
        notifyOnDanger: Boolean = true,
    ): SmartRunSettings = SmartRunSettings(
        enabled = enabled,
        notifyOnDanger = notifyOnDanger,
        autoRemoval = false,
        scanOnNewApp = scanOnNewApp,
    )

    // -----------------------------------------------------------------------
    // Gating: install checks independent of the Smart Run schedule
    // -----------------------------------------------------------------------

    @Test
    fun defaultsHaveInstallChecksAndNotificationsOn() {
        assertTrue(SmartRunSettings.DEFAULT.scanOnNewApp)
        assertTrue(SmartRunSettings.DEFAULT.notifyOnDanger)
        // v2.1.3 unified scheduling: automatic protection is on by
        // default; the full-scan interval lives in ScanSchedule.
        assertTrue(SmartRunSettings.DEFAULT.enabled)
    }

    @Test
    fun installCheckGatingMatrix() {
        // scanOnNewApp × Smart Run enabled: install checks follow
        // scanOnNewApp only; the schedule never gates them.
        assertTrue(BackgroundSecurityGating.installChecksActive(settings(enabled = false, scanOnNewApp = true)))
        assertTrue(BackgroundSecurityGating.installChecksActive(settings(enabled = true, scanOnNewApp = true)))
        assertFalse(BackgroundSecurityGating.installChecksActive(settings(enabled = false, scanOnNewApp = false)))
        assertFalse(BackgroundSecurityGating.installChecksActive(settings(enabled = true, scanOnNewApp = false)))
        assertTrue(BackgroundSecurityGating.diffPollArmed(settings(enabled = false, scanOnNewApp = true)))
        assertFalse(BackgroundSecurityGating.diffPollArmed(settings(enabled = true, scanOnNewApp = false)))
        // notifyOnDanger gates only notifications, never the scan.
        assertTrue(BackgroundSecurityGating.installChecksActive(settings(notifyOnDanger = false)))
        assertFalse(BackgroundSecurityGating.notificationsActive(settings(notifyOnDanger = false)))
    }

    @Test
    fun receiverDecisionScansAddedAndReplacedOnly() {
        val own = "com.appcontrol.pro"
        assertTrue(PackageChangeDecision.shouldScan("android.intent.action.PACKAGE_ADDED", "com.x", own))
        assertTrue(PackageChangeDecision.shouldScan("android.intent.action.PACKAGE_REPLACED", "com.x", own))
        assertFalse(PackageChangeDecision.shouldScan("android.intent.action.PACKAGE_REMOVED", "com.x", own))
        assertFalse(PackageChangeDecision.shouldScan("android.intent.action.PACKAGE_ADDED", own, own))
        assertFalse(PackageChangeDecision.shouldScan("android.intent.action.PACKAGE_ADDED", null, own))
        assertFalse(PackageChangeDecision.shouldScan(null, "com.x", own))
    }

    @Test
    fun diffCatchUpPlanChecksChangedPackagesWithoutSchedule() {
        val plan = BackgroundSecurityGating.diffPlan(
            newPackages = listOf("com.new"),
            updatedPackages = listOf("com.updated"),
            removedPackages = listOf("com.gone"),
            settings = settings(enabled = false, scanOnNewApp = true),
        )
        assertEquals(listOf("com.new", "com.updated"), plan.packagesToScan)
        assertFalse(plan.runFullSmartRun)
        assertEquals(listOf("com.gone"), plan.removedPackages)

        val scheduled = BackgroundSecurityGating.diffPlan(
            listOf("com.new"), emptyList(), emptyList(),
            settings(enabled = true, scanOnNewApp = true),
        )
        // v2.1.3 unified scheduling: package changes never trigger
        // a full scan — full scans run on the ScanSchedule only.
        assertFalse(scheduled.runFullSmartRun)

        val off = BackgroundSecurityGating.diffPlan(
            listOf("com.new"), emptyList(), listOf("com.gone"),
            settings(enabled = true, scanOnNewApp = false),
        )
        assertTrue(off.packagesToScan.isEmpty())
        // Removal hygiene still reported even with install checks off.
        assertEquals(listOf("com.gone"), off.removedPackages)
    }

    // -----------------------------------------------------------------------
    // Three-tier taxonomy (kind + id + severity aware)
    // -----------------------------------------------------------------------

    @Test
    fun tierMappingCoversEveryKind() {
        val expectations: List<Triple<DangerKind, String, AlertTier>> = listOf(
            Triple(DangerKind.OFFLINE_MALWARE, "offline:OFFLINE_MALWARE:p", AlertTier.THREAT),
            Triple(DangerKind.KNOWN_SPYWARE, "offline:KNOWN_SPYWARE:p", AlertTier.THREAT),
            Triple(DangerKind.KNOWN_STALKERWARE, "offline:KNOWN_STALKERWARE:p", AlertTier.THREAT),
            Triple(DangerKind.OFFLINE_MALWARE, "offline-p", AlertTier.THREAT),
            Triple(DangerKind.NETWORK_THREAT_FEED, "feedmatch-p", AlertTier.THREAT),
            Triple(DangerKind.NETWORK_THREAT_FEED, "feedmatch-spy-p", AlertTier.THREAT),
            Triple(DangerKind.NETWORK_THREAT_FEED, "doh-p", AlertTier.SECURITY),
            Triple(DangerKind.NETWORK_THREAT_FEED, "raredest-p", AlertTier.WARNING),
            Triple(DangerKind.NETWORK_THREAT_FEED, "oddhour-p", AlertTier.WARNING),
            Triple(DangerKind.ACCESSIBILITY_ACTIVE, "accessibility-p", AlertTier.SECURITY),
            Triple(DangerKind.DEVICE_ADMIN_ACTIVE, "device-admin-p", AlertTier.SECURITY),
            Triple(DangerKind.HIDDEN_APP, "hidden-p", AlertTier.SECURITY),
            Triple(DangerKind.SENSITIVE_COMBO, "combo-p", AlertTier.WARNING),
            Triple(DangerKind.BEHAVIOR_ANOMALY, "behavior-bg-upload-heavy-p", AlertTier.WARNING),
            Triple(DangerKind.BEHAVIOR_ANOMALY, "behavior-permission-change-activity-p", AlertTier.SECURITY),
            Triple(DangerKind.EXCESS_BG_DATA, "bgdata-p", AlertTier.WARNING),
            Triple(DangerKind.EXCESS_BG_BATTERY, "bgbattery-p", AlertTier.WARNING),
            Triple(DangerKind.EXCESS_NOTIFICATIONS, "notif-p", AlertTier.WARNING),
            Triple(DangerKind.SIDELOADED_RISK, "threat-p", AlertTier.THREAT),
            Triple(DangerKind.SIDELOADED_RISK, "certdrift-p", AlertTier.SECURITY),
            Triple(DangerKind.SIDELOADED_RISK, "sideload-p", AlertTier.WARNING),
            Triple(DangerKind.SIDELOADED_RISK, "debuggable-p", AlertTier.WARNING),
            Triple(DangerKind.SIDELOADED_RISK, "exported-p", AlertTier.WARNING),
            Triple(DangerKind.SIDELOADED_RISK, "oldsdk-p", AlertTier.WARNING),
            Triple(DangerKind.DEVICE_POSTURE, "vpn-wrong-country", AlertTier.SECURITY),
            Triple(DangerKind.DEVICE_POSTURE, "posture-adb", AlertTier.SECURITY),
            Triple(DangerKind.DEVICE_POSTURE, "posture-proxy", AlertTier.SECURITY),
            Triple(DangerKind.DEVICE_POSTURE, "posture-other-vpn", AlertTier.SECURITY),
            Triple(DangerKind.DEVICE_POSTURE, "posture-dns-off", AlertTier.SECURITY),
            Triple(DangerKind.DEVICE_POSTURE, "posture-testkeys", AlertTier.SECURITY),
            Triple(DangerKind.DEVICE_POSTURE, "posture-patch", AlertTier.WARNING),
            Triple(DangerKind.DEVICE_POSTURE, "posture-screen-lock", AlertTier.WARNING),
            Triple(DangerKind.DEVICE_POSTURE, "posture-unknown", AlertTier.WARNING),
        )
        val coveredKinds = mutableSetOf<DangerKind>()
        for ((kind, id, expected) in expectations) {
            val d = danger(id = id, kind = kind, severity = DangerSeverity.HIGH, app = app())
            assertEquals("$kind/$id", expected, DangerTierMapping.tierFor(d))
            coveredKinds += kind
        }
        // FLAGGED_COUNTRY is severity-split; assert separately below.
        coveredKinds += DangerKind.FLAGGED_COUNTRY
        assertEquals(DangerKind.entries.toSet(), coveredKinds)
    }

    @Test
    fun flaggedCountryTierBySeverity() {
        fun flagged(sev: DangerSeverity) = danger(
            id = "flagged-com.example.bad", kind = DangerKind.FLAGGED_COUNTRY, severity = sev,
        )
        assertEquals(AlertTier.SECURITY, DangerTierMapping.tierFor(flagged(DangerSeverity.CRITICAL)))
        assertEquals(AlertTier.SECURITY, DangerTierMapping.tierFor(flagged(DangerSeverity.HIGH)))
        assertEquals(AlertTier.WARNING, DangerTierMapping.tierFor(flagged(DangerSeverity.MEDIUM)))
        assertTrue(DangerTierMapping.highImportanceFor(flagged(DangerSeverity.CRITICAL)))
    }

    @Test
    fun weakEvidenceKeepsThreatTierAtDefaultImportance() {
        // v2.1.2 category redesign: an OFFLINE_MALWARE rule match is
        // MALWARE-category at any severity and always alarms at
        // high importance on the extreme malware channel. Only the
        // weak network-feed hit below keeps default importance.
        val vtMedium = danger(
            id = "offline-com.example.bad", kind = DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.MEDIUM, evidence = "Offline engine: suspicious pattern",
        )
        assertEquals(AlertTier.THREAT, DangerTierMapping.tierFor(vtMedium))
        assertTrue(DangerTierMapping.highImportanceFor(vtMedium))

        val vtHigh = vtMedium.copy(severity = DangerSeverity.HIGH)
        assertTrue(DangerTierMapping.highImportanceFor(vtHigh))

        val weakFeed = danger(
            id = "feedmatch-com.example.bad", kind = DangerKind.NETWORK_THREAT_FEED,
            severity = DangerSeverity.MEDIUM,
        )
        assertEquals(AlertTier.THREAT, DangerTierMapping.tierFor(weakFeed))
        assertFalse(DangerTierMapping.highImportanceFor(weakFeed))

        // SENSITIVE_COMBO HIGH stays WARNING (Jit taxonomy, audit F4).
        val combo = danger(
            id = "combo-com.example.bad", kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.HIGH,
        )
        assertEquals(AlertTier.WARNING, DangerTierMapping.tierFor(combo))
        assertFalse(DangerTierMapping.highImportanceFor(combo))
    }

    // -----------------------------------------------------------------------
    // Dedupe / escalation / resolution
    // -----------------------------------------------------------------------

    private fun recordFor(d: Danger, severity: DangerSeverity = d.severity, fingerprint: String? = null) =
        NotifiedRecord(
            key = DangerDedupe.keyFor(d),
            dangerId = d.id,
            packageName = d.app?.packageName,
            kind = d.kind,
            severity = severity,
            evidenceFingerprint = fingerprint ?: DangerDedupe.evidenceFingerprint(d),
            lastNotifiedMs = 1_000,
            notificationId = 6201,
        )

    @Test
    fun dedupeNewUnchangedEscalatedAndNewEvidence() {
        val d = danger()
        assertTrue(DangerDedupe.shouldNotify(null, d))
        assertFalse(DangerDedupe.shouldNotify(recordFor(d), d))

        val escalated = d.copy(severity = DangerSeverity.CRITICAL)
        val highRecord = recordFor(d, severity = DangerSeverity.HIGH)
        assertTrue(DangerDedupe.shouldNotify(highRecord, escalated))

        val newEvidence = d.copy(evidence = "ESET yara: Rule.Two; APK SHA-256 abc123")
        assertTrue(DangerDedupe.shouldNotify(recordFor(d), newEvidence))

        // Severity drop with same evidence: no re-notify.
        val dropped = d.copy(severity = DangerSeverity.LOW)
        assertFalse(DangerDedupe.shouldNotify(recordFor(d), dropped))
    }

    @Test
    fun offlineFingerprintMatchesAcrossBackgroundAndScanPaths() {
        val scanPath = danger(
            id = "offline-com.example.bad", kind = DangerKind.OFFLINE_MALWARE,
            severity = DangerSeverity.CRITICAL,
            evidence = "Known malicious APK (SHA-256 deadbeef) — matches ESET hash list",
        )
        // Same detection via the background path carries identical
        // evidence (deterministic engine output), so it dedupes.
        val queuePath = scanPath.copy()
        assertEquals(
            DangerDedupe.evidenceFingerprint(scanPath),
            DangerDedupe.evidenceFingerprint(queuePath),
        )
        assertEquals(DangerDedupe.keyFor(scanPath), DangerDedupe.keyFor(queuePath))
        assertFalse(DangerDedupe.shouldNotify(recordFor(scanPath), queuePath))

        val worsened = queuePath.copy(
            evidence = "Known malicious APK (SHA-256 cafebabe) — matches ESET hash list",
        )
        assertTrue(DangerDedupe.shouldNotify(recordFor(scanPath), worsened))
    }

    @Test
    fun decideResolvesOnlyInScope() {
        val d = danger()
        val stored = mapOf(DangerDedupe.keyFor(d) to recordFor(d))

        val none = DangerDedupe.decide(stored, emptyList(), ResolveScope.None)
        assertTrue(none.resolvedKeys.isEmpty())

        val full = DangerDedupe.decide(stored, emptyList(), ResolveScope.FullReport)
        assertEquals(listOf(DangerDedupe.keyFor(d)), full.resolvedKeys)

        val otherPkg = DangerDedupe.decide(stored, emptyList(), ResolveScope.Package("com.other"))
        assertTrue(otherPkg.resolvedKeys.isEmpty())

        val samePkg = DangerDedupe.decide(stored, emptyList(), ResolveScope.Package("com.example.bad"))
        assertEquals(1, samePkg.resolvedKeys.size)

        val removed = DangerDedupe.decide(
            stored, emptyList(), ResolveScope.PackagesRemoved(setOf("com.example.bad")),
        )
        assertEquals(1, removed.resolvedKeys.size)

        val byId = DangerDedupe.decide(
            stored, emptyList(), ResolveScope.DangerIds(setOf(d.id)),
        )
        assertEquals(1, byId.resolvedKeys.size)
    }

    // -----------------------------------------------------------------------
    // Notifier core: children + group summary, master switch, streaming
    // -----------------------------------------------------------------------

    private class FakeStore : NotifiedStore {
        var records: MutableMap<String, NotifiedRecord> = mutableMapOf()
        override fun load(): MutableMap<String, NotifiedRecord> = records.toMutableMap()
        override fun save(records: Map<String, NotifiedRecord>) {
            this.records = records.toMutableMap()
        }
    }

    private class FakePoster : DangerNotificationPoster {
        val threats = mutableListOf<Danger>()
        val summaries = mutableListOf<List<Danger>>()
        val cancelled = mutableListOf<Int>()
        override fun postThreat(danger: Danger): Int {
            threats += danger
            return DangerNotifierCore.threatNotificationId(DangerDedupe.keyFor(danger))
        }
        override fun postSummary(dangers: List<Danger>): Int {
            summaries += dangers
            return DangerNotifierCore.SUMMARY_NOTIFICATION_ID
        }
        override fun cancel(notificationId: Int) {
            cancelled += notificationId
        }
    }

    private fun core(
        store: FakeStore = FakeStore(),
        poster: FakePoster = FakePoster(),
        masterOn: Boolean = true,
    ): Triple<DangerNotifierCore, FakeStore, FakePoster> {
        var now = 10_000L
        val c = DangerNotifierCore(store, poster, clock = { now += 1_000; now }, masterSwitchOn = { masterOn })
        return Triple(c, store, poster)
    }

    @Test
    fun eachDangerGetsOwnAlertPlusGroupSummary() {
        val (c, _, poster) = core()
        val a = danger()
        val b = danger(
            id = "combo-com.example.two", kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.HIGH, app = app("com.example.two"),
            title = "Sensitive permission combination", evidence = "Combos: sms+overlay",
        )
        val notified = c.onDangers(listOf(a, b), DangerSource.SCAN_COMPLETE, ResolveScope.FullReport)
        assertEquals(2, notified.size)
        // Two individual child alerts, each with its own details…
        assertEquals(listOf(a.id, b.id), poster.threats.map { it.id })
        // …plus one group summary header listing both.
        assertEquals(1, poster.summaries.size)
        assertEquals(setOf(a.id, b.id), poster.summaries.single().map { it.id }.toSet())
    }

    @Test
    fun singleDangerPostsChildWithoutSummary() {
        val (c, _, poster) = core()
        c.onDangers(listOf(danger()), DangerSource.INSTALL_SCAN)
        assertEquals(1, poster.threats.size)
        assertTrue(poster.summaries.isEmpty())
    }

    @Test
    fun unchangedDangerDoesNotRenotifyButEscalationDoes() {
        val (c, _, poster) = core()
        val d = danger(severity = DangerSeverity.HIGH)
        c.onDangers(listOf(d), DangerSource.SCAN_STREAM)
        c.onDangers(listOf(d), DangerSource.SCAN_COMPLETE, ResolveScope.FullReport)
        assertEquals(1, poster.threats.size)

        val escalated = d.copy(severity = DangerSeverity.CRITICAL)
        c.onDangers(listOf(escalated), DangerSource.SCAN_STREAM)
        assertEquals(2, poster.threats.size)
    }

    @Test
    fun streamingThenCompletionNotifiesOnce() {
        val (c, _, poster) = core()
        val d = danger()
        // Mid-scan detection fires immediately…
        val streamed = c.onDangers(listOf(d), DangerSource.SCAN_STREAM)
        assertEquals(1, streamed.size)
        assertEquals(1, poster.threats.size)
        // …and scan completion with the same danger stays silent.
        val completed = c.onDangers(listOf(d), DangerSource.SCAN_COMPLETE, ResolveScope.FullReport)
        assertTrue(completed.isEmpty())
        assertEquals(1, poster.threats.size)
    }

    @Test
    fun resolvedDangerCancelsAndRecurrenceNotifiesAgain() {
        val (c, store, poster) = core()
        val d = danger()
        c.onDangers(listOf(d), DangerSource.INSTALL_SCAN)
        val childId = DangerNotifierCore.threatNotificationId(DangerDedupe.keyFor(d))
        // Clean re-check of the package resolves it.
        c.onDangers(emptyList(), DangerSource.INSTALL_SCAN, ResolveScope.Package("com.example.bad"))
        assertTrue(childId in poster.cancelled)
        assertTrue(store.records.isEmpty())
        // Recurrence notifies again.
        val again = c.onDangers(listOf(d), DangerSource.INSTALL_SCAN)
        assertEquals(1, again.size)
        assertEquals(2, poster.threats.size)
    }

    @Test
    fun masterSwitchOffSuppressesAlertsButKeepsHygiene() {
        val store = FakeStore()
        val poster = FakePoster()
        val (onCore, _, _) = core(store, poster, masterOn = true)
        onCore.onDangers(listOf(danger()), DangerSource.INSTALL_SCAN)
        assertEquals(1, poster.threats.size)

        val (offCore, _, _) = core(store, poster, masterOn = false)
        val other = danger(
            id = "hidden-com.example.two", kind = DangerKind.HIDDEN_APP,
            severity = DangerSeverity.MEDIUM, app = app("com.example.two"),
        )
        val notified = offCore.onDangers(listOf(other), DangerSource.INSTALL_SCAN)
        assertTrue(notified.isEmpty())
        assertEquals(1, poster.threats.size)
        // Resolution hygiene still runs with the switch off.
        offCore.onPackagesRemoved(setOf("com.example.bad"))
        assertTrue(store.records.isEmpty())
    }

    @Test
    fun dedupeSurvivesProcessDeathViaStore() {
        val store = FakeStore()
        val poster = FakePoster()
        val (first, _, _) = core(store, poster)
        first.onDangers(listOf(danger()), DangerSource.INSTALL_SCAN)
        // New core instance (process restart) over the same store.
        val (second, _, _) = core(store, poster)
        val notified = second.onDangers(listOf(danger()), DangerSource.DIFF_CATCH_UP)
        assertTrue(notified.isEmpty())
        assertEquals(1, poster.threats.size)
    }

    @Test
    fun everySourceCanNotify() {
        for (source in DangerSource.entries) {
            val (c, _, poster) = core()
            val notified = c.onDangers(listOf(danger()), source)
            assertEquals("$source", 1, notified.size)
            assertEquals("$source", 1, poster.threats.size)
        }
    }

    // -----------------------------------------------------------------------
    // Deep link + content construction
    // -----------------------------------------------------------------------

    private fun strings(): ThreatStrings = ThreatStrings(
        threatDetectedTitle = "⚠ Threat Detected",
        securityAlertTitle = "⚠ Security Alert",
        warningTitle = "⚠ Warning",
        malwareTitle = "⛔ Malware detected",
        malwareSummaryTitle = "⛔ %1\$d threats — malware found",
        suspiciousAppHeadline = "Suspicious application detected",
        deviceIssueHeadline = "Device security issue detected",
        appLine = "App: %1\$s",
        deviceLine = "Device",
        detectionLine = "Detection: %1\$s",
        evidenceLine = "Evidence: %1\$s",
        actionLine = "Action recommended: %1\$s",
        reviewImmediately = "Review immediately",
        reviewSoon = "Review when you can",
        checkInApp = "Check in Amar Security",
        reviewThreatAction = "Review Threat",
        appDetailsAction = "App Details",
        summaryTitle = "⚠ %1\$d new threats detected",
        summaryLine = "%1\$s — %2\$s",
        channelHighName = "Threat alerts",
        channelDefaultName = "Security notices",
        channelDescription = "desc",
        detectionByKind = mapOf(
            DangerKind.OFFLINE_MALWARE to "Known malware fingerprint or pattern match",
            DangerKind.SENSITIVE_COMBO to "Dangerous permission combination",
        ),
    )

    @Test
    fun threatContentMatchesDesignLayout() {
        // v2.1.2: the default danger is an OFFLINE_MALWARE hash
        // match → MALWARE category → extreme malware title.
        val content = ThreatNotificationContentBuilder.build(danger(), strings())
        assertEquals("⛔ Malware detected", content.title)
        assertEquals(AlertTier.THREAT, content.tier)
        assertEquals(
            com.appcontrol.pro.v2.engine.ThreatCategory.MALWARE,
            content.category,
        )
        assertEquals("Suspicious application detected", content.headline)
        assertEquals("App: Bad App", content.bodyLines[0])
        assertTrue(content.bodyLines[1].startsWith("Detection: Known malware fingerprint"))
        assertTrue(content.bodyLines[2].startsWith("Evidence: ESET hash:"))
        assertEquals("Action recommended: Review immediately", content.bodyLines[3])
        assertTrue(content.highImportance)
        assertEquals("com.example.bad", content.appDetails?.packageName)
        assertEquals("package:com.example.bad", content.appDetails?.dataUri)
        assertEquals("android.settings.APPLICATION_DETAILS_SETTINGS", AppDetailsTarget.ACTION)
    }

    @Test
    fun warningContentUsesWarningTitleAndDefaultImportance() {
        val combo = danger(
            id = "combo-com.example.bad", kind = DangerKind.SENSITIVE_COMBO,
            severity = DangerSeverity.MEDIUM, title = "Sensitive permission combination",
            evidence = "Combos: sms+overlay",
        )
        val content = ThreatNotificationContentBuilder.build(combo, strings())
        assertEquals("⚠ Warning", content.title)
        assertEquals(AlertTier.WARNING, content.tier)
        assertFalse(content.highImportance)
        assertEquals("Review when you can", content.recommendedAction)
    }

    @Test
    fun deviceDangerHasNoAppDetailsTarget() {
        val posture = danger(
            id = "posture-screen-lock", kind = DangerKind.DEVICE_POSTURE,
            severity = DangerSeverity.LOW, app = null, title = "No screen lock",
            evidence = "KeyguardManager: device is not secure",
        )
        val content = ThreatNotificationContentBuilder.build(posture, strings())
        assertEquals("Device security issue detected", content.headline)
        assertEquals("Device", content.bodyLines[0])
        assertEquals(null, content.appDetails)
    }

    @Test
    fun deepLinkCarriesDangerIdentity() {
        val link = ThreatDeepLink.forDanger(danger())
        assertEquals("offline:OFFLINE_MALWARE:com.example.bad", link.dangerId)
        assertEquals("com.example.bad", link.packageName)
        assertEquals(DangerKind.OFFLINE_MALWARE, link.kind)
        assertTrue(link.openDangers)
        val extras = link.extras()
        assertEquals(link.dangerId, extras[ThreatDeepLink.EXTRA_DANGER_ID])
        assertEquals("com.example.bad", extras[ThreatDeepLink.EXTRA_PACKAGE])
        assertEquals("OFFLINE_MALWARE", extras[ThreatDeepLink.EXTRA_DANGER_KIND])

        val summary = ThreatDeepLink.forSummary(
            listOf(
                danger(severity = DangerSeverity.LOW),
                danger(id = "offline-com.example.two", kind = DangerKind.OFFLINE_MALWARE, app = app("com.example.two")),
            ),
        )
        // Most severe danger is the summary tap target.
        assertEquals("offline-com.example.two", summary?.dangerId)
    }

    @Test
    fun summaryLinesListEachApp() {
        val lines = ThreatNotificationContentBuilder.summaryLines(
            listOf(danger(), danger(id = "combo-x", kind = DangerKind.SENSITIVE_COMBO, app = app("com.example.two"))),
            strings(),
        )
        assertEquals(2, lines.size)
        assertTrue(lines.all { it.contains("Bad App") })
        assertEquals(
            "⚠ 2 new threats detected",
            ThreatNotificationContentBuilder.summaryTitle(2, strings()),
        )
    }

    // -----------------------------------------------------------------------
    // Posture checks: patch age, screen lock, own-VPN exclusion
    // -----------------------------------------------------------------------

    private fun posture(
        patchAgeDays: Int? = 10,
        screenLockSecure: Boolean = true,
        otherVpnActive: Boolean = false,
    ): DevicePosture = DevicePosture(
        adbEnabled = false,
        securityPatch = "2026-11-01",
        patchAgeDays = patchAgeDays,
        buildTags = "release-keys",
        httpProxyConfigured = false,
        sdkInt = 36,
        otherVpnActive = otherVpnActive,
        privateDnsOff = false,
        screenLockSecure = screenLockSecure,
    )

    @Test
    fun patchAgeThresholdIsAboutThreeMonths() {
        assertEquals(90, ScanThresholds.PATCH_MAX_AGE_DAYS)
        assertEquals(90, ScanThresholds.patchAgeDays("2026-09-08", LocalDate.of(2026, 12, 7)))
        // Exactly 90 days: no danger. 91 days: danger.
        assertTrue(ScanThresholds.postureDangers(posture(patchAgeDays = 90)).isEmpty())
        val dangers = ScanThresholds.postureDangers(posture(patchAgeDays = 91))
        assertEquals(listOf("posture-patch"), dangers.map { it.id })
        assertEquals(DangerSeverity.LOW, dangers.single().severity)
        // Unparseable patch string: check skipped honestly (null age).
        assertEquals(null, ScanThresholds.patchAgeDays("", LocalDate.of(2026, 12, 7)))
        assertTrue(ScanThresholds.postureDangers(posture(patchAgeDays = null)).isEmpty())
    }

    @Test
    fun screenLockDangerFiresOnlyWhenInsecure() {
        assertTrue(ScanThresholds.postureDangers(posture(screenLockSecure = true)).isEmpty())
        val dangers = ScanThresholds.postureDangers(posture(screenLockSecure = false))
        assertEquals(listOf("posture-screen-lock"), dangers.map { it.id })
        val d = dangers.single()
        assertEquals(DangerSeverity.LOW, d.severity)
        assertEquals(null, d.app)
        assertEquals(AlertTier.WARNING, DangerTierMapping.tierFor(d))
        assertTrue(d.evidence.contains("not secure"))
    }

    @Test
    fun ownVpnNeverRaisesOtherVpnDanger() {
        // Producer exclusion (audit G4).
        assertFalse(ScanThresholds.otherVpnActive(vpnTransport = true, trackingOn = true, ownVpnRunning = false))
        assertFalse(ScanThresholds.otherVpnActive(vpnTransport = true, trackingOn = false, ownVpnRunning = true))
        assertFalse(ScanThresholds.otherVpnActive(vpnTransport = false, trackingOn = false, ownVpnRunning = false))
        assertTrue(ScanThresholds.otherVpnActive(vpnTransport = true, trackingOn = false, ownVpnRunning = false))
        // Danger side: foreign VPN → posture-other-vpn (SECURITY tier).
        val dangers = ScanThresholds.postureDangers(posture(otherVpnActive = true))
        assertEquals(listOf("posture-other-vpn"), dangers.map { it.id })
        assertEquals(AlertTier.SECURITY, DangerTierMapping.tierFor(dangers.single()))
    }

    @Test
    fun flaggedEvidenceDisclosesLastSeenAge() {
        val d = ScanThresholds.flaggedDanger(
            app = app(), countries = setOf("CN"),
            destinations = listOf("evil.example"), totalBytes = 2048,
            lastSeenAgeDays = 12,
        )
        assertTrue(d.evidence.contains("last seen 12 days ago"))
        assertTrue(d.evidence.contains("30-day window"))
        val today = ScanThresholds.flaggedDanger(app(), setOf("CN"), listOf("evil.example"), 10, 0)
        assertTrue(today.evidence.contains("last seen today"))
    }

    @Test
    fun dedupeKeysSeparateBehaviorRules() {
        val a = danger(
            id = "behavior-notif-burst-com.example.bad", kind = DangerKind.BEHAVIOR_ANOMALY,
            severity = DangerSeverity.MEDIUM,
        )
        val b = danger(
            id = "behavior-frequent-wakeups-com.example.bad", kind = DangerKind.BEHAVIOR_ANOMALY,
            severity = DangerSeverity.MEDIUM,
        )
        assertNotEquals(DangerDedupe.keyFor(a), DangerDedupe.keyFor(b))
    }
}
