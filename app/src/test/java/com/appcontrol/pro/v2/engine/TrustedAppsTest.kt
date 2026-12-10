package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.privileged.ShizukuStatus
import com.appcontrol.pro.v2.data.AppInventory
import com.appcontrol.pro.v2.data.AppSignalsProvider
import com.appcontrol.pro.v2.data.Clock
import com.appcontrol.pro.v2.data.DevicePostureProvider
import com.appcontrol.pro.v2.data.EmptyFlowStore
import com.appcontrol.pro.v2.data.PrivilegedGateway
import com.appcontrol.pro.v2.data.RustFinding
import com.appcontrol.pro.v2.data.RustScanResult
import com.appcontrol.pro.v2.data.RustScanner
import com.appcontrol.pro.v2.data.UsageSignals
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.AppSignals
import com.appcontrol.pro.v2.domain.BatteryMode
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.DevicePosture
import com.appcontrol.pro.v2.domain.InfoNote
import com.appcontrol.pro.v2.domain.OpResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Trusted-apps rule (Jit, 8 Dec 2026 01:25 + 01:26): Google
 * apps and trusted apps are never declared threats for
 * permissions — verified ONLY by package + signing-certificate
 * SHA-256. Covers the five required cases plus the
 * clarification case (Google package + Google-like label +
 * non-Google signer → no exemption).
 */
class TrustedAppsTest {

    private val googleCert =
        "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"
    private val whatsappCert =
        "fb920d381bee1b2093f27dc8f13d994da629dc91887d0529b35c9a2dc4f4a6c2"
    private val evilCert = "aa".repeat(32)

    private val listJson = """
        {
          "listVersion": "test-1",
          "googleCertSha256": ["$googleCert"],
          "googlePrefixes": ["com.google", "com.android"],
          "entries": [
            {"package": "com.whatsapp", "name": "WhatsApp",
             "category": "meta", "certSha256": ["$whatsappCert"]},
            {"package": "com.google.android.apps.nbu.paisa.user",
             "name": "Google Pay", "category": "google",
             "certSha256": ["c17b8e3e427bfcd99cc65ec24ff53ae917424292d723615b74636468e3223c0b"]}
          ]
        }
    """.trimIndent()

    private val list: TrustedList = TrustedList.parse(listJson)

    private fun app(
        pkg: String,
        label: String = pkg.substringAfterLast('.'),
        system: Boolean = false,
    ): AppRef = AppRef(pkg, label, 10123, system, 1, "com.android.vending", 0, 0, true)

    private fun danger(
        id: String,
        app: AppRef?,
        kind: DangerKind,
        severity: DangerSeverity = DangerSeverity.HIGH,
    ): Danger = Danger(
        id = id, app = app, kind = kind, severity = severity,
        title = "t-$id", reason = "r", evidence = "e",
        action = DangerAction.OPEN_SETTINGS,
    )

    private fun applyWith(
        dangers: List<Danger>,
        certsByPkg: Map<String, Set<String>>,
        candidates: List<AppRef>,
    ): TrustedPolicy.Outcome = TrustedPolicy.apply(
        dangers = dangers,
        spoofCandidates = candidates,
        verdictOf = { app ->
            list.verdictFor(app.packageName, certsByPkg[app.packageName].orEmpty(), app.isSystem)
        },
        trustedNameOf = { pkg -> list.entryFor(pkg)?.name },
    )

    // -----------------------------------------------------------------------
    // Verdicts
    // -----------------------------------------------------------------------

    @Test
    fun verdictRequiresPackageAndOfficialSigner() {
        // Google namespace + Google cert → trusted.
        assertEquals(
            TrustedVerdict.TRUSTED,
            list.verdictFor("com.google.android.gm", setOf(googleCert), isSystemApp = false),
        )
        // List entry + official cert → trusted.
        assertEquals(
            TrustedVerdict.TRUSTED,
            list.verdictFor("com.whatsapp", setOf(whatsappCert), isSystemApp = false),
        )
        // List entry + wrong cert → spoof.
        assertEquals(
            TrustedVerdict.SPOOF,
            list.verdictFor("com.whatsapp", setOf(evilCert), isSystemApp = false),
        )
        // Unreadable certs never verify (fail-safe).
        assertEquals(
            TrustedVerdict.UNTRUSTED,
            list.verdictFor("com.whatsapp", emptySet(), isSystemApp = false),
        )
        assertEquals(
            TrustedVerdict.UNTRUSTED,
            list.verdictFor("com.google.android.gm", emptySet(), isSystemApp = false),
        )
        // Unknown package → untrusted whatever the cert.
        assertEquals(
            TrustedVerdict.UNTRUSTED,
            list.verdictFor("com.example.app", setOf(googleCert), isSystemApp = false),
        )
        // Malformed cert values never match; with no readable
        // cert the verdict is fail-safe UNTRUSTED (a mismatch
        // cannot be proven from garbage input).
        assertEquals(
            TrustedVerdict.UNTRUSTED,
            list.verdictFor("com.whatsapp", setOf("not-a-cert"), isSystemApp = false),
        )
        // Google-namespace entry also accepts the general Google
        // certs (key rotation onto a standard Google key).
        assertEquals(
            TrustedVerdict.TRUSTED,
            list.verdictFor(
                "com.google.android.apps.nbu.paisa.user",
                setOf(googleCert),
                isSystemApp = false,
            ),
        )
        // AOSP/OEM platform system apps legitimately carry
        // non-Google certs: untrusted, not spoof.
        assertEquals(
            TrustedVerdict.UNTRUSTED,
            list.verdictFor("com.android.settings", setOf(evilCert), isSystemApp = true),
        )
    }

    @Test
    fun clarificationGoogleClaimWithoutGoogleSignerGetsNoExemption() {
        // Jit 01:26: Google package name + Google-like label but a
        // non-Google signer = NOT a Google app. No exemption; the
        // impostor is flagged and normal rules apply.
        val impostor = app("com.google.android.apps.docs", label = "Google Docs")
        assertEquals(
            TrustedVerdict.SPOOF,
            list.verdictFor(impostor.packageName, setOf(evilCert), isSystemApp = false),
        )
        val combo = danger("combo-${impostor.packageName}", impostor, DangerKind.SENSITIVE_COMBO)
        val outcome = applyWith(
            listOf(combo),
            mapOf(impostor.packageName to setOf(evilCert)),
            listOf(impostor),
        )
        // Normal rules: the combo danger stands…
        assertTrue(outcome.dangers.any { it.id == combo.id })
        // …and the spoof itself is flagged.
        val spoof = outcome.dangers.firstOrNull { it.id == "spoof-${impostor.packageName}" }
        assertTrue("spoof danger expected", spoof != null)
        assertEquals(DangerSeverity.HIGH, spoof!!.severity)
        assertEquals(DangerKind.SIDELOADED_RISK, spoof.kind)
        assertTrue(outcome.infoNotes.isEmpty())
    }

    // -----------------------------------------------------------------------
    // Policy effects (required cases i–v at policy level)
    // -----------------------------------------------------------------------

    @Test
    fun trustedAppExemptFromPermissionDangers() {
        val gmail = app("com.google.android.gm", label = "Gmail")
        val dangers = listOf(
            danger("combo-${gmail.packageName}", gmail, DangerKind.SENSITIVE_COMBO),
            danger("access-${gmail.packageName}", gmail, DangerKind.ACCESSIBILITY_ACTIVE),
            danger("admin-${gmail.packageName}", gmail, DangerKind.DEVICE_ADMIN_ACTIVE),
            danger("sideload-${gmail.packageName}", gmail, DangerKind.SIDELOADED_RISK),
            danger("debuggable-${gmail.packageName}", gmail, DangerKind.SIDELOADED_RISK),
            danger("exported-${gmail.packageName}", gmail, DangerKind.SIDELOADED_RISK),
            danger("oldsdk-${gmail.packageName}", gmail, DangerKind.SIDELOADED_RISK),
        )
        val outcome = applyWith(
            dangers,
            mapOf(gmail.packageName to setOf(googleCert)),
            listOf(gmail),
        )
        assertTrue("no permission danger may survive", outcome.dangers.isEmpty())
        assertTrue(outcome.infoNotes.isEmpty())
    }

    @Test
    fun trustedAppMalwareMatchStillFlagsAsMalware() {
        val whatsapp = app("com.whatsapp", label = "WhatsApp")
        val dangers = listOf(
            danger("combo-${whatsapp.packageName}", whatsapp, DangerKind.SENSITIVE_COMBO),
            danger(
                "offline-${whatsapp.packageName}", whatsapp,
                DangerKind.OFFLINE_MALWARE, DangerSeverity.CRITICAL,
            ),
            danger("spyware-${whatsapp.packageName}", whatsapp, DangerKind.KNOWN_SPYWARE),
            danger(
                "feedmatch-${whatsapp.packageName}", whatsapp,
                DangerKind.NETWORK_THREAT_FEED, DangerSeverity.HIGH,
            ),
            danger("threat-${whatsapp.packageName}", whatsapp, DangerKind.SIDELOADED_RISK),
            danger("certdrift-${whatsapp.packageName}", whatsapp, DangerKind.SIDELOADED_RISK),
            danger("flagged-${whatsapp.packageName}", whatsapp, DangerKind.FLAGGED_COUNTRY),
        )
        val outcome = applyWith(
            dangers,
            mapOf(whatsapp.packageName to setOf(whatsappCert)),
            listOf(whatsapp),
        )
        val ids = outcome.dangers.map { it.id }.toSet()
        // Permission combo exempt; every malware/integrity/network
        // finding kept (malware exception is absolute).
        assertFalse("combo-${whatsapp.packageName}" in ids)
        for (kept in listOf("offline-", "spyware-", "feedmatch-", "threat-", "certdrift-", "flagged-")) {
            assertTrue("$kept must be kept", "$kept${whatsapp.packageName}" in ids)
        }
        assertTrue(
            ThreatCategoryClassifier.isMalware(
                outcome.dangers.first { it.kind == DangerKind.OFFLINE_MALWARE },
            ),
        )
    }

    @Test
    fun trustedBehaviorExcessBecomesInfoNoteWithoutScoreDeduction() {
        val whatsapp = app("com.whatsapp", label = "WhatsApp")
        val dangers = listOf(
            danger(
                "battery-${whatsapp.packageName}", whatsapp,
                DangerKind.EXCESS_BG_BATTERY, DangerSeverity.MEDIUM,
            ),
            danger(
                "notif-${whatsapp.packageName}", whatsapp,
                DangerKind.EXCESS_NOTIFICATIONS, DangerSeverity.MEDIUM,
            ),
            danger(
                "behavior-spike-${whatsapp.packageName}", whatsapp,
                DangerKind.BEHAVIOR_ANOMALY, DangerSeverity.MEDIUM,
            ),
        )
        val outcome = applyWith(
            dangers,
            mapOf(whatsapp.packageName to setOf(whatsappCert)),
            listOf(whatsapp),
        )
        assertTrue(outcome.dangers.isEmpty())
        assertEquals(3, outcome.infoNotes.size)
        assertTrue(outcome.infoNotes.all { it.packageName == whatsapp.packageName })
        assertEquals(
            setOf(
                DangerKind.EXCESS_BG_BATTERY,
                DangerKind.EXCESS_NOTIFICATIONS,
                DangerKind.BEHAVIOR_ANOMALY,
            ),
            outcome.infoNotes.map { it.sourceKind }.toSet(),
        )
        // Info notes never deduct: score of the kept dangers is full.
        assertEquals(ScoreEngine.MAX_SCORE, ScoreEngine.score(outcome.dangers))
    }

    @Test
    fun untrustedAppBehaviorUnchanged() {
        val risky = app("com.risky.app")
        val dangers = listOf(
            danger("combo-${risky.packageName}", risky, DangerKind.SENSITIVE_COMBO),
            danger(
                "notif-${risky.packageName}", risky,
                DangerKind.EXCESS_NOTIFICATIONS, DangerSeverity.MEDIUM,
            ),
        )
        val outcome = applyWith(
            dangers,
            mapOf(risky.packageName to setOf(evilCert)),
            listOf(risky),
        )
        assertEquals(dangers.map { it.id }, outcome.dangers.map { it.id })
        assertTrue(outcome.infoNotes.isEmpty())
    }

    @Test
    fun spoofedTrustedPackageFlaggedUnderNormalRules() {
        val fakeWhatsapp = app("com.whatsapp", label = "WhatsApp")
        val dangers = listOf(
            danger("combo-${fakeWhatsapp.packageName}", fakeWhatsapp, DangerKind.SENSITIVE_COMBO),
            danger(
                "notif-${fakeWhatsapp.packageName}", fakeWhatsapp,
                DangerKind.EXCESS_NOTIFICATIONS, DangerSeverity.MEDIUM,
            ),
        )
        val outcome = applyWith(
            dangers,
            mapOf(fakeWhatsapp.packageName to setOf(evilCert)),
            listOf(fakeWhatsapp),
        )
        val ids = outcome.dangers.map { it.id }.toSet()
        assertTrue("combo-${fakeWhatsapp.packageName}" in ids)
        assertTrue("notif-${fakeWhatsapp.packageName}" in ids)
        assertTrue("spoof-${fakeWhatsapp.packageName}" in ids)
        assertTrue(outcome.infoNotes.isEmpty())
        // Spoof + malware match: both list (malware category wins
        // its own group via the classifier).
        val withMalware = applyWith(
            dangers + danger(
                "offline-${fakeWhatsapp.packageName}", fakeWhatsapp,
                DangerKind.OFFLINE_MALWARE, DangerSeverity.CRITICAL,
            ),
            mapOf(fakeWhatsapp.packageName to setOf(evilCert)),
            listOf(fakeWhatsapp),
        )
        assertTrue(withMalware.dangers.any { it.kind == DangerKind.OFFLINE_MALWARE })
        assertTrue(withMalware.dangers.any { it.id == "spoof-${fakeWhatsapp.packageName}" })
    }

    // -----------------------------------------------------------------------
    // Parser + codec + shipped list
    // -----------------------------------------------------------------------

    @Test
    fun parserIsTolerantAndFailSafe() {
        assertEquals(0, TrustedList.parse("not json").entries.size)
        assertEquals(0, TrustedList.parse("").entries.size)
        val parsed = TrustedList.parse(
            """
            {"googleCertSha256": ["${googleCert.uppercase()}", "junk"],
             "googlePrefixes": ["com.google."],
             "entries": [
               {"package": "com.whatsapp", "name": "WhatsApp",
                "certSha256": ["$whatsappCert"]},
               {"package": "", "certSha256": ["$whatsappCert"]},
               {"package": "com.no.certs", "certSha256": []},
               {"package": "com.whatsapp", "name": "dup",
                "certSha256": ["$whatsappCert"]}
             ]}
            """.trimIndent(),
        )
        assertEquals(setOf(googleCert), parsed.googleCertSha256s)
        assertEquals(listOf("com.google"), parsed.googlePrefixes)
        assertEquals(1, parsed.entries.size)
        assertEquals("WhatsApp", parsed.entries[0].name)
    }

    @Test
    fun infoNoteCodecRoundTrips() {
        val notes = listOf(
            InfoNote(
                id = "info-notif-com.whatsapp",
                packageName = "com.whatsapp",
                appLabel = "WhatsApp",
                title = "Excessive notifications",
                reason = "r",
                evidence = "e",
                sourceKind = DangerKind.EXCESS_NOTIFICATIONS,
            ),
        )
        assertEquals(notes, InfoNoteCodec.decode(InfoNoteCodec.encode(notes)))
        assertEquals(emptyList<InfoNote>(), InfoNoteCodec.decode(null))
        assertEquals(emptyList<InfoNote>(), InfoNoteCodec.decode("junk"))
    }

    @Test
    fun shippedTrustedListParsesWithVerifiedEntries() {
        val candidates = listOf(
            File("src/main/assets/offline-db/trusted-apps.json"),
            File("app/src/main/assets/offline-db/trusted-apps.json"),
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: error("trusted-apps.json not found (cwd=${File(".").absolutePath})")
        val shipped = TrustedList.parse(file.readText())
        assertTrue("expected the curated entries", shipped.entries.size >= 30)
        assertTrue(shipped.googleCertSha256s.contains(googleCert))
        assertEquals(
            TrustedVerdict.TRUSTED,
            shipped.verdictFor("com.whatsapp", setOf(whatsappCert), isSystemApp = false),
        )
        assertEquals(
            TrustedVerdict.TRUSTED,
            shipped.verdictFor("com.google.android.gm", setOf(googleCert), isSystemApp = false),
        )
        // Every shipped cert is a well-formed SHA-256.
        for (entry in shipped.entries) {
            assertTrue(entry.certSha256s.isNotEmpty())
            for (cert in entry.certSha256s) {
                assertEquals(cert, TrustedList.normalizeCert(cert))
            }
        }
    }

    // -----------------------------------------------------------------------
    // Engine-level (SmartScanEngine with fakes)
    // -----------------------------------------------------------------------

    private val nowMs = 1_800_000_000_000L
    // #16: two risky classes (SMS + call log) so the combo
    // is a corroborated threat for untrusted apps.
    private val smsPerms = setOf(
        "android.permission.READ_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.INTERNET",
    )

    private fun signals(
        pkg: String,
        granted: Set<String> = emptySet(),
        certs: Set<String> = emptySet(),
    ): AppSignals = AppSignals(
        packageName = pkg,
        grantedPermissions = granted,
        requestedPermissions = granted,
        isAccessibilityEnabled = false,
        isDeviceAdminEnabled = false,
        isNotificationListenerEnabled = false,
        hasOverlayAccess = false,
        isDebuggable = false,
        targetSdk = 35,
        hasLauncher = true,
        signingDigest = certs.firstOrNull() ?: "unsigned",
        previousSigningDigest = null,
        sourceDir = "/data/app/$pkg/base.apk",
        splitCount = 0,
        isDefaultSms = false,
        isDefaultDialer = false,
        isDefaultLauncher = false,
        isActiveIme = false,
        signingCertSha256s = certs,
    )

    private class FakeInventory(private val apps: List<AppRef>) : AppInventory {
        override suspend fun listApps(): List<AppRef> = apps
    }

    private class FakeUsage : UsageSignals {
        override suspend fun bgDataBytes7d(uid: Int): Long? = null
        override suspend fun lastUsedMs(pkg: String): Long? = null
        override suspend fun notificationsPerDay(pkg: String): Double? = null
        override suspend fun standbyBucket(pkg: String): Int? = 10
    }

    private class FakeExtended(
        val notif: Map<String, Pair<Double?, Double?>> = emptyMap(),
    ) : ExtendedUsageSignals {
        override suspend fun dataBytes7d(uid: Int): Pair<Long?, Long?> = null to null
        override suspend fun lastUsedMs(pkg: String): Long? = null
        override suspend fun notificationRates(pkg: String): Pair<Double?, Double?> =
            notif[pkg] ?: (null to null)
        override suspend fun wakelockMinutesPer24h(uid: Int): Double? = null
        override suspend fun alarmWakeupsPerDay(pkg: String): Double? = null
        override fun isBatteryWhitelisted(pkg: String): Boolean = false
        override fun hasUsageAccess(): Boolean = true
    }

    private class FakeSignals(private val map: Map<String, AppSignals>) : AppSignalsProvider {
        override suspend fun signalsFor(apps: List<AppRef>): Map<String, AppSignals> =
            map.filterKeys { pkg -> apps.any { it.packageName == pkg } }
    }

    private class FakePosture : DevicePostureProvider {
        override suspend fun posture(): DevicePosture =
            DevicePosture(false, "2026-11-05", 32, "release-keys", false, 36)
    }

    private class FakeRust(private val findings: List<RustFinding> = emptyList()) : RustScanner {
        override suspend fun scan(
            apps: List<AppRef>,
            signals: Map<String, AppSignals>,
            posture: DevicePosture,
        ): RustScanResult = RustScanResult(findings, emptyList(), apps.size, null)
    }

    private class FakeGateway : PrivilegedGateway {
        override val status: StateFlow<ShizukuStatus> =
            MutableStateFlow(ShizukuStatus.Connected(2000, 13, true))
        override suspend fun setNotifications(pkg: String, enabled: Boolean): OpResult = OpResult.Success
        override suspend fun readNotificationState(pkg: String): Boolean? = true
        override suspend fun setBgDataRestricted(uid: Int, restricted: Boolean): OpResult = OpResult.Success
        override suspend fun readBgDataRestrictedUids(): Set<Int>? = emptySet()
        override suspend fun setBatteryMode(pkg: String, mode: BatteryMode): OpResult = OpResult.Success
        override suspend fun readBatteryMode(pkg: String): BatteryMode? = BatteryMode.SMART
        override suspend fun probeBatteryCapability(pkg: String): Boolean = true
        override suspend fun readPrivateDns(): Pair<String?, String?> = null to null
        override suspend fun setPrivateDns(hostname: String?): OpResult = OpResult.Success
        override suspend fun disableApp(pkg: String): OpResult = OpResult.Success
        override suspend fun enableApp(pkg: String): OpResult = OpResult.Success
        override suspend fun uninstallApp(pkg: String): OpResult = OpResult.Success
        override suspend fun forceStop(pkg: String): OpResult = OpResult.Success
        override suspend fun countNotificationsOff(): Int = 0
        override suspend fun countBatteryDisabled(): Int = 0
    }

    private fun engine(
        apps: List<AppRef>,
        signals: Map<String, AppSignals>,
        rust: RustScanner? = FakeRust(),
        extended: ExtendedUsageSignals? = FakeExtended(),
    ): SmartScanEngine = SmartScanEngine(
        SmartScanEngine.Deps(
            inventory = FakeInventory(apps),
            usageSignals = FakeUsage(),
            gateway = FakeGateway(),
            flowStore = EmptyFlowStore,
            signalsProvider = FakeSignals(signals),
            postureProvider = FakePosture(),
            rustScanner = rust,
            extendedUsage = extended,
            flaggedCountries = { setOf("CN", "RU", "KP", "IR") },
            scanStore = null,
            snapshotStore = null,
            clock = Clock { nowMs },
            trustedVerdict = { app, sig ->
                list.verdictFor(
                    app.packageName,
                    sig?.signingCertSha256s.orEmpty(),
                    app.isSystem,
                )
            },
            trustedName = { pkg -> list.entryFor(pkg)?.name },
            ioDispatcher = Dispatchers.Unconfined,
            defaultDispatcher = Dispatchers.Unconfined,
        ),
    )

    @Test
    fun engineTrustedGoogleAppComboProducesNoDanger() = runBlocking {
        val gmail = app("com.google.android.gm", label = "Gmail")
        val risky = app("com.risky.app")
        val report = engine(
            apps = listOf(gmail, risky),
            signals = mapOf(
                gmail.packageName to signals(gmail.packageName, smsPerms, setOf(googleCert)),
                risky.packageName to signals(risky.packageName, smsPerms, setOf(evilCert)),
            ),
        ).scan {}
        val combos = report.dangers.filter { it.kind == DangerKind.SENSITIVE_COMBO }
        assertEquals(
            "only the untrusted app keeps its combo",
            listOf(risky.packageName),
            combos.map { it.app?.packageName },
        )
        assertTrue(report.dangers.none { it.app?.packageName == gmail.packageName })
        assertTrue(report.infoNotes.isEmpty())
    }

    @Test
    fun engineSpoofedWhatsAppFlaggedWithComboAndSpoofDanger() = runBlocking {
        val fake = app("com.whatsapp", label = "WhatsApp")
        val report = engine(
            apps = listOf(fake),
            signals = mapOf(fake.packageName to signals(fake.packageName, smsPerms, setOf(evilCert))),
        ).scan {}
        val ids = report.dangers.map { it.id }.toSet()
        assertTrue("combo-${fake.packageName}" in ids)
        assertTrue("spoof-${fake.packageName}" in ids)
    }

    @Test
    fun engineTrustedAppThreatMatchStillMalware() = runBlocking {
        val whatsapp = app("com.whatsapp", label = "WhatsApp")
        val rust = FakeRust(
            listOf(
                RustFinding(
                    id = "r1",
                    packageName = whatsapp.packageName,
                    category = "Local Threat Indicator Match",
                    severity = "HIGH",
                    evidence = "hash match",
                    remediation = "uninstall",
                ),
            ),
        )
        val report = engine(
            apps = listOf(whatsapp),
            signals = mapOf(
                whatsapp.packageName to signals(whatsapp.packageName, smsPerms, setOf(whatsappCert)),
            ),
            rust = rust,
        ).scan {}
        val threat = report.dangers.firstOrNull { it.id == "threat-${whatsapp.packageName}" }
        assertTrue("malware match must list for a trusted app", threat != null)
        assertEquals(ThreatCategory.MALWARE, ThreatCategoryClassifier.categoryFor(threat!!))
        // …while its permission combo stays exempt.
        assertTrue(report.dangers.none { it.kind == DangerKind.SENSITIVE_COMBO })
    }

    @Test
    fun engineTrustedBehaviorExcessIsInfoOnly() = runBlocking {
        val whatsapp = app("com.whatsapp", label = "WhatsApp")
        val report = engine(
            apps = listOf(whatsapp),
            signals = mapOf(
                whatsapp.packageName to signals(
                    whatsapp.packageName,
                    setOf("android.permission.INTERNET"),
                    setOf(whatsappCert),
                ),
            ),
            extended = FakeExtended(notif = mapOf(whatsapp.packageName to (150.0 to null))),
        ).scan {}
        assertTrue(
            report.dangers.none { it.kind == DangerKind.EXCESS_NOTIFICATIONS },
        )
        assertEquals(1, report.infoNotes.size)
        assertEquals(DangerKind.EXCESS_NOTIFICATIONS, report.infoNotes[0].sourceKind)
        assertEquals(ScoreEngine.MAX_SCORE, report.score)
    }

    @Test
    fun engineGoogleClaimImpostorGetsNoExemption() = runBlocking {
        // Clarification case at engine level: Google package +
        // Google label + non-Google signer.
        val impostor = app("com.google.android.apps.docs", label = "Google Docs")
        val report = engine(
            apps = listOf(impostor),
            signals = mapOf(
                impostor.packageName to signals(impostor.packageName, smsPerms, setOf(evilCert)),
            ),
        ).scan {}
        val ids = report.dangers.map { it.id }.toSet()
        assertTrue("combo-${impostor.packageName}" in ids)
        assertTrue("spoof-${impostor.packageName}" in ids)
        assertTrue(report.infoNotes.isEmpty())
    }
}
