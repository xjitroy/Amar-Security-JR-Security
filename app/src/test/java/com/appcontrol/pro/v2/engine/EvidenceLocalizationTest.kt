package com.appcontrol.pro.v2.engine

import android.content.Context
import android.content.res.Configuration
import com.appcontrol.pro.ui.v2.DangerFindingMapping
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.EvidenceFacts
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import java.util.Locale

/**
 * Checker D-7 residual: behavior/network findings carried no
 * structured EvidenceFacts, so BN Technical details fell back
 * to the English engine evidence string. These tests pin the
 * fix: producers' facts render Bengali details, and facts
 * survive the persistence codec round-trip.
 */
@RunWith(RobolectricTestRunner::class)
class EvidenceLocalizationTest {

    private fun bnContext(): Context {
        val base = RuntimeEnvironment.getApplication()
        val config = Configuration(base.resources.configuration)
        config.setLocale(Locale("bn"))
        return base.createConfigurationContext(config)
    }

    private fun app() = AppRef(
        packageName = "com.example.app",
        label = "Example",
        uid = 10200,
        isSystem = false,
        versionCode = 1,
        installer = "com.android.vending",
        firstInstallMs = 0,
        lastUpdateMs = 0,
        hasLauncher = true,
    )

    private fun hasBengali(text: String): Boolean =
        text.any { it in '\u0980'..'\u09FF' }

    @Test
    fun behaviorFindingRendersBengaliDetailsFromFacts() {
        val danger = Danger(
            id = "behavior-bg-upload-heavy-com.example.app",
            app = app(),
            kind = DangerKind.BEHAVIOR_ANOMALY,
            severity = DangerSeverity.MEDIUM,
            title = "Heavy background uploads",
            reason = "reason",
            evidence = "English engine evidence fallback.",
            action = DangerAction.RESTRICT_BG_DATA,
            evidenceFacts = EvidenceFacts(
                behaviorRule = "bg-upload-heavy",
                behaviorMetrics = mapOf(
                    "bgTxBytes" to 5_000_000.0,
                    "bgRxBytes" to 200_000.0,
                    "uploadRatio" to 25.0,
                ),
            ),
        )
        val finding = DangerFindingMapping.toFinding(
            danger, bnContext(), shizukuConnected = false,
        )
        val evidence = finding.evidence
        assertNotNull("BN behavior evidence must render", evidence)
        assertTrue(
            "behavior details must be Bengali, was: $evidence",
            hasBengali(evidence!!),
        )
        assertFalse(
            "behavior details must not fall back to English evidence",
            evidence.contains("English engine evidence fallback"),
        )
    }

    @Test
    fun feedFindingRendersBengaliDetailsFromFacts() {
        val danger = Danger(
            id = "feedmatch-com.example.app",
            app = app(),
            kind = DangerKind.NETWORK_THREAT_FEED,
            severity = DangerSeverity.HIGH,
            title = "Connects to known-bad servers",
            reason = "reason",
            evidence = "English engine evidence fallback.",
            action = DangerAction.RESTRICT_BG_DATA,
            destinationHost = "bad.example",
            evidenceFacts = EvidenceFacts(
                destinations = listOf("bad.example"),
                feedNames = listOf("Spamhaus DROP"),
                feedMatchedValues = listOf("203.0.113.0/24"),
                feedTxBytes = 12_000,
                feedRxBytes = 3_000,
            ),
        )
        val finding = DangerFindingMapping.toFinding(
            danger, bnContext(), shizukuConnected = false,
        )
        val evidence = finding.evidence
        assertNotNull("BN feed evidence must render", evidence)
        assertTrue(
            "feed details must be Bengali, was: $evidence",
            hasBengali(evidence!!),
        )
        assertTrue(
            "feed details must keep the feed name: $evidence",
            evidence.contains("Spamhaus DROP"),
        )
        assertFalse(
            "feed details must not fall back to English evidence",
            evidence.contains("English engine evidence fallback"),
        )
    }

    @Test
    fun evidenceFactsCodecRoundTripsBehaviorAndFeedFacts() {
        val facts = EvidenceFacts(
            behaviorRule = "spike-vs-baseline",
            behaviorMetrics = mapOf("bgBytes" to 9_000_000.0, "bgMedian" to 100_000.0),
            feedNames = listOf("Spamhaus DROP"),
            feedMatchedValues = listOf("203.0.113.0/24"),
            feedTxBytes = 12_000,
            feedRxBytes = 3_000,
            feedBlocked = true,
            feedWeakOnly = true,
            feedBanking = true,
            destinations = listOf("bad.example"),
            countries = listOf("KP"),
            // D-7 residual fields.
            dohProviders = listOf("Cloudflare"),
            dohRetired = true,
            nightLatestTime = "02:30",
            nightRepeated = true,
            dbLastUpdatedMs = 1_700_000_000_000,
            dbUnrecoverable = true,
            lastOpenedDaysAgo = 3,
            // D-7 residual round 2 fields.
            offlineMatches = listOf(
                com.appcontrol.pro.v2.domain.OfflineMatchFact(
                    source = "ESET",
                    matchKind = "hash",
                    ruleOrIndicator = "deadbeef",
                    note = "known malware",
                ),
            ),
            apkSha256 = "deadbeef",
            downloadFileName = "free-game.apk",
        )
        val decoded = EvidenceFactsCodec.decode(EvidenceFactsCodec.encode(facts))
        assertEquals(facts, decoded)
    }

    // ------------------------------------------------------------------
    // D-7 residual: the four producers that still emitted no facts.
    // ------------------------------------------------------------------

    private fun flow(
        host: String?,
        ip: String,
        txBytes: Long,
        rxBytes: Long = 0,
        firstSeenMs: Long,
        lastSeenMs: Long,
    ) = com.appcontrol.pro.v2.domain.FlowRecord(
        uid = 10200,
        packageName = "com.example.app",
        host = host,
        ip = ip,
        country = null,
        protocol = "TCP",
        txBytes = txBytes,
        rxBytes = rxBytes,
        firstSeenMs = firstSeenMs,
        lastSeenMs = lastSeenMs,
    )

    private fun bnEvidence(danger: Danger): String {
        val finding = DangerFindingMapping.toFinding(
            danger, bnContext(), shizukuConnected = false,
        )
        val evidence = finding.evidence
        assertNotNull("BN evidence must render for ${danger.id}", evidence)
        assertTrue(
            "details must be Bengali for ${danger.id}, was: $evidence",
            hasBengali(evidence!!),
        )
        return evidence
    }

    @Test
    fun rareDestinationProducerRendersBengaliDetails() {
        val now = 1_700_100_000_000L
        val day = 24L * 60 * 60 * 1000
        val input = com.appcontrol.pro.v2.behavior.NetworkSuspicion.Input(
            flowsByApp = emptyMap(),
            appsByPkg = emptyMap(),
            lastUsedByPkg = mapOf("com.example.app" to now - 3 * day),
            nowMs = now,
        )
        val danger = com.appcontrol.pro.v2.behavior.NetworkSuspicion
            .rareDestinationDanger(
                input, app(),
                listOf(
                    flow(
                        host = "new.example", ip = "203.0.113.9",
                        txBytes = 3_000_000,
                        firstSeenMs = now - 3_600_000, lastSeenMs = now - 60_000,
                    ),
                ),
            )
        assertNotNull("rare-destination danger must be produced", danger)
        assertEquals("rare-destination", danger!!.evidenceFacts?.behaviorRule)
        val evidence = bnEvidence(danger)
        assertTrue("must keep the destination: $evidence", evidence.contains("new.example"))
        assertFalse(
            "must not fall back to English evidence: $evidence",
            evidence.contains("New servers (first seen"),
        )
    }

    @Test
    fun dohBypassProducerRendersBengaliDetails() {
        val now = 1_700_100_000_000L
        val input = com.appcontrol.pro.v2.behavior.NetworkSuspicion.Input(
            flowsByApp = emptyMap(),
            appsByPkg = emptyMap(),
            lastUsedByPkg = emptyMap(),
            nowMs = now,
        )
        val danger = com.appcontrol.pro.v2.behavior.NetworkSuspicion
            .dohBypassDanger(
                input, app(),
                listOf(
                    flow(
                        host = "cloudflare-dns.com", ip = "1.1.1.1",
                        txBytes = 60_000, rxBytes = 40_000,
                        firstSeenMs = now - 3_600_000, lastSeenMs = now - 60_000,
                    ),
                ),
            )
        assertNotNull("doh-bypass danger must be produced", danger)
        assertEquals("doh-bypass", danger!!.evidenceFacts?.behaviorRule)
        val evidence = bnEvidence(danger)
        assertTrue("must keep the provider name: $evidence", evidence.contains("Cloudflare"))
        assertFalse(
            "must not fall back to English evidence: $evidence",
            evidence.contains("Encrypted-DNS servers"),
        )
    }

    @Test
    fun oddHourProducerRendersBengaliDetails() {
        val zone = java.time.ZoneId.of("Asia/Kolkata")
        val night = java.time.LocalDateTime.of(2026, 12, 8, 2, 30)
            .atZone(zone).toInstant().toEpochMilli()
        val day = 24L * 60 * 60 * 1000
        val input = com.appcontrol.pro.v2.behavior.NetworkSuspicion.Input(
            flowsByApp = emptyMap(),
            appsByPkg = emptyMap(),
            lastUsedByPkg = mapOf("com.example.app" to night - 2 * day),
            nowMs = night + 12 * 3_600_000,
            zone = zone,
        )
        val danger = com.appcontrol.pro.v2.behavior.NetworkSuspicion
            .oddHourDanger(
                input, app(),
                listOf(
                    flow(
                        host = "night.example", ip = "203.0.113.10",
                        txBytes = 1_000_000,
                        firstSeenMs = night - 3 * day, lastSeenMs = night,
                    ),
                ),
            )
        assertNotNull("odd-hour danger must be produced", danger)
        assertEquals("odd-hour", danger!!.evidenceFacts?.behaviorRule)
        assertEquals(true, danger.evidenceFacts?.nightRepeated)
        val evidence = bnEvidence(danger)
        assertTrue("must keep the night time: $evidence", evidence.contains("02:30"))
        assertTrue("must keep the destination: $evidence", evidence.contains("night.example"))
        assertFalse(
            "must not fall back to English evidence: $evidence",
            evidence.contains("Servers contacted at night"),
        )
    }

    @Test
    fun protectionDbWarningRendersBengaliDetails() {
        val danger = com.appcontrol.pro.v2.offline.ProtectionDbWarning.build(
            lastUpdatedMs = 1_700_000_000_000,
            nowMs = 1_700_100_000_000,
        )
        assertEquals(true, danger.evidenceFacts?.dbUnrecoverable)
        val evidence = bnEvidence(danger)
        assertFalse(
            "must not fall back to English evidence: $evidence",
            evidence.contains("verification failed and automatic repair"),
        )
        val neverDanger = com.appcontrol.pro.v2.offline.ProtectionDbWarning.build(
            lastUpdatedMs = 0,
            nowMs = 1_700_100_000_000,
        )
        val neverEvidence = bnEvidence(neverDanger)
        assertTrue(
            "never-updated label must localize: $neverEvidence",
            neverEvidence.contains("কখনো হয়নি"),
        )
    }

    // ------------------------------------------------------------------
    // D-7 residual round 2: DownloadDanger + history rebuilds.
    // ------------------------------------------------------------------

    @Test
    fun downloadDangerProducerRendersBengaliDetails() {
        val verdict = com.appcontrol.pro.v2.offline.OfflineVerdict(
            packageName = "com.evil.dropper",
            sha256 = "deadbeef",
            matches = listOf(
                com.appcontrol.pro.v2.offline.OfflineMatch(
                    source = "eset", matchKind = "hash",
                    ruleOrIndicator = "deadbeef",
                    severity = DangerSeverity.CRITICAL,
                    evidence = "known malware",
                ),
            ),
            scannedMs = 1_700_100_000_000L,
            error = null,
        )
        val danger = DownloadDanger.build(
            "com.evil.dropper", "Evil Dropper", "free-game.apk", verdict,
        )
        assertNotNull("download danger must be produced", danger)
        val facts = danger!!.evidenceFacts
        assertNotNull("download danger must carry EvidenceFacts", facts)
        assertEquals("free-game.apk", facts!!.downloadFileName)
        assertEquals("deadbeef", facts.apkSha256)
        assertEquals(1, facts.offlineMatches.size)
        assertEquals("ESET", facts.offlineMatches.single().source)
        val evidence = bnEvidence(danger)
        assertTrue(
            "must name the downloaded file in BN: $evidence",
            evidence.contains("ডাউনলোড করা ফাইল") &&
                evidence.contains("free-game.apk"),
        )
        assertTrue("must keep the source label: $evidence", evidence.contains("ESET"))
        assertTrue("must keep the SHA-256: $evidence", evidence.contains("deadbeef"))
        assertFalse(
            "must not fall back to English evidence: $evidence",
            evidence.contains("file free-game.apk; SHA-256"),
        )
        assertFalse(
            "must not fall back to English evidence: $evidence",
            evidence.contains("eset hash:"),
        )
    }

    private fun rareDestinationDanger(): Danger = Danger(
        id = "behavior-rare-destination-com.example.app",
        app = app(),
        kind = DangerKind.BEHAVIOR_ANOMALY,
        severity = DangerSeverity.MEDIUM,
        title = "Contacts new servers",
        reason = "reason",
        evidence = "English engine evidence fallback.",
        action = DangerAction.RESTRICT_BG_DATA,
        evidenceFacts = EvidenceFacts(
            behaviorRule = "rare-destination",
            behaviorMetrics = mapOf(
                "txBytes" to 3_000_000.0,
                "txFloorBytes" to 1_000_000.0,
            ),
            destinations = listOf("new.example"),
            lastOpenedDaysAgo = 3,
        ),
    )

    @Test
    fun historyRebuildKeepsLocalizedEvidence() {
        val danger = rareDestinationDanger()
        val entry = DangerHistoryEntry.from(danger, 1_000L)
        assertEquals(danger.evidenceFacts, entry.evidenceFacts)
        val rebuilt = entry.toDanger()
        assertEquals(danger.evidenceFacts, rebuilt.evidenceFacts)
        val evidence = bnEvidence(rebuilt)
        assertTrue(
            "recorded details must keep the destination: $evidence",
            evidence.contains("new.example"),
        )
        assertFalse(
            "recorded details must not fall back to English: $evidence",
            evidence.contains("English engine evidence fallback"),
        )
        // Persistence: the history codec must carry the facts
        // across a restart, and the rebuilt danger still
        // renders Bengali details.
        val decoded = DangerHistoryCodec.decode(
            DangerHistoryCodec.encode(listOf(entry)),
        ).single()
        assertEquals(danger.evidenceFacts, decoded.evidenceFacts)
        val decodedEvidence = bnEvidence(decoded.toDanger())
        assertTrue(
            "decoded recorded details must stay Bengali: $decodedEvidence",
            decodedEvidence.contains("new.example"),
        )
        assertFalse(
            "decoded recorded details must not fall back: $decodedEvidence",
            decodedEvidence.contains("English engine evidence fallback"),
        )
        // A re-detection refresh keeps the newest facts.
        val refreshed = DangerHistoryLogic.record(
            listOf(entry), listOf(danger), 2_000L,
        ).single()
        assertEquals(danger.evidenceFacts, refreshed.evidenceFacts)
    }

    @Test
    fun nonThreatRebuildKeepsLocalizedEvidence() {
        val danger = rareDestinationDanger()
        val mark = NonThreatLogic.markFrom(danger, "abc123", 1_000L)
        assertNotNull("mark must be created", mark)
        assertEquals(danger.evidenceFacts, mark!!.evidenceFacts)
        val evidence = bnEvidence(mark.toDanger())
        assertTrue(
            "non-threat details must keep the destination: $evidence",
            evidence.contains("new.example"),
        )
        assertFalse(
            "non-threat details must not fall back to English: $evidence",
            evidence.contains("English engine evidence fallback"),
        )
        val decoded = NonThreatCodec.decode(
            NonThreatCodec.encode(listOf(mark)),
        ).single()
        assertEquals(danger.evidenceFacts, decoded.evidenceFacts)
        val decodedEvidence = bnEvidence(decoded.toDanger())
        assertFalse(
            "decoded non-threat details must not fall back: $decodedEvidence",
            decodedEvidence.contains("English engine evidence fallback"),
        )
    }

    @Test
    fun downloadDangerHistoryRebuildKeepsLocalizedEvidence() {
        val verdict = com.appcontrol.pro.v2.offline.OfflineVerdict(
            packageName = "com.evil.dropper",
            sha256 = "deadbeef",
            matches = listOf(
                com.appcontrol.pro.v2.offline.OfflineMatch(
                    source = "eset", matchKind = "hash",
                    ruleOrIndicator = "deadbeef",
                    severity = DangerSeverity.CRITICAL,
                    evidence = "known malware",
                ),
            ),
            scannedMs = 1_700_100_000_000L,
            error = null,
        )
        val danger = DownloadDanger.build(
            "com.evil.dropper", "Evil Dropper", "free-game.apk", verdict,
        )!!
        val decoded = DangerHistoryCodec.decode(
            DangerHistoryCodec.encode(
                listOf(DangerHistoryEntry.from(danger, 1_000L)),
            ),
        ).single()
        assertEquals(danger.evidenceFacts, decoded.evidenceFacts)
        val evidence = bnEvidence(decoded.toDanger())
        assertTrue(
            "recorded download details must name the file: $evidence",
            evidence.contains("ডাউনলোড করা ফাইল") &&
                evidence.contains("free-game.apk"),
        )
        assertFalse(
            "recorded download details must not fall back: $evidence",
            evidence.contains("file free-game.apk; SHA-256"),
        )
    }
}
