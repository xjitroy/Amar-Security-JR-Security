package com.appcontrol.pro.v2.offline

import com.appcontrol.pro.ui.v2.DangerGuidance
import com.appcontrol.pro.ui.v2.state.DangerAction as UiDangerAction
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.engine.AlertTier
import com.appcontrol.pro.v2.engine.DangerTierMapping
import com.appcontrol.pro.v2.engine.ScoreEngine
import com.appcontrol.pro.v2.engine.SmartScanEngine
import com.appcontrol.pro.v2.engine.ThreatCategory
import com.appcontrol.pro.v2.engine.ThreatCategoryClassifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale
import java.util.TimeZone

/**
 * Protection-database integrity (v2.1.2): verification + rollback
 * are silent; only a genuine unrecoverable failure (cannot verify
 * AND rollback/re-download fails) surfaces the plain retry-update
 * warning. Pure JVM — policy, warning builder, guidance, tier,
 * category, score and scan-dedupe coexistence.
 */
class ProtectionDbWarningTest {

    private val now = 1_700_000_000_000L
    private val utc: TimeZone = TimeZone.getTimeZone("UTC")

    // -------------------------------------------------------------------
    // Policy: corrupt → silent rollback; unrecoverable → warn; retry → clear
    // -------------------------------------------------------------------

    @Test
    fun verifiedPackNeverWarns() {
        val decision = DbIntegrityPolicy.decide(
            liveVerified = true,
            recoveredByRollbackOrSeed = false,
            redownloadFailed = false,
        )
        assertEquals(DbIntegrityDecision.VERIFIED, decision)
        assertFalse(DbIntegrityPolicy.shouldWarn(decision))
    }

    @Test
    fun corruptPackRestoredByRollbackIsSilent() {
        // Corrupt live pack → rollback/seed restored a verified pack.
        val decision = DbIntegrityPolicy.decide(
            liveVerified = true,
            recoveredByRollbackOrSeed = true,
            redownloadFailed = false,
        )
        assertEquals(DbIntegrityDecision.RECOVERED_SILENTLY, decision)
        assertFalse(DbIntegrityPolicy.shouldWarn(decision))
        // Even if a later update check fails, a verified pack stays silent.
        assertFalse(
            DbIntegrityPolicy.shouldWarn(
                DbIntegrityPolicy.decide(
                    liveVerified = true,
                    recoveredByRollbackOrSeed = true,
                    redownloadFailed = true,
                ),
            ),
        )
    }

    @Test
    fun unverifiedPackWaitsForRedownloadBeforeWarning() {
        val decision = DbIntegrityPolicy.decide(
            liveVerified = false,
            recoveredByRollbackOrSeed = false,
            redownloadFailed = false,
        )
        assertEquals(DbIntegrityDecision.PENDING_REDOWNLOAD, decision)
        assertFalse(DbIntegrityPolicy.shouldWarn(decision))
    }

    @Test
    fun unrecoverableFailureWarns() {
        val decision = DbIntegrityPolicy.decide(
            liveVerified = false,
            recoveredByRollbackOrSeed = false,
            redownloadFailed = true,
        )
        assertEquals(DbIntegrityDecision.UNRECOVERABLE, decision)
        assertTrue(DbIntegrityPolicy.shouldWarn(decision))
    }

    @Test
    fun retrySuccessClearsTheWarning() {
        // Warning state: unrecoverable.
        assertTrue(
            DbIntegrityPolicy.shouldWarn(
                DbIntegrityPolicy.decide(
                    liveVerified = false,
                    recoveredByRollbackOrSeed = false,
                    redownloadFailed = true,
                ),
            ),
        )
        // Retry update succeeds → verified pack → no warning.
        assertFalse(
            DbIntegrityPolicy.shouldWarn(
                DbIntegrityPolicy.decide(
                    liveVerified = true,
                    recoveredByRollbackOrSeed = false,
                    redownloadFailed = false,
                ),
            ),
        )
        // And the state-driven builder agrees: warning only while
        // the unrecoverable flag stands.
        assertTrue(
            ProtectionDbWarning.dangerFor(
                OfflineDbState(ready = false, unrecoverable = true), now,
            ) != null,
        )
        assertNull(
            ProtectionDbWarning.dangerFor(
                OfflineDbState(ready = true, unrecoverable = false), now,
            ),
        )
        assertNull(
            ProtectionDbWarning.dangerFor(
                OfflineDbState(ready = false, unrecoverable = false), now,
            ),
        )
    }

    // -------------------------------------------------------------------
    // Warning shape: plain warning, retry action, calm presentation
    // -------------------------------------------------------------------

    @Test
    fun warningIsAPlainRetryableWarning() {
        val danger = ProtectionDbWarning.build(
            lastUpdatedMs = now, nowMs = now, locale = Locale.US, timeZone = utc,
        )
        assertEquals(ProtectionDbWarning.DANGER_ID, danger.id)
        assertEquals("posture-db-unverified", danger.id)
        assertNull(danger.app)
        assertEquals(DangerKind.DEVICE_POSTURE, danger.kind)
        assertEquals(DangerSeverity.HIGH, danger.severity)
        assertEquals(
            "Protection database could not be verified — tap to retry update",
            danger.title,
        )
        assertTrue(danger.reason.contains("does not mean your phone is infected"))
        assertTrue(danger.evidence.contains("last updated"))
        assertFalse(danger.title.contains("self-check", ignoreCase = true))
        assertFalse(danger.reason.contains("self-check", ignoreCase = true))
    }

    @Test
    fun warningGuidanceRetriesTheUpdate() {
        val spec = DangerGuidance.specFor(
            kind = DangerKind.DEVICE_POSTURE,
            dangerId = ProtectionDbWarning.DANGER_ID,
            severity = DangerSeverity.MEDIUM,
            producerAction = null,
            isSystemApp = false,
        )
        assertEquals(UiDangerAction.RETRY_DB_UPDATE, spec.primaryAction)
        assertEquals("v21_guidance_db_unverified", spec.guidanceKey)
        assertFalse(spec.manualSteps)
    }

    @Test
    fun warningIsCalmTierWarningCategoryAndModerateScore() {
        val danger = ProtectionDbWarning.build(now, now, Locale.US, utc)
        assertEquals(AlertTier.WARNING, DangerTierMapping.tierFor(danger))
        assertEquals(
            ThreatCategory.WARNING,
            ThreatCategoryClassifier.categoryFor(danger),
        )
        // Moderate warning deduction (HIGH weight), fixable by retry.
        assertEquals(
            ScoreEngine.WEIGHT_WARNING_HIGH,
            ScoreEngine.deduction(listOf(danger)),
        )
        assertTrue(
            com.appcontrol.pro.v2.engine.ScoreFixability
                .fixabilityOf(danger, shizukuChangeable = false).fixable,
        )
    }

    @Test
    fun legacySelfTestDangerIdIsGone() {
        // The removed self-check danger id resolves only to the
        // generic posture guidance — no Self-Test action remains.
        val spec = DangerGuidance.specFor(
            kind = DangerKind.DEVICE_POSTURE,
            dangerId = "posture-selftest",
            severity = DangerSeverity.HIGH,
            producerAction = null,
            isSystemApp = false,
        )
        assertEquals("v21_guidance_posture_generic", spec.guidanceKey)
        assertEquals(UiDangerAction.OPEN_SETTINGS, spec.primaryAction)
    }

    // -------------------------------------------------------------------
    // Scan coexistence: device-level findings never collapse together
    // -------------------------------------------------------------------

    @Test
    fun dbWarningCoexistsWithPostureDangersInDedupe() {
        fun posture(id: String) = Danger(
            id = id,
            app = null,
            kind = DangerKind.DEVICE_POSTURE,
            severity = DangerSeverity.LOW,
            title = "t",
            reason = "r",
            evidence = "e-$id",
            action = null,
        )
        val dbWarning = ProtectionDbWarning.build(now, now, Locale.US, utc)
        val deduped = SmartScanEngine.dedupeDangers(
            listOf(posture("posture-adb"), posture("posture-patch"), dbWarning),
        )
        assertEquals(
            setOf("posture-adb", "posture-patch", ProtectionDbWarning.DANGER_ID),
            deduped.map { it.id }.toSet(),
        )
    }
}
