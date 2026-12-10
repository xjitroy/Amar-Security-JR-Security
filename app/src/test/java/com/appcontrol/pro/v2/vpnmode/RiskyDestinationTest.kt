package com.appcontrol.pro.v2.vpnmode

import android.content.Context
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.platform.IslandStateMachine
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * Risky-destination regression tests (v2.1.4 Worker C):
 * a risky destination is blocked and surfaced; Allow
 * unblocks it and the decision is recorded (persisted, wins
 * over the block lists, suppresses re-alerts); without Allow
 * it stays blocked; a malware destination takes the extreme
 * island path (eligible, highest priority, preempts).
 */
@RunWith(RobolectricTestRunner::class)
class RiskyDestinationTest {

    private val context: Context get() = RuntimeEnvironment.getApplication()

    private val riskyHost = "evil-c2.example"
    private val riskyIp = "203.0.113.66"

    @Before
    fun clearPrefs() {
        context.getSharedPreferences(
            FirewallPolicyProvider.PREFS_NAME, Context.MODE_PRIVATE,
        ).edit().clear().commit()
    }

    private fun provider(): FirewallPolicyProvider = FirewallPolicyProvider(context)

    private fun seedDecision(
        allowDomains: Set<String> = emptySet(),
        allowIps: Set<String> = emptySet(),
        blockDomains: Set<String> = emptySet(),
        blockIps: Set<String> = emptySet(),
    ) {
        context.getSharedPreferences(
            FirewallPolicyProvider.PREFS_NAME, Context.MODE_PRIVATE,
        ).edit()
            .putStringSet(FirewallPolicyProvider.KEY_ALLOW_DOMAINS, allowDomains)
            .putStringSet(FirewallPolicyProvider.KEY_ALLOW_IPS, allowIps)
            .putStringSet(FirewallPolicyProvider.KEY_BLOCK_DOMAINS, blockDomains)
            .putStringSet(FirewallPolicyProvider.KEY_BLOCK_IPS, blockIps)
            .commit()
    }

    @Test
    fun riskyDestinationIsBlockedAndSurfaced() {
        val provider = provider()
        assertEquals(
            DestinationDecision.NONE,
            provider.decisionFor(riskyHost, riskyIp),
        )
        provider.recordBlocked(
            BlockedEvent(
                host = riskyHost,
                ip = riskyIp,
                packageName = "com.example.chat",
                atMs = 1_000L,
                threatBlocked = true,
            ),
        )
        assertTrue(provider.isBlockedDestination(riskyHost, riskyIp))
        assertEquals(riskyHost, provider.blockedEvents.value.first().host)
        // Policy JSON carries the risky destination in the block
        // lists under enforce: blocked, never silent.
        val policy = JSONObject(
            FirewallPolicyProvider.buildPolicyJson(
                enforce = true,
                blockDomains = listOf(riskyHost),
                blockIps = listOf(riskyIp),
                allowDomains = emptyList(),
                allowIps = emptyList(),
                userBlockDomains = emptyList(),
                userBlockIps = emptyList(),
            ),
        )
        assertTrue(policy.getBoolean("enforce"))
        assertEquals(
            riskyHost,
            policy.getJSONArray("blockDomains").getString(0),
        )
    }

    @Test
    fun allowUnblocksAndIsRecorded() {
        seedDecision(allowDomains = setOf(riskyHost), allowIps = setOf(riskyIp))
        // A fresh provider instance (app restart) still sees Allow.
        val provider = provider()
        assertEquals(
            DestinationDecision.ALLOW,
            provider.decisionFor(riskyHost, riskyIp),
        )
        // Allow wins over the threat block lists in the pushed policy.
        val policy = JSONObject(
            FirewallPolicyProvider.buildPolicyJson(
                enforce = true,
                blockDomains = listOf(riskyHost),
                blockIps = listOf(riskyIp),
                allowDomains = setOf(riskyHost),
                allowIps = setOf(riskyIp),
                userBlockDomains = emptyList(),
                userBlockIps = emptyList(),
            ),
        )
        assertEquals(
            riskyHost,
            policy.getJSONArray("allowDomains").getString(0),
        )
        assertEquals(riskyIp, policy.getJSONArray("allowIps").getString(0))
    }

    @Test
    fun withoutAllowDestinationStaysBlocked() {
        val provider = provider()
        provider.recordBlocked(
            BlockedEvent(riskyHost, riskyIp, "com.example.chat", 1_000L, true),
        )
        // No user decision: policy block stands, surfacing stands.
        assertEquals(
            DestinationDecision.NONE,
            provider.decisionFor(riskyHost, riskyIp),
        )
        assertTrue(provider.isBlockedDestination(riskyHost, riskyIp))
        assertTrue(provider.enforce)
    }

    @Test
    fun userBlockIsRecordedAndDistinctFromAllow() {
        seedDecision(blockDomains = setOf(riskyHost))
        assertEquals(
            DestinationDecision.BLOCK,
            provider().decisionFor(riskyHost, riskyIp),
        )
        seedDecision(allowDomains = setOf(riskyHost), blockDomains = setOf(riskyHost))
        assertEquals(
            "allow always wins over a stale block entry",
            DestinationDecision.ALLOW,
            provider().decisionFor(riskyHost, riskyIp),
        )
    }

    private fun danger(kind: DangerKind, severity: DangerSeverity, id: String): Danger =
        Danger(
            id = id,
            app = AppRef(
                packageName = "com.example.chat",
                label = "Chat App",
                uid = 10123,
                isSystem = false,
                versionCode = 1,
                installer = "com.android.vending",
                firstInstallMs = 0,
                lastUpdateMs = 0,
                hasLauncher = true,
            ),
            kind = kind,
            severity = severity,
            title = "Chat App",
            reason = "Risky destination",
            evidence = "Destination evidence",
            action = DangerAction.OPEN_SETTINGS,
            destinationHost = riskyHost,
            destinationIp = riskyIp,
        )

    @Test
    fun malwareDestinationTakesExtremeIslandPath() {
        val malware = danger(DangerKind.OFFLINE_MALWARE, DangerSeverity.CRITICAL, "malware-1")
        assertTrue(IslandStateMachine.isEligible(malware))
        assertEquals(
            IslandStateMachine.PRIORITY_MALWARE,
            IslandStateMachine.priorityOf(malware),
        )
        assertTrue(
            IslandStateMachine.shouldShow(
                malware, settingEnabled = true, promotedSupported = true,
            ),
        )
        // Malware preempts a showing standard island; the reverse
        // never happens.
        val standard = danger(DangerKind.FLAGGED_COUNTRY, DangerSeverity.HIGH, "flagged-1")
        val showingStandard = IslandStateMachine.onShow(
            IslandStateMachine.State.Idle, standard, nowMs = 0L,
        )
        val preempted = IslandStateMachine.onShow(showingStandard, malware, nowMs = 1_000L)
        assertTrue(preempted is IslandStateMachine.State.Showing)
        assertEquals(
            "malware-1",
            (preempted as IslandStateMachine.State.Showing).dangerId,
        )
        val notPreempted = IslandStateMachine.onShow(preempted, standard, nowMs = 2_000L)
        assertEquals(
            "malware-1",
            (notPreempted as IslandStateMachine.State.Showing).dangerId,
        )
        // Threat-island toggle off: no island even for malware
        // (the heads-up notification path stands separately).
        assertFalse(
            IslandStateMachine.shouldShow(
                malware, settingEnabled = false, promotedSupported = true,
            ),
        )
    }
}
