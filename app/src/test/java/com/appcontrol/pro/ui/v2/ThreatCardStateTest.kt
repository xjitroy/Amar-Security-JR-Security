package com.appcontrol.pro.ui.v2

import com.appcontrol.pro.ui.v2.state.DangerFinding
import com.appcontrol.pro.ui.v2.state.Severity
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.engine.ThreatCategory
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * v2.1.4 card-state model (Jit 10:14 quality standard): every
 * rendered card is LIVE_FOUND, ACTIVE or MITIGATED, derived in
 * one place. Resolved / marked-non-threat / safe-listed
 * findings never reach the card composable (list removal /
 * info note), which the state derivation relies on.
 */
class ThreatCardStateTest {

    private fun finding(
        mitigated: Boolean = false,
        liveFound: Boolean = false,
    ) = DangerFinding(
        id = "combo-com.example.app",
        packageName = "com.example.app",
        appName = "Example",
        title = "Risky permissions",
        reason = "reason",
        severity = Severity.MEDIUM,
        kind = DangerKind.SENSITIVE_COMBO,
        category = ThreatCategory.WARNING,
        mitigated = mitigated,
        liveFound = liveFound,
    )

    @Test
    fun completedScanFindingIsActive() {
        assertEquals(ThreatCardState.ACTIVE, threatCardState(finding()))
    }

    @Test
    fun streamingFindingIsLiveFound() {
        assertEquals(
            ThreatCardState.LIVE_FOUND,
            threatCardState(finding(liveFound = true)),
        )
    }

    @Test
    fun containedFindingIsMitigatedEvenWhileStreaming() {
        assertEquals(
            ThreatCardState.MITIGATED,
            threatCardState(finding(mitigated = true)),
        )
        // Mitigation outranks liveness: the status line must
        // show whenever containment is verified.
        assertEquals(
            ThreatCardState.MITIGATED,
            threatCardState(finding(mitigated = true, liveFound = true)),
        )
    }
}
