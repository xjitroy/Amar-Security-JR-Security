package com.appcontrol.pro.v2.behavior

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.FlowRecord
import com.appcontrol.pro.v2.feeds.FeedHit
import com.appcontrol.pro.v2.feeds.FeedLookup
import com.appcontrol.pro.v2.feeds.FeedMatchType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDateTime
import java.time.ZoneId

class NetworkSuspicionTest {

    private val zone: ZoneId = ZoneId.of("Asia/Kolkata")
    private val mb = 1024L * 1024

    private fun ms(year: Int, month: Int, day: Int, hour: Int, minute: Int = 0): Long =
        LocalDateTime.of(year, month, day, hour, minute).atZone(zone).toInstant().toEpochMilli()

    private val nowMs = ms(2026, 12, 7, 12)

    private fun app(pkg: String = "com.example.app"): AppRef = AppRef(
        packageName = pkg, label = "Example", uid = 10123, isSystem = false,
        versionCode = 1, installer = "com.android.vending",
        firstInstallMs = nowMs - 60 * DAY_MS, lastUpdateMs = nowMs - 60 * DAY_MS,
        hasLauncher = true,
    )

    private fun flow(
        host: String? = "evil.example.com",
        ip: String = "185.220.101.4",
        tx: Long = 0,
        rx: Long = 0,
        firstSeen: Long = nowMs - DAY_MS,
        lastSeen: Long = nowMs - 3_600_000L,
        pkg: String = "com.example.app",
    ): FlowRecord = FlowRecord(
        uid = 10123, packageName = pkg, host = host, ip = ip, country = "NL",
        protocol = "TCP", txBytes = tx, rxBytes = rx,
        firstSeenMs = firstSeen, lastSeenMs = lastSeen,
    )

    private fun input(
        flows: List<FlowRecord>,
        lastUsed: Long = nowMs - 3 * DAY_MS,
        pkg: String = "com.example.app",
        defaultBrowser: String? = null,
    ): NetworkSuspicion.Input = NetworkSuspicion.Input(
        flowsByApp = mapOf(pkg to flows),
        appsByPkg = mapOf(pkg to app(pkg)),
        lastUsedByPkg = mapOf(pkg to lastUsed),
        nowMs = nowMs,
        zone = zone,
        defaultBrowserPackage = defaultBrowser,
    )

    private fun lookupOf(vararg hits: FeedHit): FeedLookup = FeedLookup { _, _ -> hits.toList() }

    private val dropHit = FeedHit(
        feedId = "spamhaus_drop", feedName = "Spamhaus DROP",
        matchedValue = "185.220.101.0/24", matchType = FeedMatchType.IP_RANGE,
        detail = "SBL reference: SBL123456",
    )

    // -----------------------------------------------------------------------
    // a. FEED_MATCH
    // -----------------------------------------------------------------------

    @Test
    fun feedMatchHigh() {
        val danger = NetworkSuspicion.feedMatchDanger(
            input(listOf(flow(tx = 100 * 1024, rx = 200 * 1024))),
            app(), listOf(flow(tx = 100 * 1024, rx = 200 * 1024)), lookupOf(dropHit),
        )
        assertNotNull(danger)
        assertEquals(DangerKind.NETWORK_THREAT_FEED, danger!!.kind)
        assertEquals(DangerSeverity.HIGH, danger.severity)
        assertTrue(danger.evidence.contains("Spamhaus DROP"))
        assertTrue(danger.evidence.contains("SBL123456"))
    }

    @Test
    fun feedMatchCriticalWithBgUpload() {
        val flows = listOf(flow(tx = 2 * mb, rx = 100 * 1024))
        val danger = NetworkSuspicion.feedMatchDanger(
            input(flows, lastUsed = nowMs - 3 * DAY_MS), app(), flows, lookupOf(dropHit),
        )
        assertEquals(DangerSeverity.CRITICAL, danger!!.severity)
    }

    @Test
    fun feedMatchWeakHitsStayMedium() {
        val weak = FeedHit(
            feedId = "cert_pl_warning", feedName = "CERT Polska Warning List",
            matchedValue = "evil.example.com", matchType = FeedMatchType.HOST,
            confidence = 30,
        )
        val flows = listOf(flow(tx = 2 * mb, rx = 0))
        val danger = NetworkSuspicion.feedMatchDanger(
            input(flows), app(), flows, lookupOf(weak),
        )
        assertEquals(DangerSeverity.MEDIUM, danger!!.severity)
        assertTrue(danger.reason.contains("low-confidence"))
    }

    @Test
    fun feedMatchOfflineStaysMedium() {
        val offline = FeedHit(
            feedId = "phishing_database_active", feedName = "Phishing.Database",
            matchedValue = "evil.example.com", matchType = FeedMatchType.HOST,
            status = "offline",
        )
        val flows = listOf(flow(tx = 3 * mb, rx = 0))
        val danger = NetworkSuspicion.feedMatchDanger(
            input(flows), app(), flows, lookupOf(offline),
        )
        assertEquals(DangerSeverity.MEDIUM, danger!!.severity)
    }

    @Test
    fun feedMatchCompromisedWording() {
        val compromised = FeedHit(
            feedId = "cert_pl_warning", feedName = "CERT Polska Warning List",
            matchedValue = "evil.example.com", matchType = FeedMatchType.HOST,
            confidence = 90, isCompromised = true, detail = "ClearFake",
        )
        val flows = listOf(flow(tx = 10 * 1024, rx = 10 * 1024))
        val danger = NetworkSuspicion.feedMatchDanger(
            input(flows), app(), flows, lookupOf(compromised),
        )
        assertEquals(DangerSeverity.HIGH, danger!!.severity)
        assertTrue(danger.reason.contains("compromised legitimate"))
        assertTrue(danger.evidence.contains("ClearFake"))
    }

    @Test
    fun feedMatchBlockedVariantWhenFirewallBlockedAll() {
        // v2.1 firewall (audit G3): every matched flow was already
        // blocked by Amar → feedmatch-blocked variant with the
        // destination recorded for the Allow action.
        val flows = listOf(
            flow(tx = 0, rx = 0).copy(blocked = true, threatMatch = true),
        )
        val danger = NetworkSuspicion.feedMatchDanger(
            input(flows), app(), flows, lookupOf(dropHit),
        )
        assertNotNull(danger)
        assertEquals("feedmatch-blocked-com.example.app", danger!!.id)
        assertEquals("evil.example.com", danger.destinationHost)
        assertEquals("185.220.101.4", danger.destinationIp)
        assertTrue(danger.reason.contains("already blocked"))
    }

    @Test
    fun feedMatchUserDecisionSuppressesDanger() {
        // User-allowed (or user-blocked) destinations never raise a
        // feed-match danger (audit G3).
        val flows = listOf(flow(tx = 2 * mb, rx = 0))
        val allowed = input(flows).copy(
            destinationDecision = { _, _ ->
                com.appcontrol.pro.v2.vpnmode.DestinationDecision.ALLOW
            },
        )
        assertNull(
            NetworkSuspicion.feedMatchDanger(allowed, app(), flows, lookupOf(dropHit)),
        )
        val blockedByUser = input(flows).copy(
            destinationDecision = { _, _ ->
                com.appcontrol.pro.v2.vpnmode.DestinationDecision.BLOCK
            },
        )
        assertNull(
            NetworkSuspicion.feedMatchDanger(blockedByUser, app(), flows, lookupOf(dropHit)),
        )
    }

    @Test
    fun feedMatchUnblockedMatchWinsOverBlocked() {
        // One unblocked match + one blocked match → normal variant.
        val flows = listOf(
            flow(tx = 100 * 1024, rx = 200 * 1024),
            flow(tx = 0, rx = 0).copy(blocked = true, threatMatch = true),
        )
        val danger = NetworkSuspicion.feedMatchDanger(
            input(flows), app(), flows, lookupOf(dropHit),
        )
        assertEquals("feedmatch-com.example.app", danger!!.id)
    }

    @Test
    fun feedMatchNoHitNoDanger() {
        val flows = listOf(flow())
        assertNull(
            NetworkSuspicion.feedMatchDanger(
                input(flows), app(), flows, lookupOf(),
            ),
        )
    }

    // -----------------------------------------------------------------------
    // b. RARE_DESTINATION_BG_UPLOAD
    // -----------------------------------------------------------------------

    @Test
    fun rareDestinationFires() {
        val flows = listOf(flow(tx = 2 * mb, firstSeen = nowMs - 10 * 3_600_000L))
        val danger = NetworkSuspicion.rareDestinationDanger(
            input(flows, lastUsed = nowMs - 2 * DAY_MS), app(), flows,
        )
        assertNotNull(danger)
        assertEquals(DangerSeverity.MEDIUM, danger!!.severity)
        assertEquals(DangerKind.BEHAVIOR_ANOMALY, danger.kind)
    }

    @Test
    fun rareDestinationNegatives() {
        // Opened recently.
        val recent = listOf(flow(tx = 2 * mb, firstSeen = nowMs - 10 * 3_600_000L))
        assertNull(
            NetworkSuspicion.rareDestinationDanger(
                input(recent, lastUsed = nowMs - 2 * 3_600_000L), app(), recent,
            ),
        )
        // Destination is old.
        val old = listOf(flow(tx = 2 * mb, firstSeen = nowMs - 5 * DAY_MS))
        assertNull(NetworkSuspicion.rareDestinationDanger(input(old), app(), old))
        // Upload below floor.
        val small = listOf(flow(tx = mb / 2, firstSeen = nowMs - 10 * 3_600_000L))
        assertNull(NetworkSuspicion.rareDestinationDanger(input(small), app(), small))
    }

    // -----------------------------------------------------------------------
    // c. DOH_BYPASS
    // -----------------------------------------------------------------------

    @Test
    fun dohBypassFiresLowThenMedium() {
        val small = listOf(flow(host = "dns.google", ip = "8.8.8.8", tx = 50 * 1024, rx = 50 * 1024))
        val low = NetworkSuspicion.dohBypassDanger(input(small), app(), small)
        assertEquals(DangerSeverity.LOW, low!!.severity)

        val heavy = listOf(flow(host = "dns.google", ip = "8.8.8.8", tx = 3 * mb, rx = 3 * mb))
        val medium = NetworkSuspicion.dohBypassDanger(input(heavy), app(), heavy)
        assertEquals(DangerSeverity.MEDIUM, medium!!.severity)
    }

    @Test
    fun dohBypassByIpAndParentHost() {
        val byIp = listOf(flow(host = null, ip = "1.1.1.1", tx = 10 * 1024))
        assertNotNull(NetworkSuspicion.dohBypassDanger(input(byIp), app(), byIp))

        val nextDnsProfile = listOf(flow(host = "abc123.dns.nextdns.io", ip = "45.90.28.0", tx = 10 * 1024))
        val danger = NetworkSuspicion.dohBypassDanger(input(nextDnsProfile), app(), nextDnsProfile)
        assertNotNull(danger)
        assertTrue(danger!!.reason.contains("NextDNS"))
    }

    @Test
    fun dohBypassExemptions() {
        val flows = listOf(flow(host = "dns.google", ip = "8.8.8.8", tx = 10 * 1024, pkg = "com.android.chrome"))
        assertNull(
            NetworkSuspicion.dohBypassDanger(
                input(flows, pkg = "com.android.chrome"), app("com.android.chrome"), flows,
            ),
        )
        // Default browser exemption via parameter.
        val custom = listOf(flow(host = "dns.google", ip = "8.8.8.8", tx = 10 * 1024, pkg = "com.example.browser"))
        assertNull(
            NetworkSuspicion.dohBypassDanger(
                input(custom, pkg = "com.example.browser", defaultBrowser = "com.example.browser"),
                app("com.example.browser"), custom,
            ),
        )
        // Non-DoH destination.
        val normal = listOf(flow(host = "example.com", ip = "93.184.216.34", tx = 10 * 1024))
        assertNull(NetworkSuspicion.dohBypassDanger(input(normal), app(), normal))
    }

    @Test
    fun dohRetiredResolverNote() {
        val flows = listOf(flow(host = "dns.mullvad.net", ip = "194.242.2.2", tx = 10 * 1024))
        val danger = NetworkSuspicion.dohBypassDanger(input(flows), app(), flows)
        assertNotNull(danger)
        assertTrue(danger!!.reason.contains("shut down"))
    }

    // -----------------------------------------------------------------------
    // d. ODD_HOUR_BG
    // -----------------------------------------------------------------------

    @Test
    fun oddHourFiresLow() {
        val flows = listOf(
            flow(
                tx = 600 * 1024,
                firstSeen = ms(2026, 12, 7, 2, 10),
                lastSeen = ms(2026, 12, 7, 2, 30),
            ),
        )
        val danger = NetworkSuspicion.oddHourDanger(
            input(flows, lastUsed = ms(2026, 12, 5, 18)), app(), flows,
        )
        assertNotNull(danger)
        assertEquals(DangerSeverity.LOW, danger!!.severity)
    }

    @Test
    fun oddHourRepeatedIsMedium() {
        val flows = listOf(
            flow(
                tx = 600 * 1024,
                firstSeen = ms(2026, 12, 4, 2, 10),
                lastSeen = ms(2026, 12, 7, 2, 30),
            ),
        )
        val danger = NetworkSuspicion.oddHourDanger(
            input(flows, lastUsed = ms(2026, 12, 3, 18)), app(), flows,
        )
        assertEquals(DangerSeverity.MEDIUM, danger!!.severity)
    }

    @Test
    fun oddHourNegatives() {
        // Daytime activity.
        val day = listOf(flow(tx = 600 * 1024, firstSeen = ms(2026, 12, 7, 14), lastSeen = ms(2026, 12, 7, 14, 30)))
        assertNull(
            NetworkSuspicion.oddHourDanger(input(day, lastUsed = ms(2026, 12, 5, 18)), app(), day),
        )
        // Opened the same day as the night activity.
        val night = listOf(flow(tx = 600 * 1024, firstSeen = ms(2026, 12, 7, 2, 10), lastSeen = ms(2026, 12, 7, 2, 30)))
        assertNull(
            NetworkSuspicion.oddHourDanger(input(night, lastUsed = ms(2026, 12, 7, 9)), app(), night),
        )
        // Below upload floor.
        val small = listOf(flow(tx = 100 * 1024, firstSeen = ms(2026, 12, 7, 2, 10), lastSeen = ms(2026, 12, 7, 2, 30)))
        assertNull(
            NetworkSuspicion.oddHourDanger(input(small, lastUsed = ms(2026, 12, 5, 18)), app(), small),
        )
    }

    // -----------------------------------------------------------------------
    // Combined pure analysis
    // -----------------------------------------------------------------------

    @Test
    fun analyzeNetworkPureCombinesAndSorts() {
        val flows = listOf(
            flow(tx = 2 * mb, rx = 0, firstSeen = nowMs - 5 * DAY_MS, lastSeen = ms(2026, 12, 7, 2, 30)),
            flow(host = "dns.google", ip = "8.8.8.8", tx = 10 * 1024, rx = 10 * 1024),
        )
        val dangers = NetworkSuspicion.analyzeNetworkPure(input(flows), lookupOf(dropHit))
        val kinds = dangers.map { it.id.substringBefore('-') }
        assertTrue("feedmatch" in kinds)
        assertTrue("doh" in kinds)
        assertTrue("oddhour" in kinds)
        // CRITICAL (feed + bg upload) sorts first.
        assertEquals(DangerSeverity.CRITICAL, dangers.first().severity)
    }

    // -----------------------------------------------------------------------
    // a2. BANKING_APP_SUSPICIOUS_DESTINATION (v2.1.1)
    // -----------------------------------------------------------------------

    private val bankingPkg = "com.phonepe.app"

    @Test
    fun bankingAppToThreatFeedDestinationIsHighSecurityAlert() {
        val flows = listOf(flow(pkg = bankingPkg))
        val danger = NetworkSuspicion.bankingDanger(
            input(flows, pkg = bankingPkg), app(bankingPkg), flows, lookupOf(dropHit),
        )
        assertNotNull(danger)
        assertEquals(DangerKind.NETWORK_THREAT_FEED, danger!!.kind)
        assertEquals(DangerSeverity.HIGH, danger.severity)
        assertEquals("banking-$bankingPkg", danger.id)
        assertTrue(danger.evidence.contains("Spamhaus DROP"))
    }

    @Test
    fun bankingAppToFlaggedCountryIsMedium() {
        val cnFlow = flow(pkg = bankingPkg).copy(country = "CN")
        val flows = listOf(cnFlow)
        val danger = NetworkSuspicion.bankingDanger(
            input(flows, pkg = bankingPkg), app(bankingPkg), flows, lookupOf(),
        )
        assertNotNull(danger)
        assertEquals(DangerSeverity.MEDIUM, danger!!.severity)
        assertTrue(danger.evidence.contains("CN"))
    }

    @Test
    fun bankingAppToCleanDestinationIsQuiet() {
        val flows = listOf(flow(pkg = bankingPkg))
        val danger = NetworkSuspicion.bankingDanger(
            input(flows, pkg = bankingPkg), app(bankingPkg), flows, lookupOf(),
        )
        assertNull(danger)
    }

    @Test
    fun nonBankingAppNeverGetsBankingDanger() {
        val flows = listOf(flow(pkg = "com.example.app").copy(country = "CN"))
        val danger = NetworkSuspicion.bankingDanger(
            input(flows), app(), flows, lookupOf(dropHit),
        )
        assertNull(danger)
    }

    @Test
    fun userAllowedDestinationSkipsBankingDanger() {
        val flows = listOf(flow(pkg = bankingPkg))
        val allowedInput = input(flows, pkg = bankingPkg).copy(
            destinationDecision = { _, _ ->
                com.appcontrol.pro.v2.vpnmode.DestinationDecision.ALLOW
            },
        )
        val danger = NetworkSuspicion.bankingDanger(
            allowedInput, app(bankingPkg), flows, lookupOf(dropHit),
        )
        assertNull(danger)
    }
}
