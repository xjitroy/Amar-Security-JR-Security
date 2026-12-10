package com.appcontrol.pro.v2.vpnmode

import com.appcontrol.pro.v2.network.parseDrainJson
import com.appcontrol.pro.v2.network.toFlowRecord
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnModeLogicTest {

    // -- VPN Gate CSV parsing -------------------------------------------------

    private val udpConfigB64 =
        "Y2xpZW50CmRldiB0dW4KcHJvdG8gdWRwCnJlbW90ZSAyMDMuMC4xMTMuMTAgMTE5NApyZXNvbHYtcmV0cnkgaW5maW5pdGUKbm9iaW5kCnBlcnNpc3Qta2V5CnBlcnNpc3QtdHVuCjxjYT4KLS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUIKLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo8L2NhPgphdXRoLXVzZXItcGFzcwo="
    private val tcpConfigB64 =
        "Y2xpZW50CmRldiB0dW4KcHJvdG8gdGNwCnJlbW90ZSB2cG4uZXhhbXBsZS5jYSA0NDMKPGNhPgpYCjwvY2E+Cg=="

    private fun fixtureCsv(): String = """
        *vpn_servers
        #HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64
        vpn-ca-1,203.0.113.10,1500000,42,88000000,Canada,CA,120,1000000,5000,123456,2weeks,Example Operator,,${udpConfigB64}
        vpn-us-1,198.51.100.7,900000,18,173000000,United States,US,292,3833373530,36683360,2036188476844284,2weeks,"Operator, With Comma",Hello,${tcpConfigB64}
        vpn-jp-1,192.0.2.9,2000000,-1,50000000,Japan,JP,10,999,10,10,2weeks,JP Op,,${udpConfigB64}
        broken-row,not-an-ip,1,1,1,Nowhere,XX,0,0,0,0,2weeks,Bad,,${udpConfigB64}
        bad-config,203.0.113.99,1,1,1,Canada,CA,0,0,0,0,2weeks,Bad,,!!!not-base64!!!
        *
    """.trimIndent()

    @Test
    fun parsesVpnGateCsvAndSkipsBrokenRows() {
        val servers = VpnGateParser.parseVpnGateCsv(fixtureCsv())
        assertEquals(3, servers.size)
        val ca = servers.first { it.countryShort == "CA" }
        assertEquals("vpn-ca-1", ca.hostName)
        assertEquals("203.0.113.10", ca.ip)
        assertEquals(42, ca.pingMs)
        assertEquals(1_500_000L, ca.score)
        assertEquals(120, ca.sessions)
        assertTrue(ca.configText.contains("remote 203.0.113.10 1194"))
        // auth-user-pass profile → VPN Gate public credentials attached.
        assertEquals("vpn", ca.username)
        assertEquals("vpn", ca.password)
    }

    @Test
    fun quotedOperatorWithCommaParses() {
        val servers = VpnGateParser.parseVpnGateCsv(fixtureCsv())
        val us = servers.first { it.countryShort == "US" }
        assertEquals("Operator, With Comma", us.operator)
        assertEquals(18, us.pingMs)
        // No auth-user-pass in TCP config → no credentials.
        assertNull(us.username)
    }

    @Test
    fun negativePingBecomesNull() {
        val servers = VpnGateParser.parseVpnGateCsv(fixtureCsv())
        val jp = servers.first { it.countryShort == "JP" }
        assertNull(jp.pingMs)
    }

    @Test
    fun garbageCsvYieldsEmpty() {
        assertTrue(VpnGateParser.parseVpnGateCsv("").isEmpty())
        assertTrue(VpnGateParser.parseVpnGateCsv("hello\nworld").isEmpty())
        assertTrue(VpnGateParser.parseVpnGateCsv("*vpn_servers\n#HostName,IP\nx,y").isEmpty())
    }

    @Test
    fun parseRemoteReadsProtoAndPort() {
        val udp = VpnGateParser.parseRemote("proto udp\nremote 1.2.3.4 1194\n")
        assertEquals(OvpnRemote("1.2.3.4", 1194, "udp"), udp)
        val tcp = VpnGateParser.parseRemote("remote vpn.example.ca 443 tcp\n")
        assertEquals(OvpnRemote("vpn.example.ca", 443, "tcp"), tcp)
        assertNull(VpnGateParser.parseRemote("client\ndev tun\n"))
    }

    // -- Server selection -----------------------------------------------------

    private fun server(
        host: String,
        country: String,
        ping: Int?,
        score: Long = 0,
        speed: Long = 0,
        source: ServerSource = ServerSource.VPNGATE,
    ) = VpnServer(
        hostName = host, ip = "203.0.113.1", score = score, pingMs = ping,
        speedBps = speed, countryLong = country, countryShort = country,
        sessions = 0, operator = "", configText = "remote 1.2.3.4 1194",
        username = null, password = null, source = source,
    )

    private fun uiServer(host: String, ping: Int?) = VpnServerUi(
        id = host, hostName = host, ip = "203.0.113.1", pingMs = ping,
        speedLabel = "—", score = 0, sessions = 0, operator = "", logType = "",
        source = ServerSource.VPNGATE, trust = TrustLabel.VOLUNTEER,
        protocol = TunnelProtocol.OPENVPN,
    )

    @Test
    fun countryListPinsCaUsInFirstWithZeroCounts() {
        val countries = CountryList.derive(
            mapOf(
                "JP" to listOf(uiServer("jp1", 30), uiServer("jp2", 40)),
                "KR" to listOf(uiServer("kr1", 20)),
            ),
        ) { code -> code }
        assertEquals(listOf("CA", "US", "IN", "JP", "KR"), countries.map { it.code })
        assertEquals(0, countries[0].count)
        assertFalse(countries[0].available)
        assertEquals(2, countries[3].count)
        assertEquals(30, countries[3].bestPingMs)
    }

    @Test
    fun countryListSearchFiltersByCodeAndNames() {
        val countries = CountryList.derive(
            mapOf("JP" to listOf(uiServer("jp1", 30))),
        ) { code -> if (code == "JP") "Japan" else code }
        val byName = CountryList.filter(countries, "jap") { it }
        assertEquals(listOf("JP"), byName.map { it.code })
        val byCode = CountryList.filter(countries, "in") { it }
        assertEquals(listOf("IN"), byCode.map { it.code })
        assertEquals(countries.size, CountryList.filter(countries, "") { it }.size)
    }

    @Test
    fun qualityRankingPrefersKnownOperatorAtEqualQuality() {
        val volunteer = server("vol", "CA", 50, speed = 50_000_000)
        val riseup = server("rise", "CA", 50, speed = 50_000_000, source = ServerSource.RISEUP)
        val ranked = QualityRanking.rank(listOf(volunteer, riseup), emptyMap(), nowMs = 0L)
        assertEquals(listOf("rise", "vol"), ranked.ready.map { it.hostName })
    }

    @Test
    fun researchFixtureHasZeroCaUsIn() {
        // Mirrors hidden_files/v2/vpn-sources/vpngate-fixture.csv shape:
        // JP/KR rows only — zero CA/US/IN is the real case, not an edge.
        val csv = """
            *vpn_servers
            #HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64
            vpn-jp-9,192.0.2.9,2000000,30,50000000,Japan,JP,10,999,10,10,2weeks,JP Op,,${udpConfigB64}
            vpn-kr-9,192.0.2.10,1500000,25,60000000,Korea,KR,10,999,10,10,2weeks,KR Op,,${udpConfigB64}
            *
        """.trimIndent()
        val servers = VpnGateParser.parseVpnGateCsv(csv)
        assertEquals(2, servers.size)
        assertTrue(servers.none { it.countryShort in setOf("CA", "US", "IN") })
        assertTrue(FailoverEngine.filterCountry(servers, "IN").isEmpty())
        val jp = servers.first { it.countryShort == "JP" }
        assertEquals("2weeks", jp.logType)
        // Endpoint comes from the config's remote line (fixture config).
        assertEquals("203.0.113.10", jp.endpointHost)
        assertEquals(1194, jp.endpointPort)
        assertTrue(jp.endpointUdp)
    }

    // -- IP verification ------------------------------------------------------

    @Test
    fun verificationVerdicts() {
        assertEquals(
            VerificationVerdict.VERIFIED,
            IpVerification.evaluate("CA", "1.1.1.1", IpObservation("203.0.113.9", "CA")),
        )
        // GeoIP unknown is a verification FAILURE (never claim connected).
        assertEquals(
            VerificationVerdict.GEO_UNKNOWN,
            IpVerification.evaluate("CA", "1.1.1.1", IpObservation("203.0.113.9", null)),
        )
        assertFalse(IpVerification.isSuccess(VerificationVerdict.GEO_UNKNOWN))
        assertEquals(
            VerificationVerdict.COUNTRY_MISMATCH,
            IpVerification.evaluate("CA", "1.1.1.1", IpObservation("203.0.113.9", "JP")),
        )
        assertEquals(
            VerificationVerdict.NOT_TUNNELED,
            IpVerification.evaluate("CA", "203.0.113.9", IpObservation("203.0.113.9", "CA")),
        )
        assertEquals(
            VerificationVerdict.NO_TRAFFIC,
            IpVerification.evaluate("CA", null, IpObservation(null, null)),
        )
        assertEquals(
            VerificationVerdict.NO_TRAFFIC,
            IpVerification.evaluate("CA", null, IpObservation("not-an-ip", null)),
        )
        // India selected while physically in India: different exit IP with
        // IN GeoIP still verifies (baseline equality is what fails).
        assertEquals(
            VerificationVerdict.VERIFIED,
            IpVerification.evaluate("IN", "49.37.1.1", IpObservation("103.5.2.2", "IN")),
        )
    }

    @Test
    fun parseEchoResponses() {
        assertEquals("203.0.113.7", IpVerification.parseEchoResponse("203.0.113.7\n"))
        assertEquals("2001:db8::1", IpVerification.parseEchoResponse("2001:db8::1"))
        assertEquals(
            "198.51.100.3",
            IpVerification.parseEchoResponse("""{"ip":"198.51.100.3"}"""),
        )
        assertNull(IpVerification.parseEchoResponse("error"))
        assertNull(IpVerification.parseEchoResponse("""{"ip":"999.1.1.1"}"""))
    }

    // -- Quality ranking ------------------------------------------------------

    private class FakeQuality : QualityPort {
        val stats = HashMap<String, ServerStats>()
        override fun rank(servers: List<VpnServer>, nowMs: Long): RankedServers =
            QualityRanking.rank(servers, stats, nowMs)
        override fun scoreWithPing(server: VpnServer, measuredPingMs: Int?, nowMs: Long): Double =
            QualityRanking.score(server.copy(pingMs = measuredPingMs ?: server.pingMs), stats[server.id], nowMs)
        override fun recordFailure(server: VpnServer, nowMs: Long) {
            stats[server.id] = QualityPolicy.recordFailure(stats[server.id] ?: ServerStats(), nowMs)
        }
        override fun recordCountryFailure(server: VpnServer, verdict: VerificationVerdict, nowMs: Long) {
            stats[server.id] = QualityPolicy.recordCountryFailure(stats[server.id] ?: ServerStats(), verdict, nowMs)
        }
        override fun recordSuccess(server: VpnServer, nowMs: Long) {
            stats[server.id] = QualityPolicy.recordSuccess(stats[server.id] ?: ServerStats(), nowMs)
        }
        override fun recordSessionEnd(server: VpnServer, durationMs: Long, dropped: Boolean, nowMs: Long) {
            stats[server.id] = QualityPolicy.recordSessionEnd(stats[server.id] ?: ServerStats(), durationMs, dropped)
        }
    }

    @Test
    fun qualityRankingPrefersPingSpeedAndHistory() {
        val now = 1_000_000L
        val fastNew = server("fast-new", "CA", 15, score = 0, speed = 200_000_000)
        val slowProven = server("slow-proven", "CA", 120, score = 0, speed = 50_000_000)
        val fastFlaky = server("fast-flaky", "CA", 15, score = 0, speed = 200_000_000)
        val stats = mapOf(
            slowProven.id to ServerStats(
                successes = 9, failures = 1, lastSuccessMs = now - 1000,
                totalSessionMs = 9 * 40 * 60_000L,
            ),
            fastFlaky.id to ServerStats(
                successes = 1, failures = 9, lastSuccessMs = now - 1000,
                totalSessionMs = 60_000L, drops = 3,
            ),
        )
        val ranked = QualityRanking.rank(listOf(fastFlaky, slowProven, fastNew), stats, now)
        // Proven stable server beats an equally-fast flaky one; the
        // history-free fast server ranks by ping+speed between them.
        assertEquals(listOf("slow-proven", "fast-new", "fast-flaky"), ranked.ready.map { it.hostName })
        assertNull(ranked.coolingUntilMs)
    }

    @Test
    fun coolingServersAreSkippedUntilExpiry() {
        val now = 5_000_000L
        val a = server("a", "US", 10)
        val b = server("b", "US", 20)
        val stats = mapOf(a.id to ServerStats(failures = 2, cooldownUntilMs = now + 60_000))
        val ranked = QualityRanking.rank(listOf(a, b), stats, now)
        assertEquals(listOf("b"), ranked.ready.map { it.hostName })
        assertEquals(now + 60_000, ranked.coolingUntilMs)
        // After expiry the server is eligible again.
        val later = QualityRanking.rank(listOf(a, b), stats, now + 61_000)
        assertEquals(2, later.ready.size)
    }

    @Test
    fun cooldownPolicyEscalatesAndCountryFailureIsLong() {
        assertEquals(30_000L, QualityPolicy.cooldownForFailure(1))
        assertEquals(60_000L, QualityPolicy.cooldownForFailure(2))
        assertEquals(120_000L, QualityPolicy.cooldownForFailure(3))
        assertEquals(600_000L, QualityPolicy.cooldownForFailure(20))
        val mismatch = QualityPolicy.recordCountryFailure(
            ServerStats(), VerificationVerdict.COUNTRY_MISMATCH, 1000L,
        )
        assertEquals(1000L + QualityPolicy.BAD_COUNTRY_COOLDOWN_MS, mismatch.cooldownUntilMs)
        assertEquals(1, mismatch.countryFailures)
        val unknown = QualityPolicy.recordCountryFailure(
            ServerStats(), VerificationVerdict.GEO_UNKNOWN, 1000L,
        )
        assertEquals(1000L + QualityPolicy.GEO_UNKNOWN_COOLDOWN_MS, unknown.cooldownUntilMs)
        // Success clears cooldown and consecutive failures.
        val recovered = QualityPolicy.recordSuccess(mismatch, 2000L)
        assertEquals(0L, recovered.cooldownUntilMs)
        assertEquals(0, recovered.consecutiveFailures)
    }

    @Test
    fun statsCodecRoundTrips() {
        val stats = mapOf(
            "VPNGATE:a:1.2.3.4" to ServerStats(3, 1, 0, 100, 50, 0, 9999, 1, 0),
            "VPNGATE:b:5.6.7.8" to ServerStats(0, 4, 4, 0, 200, 3000, 0, 0, 2),
        )
        assertEquals(stats, ServerStatsCodec.decode(ServerStatsCodec.encode(stats)))
        assertTrue(ServerStatsCodec.decode("garbage\n1|2").isEmpty())
    }

    // -- Probing --------------------------------------------------------------

    @Test
    fun probeRankingPutsBestResponderFirstAndUnreachableLast() {
        val a = server("a", "CA", 10)
        val b = server("b", "CA", 20)
        val c = server("c", "CA", 30)
        val d = server("d", "CA", 40)
        val results = mapOf(
            a.id to ProbeResult(a.id, reachable = false, latencyMs = null),
            b.id to ProbeResult(b.id, reachable = true, latencyMs = 90),
            c.id to ProbeResult(c.id, reachable = true, latencyMs = 25),
            // d unprobed
        )
        val ordered = ProbeRanking.order(listOf(a, b, c, d), results) { s, measured ->
            QualityRanking.score(s.copy(pingMs = measured ?: s.pingMs), null, 0L)
        }
        assertEquals(listOf("c", "b", "d", "a"), ordered.map { it.hostName })
    }

    @Test
    fun probeAllRespectsConcurrencyBound() = runBlocking {
        val servers = (1..12).map { server("s$it", "CA", it * 10) }
        var concurrent = 0
        var maxConcurrent = 0
        val prober = object : ServerProber {
            override suspend fun probe(server: VpnServer): ProbeResult {
                concurrent++
                maxConcurrent = maxOf(maxConcurrent, concurrent)
                kotlinx.coroutines.delay(30)
                concurrent--
                return ProbeResult(server.id, reachable = true, latencyMs = 10)
            }
        }
        val results = ProbeRanking.probeAll(servers, prober, concurrency = 5, timeoutMs = 5_000)
        assertEquals(12, results.size)
        assertTrue("maxConcurrent=$maxConcurrent", maxConcurrent in 2..5)
    }

    @Test
    fun ovpnProbePacketShape() {
        val pkt = OvpnProbePacket.buildHardResetClient(0x0102030405060708L)
        assertEquals(14, pkt.size)
        assertEquals(0x38.toByte(), pkt[0])
        assertEquals(0x01.toByte(), pkt[1])
        assertEquals(0x08.toByte(), pkt[8])
        assertEquals(0.toByte(), pkt[9])
        val serverReply = byteArrayOf(0x40, 1, 2, 3)
        assertTrue(OvpnProbePacket.isHardResetServerResponse(serverReply, serverReply.size))
        assertFalse(OvpnProbePacket.isHardResetServerResponse(pkt, pkt.size))
        assertFalse(OvpnProbePacket.isHardResetServerResponse(byteArrayOf(), 0))
    }

    // -- Failover engine (country lock) ---------------------------------------

    private class FakeConnector(
        private val script: MutableMap<String, ConnectOutcome>,
    ) : VpnConnector {
        val attempts = mutableListOf<String>()
        val attemptedCountries = mutableListOf<String>()
        var disconnects = 0
        var sessionEnd: kotlinx.coroutines.CompletableDeferred<String>? = null

        override suspend fun connect(server: VpnServer): ConnectOutcome {
            attempts += server.hostName
            attemptedCountries += server.countryShort
            return script[server.hostName] ?: ConnectOutcome.Failed("no-script")
        }

        override suspend fun disconnect() {
            disconnects++
        }

        override suspend fun awaitSessionEnd(): String {
            // Fresh deferred per session so a completed drop does not
            // make every later await return instantly (busy loop).
            val deferred = kotlinx.coroutines.CompletableDeferred<String>()
            sessionEnd = deferred
            return deferred.await()
        }

        override suspend fun stats(): TrafficCounters? = TrafficCounters(10, 20)
    }

    private class FakeVerifier(private val observation: IpObservation) : IpVerifierPort {
        override suspend fun observe(): IpObservation = observation
    }

    private fun newEngine(
        connector: VpnConnector,
        verifier: IpVerifierPort,
        quality: FakeQuality = FakeQuality(),
        prober: ServerProber? = null,
        config: FailoverConfig = FailoverConfig(),
        events: MutableList<FailoverEvent>,
        clock: () -> Long = { 1_000_000L },
    ) = FailoverEngine(
        connector = connector,
        ipVerifier = verifier,
        quality = quality,
        prober = prober,
        config = config,
        delayFn = { kotlinx.coroutines.delay(1) },
        clock = clock,
        onEvent = { events += it },
    )

    @Test
    fun failoverTriesNextServerOnFailure() = runBlocking {
        val servers = listOf(server("a", "CA", 10), server("b", "CA", 20))
        val connector = FakeConnector(
            mutableMapOf(
                "a" to ConnectOutcome.Failed("auth"),
                "b" to ConnectOutcome.Established,
            ),
        )
        val events = mutableListOf<FailoverEvent>()
        val engine = newEngine(connector, FakeVerifier(IpObservation("203.0.113.9", "CA")), events = events)
        val job = async { engine.run("CA", servers, baselineIp = "1.1.1.1") { servers } }
        kotlinx.coroutines.delay(80)
        val connected = events.filterIsInstance<FailoverEvent.Connected>()
        assertEquals(1, connected.size)
        assertEquals("b", connected[0].server.hostName)
        assertEquals("CA", connected[0].verifiedCountry)
        assertEquals(listOf("a", "b"), connector.attempts)
        val failed = events.filterIsInstance<FailoverEvent.AttemptFailed>()
        assertEquals(1, failed.size)
        assertEquals("a", failed[0].server.hostName)
        job.cancel()
    }

    @Test
    fun countryMismatchDisconnectsAndTriesNextInSameCountry() = runBlocking {
        val servers = listOf(server("a", "CA", 10), server("b", "CA", 20))
        val connector = FakeConnector(
            mutableMapOf(
                "a" to ConnectOutcome.Established,
                "b" to ConnectOutcome.Established,
            ),
        )
        var calls = 0
        val verifier = object : IpVerifierPort {
            override suspend fun observe(): IpObservation {
                calls++
                return if (calls == 1) {
                    IpObservation("203.0.113.9", "JP") // mislabeled: exits in JP
                } else {
                    IpObservation("203.0.113.10", "CA")
                }
            }
        }
        val quality = FakeQuality()
        val events = mutableListOf<FailoverEvent>()
        val engine = newEngine(connector, verifier, quality = quality, events = events)
        val job = async { engine.run("CA", servers, baselineIp = null) { servers } }
        kotlinx.coroutines.delay(80)
        val connected = events.filterIsInstance<FailoverEvent.Connected>()
        assertEquals(1, connected.size)
        assertEquals("b", connected[0].server.hostName)
        assertEquals(listOf("a", "b"), connector.attempts)
        assertTrue(connector.disconnects >= 1)
        // Mislabeled server marked bad with the long cooldown.
        val aStats = quality.stats[servers[0].id]
        assertEquals(1, aStats?.countryFailures)
        assertTrue((aStats?.cooldownUntilMs ?: 0) > 1_000_000L + QualityPolicy.BAD_COUNTRY_COOLDOWN_MS - 1)
        job.cancel()
    }

    @Test
    fun geoUnknownNeverClaimsConnected() = runBlocking {
        val servers = listOf(server("a", "US", 10), server("b", "US", 20))
        val connector = FakeConnector(
            mutableMapOf(
                "a" to ConnectOutcome.Established,
                "b" to ConnectOutcome.Established,
            ),
        )
        var calls = 0
        val verifier = object : IpVerifierPort {
            override suspend fun observe(): IpObservation {
                calls++
                return if (calls == 1) {
                    IpObservation("198.51.100.9", null) // GeoIP unknown
                } else {
                    IpObservation("198.51.100.10", "US")
                }
            }
        }
        val events = mutableListOf<FailoverEvent>()
        val engine = newEngine(connector, verifier, events = events)
        val job = async { engine.run("US", servers, baselineIp = null) { servers } }
        kotlinx.coroutines.delay(80)
        val connected = events.filterIsInstance<FailoverEvent.Connected>()
        assertEquals(1, connected.size)
        assertEquals("b", connected[0].server.hostName)
        val failed = events.filterIsInstance<FailoverEvent.AttemptFailed>()
        assertEquals("verify:GEO_UNKNOWN", failed[0].reason)
        job.cancel()
    }

    @Test
    fun countryLockNeverLeavesSelectedCountry() = runBlocking {
        // CA servers all fail; refresh offers US/JP servers too. The
        // engine must keep retrying CA only, forever.
        val caServers = listOf(server("ca1", "CA", 10), server("ca2", "CA", 20))
        val mixed = caServers + listOf(server("us1", "US", 5), server("jp1", "JP", 5))
        val connector = FakeConnector(
            mutableMapOf(
                "ca1" to ConnectOutcome.Failed("down"),
                "ca2" to ConnectOutcome.Failed("down"),
                "us1" to ConnectOutcome.Established,
                "jp1" to ConnectOutcome.Established,
            ),
        )
        var refreshes = 0
        val events = mutableListOf<FailoverEvent>()
        val engine = newEngine(
            connector, FakeVerifier(IpObservation("203.0.113.9", "CA")), events = events,
        )
        val job = async {
            engine.run("CA", mixed, baselineIp = null) {
                refreshes++
                mixed
            }
        }
        kotlinx.coroutines.delay(150)
        assertTrue("attempts=${connector.attempts}", connector.attempts.isNotEmpty())
        assertTrue(
            "attemptedCountries=${connector.attemptedCountries}",
            connector.attemptedCountries.all { it == "CA" },
        )
        assertTrue(events.filterIsInstance<FailoverEvent.Connected>().isEmpty())
        assertTrue("refreshes=$refreshes", refreshes >= 1)
        job.cancel()
    }

    @Test
    fun emptyCountryListRefreshesAndRetriesSameCountry() = runBlocking {
        val ca = server("ca-late", "CA", 15)
        val connector = FakeConnector(mutableMapOf("ca-late" to ConnectOutcome.Established))
        var refreshes = 0
        val events = mutableListOf<FailoverEvent>()
        val engine = newEngine(
            connector, FakeVerifier(IpObservation("203.0.113.9", "CA")), events = events,
        )
        val job = async {
            engine.run("CA", emptyList(), baselineIp = null) {
                refreshes++
                // First refresh: still no CA (only US). Second: CA appears.
                if (refreshes < 2) listOf(server("us1", "US", 5)) else listOf(ca)
            }
        }
        kotlinx.coroutines.delay(120)
        assertTrue(events.filterIsInstance<FailoverEvent.NoServersWaiting>().isNotEmpty())
        val connected = events.filterIsInstance<FailoverEvent.Connected>()
        assertEquals(1, connected.size)
        assertEquals("ca-late", connected[0].server.hostName)
        assertTrue(connector.attemptedCountries.all { it == "CA" })
        job.cancel()
    }

    @Test
    fun attemptTimeoutMovesToNextServer() = runBlocking {
        val servers = listOf(server("hang", "US", 10), server("good", "US", 20))
        val connector = object : VpnConnector {
                val attempts = mutableListOf<String>()
            override suspend fun connect(server: VpnServer): ConnectOutcome {
                attempts += server.hostName
                if (server.hostName == "hang") {
                    kotlinx.coroutines.delay(Long.MAX_VALUE / 2)
                }
                return ConnectOutcome.Established
            }
            override suspend fun disconnect() {}
            override suspend fun awaitSessionEnd(): String =
                kotlinx.coroutines.CompletableDeferred<String>().await()
            override suspend fun stats(): TrafficCounters? = null
        }
        val events = mutableListOf<FailoverEvent>()
        val engine = newEngine(
            connector,
            FakeVerifier(IpObservation("198.51.100.9", "US")),
            config = FailoverConfig(attemptTimeoutMs = 100),
            events = events,
        )
        val job = async { engine.run("US", servers, baselineIp = null) { servers } }
        kotlinx.coroutines.delay(400)
        assertEquals(listOf("hang", "good"), connector.attempts)
        assertEquals(1, events.filterIsInstance<FailoverEvent.Connected>().size)
        val timeout = events.filterIsInstance<FailoverEvent.AttemptFailed>()
            .first { it.server.hostName == "hang" }
        assertEquals("timeout", timeout.reason)
        job.cancel()
    }

    @Test
    fun backoffSequence() {
        assertEquals(2_000L, FailoverEngine.backoffForRound(0))
        assertEquals(5_000L, FailoverEngine.backoffForRound(1))
        assertEquals(10_000L, FailoverEngine.backoffForRound(2))
        assertEquals(20_000L, FailoverEngine.backoffForRound(3))
        assertEquals(30_000L, FailoverEngine.backoffForRound(4))
        assertEquals(30_000L, FailoverEngine.backoffForRound(99))
        assertEquals(
            listOf("a"),
            FailoverEngine.filterCountry(
                listOf(server("a", "CA", 1), server("b", "US", 1)), "CA",
            ).map { it.hostName },
        )
    }

    @Test
    fun sessionDropReconnectsSameCountryQualityFirst() = runBlocking {
        val servers = listOf(server("a", "IN", 10), server("b", "IN", 20))
        val connector = FakeConnector(
            mutableMapOf(
                "a" to ConnectOutcome.Failed("down"),
                "b" to ConnectOutcome.Established,
            ),
        )
        val quality = FakeQuality()
        val events = mutableListOf<FailoverEvent>()
        val engine = newEngine(
            connector, FakeVerifier(IpObservation("192.0.2.9", "IN")),
            quality = quality, events = events,
        )
        val job = async { engine.run("IN", servers, baselineIp = null) { servers } }
        kotlinx.coroutines.delay(80)
        assertEquals(listOf("a", "b"), connector.attempts)
        // Drop the session: reconnect stays in IN and prefers "b"
        // (recorded success; "a" is in failure cooldown).
        connector.sessionEnd?.complete("network lost")
        kotlinx.coroutines.delay(80)
        assertEquals(listOf("a", "b", "b"), connector.attempts)
        assertTrue(connector.attemptedCountries.all { it == "IN" })
        assertEquals(1, events.filterIsInstance<FailoverEvent.SessionDropped>().size)
        assertEquals(2, events.filterIsInstance<FailoverEvent.Connected>().size)
        job.cancel()
    }

    @Test
    fun probingReordersAttemptsBestResponderFirst() = runBlocking {
        val servers = listOf(server("a", "CA", 10), server("b", "CA", 20), server("c", "CA", 30))
        val connector = FakeConnector(
            mutableMapOf(
                "a" to ConnectOutcome.Failed("down"),
                "b" to ConnectOutcome.Established,
                "c" to ConnectOutcome.Established,
            ),
        )
        val prober = object : ServerProber {
            override suspend fun probe(server: VpnServer): ProbeResult = when (server.hostName) {
                "a" -> ProbeResult(server.id, reachable = false, latencyMs = null)
                "b" -> ProbeResult(server.id, reachable = true, latencyMs = 30)
                else -> ProbeResult(server.id, reachable = true, latencyMs = 80)
            }
        }
        val events = mutableListOf<FailoverEvent>()
        val engine = newEngine(
            connector, FakeVerifier(IpObservation("203.0.113.9", "CA")),
            prober = prober, events = events,
        )
        val job = async { engine.run("CA", servers, baselineIp = null) { servers } }
        kotlinx.coroutines.delay(80)
        // "a" has the best advertised ping but is unreachable: probed
        // order tries "b" first and connects without touching "a".
        assertEquals(listOf("b"), connector.attempts)
        assertEquals(1, events.filterIsInstance<FailoverEvent.Probing>().size)
        job.cancel()
    }

    // -- Egress runner (service-owned, UI-independent) ------------------------

    @Test
    fun runnerRetriesWithoutAnyUiCollector() = runBlocking {
        val servers = listOf(server("a", "CA", 10), server("b", "CA", 20))
        val connector = FakeConnector(
            mutableMapOf(
                "a" to ConnectOutcome.Failed("down"),
                "b" to ConnectOutcome.Established,
            ),
        )
        var fakeNow = 1_000_000L
        val recordedDelays = mutableListOf<Long>()
        val runner = EgressRunner(
            connector = connector,
            ipVerifier = FakeVerifier(IpObservation("203.0.113.9", "CA")),
            quality = FakeQuality(),
            prober = null,
            scope = this,
            baselineProvider = { "1.1.1.1" },
            refreshServers = { servers },
            countryNameOf = { "Canada" },
            delayFn = { ms ->
                recordedDelays += ms
                fakeNow += ms
                kotlinx.coroutines.delay(1)
            },
            clock = { fakeNow },
            statsIntervalMs = 50,
        )
        // No collector attached: the loop must still run (service-owned).
        runner.start("CA", servers)
        kotlinx.coroutines.delay(120)
        assertEquals(listOf("a", "b"), connector.attempts)
        val state = runner.state.value
        assertTrue(state is VpnSessionState.Connected)
        assertEquals("CA", (state as VpnSessionState.Connected).verifiedCountry)
        // Stats ticker updates counters without UI involvement.
        kotlinx.coroutines.delay(120)
        val withStats = runner.state.value as VpnSessionState.Connected
        assertEquals(10L, withStats.txBytes)
        assertEquals(20L, withStats.rxBytes)
        // Stop ends the loop: no further attempts after a drop.
        runner.stop()
        assertEquals(VpnSessionState.Idle, runner.state.value)
        connector.sessionEnd?.complete("late drop")
        kotlinx.coroutines.delay(60)
        assertEquals(listOf("a", "b"), connector.attempts)
    }

    @Test
    fun runnerWaitingStateWhenCountryHasNoServers() = runBlocking {
        val connector = FakeConnector(mutableMapOf())
        val runner = EgressRunner(
            connector = connector,
            ipVerifier = FakeVerifier(IpObservation(null, null)),
            quality = FakeQuality(),
            prober = null,
            scope = this,
            baselineProvider = { null },
            refreshServers = { listOf(server("us1", "US", 5)) },
            countryNameOf = { "Canada" },
            delayFn = { kotlinx.coroutines.delay(1) },
            clock = { 0L },
        )
        runner.start("CA", emptyList())
        kotlinx.coroutines.delay(80)
        val state = runner.state.value
        assertTrue(state is VpnSessionState.Waiting)
        assertEquals(WaitingReason.NO_SERVERS, (state as VpnSessionState.Waiting).reason)
        assertTrue(connector.attempts.isEmpty())
        runner.stop()
    }

    // -- Notification mapping ---------------------------------------------------

    private val fakeStrings = object : VpnNotificationStrings {
        override fun titleLocked(countryName: String) = "VPN: $countryName locked"
        override fun probing(countryName: String) = "Checking $countryName servers…"
        override fun trying(attempt: Int, total: Int, serverHost: String) = "Trying $attempt/$total: $serverHost"
        override fun verifying(serverHost: String) = "Verifying country via $serverHost…"
        override fun connected(countryName: String, publicIp: String) = "Connected · $countryName · $publicIp"
        override fun reconnecting(attempt: Int, total: Int) = "Reconnecting $attempt/$total…"
        override fun searching(countryName: String) = "Searching for $countryName server…"
        override fun searchingWithSuggestions(countryName: String) = "Searching for $countryName server… nearest countries available"
        override fun waitingCooldown(countryName: String, seconds: Long) = "$countryName servers cooling down (${seconds}s)…"
        override fun waitingBackoff(seconds: Long) = "Retrying in ${seconds}s…"
        override fun failed(message: String) = "VPN failed"
    }

    @Test
    fun notificationMappingCoversAttemptConnectedWaitingStop() {
        assertNull(VpnNotificationMapper.map(VpnSessionState.Idle, fakeStrings))

        val trying = VpnNotificationMapper.map(
            VpnSessionState.Connecting("CA", "Canada", "vpn-ca-3", attempt = 2, total = 7, round = 0),
            fakeStrings,
        )
        assertEquals("VPN: Canada locked", trying?.title)
        assertEquals("Trying 2/7: vpn-ca-3", trying?.text)
        assertEquals(true, trying?.showStopVpn)

        val connected = VpnNotificationMapper.map(
            VpnSessionState.Connected(
                "CA", "Canada", "vpn-ca-3", "203.0.113.9", "CA", 0L, 0L, 0L,
                ServerSource.RISEUP,
            ),
            fakeStrings,
        )
        assertEquals("Connected · Canada · 203.0.113.9", connected?.text)
        assertEquals(true, connected?.showStopVpn)

        val waiting = VpnNotificationMapper.map(
            VpnSessionState.Waiting("IN", "India", WaitingReason.NO_SERVERS, 5000, 1),
            fakeStrings,
        )
        assertEquals("Searching for India server…", waiting?.text)
        assertEquals(true, waiting?.showStopVpn)

        val failed = VpnNotificationMapper.map(VpnSessionState.Failed("boom"), fakeStrings)
        assertEquals(false, failed?.showStopVpn)
    }

    // -- WireGuard parser -----------------------------------------------------

    private val wgKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" // 32 zero bytes

    @Test
    fun parsesWireGuardConfig() {
        val text = """
            [Interface]
            PrivateKey = $wgKey
            Address = 10.2.0.2/32, fd00::2/128
            DNS = 10.2.0.1
            MTU = 1280

            [Peer]
            PublicKey = $wgKey
            Endpoint = ca.example.com:51820
            AllowedIPs = 0.0.0.0/0, ::/0
            PersistentKeepalive = 25
        """.trimIndent()
        val result = WireGuardConfigParser.parse(text)
        assertTrue(result is WgParseResult.Ok)
        val config = (result as WgParseResult.Ok).config
        assertEquals(listOf("10.2.0.2/32", "fd00::2/128"), config.addresses)
        assertEquals(1280, config.mtu)
        assertEquals("ca.example.com:51820", config.peer.endpoint)
        assertEquals(25, config.peer.keepaliveSeconds)

        val uapi = WireGuardConfigParser.toUapi(config, "203.0.113.5:51820")
        assertTrue(uapi.contains("private_key=" + "00".repeat(32)))
        assertTrue(uapi.contains("endpoint=203.0.113.5:51820"))
        assertTrue(uapi.contains("allowed_ip=0.0.0.0/0"))
        assertTrue(uapi.contains("allowed_ip=::/0"))
    }

    @Test
    fun wireGuardParserRejectsBadConfigs() {
        assertTrue(WireGuardConfigParser.parse("") is WgParseResult.Error)
        assertTrue(
            WireGuardConfigParser.parse("[Interface]\nPrivateKey = nope\n") is WgParseResult.Error,
        )
        assertTrue(
            WireGuardConfigParser.parse(
                "[Interface]\nPrivateKey = $wgKey\nAddress = 999.1.1.1/32\n" +
                    "[Peer]\nPublicKey = $wgKey\nEndpoint = h:51820\n",
            ) is WgParseResult.Error,
        )
    }

    @Test
    fun cidrAndEndpointParsing() {
        assertEquals("10.2.0.2" to 32, WireGuardConfigParser.parseCidr("10.2.0.2/32"))
        assertEquals("fd00::2" to 128, WireGuardConfigParser.parseCidr("fd00::2/128"))
        assertNull(WireGuardConfigParser.parseCidr("10.2.0.2/33"))
        assertNull(WireGuardConfigParser.parseCidr("10.2.0.2"))
        assertEquals("host.example" to 51820, WireGuardConfigParser.parseEndpoint("host.example:51820"))
        assertEquals("2001:db8::1" to 51820, WireGuardConfigParser.parseEndpoint("[2001:db8::1]:51820"))
        assertNull(WireGuardConfigParser.parseEndpoint("host:99999"))
    }

    @Test
    fun uapiStatsParsing() {
        val stats = WireGuardConfigParser.parseUapiStats(
            "public_key=abc\nrx_bytes=1234\ntx_bytes=5678\n",
        )
        assertEquals(TrafficCounters(5678, 1234), stats)
        assertNull(WireGuardConfigParser.parseUapiStats("public_key=abc\n"))
    }

    @Test
    fun ipLiteralValidation() {
        assertTrue(VpnGateParser.isIpv4("203.0.113.7"))
        assertFalse(VpnGateParser.isIpv4("203.0.113.256"))
        assertFalse(VpnGateParser.isIpv4("01.2.3.4"))
        assertTrue(VpnGateParser.isIpv6("2001:db8::1"))
        assertFalse(VpnGateParser.isIpv6("not-an-ip"))
    }

    // -- Nearest-country suggestions (zero-server selections) ------------------

    @Test
    fun nearestSuggestionsOnlyCountriesWithServersNearestFirst() {
        val countries = CountryList.derive(
            mapOf(
                "TH" to listOf(uiServer("th1", 90)),
                "JP" to listOf(uiServer("jp1", 60)),
                "MM" to listOf(uiServer("mm1", 120)),
                "FR" to listOf(uiServer("fr1", 200)),
            ),
        ) { code -> code }
        val suggestions = NearestCountries.suggest("IN", countries)
        // Myanmar is geographically nearest to India, then Thailand.
        assertEquals("MM", suggestions.first().country.code)
        assertTrue(suggestions.all { it.country.available })
        assertTrue(suggestions.none { it.country.code == "IN" })
        val distances = suggestions.map { NearestCountries.blendedScore(it) }
        assertEquals(distances.sorted(), distances)
    }

    @Test
    fun nearestSuggestionsEmptyWhenNoCountryHasServers() {
        val countries = CountryList.derive(emptyMap()) { code -> code }
        assertTrue(NearestCountries.suggest("IN", countries).isEmpty())
    }

    @Test
    fun countryLockHoldsForNonPinnedCountry() = runBlocking {
        val servers = listOf(
            server("jp1", "JP", 10),
            server("kr1", "KR", 5),
            server("ca1", "CA", 5),
        )
        val connector = FakeConnector(
            mutableMapOf(
                "jp1" to ConnectOutcome.Failed("down"),
                "kr1" to ConnectOutcome.Established,
                "ca1" to ConnectOutcome.Established,
            ),
        )
        val events = mutableListOf<FailoverEvent>()
        val engine = newEngine(
            connector, FakeVerifier(IpObservation("192.0.2.9", "JP")),
            events = events,
        )
        val job = async { engine.run("JP", servers, baselineIp = null) { servers } }
        kotlinx.coroutines.delay(80)
        // JP selected: only JP attempted, never KR/CA even though they
        // would succeed.
        assertEquals(listOf("jp1"), connector.attempts)
        assertTrue(connector.attemptedCountries.all { it == "JP" })
        job.cancel()
    }

    @Test
    fun zeroServerCountryAutoConnectsWhenServerAppears() = runBlocking {
        val jp = server("jp1", "JP", 10)
        var pool: List<VpnServer> = emptyList()
        val connector = FakeConnector(mutableMapOf("jp1" to ConnectOutcome.Established))
        val events = mutableListOf<FailoverEvent>()
        val engine = newEngine(
            connector, FakeVerifier(IpObservation("192.0.2.9", "JP")),
            events = events,
        )
        val job = async { engine.run("JP", emptyList(), baselineIp = null) { pool } }
        kotlinx.coroutines.delay(40)
        assertTrue(connector.attempts.isEmpty())
        assertTrue(events.any { it is FailoverEvent.NoServersWaiting })
        // A JP server appears in the refresh: auto-connect to JP.
        pool = listOf(jp)
        kotlinx.coroutines.delay(120)
        assertEquals(listOf("jp1"), connector.attempts)
        assertEquals(1, events.filterIsInstance<FailoverEvent.Connected>().size)
        job.cancel()
    }

    // -- Wrong-country alert dedupe ---------------------------------------------

    @Test
    fun wrongCountryAlerterFiresOncePerEpisode() {
        val alerter = WrongCountryAlerter()
        assertTrue(alerter.shouldAlert())
        assertFalse(alerter.shouldAlert())
        assertFalse(alerter.shouldAlert())
        alerter.reset()
        assertTrue(alerter.shouldAlert())
    }

    @Test
    fun wrongCountryEventsReachSinkOnlyForMismatchOrUnknown() {
        var calls = 0
        VpnSecurityEvents.sink = VpnSecurityEvents.WrongCountrySink { _, _, _, _, _ -> calls++ }
        try {
            VpnSecurityEvents.onSelectionChanged()
            VpnSecurityEvents.reportVerificationFailure(
                VerificationVerdict.COUNTRY_MISMATCH, "CA", "Canada", "US", "203.0.113.9", "vpn-x",
            )
            VpnSecurityEvents.reportVerificationFailure(
                VerificationVerdict.COUNTRY_MISMATCH, "CA", "Canada", "US", "203.0.113.10", "vpn-y",
            )
            VpnSecurityEvents.reportVerificationFailure(
                VerificationVerdict.NO_TRAFFIC, "CA", "Canada", null, null, "vpn-z",
            )
            // One alert for the episode; NO_TRAFFIC never alerts.
            assertEquals(1, calls)
            VpnSecurityEvents.onVerified()
            VpnSecurityEvents.reportVerificationFailure(
                VerificationVerdict.GEO_UNKNOWN, "CA", "Canada", null, "203.0.113.11", "vpn-w",
            )
            assertEquals(2, calls)
        } finally {
            VpnSecurityEvents.sink = null
            VpnSecurityEvents.onSelectionChanged()
        }
    }

    @Test
    fun notificationSearchingNotesSuggestions() {
        val waiting = VpnSessionState.Waiting("IN", "India", WaitingReason.NO_SERVERS, 5000, 1)
        val plain = VpnNotificationMapper.map(waiting, fakeStrings, suggestionsAvailable = false)
        assertEquals("Searching for India server…", plain?.text)
        val withSuggestions = VpnNotificationMapper.map(waiting, fakeStrings, suggestionsAvailable = true)
        assertEquals("Searching for India server… nearest countries available", withSuggestions?.text)
        assertEquals(true, withSuggestions?.showStopVpn)
    }

    // -- Riseup EIP --------------------------------------------------------------

    private val riseupEipJson = """
        {
          "locations": {
            "montreal": {"country_code": "CA", "name": "Montreal, Canada"},
            "miami": {"country_code": "US", "name": "Miami, US"},
            "paris": {"country_code": "FR", "name": "Paris, France"}
          },
          "openvpn_configuration": {
            "auth": "SHA512",
            "cipher": "AES-256-GCM",
            "data-ciphers": "AES-256-GCM",
            "tls-cipher": "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384",
            "tls-version-min": "1.2",
            "keepalive": "10 30",
            "key-direction": "1"
          },
          "gateways": [
            {"host": "gw-mtl.riseup.net", "ip_address": "198.51.100.10", "location": "montreal"},
            {"host": "gw-mia.riseup.net", "ip_address": "198.51.100.20", "location": "miami"},
            {"host": "gw-par.riseup.net", "ip_address": "198.51.100.30", "location": "paris"}
          ]
        }
    """.trimIndent()

    @Test
    fun riseupParseEipBuildsCountryGatewaysWithTransports() {
        val servers = RiseupClient.parseEip(
            riseupEipJson,
            "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----",
            "-----BEGIN RSA PRIVATE KEY-----\nKEY\n-----END RSA PRIVATE KEY-----",
        )
        assertEquals(3, servers.size)
        val ca = servers.first { it.countryShort == "CA" }
        assertEquals(ServerSource.RISEUP, ca.source)
        assertEquals(TrustLabel.KNOWN_OPERATOR, ca.trust)
        assertEquals(5, ca.configVariants.size)
        assertTrue(ca.configVariants[0].contains("remote 198.51.100.10 1194"))
        assertTrue(ca.configVariants[0].contains("proto udp"))
        assertTrue(ca.configVariants[0].contains("cipher AES-256-GCM"))
        assertTrue(ca.configVariants[0].contains("<cert>"))
        assertEquals(1194, ca.endpointPort)
        assertTrue(ca.endpointUdp)
    }

    @Test
    fun riseupCredentialBundleSplits() {
        val bundle = "-----BEGIN RSA PRIVATE KEY-----\nKEY\n-----END RSA PRIVATE KEY-----\n" +
            "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----"
        val split = RiseupClient.splitCredentialBundle(bundle)
        assertTrue(split != null)
        assertTrue(split!!.first.contains("CERT"))
        assertTrue(split.second.contains("KEY"))
        assertNull(RiseupClient.splitCredentialBundle("no pem here"))
    }

    @Test
    fun riseupFingerprintRejectsGarbage() {
        assertFalse(RiseupClient.verifyCaFingerprint("not a cert", "SHA256: 00"))
        assertFalse(RiseupClient.verifyCaFingerprint("", ""))
    }

    // -- Firewall policy + drain plumbing ----------------------------------------

    @Test
    fun policyJsonCarriesAllLists() {
        val json = FirewallPolicyProvider.buildPolicyJson(
            enforce = true,
            blockDomains = listOf("evil.example", "evil.example"),
            blockIps = listOf("203.0.113.66"),
            allowDomains = listOf("good.example"),
            allowIps = listOf("192.0.2.1"),
            userBlockDomains = listOf("ads.example"),
            userBlockIps = listOf("192.0.2.2"),
        )
        val obj = org.json.JSONObject(json)
        assertTrue(obj.getBoolean("enforce"))
        assertEquals(1, obj.getJSONArray("blockDomains").length()) // deduped
        assertEquals("evil.example", obj.getJSONArray("blockDomains").getString(0))
        assertEquals("good.example", obj.getJSONArray("allowDomains").getString(0))
        assertEquals("ads.example", obj.getJSONArray("userBlockDomains").getString(0))
    }

    @Test
    fun drainJsonCarriesFirewallFlags() {
        val json = """
            [{"uid":10123,"host":"evil.example","ip":"203.0.113.66","protocol":"TCP",
              "tx":100,"rx":200,"first_ms":1000,"last_ms":2000,
              "threat":true,"blocked":true,"tunnel":true},
             {"uid":10124,"host":null,"ip":"192.0.2.5","protocol":"UDP",
              "tx":10,"rx":20,"first_ms":1000,"last_ms":2000}]
        """.trimIndent()
        val flows = parseDrainJson(json)
        assertEquals(2, flows.size)
        assertTrue(flows[0].threatMatch)
        assertTrue(flows[0].blocked)
        assertTrue(flows[0].viaTunnel)
        assertFalse(flows[1].threatMatch)
        assertFalse(flows[1].blocked)
        val record = flows[0].toFlowRecord("com.example.app", "CA")
        assertTrue(record.blocked)
        assertTrue(record.threatMatch)
        assertTrue(record.viaTunnel)
    }

    @Test
    fun importCandidateInfersCountryAndProtocol() {
        val ovpn = "client\ndev tun\nproto udp\nremote 203.0.113.5 1194\n<ca>\nX\n</ca>\n"
        val candidate = ImportStore.buildCandidate("ca-toronto.ovpn", ovpn)
        assertTrue(candidate != null)
        assertEquals("CA", candidate!!.countryShort)
        assertEquals(TunnelProtocol.OPENVPN, candidate.protocol)
        assertEquals(ServerSource.IMPORTED, candidate.source)
        assertEquals("IN", ImportStore.inferCountryFromName("india-mumbai.conf"))
        assertNull(ImportStore.buildCandidate("bad.txt", "hello world"))
    }

    @Test
    fun blankCountryImportIsGatedBySelectedCountry() = runBlocking {
        val imported = server("my-import", "", 10, source = ServerSource.IMPORTED)
        assertEquals(1, FailoverEngine.filterCountry(listOf(imported), "CA").size)
        val connector = FakeConnector(mutableMapOf("my-import" to ConnectOutcome.Established))
        val events = mutableListOf<FailoverEvent>()
        // Exit geolocates to US while CA is locked: must NOT connect.
        val engine = newEngine(
            connector, FakeVerifier(IpObservation("198.51.100.9", "US")),
            events = events,
        )
        val job = async { engine.run("CA", listOf(imported), baselineIp = null) { listOf(imported) } }
        kotlinx.coroutines.delay(80)
        assertEquals(listOf("my-import"), connector.attempts)
        assertTrue(events.filterIsInstance<FailoverEvent.Connected>().isEmpty())
        val failed = events.filterIsInstance<FailoverEvent.AttemptFailed>().first()
        assertEquals(VerificationVerdict.COUNTRY_MISMATCH, failed.verdict)
        assertEquals("US", failed.detectedCountry)
        job.cancel()
    }

    // -- Best-ping selection (Jit, 8 Dec 00:40) -----------------------

    @Test
    fun probeRankingPicksLowestPing() {
        val servers = listOf(
            server("slow", "CA", 300),
            server("fast", "CA", 40),
            server("mid", "CA", 120),
        )
        val results = servers.associate { srv ->
            srv.id to ProbeResult(
                srv.id, reachable = true,
                latencyMs = when (srv.hostName) {
                    "fast" -> 42
                    "mid" -> 118
                    else -> 290
                },
            )
        }
        val ordered = ProbeRanking.order(servers, results) { _, _ -> 0.0 }
        assertEquals(listOf("fast", "mid", "slow"), ordered.map { it.hostName })
    }

    @Test
    fun probeRankingClosePingsPreferQuality() {
        val servers = listOf(
            server("a", "CA", 50),
            server("b", "CA", 55),
            server("far", "CA", 400),
        )
        val results = servers.associate { srv ->
            srv.id to ProbeResult(
                srv.id, reachable = true,
                latencyMs = when (srv.hostName) {
                    "a" -> 50
                    "b" -> 56
                    else -> 390
                },
            )
        }
        // b has the better handshake history (quality score).
        val ordered = ProbeRanking.order(servers, results) { srv, _ ->
            if (srv.hostName == "b") 90.0 else 10.0
        }
        assertEquals(listOf("b", "a", "far"), ordered.map { it.hostName })
    }

    @Test
    fun probeRankingDeadServersGoLast() {
        val servers = listOf(
            server("dead", "CA", 10),
            server("alive", "CA", 200),
            server("unprobed", "CA", 150),
        )
        val byHost = servers.associateBy { it.hostName }
        val results = mapOf(
            byHost.getValue("dead").id to ProbeResult(
                byHost.getValue("dead").id, reachable = false, latencyMs = null,
            ),
            byHost.getValue("alive").id to ProbeResult(
                byHost.getValue("alive").id, reachable = true, latencyMs = 180,
            ),
        )
        val ordered = ProbeRanking.order(servers, results) { _, _ -> 0.0 }
        assertEquals(listOf("alive", "unprobed", "dead"), ordered.map { it.hostName })
    }

    @Test
    fun pendingReviewsCountAsThreatAlerts() {
        // Jit, 9 Dec 2026: "Threat alerts 0" while dozens
        // of Reviews waited — pending reviews are alerts.
        fun dest(status: DestinationStatus) = DashboardDestination(
            host = null, ip = "37.9.64.225", countryCode = "RU",
            status = status, bytesLabel = "1 KB",
            lastSeenLabel = "now", viaTunnel = false,
            decision = DestinationDecision.NONE,
        )
        assertTrue(dest(DestinationStatus.REVIEW).isAlert)
        assertTrue(dest(DestinationStatus.BLOCKED).isAlert)
        assertTrue(dest(DestinationStatus.THREAT_MATCH).isAlert)
        assertFalse(dest(DestinationStatus.NO_KNOWN_THREAT).isAlert)
        assertFalse(dest(DestinationStatus.ALLOWED_BY_USER).isAlert)
        val row = DashboardAppRow(
            packageName = "com.android.chrome",
            appName = "Chrome",
            destinations = listOf(
                dest(DestinationStatus.REVIEW),
                dest(DestinationStatus.REVIEW),
                dest(DestinationStatus.NO_KNOWN_THREAT),
            ),
        )
        assertEquals(2, row.alertCount)
        assertEquals(2, row.reviewCount)
    }
}
