package com.appcontrol.pro.v2.vpnmode

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class GlobalVpnLatencyTest {
    private fun server(name: String, ping: Int?, country: String = "CA") = VpnServer(
        hostName = name, score = 0L, ip = "198.51.100.10", pingMs = ping, speedBps = 0,
        countryLong = country, countryShort = country, sessions = 0, operator = "",
        configText = "", username = null, password = null, source = ServerSource.VPNGATE,
    )

    private class Connector : VpnConnector {
        val connected = mutableListOf<VpnServer>()
        val ended = CompletableDeferred<String>()
        var disconnects = 0
        var connectOutcome: suspend () -> ConnectOutcome = { ConnectOutcome.Established }

        override suspend fun connect(server: VpnServer): ConnectOutcome {
            connected += server
            return connectOutcome()
        }
        override suspend fun disconnect() { disconnects++ }
        override suspend fun awaitSessionEnd(): String = ended.await()
        override suspend fun stats(): TrafficCounters? = null
    }

    private object Quality : QualityPort {
        override fun rank(servers: List<VpnServer>, nowMs: Long) = RankedServers(servers, null)
        override fun scoreWithPing(server: VpnServer, measuredPingMs: Int?, nowMs: Long) = 0.0
        override fun recordFailure(server: VpnServer, nowMs: Long) = Unit
        override fun recordCountryFailure(server: VpnServer, verdict: VerificationVerdict, nowMs: Long) = Unit
        override fun recordSuccess(server: VpnServer, nowMs: Long) = Unit
        override fun recordSessionEnd(server: VpnServer, durationMs: Long, dropped: Boolean, nowMs: Long) = Unit
    }

    @Test fun measuredUnder500AlwaysBeats500EvenWithBetterQuality() {
        val slow = server("exactly-500", 10)
        val fast = server("measured-499", 900)
        val advertised = server("advertised-200", 200)
        val failed = server("dead", 1)
        val rankings = ProbeRanking.order(listOf(slow, failed, advertised, fast), mapOf(
            slow.id to ProbeResult(slow.id, true, 500),
            fast.id to ProbeResult(fast.id, true, 499),
            failed.id to ProbeResult(failed.id, false, null),
        )) { candidate, _ -> if (candidate == slow) 999.0 else 0.0 }
        assertEquals(listOf(fast, advertised, slow, failed), rankings)
    }

    @Test fun noConnectedIfTransportDropsWhileAwaitingEcho() = runTest {
        val connector = Connector()
        val events = mutableListOf<FailoverEvent>()
        val candidate = server("selected", 42)
        val started = CompletableDeferred<Unit>()
        val engine = FailoverEngine(connector, object : IpVerifierPort {
            override suspend fun observe(): IpObservation {
                started.complete(Unit)
                delay(2_000L)
                return IpObservation("8.8.8.8", "CA")
            }
        }, Quality) { events += it }
        val job = launch { engine.run("CA", listOf(candidate), null) { emptyList() } }
        started.await()
        connector.ended.complete("network-lost")
        runCurrent()
        assertEquals(listOf(candidate), connector.connected)
        assertTrue(events.none { it is FailoverEvent.Connected })
        assertTrue(events.any { it is FailoverEvent.AttemptFailed && it.reason == "transport-lost-before-verification" })
        assertTrue(connector.disconnects > 0)
        job.cancel()
    }

    @Test fun waitsAfterBoundedBatchEvenWhenDozensOfEligibleRelaysExist() = runTest {
        val connector = Connector().apply { connectOutcome = { awaitCancellation() } }
        val events = mutableListOf<FailoverEvent>()
        val candidates = (1..30).map { server("candidate-$it", it) } + server("foreign", 1, "IN")
        val engine = FailoverEngine(connector, object : IpVerifierPort {
            override suspend fun observe(): IpObservation = error("Must not verify unreachable transport")
        }, Quality, config = FailoverConfig(attemptTimeoutMs = 100L)) { events += it }
        val job = launch { engine.run("CA", candidates, null) { candidates } }
        advanceTimeBy(301)
        assertEquals(candidates.take(3), connector.connected)
        assertTrue(events.last() is FailoverEvent.RoundBackoff)
        job.cancel()
    }

    @Test fun candidatesBelowFirstBatchGetTriedEvenIfHigherRanksStayReady() = runTest {
        val connector = Connector().apply { connectOutcome = { ConnectOutcome.Failed("down") } }
        val candidates = (1..8).map { server("candidate-$it", it) }
        val engine = FailoverEngine(connector, object : IpVerifierPort {
            override suspend fun observe(): IpObservation = error("Must not verify failed transport")
        }, Quality) {}
        val job = launch { engine.run("CA", candidates, null) { candidates } }
        advanceTimeBy(2_001)
        assertEquals(candidates.take(6), connector.connected)
        job.cancel()
    }

    @Test fun unresponsiveBaselineDoesNotKeepVerifiedTunnelWaiting() = runTest {
        val connector = Connector()
        val runner = EgressRunner(
            connector = connector,
            ipVerifier = object : IpVerifierPort {
                override suspend fun observe(): IpObservation = IpObservation("8.8.8.8", "CA")
            },
            quality = Quality, prober = null, scope = backgroundScope,
            baselineProvider = { awaitCancellation() },
            refreshServers = { emptyList() }, countryNameOf = { it },
        )
        runner.start("CA", listOf(server("selected", 42)))
        advanceTimeBy(1_201)
        assertTrue(runner.state.value is VpnSessionState.Connected)
    }

    @Test fun rejectsFakeOrSpecialUseEchoAndCanonicalizesBaselineIpv6() {
        for (ip in listOf("10.1.2.3", "100.64.0.1", "203.0.113.4", "fe80::1", "fc00::1", "2001:db8::1", "ff02::1")) {
            assertFalse(ip, IpVerification.isPublicExitLiteral(ip))
        }
        assertTrue(IpVerification.isPublicExitLiteral("8.8.8.8"))
        assertTrue(IpVerification.isPublicExitLiteral("2606:4700:4700::1111"))
        assertEquals(VerificationVerdict.NOT_TUNNELED, IpVerification.evaluate(
            "CA", "2606:4700:4700:0:0:0:0:1111", IpObservation("2606:4700:4700::1111", "CA"),
        ))
    }

    @Test fun verifierWillNeverUseDirectConnectionWhenSocksUnavailable() = runTest {
        val verifier = SocksIpVerifier(geoCountryOf = { error("No IP expected") }, socksPortOf = { 0 },
            endpoints = listOf("https://invalid.invalid"))
        assertEquals(IpObservation(null, null), verifier.observe())
    }
    @Test fun countryReplacementWaitsForOldNativeTeardownAndNeverPublishesOldStatus() = runTest {
        val attempts = mutableListOf<String>()
        val disconnected = CompletableDeferred<Unit>()
        val clearOldTeardown = CompletableDeferred<Unit>()
        val connector = object : VpnConnector {
            override suspend fun connect(server: VpnServer): ConnectOutcome {
                attempts += server.countryShort
                return ConnectOutcome.Established
            }
            override suspend fun disconnect() {
                disconnected.complete(Unit)
                clearOldTeardown.await()
            }
            override suspend fun awaitSessionEnd(): String = awaitCancellation()
            override suspend fun stats(): TrafficCounters? = null
        }
        var echoCount = 0
        val runner = EgressRunner(
            connector, object : IpVerifierPort {
                override suspend fun observe(): IpObservation {
                    if (++echoCount == 1) awaitCancellation()
                    return IpObservation("8.8.8.8", "JP")
                }
            }, Quality, null, backgroundScope, { null }, { emptyList() }, { it },
        )
        runner.start("CA", listOf(server("old", 12, "CA")))
        runCurrent()
        assertTrue(runner.state.value is VpnSessionState.Verifying)
        runner.start("IN", listOf(server("intermediate", 24, "IN")))
        runner.start("JP", listOf(server("new", 32, "JP")))
        runCurrent()
        assertTrue(disconnected.isCompleted)
        assertEquals(listOf("CA"), attempts)
        clearOldTeardown.complete(Unit)
        runCurrent()
        assertEquals(listOf("CA", "JP"), attempts)
        assertEquals("JP", (runner.state.value as VpnSessionState.Connected).verifiedCountry)
    }

    @Test fun cancellationClosesSimulatedBlockingNetworkResource() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        val release = CountDownLatch(1)
        val cleanupRan = CompletableDeferred<Unit>()
        val request = launch {
            cancellableNetworkIo<Unit> { registerCleanup ->
                if (!registerCleanup {
                    release.countDown()
                    cleanupRan.complete(Unit)
                }) return@cancellableNetworkIo null
                entered.complete(Unit)
                release.await(10, TimeUnit.SECONDS)
                null
            }
        }
        withTimeout(3_000) { entered.await() }
        request.cancel()
        withTimeout(3_000) {
            request.join()
            cleanupRan.await()
        }
        assertTrue(request.isCancelled)
    }

}
