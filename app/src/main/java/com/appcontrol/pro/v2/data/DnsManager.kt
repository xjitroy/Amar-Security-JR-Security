package com.appcontrol.pro.v2.data

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.util.Log
import com.appcontrol.pro.v2.domain.DnsOption
import com.appcontrol.pro.v2.domain.DnsProviders
import com.appcontrol.pro.v2.domain.OpResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Private DNS manager: applies a provider hostname through the privileged
 * gateway, then proves the device can still resolve DNS before keeping the
 * change (feasibility-android.md §5). Strict Private DNS has no plaintext
 * fallback — an unreachable provider takes DNS down device-wide — so a
 * failed live probe automatically reverts to the previous setting.
 */
class DnsManager(
    private val context: Context,
    private val gateway: ExtendedPrivilegedGateway,
) {

    /** Provider choices for the radial picker (spec corrections §5). */
    val options: List<DnsOption> = DnsProviders.ALL

    data class DnsState(
        /** Raw `private_dns_mode` (null = unset → Automatic). */
        val mode: String?,
        /** Raw `private_dns_specifier` (null = unset). */
        val specifier: String?,
        /** Known provider matching [specifier] in hostname mode, if any. */
        val activeOption: DnsOption?,
        /** True when encrypted DNS is live on the active network; null when unknown/offline. */
        val privateDnsActive: Boolean?,
        /** Strict-mode server name reported by the active network, if any. */
        val serverName: String?,
    ) {
        val isAutomatic: Boolean get() = mode == null || mode == "opportunistic"
        val isOff: Boolean get() = mode == "off"
        val isCustomHostname: Boolean
            get() = mode == "hostname" && specifier != null && activeOption == null
    }

    /** Reads the configured keys plus the live LinkProperties health signals. */
    suspend fun currentState(): DnsState = withContext(Dispatchers.IO) {
        val (mode, specifier) = gateway.readPrivateDns()
        val linkProperties = activeLinkProperties()
        DnsState(
            mode = mode,
            specifier = specifier,
            activeOption = if (mode == "hostname") DnsProviders.byHostname(specifier) else null,
            privateDnsActive = linkProperties?.isPrivateDnsActive,
            serverName = linkProperties?.privateDnsServerName,
        )
    }

    /**
     * Applies [option] (null = Automatic) with probe + auto-revert:
     * record previous → write (gateway verifies key readback) → settle →
     * live probe → revert to previous on probe failure.
     *
     * When no network is active the probe cannot prove anything; the change
     * is kept and [OpResult.Unverified] is returned so the UI can warn that
     * verification will happen once the phone is online.
     */
    suspend fun applyOption(option: DnsOption?): OpResult = withContext(Dispatchers.IO) {
        val previous = gateway.readPrivateDnsStrict()
            ?: return@withContext OpResult.Failed("Could not read the current Private DNS setting")

        val writeResult = gateway.setPrivateDns(option?.hostname)
        if (writeResult is OpResult.Failed) return@withContext writeResult
        if (writeResult is OpResult.Unverified) {
            // Key readback itself failed; do not stack a probe on uncertainty.
            return@withContext writeResult
        }

        when (val probe = probeDns(expectedHostname = option?.hostname)) {
            ProbeResult.Passed -> OpResult.Success
            ProbeResult.NoNetwork -> OpResult.Unverified
            is ProbeResult.Failed -> {
                val revert = gateway.setPrivateDnsRaw(previous.first, previous.second)
                Log.w(TAG, "DNS probe failed (${probe.reason}); revert result: $revert")
                OpResult.Failed(
                    "That DNS server did not answer, so Amar restored " +
                        "your previous setting.",
                )
            }
        }
    }

    /** Turns Private DNS fully Off (plain DNS), with the same probe + revert safety. */
    suspend fun applyOff(): OpResult = withContext(Dispatchers.IO) {
        val previous = gateway.readPrivateDnsStrict()
            ?: return@withContext OpResult.Failed("Could not read the current Private DNS setting")
        val writeResult = gateway.setPrivateDnsOff()
        if (writeResult !is OpResult.Success) return@withContext writeResult

        when (val probe = probeDns(expectedHostname = null)) {
            ProbeResult.Passed -> OpResult.Success
            ProbeResult.NoNetwork -> OpResult.Unverified
            is ProbeResult.Failed -> {
                val revert = gateway.setPrivateDnsRaw(previous.first, previous.second)
                Log.w(TAG, "DNS-off probe failed (${probe.reason}); revert result: $revert")
                OpResult.Failed(
                    "Internet name lookup stopped working, so Amar " +
                        "restored your previous setting.",
                )
            }
        }
    }

    /** Guided Private DNS landing: what opened, and whether it was exact. */
    data class GuidedDnsOutcome(
        val deepLink: DeepLinkOutcome,
        val hostnameCopied: Boolean,
    ) {
        val launched: Boolean get() = deepLink.launched

        /** True when the exact Private DNS entry screen opened. */
        val exactPrivateDns: Boolean
            get() = launched && isExactPrivateDnsCandidate(deepLink.candidateLabel)
    }

    /**
     * Guided fallback when Shizuku cannot write automatically:
     * copy the hostname, then open the exact Private DNS entry
     * screen through the shared resolver (Network & internet
     * only as the closest fallback, Settings home never). The
     * outcome tells the UI which guidance sentence is honest.
     */
    fun openPrivateDnsSettings(hostnameToCopy: String? = null): GuidedDnsOutcome {
        val copied = if (hostnameToCopy.isNullOrBlank()) {
            false
        } else {
            runCatching {
                val clipboard = context.getSystemService(ClipboardManager::class.java)
                clipboard?.setPrimaryClip(
                    ClipData.newPlainText("Private DNS hostname", hostnameToCopy),
                )
                clipboard != null
            }.getOrDefault(false)
        }
        return GuidedDnsOutcome(
            deepLink = SettingsDeepLinks.open(context, DeepLinkTarget.PRIVATE_DNS),
            hostnameCopied = copied,
        )
    }

    // -----------------------------------------------------------------------
    // Live probe
    // -----------------------------------------------------------------------

    private sealed interface ProbeResult {
        data object Passed : ProbeResult
        data object NoNetwork : ProbeResult
        data class Failed(val reason: String) : ProbeResult
    }

    /**
     * Proves DNS still works after a write:
     * 1. settle briefly so the network revalidates Private DNS,
     * 2. for strict mode, LinkProperties must report the expected server name,
     * 3. a real resolution of a well-known host must succeed on the active network.
     */
    private suspend fun probeDns(expectedHostname: String?): ProbeResult {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
            ?: return ProbeResult.Failed("Connectivity service unavailable")
        val network = connectivity.activeNetwork ?: return ProbeResult.NoNetwork

        delay(SETTLE_MS)

        if (expectedHostname != null) {
            val linkProperties = connectivity.getLinkProperties(network)
            val serverName = linkProperties?.privateDnsServerName
            if (serverName != null && !serverName.equals(expectedHostname, ignoreCase = true)) {
                return ProbeResult.Failed(
                    "network reports Private DNS server $serverName, expected $expectedHostname",
                )
            }
            // serverName == null right after a write can mean "still validating";
            // the resolution check below is the deciding evidence.
        }

        val resolved = withTimeoutOrNull(RESOLVE_TIMEOUT_MS) {
            runCatching { network.getAllByName(PROBE_HOST) }.getOrNull()
        }
        return if (!resolved.isNullOrEmpty()) {
            ProbeResult.Passed
        } else {
            ProbeResult.Failed("could not resolve $PROBE_HOST")
        }
    }

    private fun activeLinkProperties(): LinkProperties? {
        val connectivity = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val network = connectivity.activeNetwork ?: return null
        return connectivity.getLinkProperties(network)
    }

    companion object {
        private const val TAG = "DnsManager"
        private const val SETTLE_MS = 3_000L
        private const val RESOLVE_TIMEOUT_MS = 8_000L
        private const val PROBE_HOST = "connectivitycheck.gstatic.com"

        /**
         * True when a resolver candidate label is an exact
         * Private DNS screen (not the Network & internet
         * fallback). Pure, unit-tested.
         */
        fun isExactPrivateDnsCandidate(candidateLabel: String?): Boolean =
            candidateLabel?.startsWith("private-dns") == true
    }
}
