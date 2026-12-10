package com.appcontrol.pro.v2.offline

import com.appcontrol.pro.jni.NativeBridge
import com.appcontrol.pro.v2.feeds.FeedHit
import com.appcontrol.pro.v2.feeds.FeedLookup
import com.appcontrol.pro.v2.feeds.FeedMatchType
import org.json.JSONObject

/**
 * Adapts the offline engine's domain/IP indicators to the network-suspicion
 * [FeedLookup] seam, so spyware/stalkerware/malware C2 destinations from the
 * ESET/Amnesty/Échap databases raise NETWORK_THREAT_FEED dangers alongside
 * the existing threat feeds — with source attribution in the evidence.
 *
 * Synchronous by design (the seam is sync); the native call is an in-memory
 * lookup. Returns no hits until the engine is initialized.
 */
class OfflineFeedLookup : FeedLookup {

    override fun match(ip: String?, host: String?): List<FeedHit> {
        if (ip.isNullOrBlank() && host.isNullOrBlank()) return emptyList()
        val request = JSONObject().apply {
            if (host != null) put("host", host) else put("host", JSONObject.NULL)
            put("ip", ip ?: "")
        }
        val response = runCatching { NativeBridge.nativeOfflineMatchDestination(request.toString()) }
            .getOrNull() ?: return emptyList()
        val json = runCatching { JSONObject(response) }.getOrNull() ?: return emptyList()
        if (!json.optBoolean("ok", false)) return emptyList()
        val matches = json.optJSONArray("matches") ?: return emptyList()
        val hits = mutableListOf<FeedHit>()
        for (i in 0 until matches.length()) {
            val entry = matches.optJSONObject(i) ?: continue
            val source = entry.optString("source")
            val matchKind = entry.optString("matchKind")
            val indicator = entry.optString("ruleOrIndicator")
            val evidence = entry.optString("evidence")
            hits += FeedHit(
                feedId = "offline-$source",
                feedName = "${sourceLabel(source)} offline database",
                matchedValue = indicator,
                matchType = if (matchKind == "ip") FeedMatchType.IP_EXACT else FeedMatchType.HOST,
                detail = evidence.ifBlank { null },
            )
        }
        return hits
    }

    private fun sourceLabel(source: String): String = when (source) {
        "eset" -> "ESET"
        "amnesty" -> "Amnesty"
        "echap" -> "Échap"
        "amar" -> "Amar"
        else -> source
    }
}
