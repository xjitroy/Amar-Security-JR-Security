package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.EvidenceBreakdownPart
import com.appcontrol.pro.v2.domain.EvidenceFacts
import com.appcontrol.pro.v2.domain.OfflineMatchFact
import org.json.JSONArray
import org.json.JSONObject

/**
 * JSON persistence codec for [EvidenceFacts] (checker D-7):
 * structured evidence must survive report rehydration, or the
 * Technical details fall back to the English engine string
 * after an app restart. Encoding is sparse (defaults omitted)
 * and decoding is tolerant — unknown keys are ignored and any
 * malformed value decodes to null (English fallback), never a
 * crash.
 */
object EvidenceFactsCodec {

    fun encode(facts: EvidenceFacts?): String? {
        if (facts == null) return null
        val o = JSONObject()
        facts.score?.let { o.put("score", it) }
        if (facts.breakdown.isNotEmpty()) {
            o.put("breakdown", JSONArray().apply {
                facts.breakdown.forEach { part ->
                    put(JSONObject().apply {
                        put("kind", part.kind)
                        part.permissionId?.let { put("permissionId", it) }
                        put("points", part.points)
                        put("anomalous", part.anomalous)
                    })
                }
            })
        }
        if (facts.purposeKnown) o.put("purposeKnown", true)
        if (facts.origin.isNotEmpty()) o.put("origin", facts.origin)
        facts.storeName?.let { o.put("storeName", it) }
        if (facts.specialAccess.isNotEmpty()) {
            o.put("specialAccess", JSONArray(facts.specialAccess))
        }
        if (facts.destinations.isNotEmpty()) {
            o.put("destinations", JSONArray(facts.destinations))
        }
        if (facts.countries.isNotEmpty()) {
            o.put("countries", JSONArray(facts.countries))
        }
        facts.totalBytes?.let { o.put("totalBytes", it) }
        facts.lastSeenAgeDays?.let { o.put("lastSeenAgeDays", it) }
        facts.notifNewPerDay?.let { o.put("notifNewPerDay", it) }
        facts.notifEventsPerDay?.let { o.put("notifEventsPerDay", it) }
        facts.notifThreshold?.let { o.put("notifThreshold", it) }
        facts.bgBytes7d?.let { o.put("bgBytes7d", it) }
        facts.totalBytes7d?.let { o.put("totalBytes7d", it) }
        facts.bgSharePercent?.let { o.put("bgSharePercent", it) }
        facts.lastOpenedDaysAgo?.let { o.put("lastOpenedDaysAgo", it) }
        facts.wakelockMinPer24h?.let { o.put("wakelockMinPer24h", it) }
        facts.alarmWakeupsPerDay?.let { o.put("alarmWakeupsPerDay", it) }
        facts.standbyBucket?.let { o.put("standbyBucket", it) }
        facts.securityPatch?.let { o.put("securityPatch", it) }
        facts.patchAgeDays?.let { o.put("patchAgeDays", it) }
        facts.buildTags?.let { o.put("buildTags", it) }
        facts.impersonatedName?.let { o.put("impersonatedName", it) }
        if (facts.sensitivePermissionIds.isNotEmpty()) {
            o.put("sensitivePermissionIds", JSONArray(facts.sensitivePermissionIds))
        }
        facts.connectionCount?.let { o.put("connectionCount", it) }
        facts.distinctDays?.let { o.put("distinctDays", it) }
        facts.changeableCount?.let { o.put("changeableCount", it) }
        facts.flaggedCount?.let { o.put("flaggedCount", it) }
        facts.windowDays?.let { o.put("windowDays", it) }
        if (facts.offlineMatches.isNotEmpty()) {
            o.put("offlineMatches", JSONArray().apply {
                facts.offlineMatches.forEach { match ->
                    put(JSONObject().apply {
                        put("source", match.source)
                        put("matchKind", match.matchKind)
                        put("ruleOrIndicator", match.ruleOrIndicator)
                        if (match.note.isNotEmpty()) put("note", match.note)
                    })
                }
            })
        }
        facts.apkSha256?.let { o.put("apkSha256", it) }
        if (facts.withOverlay) o.put("withOverlay", true)
        if (facts.sideloaded) o.put("sideloaded", true)
        if (facts.behaviorRule.isNotEmpty()) o.put("behaviorRule", facts.behaviorRule)
        if (facts.behaviorMetrics.isNotEmpty()) {
            o.put("behaviorMetrics", JSONObject().apply {
                facts.behaviorMetrics.forEach { (k, v) -> put(k, v) }
            })
        }
        if (facts.feedNames.isNotEmpty()) o.put("feedNames", JSONArray(facts.feedNames))
        if (facts.feedMatchedValues.isNotEmpty()) {
            o.put("feedMatchedValues", JSONArray(facts.feedMatchedValues))
        }
        facts.feedTxBytes?.let { o.put("feedTxBytes", it) }
        facts.feedRxBytes?.let { o.put("feedRxBytes", it) }
        if (facts.feedBlocked) o.put("feedBlocked", true)
        if (facts.feedCompromised) o.put("feedCompromised", true)
        if (facts.feedWeakOnly) o.put("feedWeakOnly", true)
        if (facts.feedCritical) o.put("feedCritical", true)
        facts.feedCriticalFloorBytes?.let { o.put("feedCriticalFloorBytes", it) }
        if (facts.feedNotOpenedRecently) o.put("feedNotOpenedRecently", true)
        if (facts.feedBanking) o.put("feedBanking", true)
        if (facts.feedDetail.isNotEmpty()) o.put("feedDetail", facts.feedDetail)
        if (facts.dohProviders.isNotEmpty()) {
            o.put("dohProviders", JSONArray(facts.dohProviders))
        }
        if (facts.dohRetired) o.put("dohRetired", true)
        if (facts.nightLatestTime.isNotEmpty()) o.put("nightLatestTime", facts.nightLatestTime)
        if (facts.nightRepeated) o.put("nightRepeated", true)
        facts.dbLastUpdatedMs?.let { o.put("dbLastUpdatedMs", it) }
        if (facts.dbUnrecoverable) o.put("dbUnrecoverable", true)
        if (facts.downloadFileName.isNotEmpty()) {
            o.put("downloadFileName", facts.downloadFileName)
        }
        return o.toString()
    }

    fun decode(json: String?): EvidenceFacts? {
        if (json.isNullOrBlank()) return null
        return runCatching {
            val o = JSONObject(json)
            fun strings(key: String): List<String> {
                val arr = o.optJSONArray(key) ?: return emptyList()
                return List(arr.length()) { arr.optString(it) }.filter { it.isNotEmpty() }
            }
            fun intOrNull(key: String): Int? =
                if (o.has(key) && !o.isNull(key)) o.optInt(key) else null
            fun longOrNull(key: String): Long? =
                if (o.has(key) && !o.isNull(key)) o.optLong(key) else null
            fun doubleOrNull(key: String): Double? =
                if (o.has(key) && !o.isNull(key)) o.optDouble(key) else null
            fun stringOrNull(key: String): String? =
                if (o.has(key) && !o.isNull(key)) o.optString(key).takeIf { it.isNotEmpty() } else null
            val breakdown = o.optJSONArray("breakdown")?.let { arr ->
                List(arr.length()) { i ->
                    val p = arr.optJSONObject(i) ?: JSONObject()
                    EvidenceBreakdownPart(
                        kind = p.optString("kind"),
                        permissionId = p.optString("permissionId").takeIf { it.isNotEmpty() },
                        points = p.optInt("points"),
                        anomalous = p.optBoolean("anomalous", true),
                    )
                }
            } ?: emptyList()
            val offlineMatches = o.optJSONArray("offlineMatches")?.let { arr ->
                List(arr.length()) { i ->
                    val m = arr.optJSONObject(i) ?: JSONObject()
                    OfflineMatchFact(
                        source = m.optString("source"),
                        matchKind = m.optString("matchKind"),
                        ruleOrIndicator = m.optString("ruleOrIndicator"),
                        note = m.optString("note"),
                    )
                }
            } ?: emptyList()
            val behaviorMetrics = o.optJSONObject("behaviorMetrics")?.let { m ->
                buildMap {
                    m.keys().forEach { key -> put(key, m.optDouble(key)) }
                }
            } ?: emptyMap()
            EvidenceFacts(
                score = intOrNull("score"),
                breakdown = breakdown,
                purposeKnown = o.optBoolean("purposeKnown"),
                origin = o.optString("origin"),
                storeName = stringOrNull("storeName"),
                specialAccess = strings("specialAccess"),
                destinations = strings("destinations"),
                countries = strings("countries"),
                totalBytes = longOrNull("totalBytes"),
                lastSeenAgeDays = intOrNull("lastSeenAgeDays"),
                notifNewPerDay = doubleOrNull("notifNewPerDay"),
                notifEventsPerDay = doubleOrNull("notifEventsPerDay"),
                notifThreshold = intOrNull("notifThreshold"),
                bgBytes7d = longOrNull("bgBytes7d"),
                totalBytes7d = longOrNull("totalBytes7d"),
                bgSharePercent = intOrNull("bgSharePercent"),
                lastOpenedDaysAgo = intOrNull("lastOpenedDaysAgo"),
                wakelockMinPer24h = doubleOrNull("wakelockMinPer24h"),
                alarmWakeupsPerDay = doubleOrNull("alarmWakeupsPerDay"),
                standbyBucket = intOrNull("standbyBucket"),
                securityPatch = stringOrNull("securityPatch"),
                patchAgeDays = intOrNull("patchAgeDays"),
                buildTags = stringOrNull("buildTags"),
                impersonatedName = stringOrNull("impersonatedName"),
                sensitivePermissionIds = strings("sensitivePermissionIds"),
                connectionCount = intOrNull("connectionCount"),
                distinctDays = intOrNull("distinctDays"),
                changeableCount = intOrNull("changeableCount"),
                flaggedCount = intOrNull("flaggedCount"),
                windowDays = intOrNull("windowDays"),
                offlineMatches = offlineMatches,
                apkSha256 = stringOrNull("apkSha256"),
                withOverlay = o.optBoolean("withOverlay"),
                sideloaded = o.optBoolean("sideloaded"),
                behaviorRule = o.optString("behaviorRule"),
                behaviorMetrics = behaviorMetrics,
                feedNames = strings("feedNames"),
                feedMatchedValues = strings("feedMatchedValues"),
                feedTxBytes = longOrNull("feedTxBytes"),
                feedRxBytes = longOrNull("feedRxBytes"),
                feedBlocked = o.optBoolean("feedBlocked"),
                feedCompromised = o.optBoolean("feedCompromised"),
                feedWeakOnly = o.optBoolean("feedWeakOnly"),
                feedCritical = o.optBoolean("feedCritical"),
                feedCriticalFloorBytes = longOrNull("feedCriticalFloorBytes"),
                feedNotOpenedRecently = o.optBoolean("feedNotOpenedRecently"),
                feedBanking = o.optBoolean("feedBanking"),
                feedDetail = o.optString("feedDetail"),
                dohProviders = strings("dohProviders"),
                dohRetired = o.optBoolean("dohRetired"),
                nightLatestTime = o.optString("nightLatestTime"),
                nightRepeated = o.optBoolean("nightRepeated"),
                dbLastUpdatedMs = longOrNull("dbLastUpdatedMs"),
                dbUnrecoverable = o.optBoolean("dbUnrecoverable"),
                downloadFileName = o.optString("downloadFileName"),
            )
        }.getOrNull()
    }
}
