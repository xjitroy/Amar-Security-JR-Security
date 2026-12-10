package com.appcontrol.pro.v2.feeds

import org.json.JSONObject

/**
 * Pure parsers for the public threat-feed formats bundled with Amar
 * Security v2.0.0 (finalized against `feasibility-feeds.md`, 7 Dec 2026).
 * Every parser is deterministic, unit-tested against samples in the
 * documented public formats, and tolerant: unknown lines/fields are
 * skipped, never fatal.
 *
 * Formats (keyless feeds only, v2.1.1):
 * - Spamhaus DROP v4/v6 JSONL: one JSON object per line; metadata lines
 *   carry `type` + `timestamp` + `copyright`; data lines carry `cidr` +
 *   `sblid` (unknown keys ignored). Legacy txt: `CIDR ; SBLID` lines with
 *   `;` header (date + © text) and `; EOF` footer.
 * - Hostfile: `127.0.0.1 host` / `0.0.0.0 host` lines (last token wins).
 * - Phishing.Database: one domain (or IP) per line.
 */
object FeedParsers {

    /** Per-indicator metadata carried into matching (display + severity). */
    data class FeedIocMeta(
        /** Feed confidence 0–100 when the feed provides one; null otherwise. */
        val confidence: Int? = null,
        /** True when the indicator is a compromised legitimate site. */
        val isCompromised: Boolean = false,
        /** Feed status text when the feed provides one. */
        val status: String? = null,
        /** Human detail for evidence strings (malware family, threat, tags). */
        val detail: String? = null,
        /** Spamhaus SBL reference for range hits. */
        val reference: String? = null,
    ) {
        companion object {
            val NONE = FeedIocMeta()
        }
    }

    /** One IPv4 range indicator with optional SBL reference. */
    data class RangedIoc(val range: IpMath.IpRange, val reference: String? = null)

    /** One IPv6 range indicator with optional SBL reference. */
    data class Ranged6Ioc(val range: IpMath.Ip6Range, val reference: String? = null)

    /** Normalized parse output shared by all feeds. */
    data class ParsedFeed(
        val ipRanges: List<RangedIoc> = emptyList(),
        val ip6Ranges: List<Ranged6Ioc> = emptyList(),
        val hosts: Map<String, FeedIocMeta> = emptyMap(),
        val ips: Map<String, FeedIocMeta> = emptyMap(),
        /** Feed-declared list date (Spamhaus metadata), retained with the data. */
        val listDate: String? = null,
        /** Feed copyright text (Spamhaus), retained with the data per its terms. */
        val copyrightText: String? = null,
    ) {
        val entryCount: Int get() = ipRanges.size + ip6Ranges.size + hosts.size + ips.size
        val isEmpty: Boolean get() = entryCount == 0
    }

    // -----------------------------------------------------------------------
    // Spamhaus DROP (JSONL primary, legacy txt fallback)
    // -----------------------------------------------------------------------

    /**
     * Parses Spamhaus DROP v4 JSONL (`drop_v4.json`). Metadata lines
     * (with a `type` field) contribute list date + copyright; data lines
     * contribute `cidr` + `sblid`.
     */
    fun parseSpamhausDropJson(text: String): ParsedFeed {
        val ranges = mutableListOf<RangedIoc>()
        var listDate: String? = null
        var copyright: String? = null
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || !line.startsWith("{")) continue
            val obj = runCatching { JSONObject(line) }.getOrNull() ?: continue
            if (obj.has("type")) {
                listDate = obj.optString("timestamp").ifEmpty { listDate }
                copyright = obj.optString("copyright").ifEmpty { copyright }
                continue
            }
            val cidr = obj.optString("cidr")
            if (cidr.isBlank()) continue
            val range = IpMath.parseCidr(cidr) ?: continue
            ranges += RangedIoc(range, obj.optString("sblid").ifEmpty { null })
        }
        return ParsedFeed(ipRanges = ranges, listDate = listDate, copyrightText = copyright)
    }

    /** Parses Spamhaus DROPv6 JSONL (`drop_v6.json`) into IPv6 ranges. */
    fun parseSpamhausDropV6Json(text: String): ParsedFeed {
        val ranges = mutableListOf<Ranged6Ioc>()
        var listDate: String? = null
        var copyright: String? = null
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || !line.startsWith("{")) continue
            val obj = runCatching { JSONObject(line) }.getOrNull() ?: continue
            if (obj.has("type")) {
                listDate = obj.optString("timestamp").ifEmpty { listDate }
                copyright = obj.optString("copyright").ifEmpty { copyright }
                continue
            }
            val cidr = obj.optString("cidr")
            if (cidr.isBlank()) continue
            val range = IpMath.parseCidr6(cidr) ?: continue
            ranges += Ranged6Ioc(range, obj.optString("sblid").ifEmpty { null })
        }
        return ParsedFeed(ip6Ranges = ranges, listDate = listDate, copyrightText = copyright)
    }

    /**
     * Parses the legacy Spamhaus DROP txt format:
     * ```
     * ; Spamhaus DROP List 2026/12/07 - (c) 2026 The Spamhaus Project LLC
     * 1.10.16.0/20 ; SBL256894
     * ; EOF
     * ```
     * The header's date + © text are captured into the result (Spamhaus
     * terms require them to remain with the data).
     */
    fun parseSpamhausDropTxt(text: String): ParsedFeed {
        val ranges = mutableListOf<RangedIoc>()
        var listDate: String? = null
        var copyright: String? = null
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.startsWith(";")) {
                val header = line.removePrefix(";").trim()
                if (header.contains("Spamhaus DROP List", ignoreCase = true)) {
                    copyright = header
                    listDate = Regex("""\d{4}/\d{2}/\d{2}""").find(header)?.value ?: listDate
                }
                continue
            }
            if (line.isEmpty()) continue
            val cidrPart = line.substringBefore(';').trim()
            val refPart = line.substringAfter(';', "").trim()
            val range = IpMath.parseCidr(cidrPart) ?: continue
            ranges += RangedIoc(range, refPart.ifEmpty { null })
        }
        return ParsedFeed(ipRanges = ranges, listDate = listDate, copyrightText = copyright)
    }

    /** Legacy DROPv6 txt: same shape with IPv6 CIDRs. */
    fun parseSpamhausDropV6Txt(text: String): ParsedFeed {
        val ranges = mutableListOf<Ranged6Ioc>()
        var listDate: String? = null
        var copyright: String? = null
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.startsWith(";")) {
                val header = line.removePrefix(";").trim()
                if (header.contains("Spamhaus", ignoreCase = true)) {
                    copyright = header
                    listDate = Regex("""\d{4}/\d{2}/\d{2}""").find(header)?.value ?: listDate
                }
                continue
            }
            if (line.isEmpty()) continue
            val cidrPart = line.substringBefore(';').trim()
            val refPart = line.substringAfter(';', "").trim()
            val range = IpMath.parseCidr6(cidrPart) ?: continue
            ranges += Ranged6Ioc(range, refPart.ifEmpty { null })
        }
        return ParsedFeed(ip6Ranges = ranges, listDate = listDate, copyrightText = copyright)
    }

    // -----------------------------------------------------------------------
    // Hostfile (generic)
    // -----------------------------------------------------------------------

    /** Parses a hosts-format list (one host/IP per line). */
    fun parseHostfile(text: String): ParsedFeed {
        val hosts = mutableMapOf<String, FeedIocMeta>()
        val ips = mutableMapOf<String, FeedIocMeta>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            val candidate = line.split(Regex("\\s+")).filter { it.isNotEmpty() }.lastOrNull()
                ?: continue
            addHostOrIp(candidate, FeedIocMeta.NONE, hosts, ips)
        }
        return ParsedFeed(hosts = hosts, ips = ips)
    }

    // -----------------------------------------------------------------------
    // Phishing.Database (MIT, no auth)
    // -----------------------------------------------------------------------

    /**
     * Parses `phishing-domains-ACTIVE.txt` / `phishing-IPs-ACTIVE.txt`:
     * one domain or IP per line. URL-shaped lines reduce to their host.
     *
     * Hosts-format lines (`0.0.0.0 <domain>`, the Block List
     * Project shape) are accepted too: the candidate is the first
     * non-sinkhole token before any `#` comment. Before v2.1.4
     * (Worker M) the whole line went to [IpMath.hostFromUrl],
     * which rejects whitespace — every hosts-format line was
     * skipped, the parse came back empty, and the feed failed
     * with "Downloaded list was empty" on a healthy 190k-entry
     * download (live-verified 8 Dec 2026).
     */
    fun parsePhishingDomains(text: String): ParsedFeed {
        val hosts = mutableMapOf<String, FeedIocMeta>()
        val ips = mutableMapOf<String, FeedIocMeta>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            val candidate = domainListCandidate(line) ?: continue
            val host = IpMath.hostFromUrl(candidate) ?: continue
            if (!IpMath.isIpv4(host) && ':' !in host && '.' !in host) continue
            addHostOrIp(host, FeedIocMeta.NONE, hosts, ips)
        }
        return ParsedFeed(hosts = hosts, ips = ips)
    }

    /**
     * The indicator token of one domain-list line: plain lines
     * yield themselves; hosts lines (`0.0.0.0 host`,
     * `127.0.0.1 host`) yield the host token; anything after a
     * `#` token is a comment and never the candidate.
     */
    private fun domainListCandidate(line: String): String? {
        val tokens = line.split(Regex("\\s+")).filter { it.isNotEmpty() }
        for (token in tokens) {
            if (token.startsWith("#")) return null
            if (token in HOSTFILE_SKIP) continue
            return token
        }
        return null
    }

    /** Parses a plain-text URL list (one URL per line) into host indicators. */
    fun parseUrlList(text: String): ParsedFeed {
        val hosts = mutableMapOf<String, FeedIocMeta>()
        val ips = mutableMapOf<String, FeedIocMeta>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            val host = IpMath.hostFromUrl(line) ?: continue
            addHostOrIp(host, FeedIocMeta.NONE, hosts, ips)
        }
        return ParsedFeed(hosts = hosts, ips = ips)
    }

    // -----------------------------------------------------------------------
    // CSV helpers
    // -----------------------------------------------------------------------

    private fun field(fields: List<String>, columns: Map<String, Int>, vararg names: String): String? {
        for (name in names) {
            val idx = columns[name] ?: continue
            val value = fields.getOrNull(idx)?.trim()
            if (!value.isNullOrEmpty()) return value
        }
        return null
    }

    /** Splits one CSV line honoring double-quoted fields and `""` escapes. */
    fun splitCsvLine(line: String): List<String> {
        val out = mutableListOf<String>()
        val current = StringBuilder()
        var inQuotes = false
        var i = 0
        while (i < line.length) {
            val c = line[i]
            when {
                inQuotes && c == '"' && i + 1 < line.length && line[i + 1] == '"' -> {
                    current.append('"')
                    i += 2
                }
                c == '"' -> {
                    inQuotes = !inQuotes
                    i++
                }
                c == ',' && !inQuotes -> {
                    out += current.toString()
                    current.clear()
                    i++
                }
                else -> {
                    current.append(c)
                    i++
                }
            }
        }
        out += current.toString()
        return out
    }

    // -----------------------------------------------------------------------
    // Shared helpers
    // -----------------------------------------------------------------------

    /**
     * Adds [candidate] as host or IP indicator. On duplicates the stronger
     * metadata wins: online status beats offline, higher confidence wins,
     * compromised flag is sticky.
     */
    /** Hosts-format placeholder names that are never threat indicators. */
    private val HOSTFILE_SKIP: Set<String> = setOf(
        "localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost",
        "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes",
        "ip6-allrouters", "ip6-allhosts", "0.0.0.0", "127.0.0.1", "::1",
    )

    private fun addHostOrIp(
        candidate: String,
        meta: FeedIocMeta,
        hosts: MutableMap<String, FeedIocMeta>,
        ips: MutableMap<String, FeedIocMeta>,
    ) {
        val normalized = IpMath.normalizeHost(candidate) ?: return
        if (normalized in HOSTFILE_SKIP) return
        val target = if (IpMath.isIpv4(normalized) || ':' in normalized) ips else hosts
        val existing = target[normalized]
        target[normalized] = if (existing == null) meta else mergeMeta(existing, meta)
    }

    private fun mergeMeta(a: FeedIocMeta, b: FeedIocMeta): FeedIocMeta = FeedIocMeta(
        confidence = listOfNotNull(a.confidence, b.confidence).maxOrNull(),
        isCompromised = a.isCompromised || b.isCompromised,
        status = when {
            a.status == "online" || b.status == "online" -> "online"
            else -> a.status ?: b.status
        },
        detail = a.detail ?: b.detail,
        reference = a.reference ?: b.reference,
    )
}
