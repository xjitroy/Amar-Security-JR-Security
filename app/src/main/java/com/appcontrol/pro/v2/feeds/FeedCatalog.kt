package com.appcontrol.pro.v2.feeds

/**
 * Threat-feed catalog for Amar Security v2.0.0 (Behavior Detection Engine),
 * finalized against `feasibility-feeds.md` (7 Dec 2026).
 *
 * [FeedEndpoints] holds every URL in one place. [FeedCatalog.ALL] feeds
 * the in-app Sources screen (name, source URL, license/attribution,
 * description) and the updater's sanity floors.
 *
 * Terms baked in:
 * - Every feed is keyless (v2.1.1: no accounts, no API keys anywhere).
 * - Spamhaus DROP/DROPv6: free for any use with factual credit; the
 *   feed's ©/date text is retained with the stored data; automated
 *   updates at most once per 24 h per device (enforced in the updater);
 *   the Spamhaus name stays out of marketing/store copy. EDROP merged
 *   into DROP on 2024-04-10 — no separate EDROP feed exists anymore.
 * - Phishing.Database: MIT (full licence text ships in the app).
 * - CERT Polska: free for any purpose (NASK terms, no warranty).
 * - Block List Project: MIT (per the list header; hosts format).
 * - CyberHost: CC BY-SA 4.0 (attribution kept in-app; data is
 *   downloaded and matched on-device, never redistributed by the app).
 * - blocklist.de: free voluntary service, as-is terms.
 * - Non-commercial-only lists (Phishing Army CC BY-NC, DShield
 *   CC BY-NC-SA) are deliberately excluded for license compliance.
 * - DB-IP Country Lite is the GeoIP layer's feed (separate subsystem),
 *   not part of this catalog.
 */
object FeedEndpoints {
    /** Spamhaus DROP v4 JSONL (primary). */
    const val SPAMHAUS_DROP_V4_JSON = "https://www.spamhaus.org/drop/drop_v4.json"

    /** Spamhaus DROP v4 legacy txt (fallback; slated for deprecation upstream). */
    const val SPAMHAUS_DROP_V4_TXT = "https://www.spamhaus.org/drop/drop.txt"

    /** Spamhaus DROPv6 JSONL (primary). */
    const val SPAMHAUS_DROP_V6_JSON = "https://www.spamhaus.org/drop/drop_v6.json"

    /** Spamhaus DROPv6 legacy txt (fallback). */
    const val SPAMHAUS_DROP_V6_TXT = "https://www.spamhaus.org/drop/dropv6.txt"

    /** Phishing.Database ACTIVE domains via the official CDN (primary). */
    const val PHISHING_DOMAINS_CDN = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"

    /** Phishing.Database ACTIVE domains via GitHub raw (fallback). */
    const val PHISHING_DOMAINS_GITHUB =
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"

    /** Phishing.Database ACTIVE IPs via GitHub raw. */
    const val PHISHING_IPS_GITHUB =
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-IPs-ACTIVE.txt"

    /** CERT Polska Warning List v2 — active dangerous domains. */
    const val CERT_PL_DOMAINS = "https://hole.cert.pl/domains/v2/domains.txt"

    /** The Block List Project — phishing list (hosts format). */
    const val BLOCKLIST_PROJECT_PHISHING = "https://blocklistproject.github.io/Lists/phishing.txt"

    /** Block List Project phishing via GitHub raw (fallback). */
    const val BLOCKLIST_PROJECT_PHISHING_RAW =
        "https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt"

    /** CyberHost malware & phishing domains (CC BY-SA 4.0). */
    const val CYBERHOST_MALWARE = "https://lists.cyberhost.uk/malware.txt"

    /** blocklist.de — IPs that attacked reporting servers in the last 48 h. */
    const val BLOCKLIST_DE_ALL = "https://lists.blocklist.de/lists/all.txt"

}

/** Wire format of a feed; drives fetch strategy + parser selection. */
enum class FeedFormat {
    /** Spamhaus DROP v4: JSONL primary, legacy txt fallback. */
    SPAMHAUS_DROP_V4,

    /** Spamhaus DROPv6: JSONL primary, legacy txt fallback. */
    SPAMHAUS_DROP_V6,

    /** One domain/IP per line. */
    DOMAIN_LIST,
}

/** One threat feed: identity, endpoint, format, license, and UI copy. */
data class FeedDefinition(
    val id: String,
    val name: String,
    val url: String,
    val format: FeedFormat,
    val license: String,
    val attribution: String,
    val description: String,
    /** Fallback URL tried when the primary fails (transport/HTTP/parse). */
    val fallbackUrl: String? = null,
    /** Minimum plausible entry count; smaller parses are rejected as broken. */
    val minEntries: Int = 1,
    /** Minimum milliseconds between downloads (Spamhaus: 24 h). 0 = no gate. */
    val minFetchIntervalMs: Long = 0L,
)

object FeedCatalog {

    const val ID_SPAMHAUS_DROP = "spamhaus_drop"
    const val ID_SPAMHAUS_DROP_V6 = "spamhaus_drop_v6"
    const val ID_PHISHING_DOMAINS = "phishing_database_active"
    const val ID_PHISHING_IPS = "phishing_database_ips"
    const val ID_CERT_PL = "cert_pl_warning"
    const val ID_BLOCKLIST_PROJECT = "blocklist_project_phishing"
    const val ID_CYBERHOST = "cyberhost_malware"
    const val ID_BLOCKLIST_DE = "blocklist_de_all"

    private const val DAY_MS: Long = 24L * 60 * 60 * 1000

    val SPAMHAUS_DROP = FeedDefinition(
        id = ID_SPAMHAUS_DROP,
        name = "Spamhaus DROP",
        url = FeedEndpoints.SPAMHAUS_DROP_V4_JSON,
        fallbackUrl = FeedEndpoints.SPAMHAUS_DROP_V4_TXT,
        format = FeedFormat.SPAMHAUS_DROP_V4,
        license = "Free for any use under the Spamhaus DROP terms of use " +
            "(credit required; ©/date retained; automated updates; max 1 download/day)",
        attribution = "IP blocklist data: The Spamhaus Project DROP lists. " +
            "© The Spamhaus Project. List date shown in app. " +
            "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        description = "IPv4 netblocks hijacked or controlled by criminal operations — " +
            "traffic to them should never be legitimate. Includes the former EDROP data " +
            "(merged 10 April 2024).",
        minEntries = 500,
        minFetchIntervalMs = DAY_MS,
    )

    val SPAMHAUS_DROP_V6 = FeedDefinition(
        id = ID_SPAMHAUS_DROP_V6,
        name = "Spamhaus DROPv6",
        url = FeedEndpoints.SPAMHAUS_DROP_V6_JSON,
        fallbackUrl = FeedEndpoints.SPAMHAUS_DROP_V6_TXT,
        format = FeedFormat.SPAMHAUS_DROP_V6,
        license = "Free for any use under the Spamhaus DROP terms of use " +
            "(credit required; ©/date retained; automated updates; max 1 download/day)",
        attribution = "IP blocklist data: The Spamhaus Project DROP lists. " +
            "© The Spamhaus Project. List date shown in app. " +
            "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        description = "IPv6 counterpart of Spamhaus DROP: criminal-controlled IPv6 netblocks.",
        minEntries = 10,
        minFetchIntervalMs = DAY_MS,
    )

    val PHISHING_DOMAINS = FeedDefinition(
        id = ID_PHISHING_DOMAINS,
        name = "Phishing.Database — active domains",
        url = FeedEndpoints.PHISHING_DOMAINS_CDN,
        fallbackUrl = FeedEndpoints.PHISHING_DOMAINS_GITHUB,
        format = FeedFormat.DOMAIN_LIST,
        license = "MIT License (full text in the app's open-source licences)",
        attribution = "Copyright (c) 2018-2025 Mitchell Krog - @mitchellkrogza; " +
            "Nissar Chababy - @funilrys; Phishing.Database Contributors - @Phishing-Database. " +
            "https://github.com/Phishing-Database/Phishing.Database",
        description = "Domains confirmed active for phishing, re-tested daily. " +
            "Community list — occasional false positives are possible; report them via the " +
            "project's GitHub issues.",
        minEntries = 10_000,
    )

    val PHISHING_IPS = FeedDefinition(
        id = ID_PHISHING_IPS,
        name = "Phishing.Database — active IPs",
        url = FeedEndpoints.PHISHING_IPS_GITHUB,
        format = FeedFormat.DOMAIN_LIST,
        license = "MIT License (full text in the app's open-source licences)",
        attribution = "Copyright (c) 2018-2025 Mitchell Krog - @mitchellkrogza; " +
            "Nissar Chababy - @funilrys; Phishing.Database Contributors - @Phishing-Database. " +
            "https://github.com/Phishing-Database/Phishing.Database",
        description = "IP addresses confirmed active for phishing (companion to the domain list).",
        minEntries = 10,
    )

    val CERT_PL = FeedDefinition(
        id = ID_CERT_PL,
        name = "CERT Polska Warning List",
        url = FeedEndpoints.CERT_PL_DOMAINS,
        format = FeedFormat.DOMAIN_LIST,
        license = "Free for any purpose under the CERT Polska (NASK) terms " +
            "(no warranty of completeness or accuracy)",
        attribution = "Dangerous-website data: CERT Polska Warning List (NASK). " +
            "https://cert.pl/en/warning-list/",
        description = "Domains used to steal data and credentials, maintained " +
            "around the clock by Poland's national CERT. Entries expire after " +
            "6 months, so the list stays current.",
        minEntries = 1_000,
    )

    val BLOCKLIST_PROJECT = FeedDefinition(
        id = ID_BLOCKLIST_PROJECT,
        name = "Block List Project — phishing",
        url = FeedEndpoints.BLOCKLIST_PROJECT_PHISHING,
        fallbackUrl = FeedEndpoints.BLOCKLIST_PROJECT_PHISHING_RAW,
        format = FeedFormat.DOMAIN_LIST,
        // The list header declares MIT (live-verified 8 Dec 2026);
        // the earlier "Unlicense" note was wrong.
        license = "MIT License (as declared in the list header)",
        attribution = "Phishing list: The Block List Project. " +
            "https://github.com/blocklistproject/Lists",
        // Honesty (Role 6, 8 Dec 2026): the upstream header's
        // last-modified date was 2026-07-06 at live verification,
        // so no regeneration cadence is claimed here.
        description = "Community-curated phishing domains in hosts format, " +
            "compiled by its maintainers from multiple public sources.",
        minEntries = 1_000,
    )

    val CYBERHOST = FeedDefinition(
        id = ID_CYBERHOST,
        name = "CyberHost malware domains",
        url = FeedEndpoints.CYBERHOST_MALWARE,
        format = FeedFormat.DOMAIN_LIST,
        license = "CC BY-SA 4.0 (attribution; share-alike for redistributed data)",
        attribution = "Malware & phishing domain data: CyberHost. " +
            "https://cyberhost.uk/malware-blocklist",
        description = "Aggregated malware and phishing domains from public " +
            "threat-intelligence sources, deduplicated.",
        minEntries = 500,
    )

    val BLOCKLIST_DE = FeedDefinition(
        id = ID_BLOCKLIST_DE,
        name = "blocklist.de attackers",
        url = FeedEndpoints.BLOCKLIST_DE_ALL,
        format = FeedFormat.DOMAIN_LIST,
        license = "Free voluntary service (blocklist.de); files are provided " +
            "as-is, to be used at your own risk",
        attribution = "Attack-source data: blocklist.de. " +
            "https://www.blocklist.de/en/export.html",
        description = "IP addresses reported attacking SSH, mail, web and other " +
            "servers in the last 48 hours. Short-lived signal: entries expire " +
            "after 48 hours, and shared addresses can occasionally appear.",
        minEntries = 1_000,
    )

    /** Every bundled feed, in display order. */
    val ALL: List<FeedDefinition> = listOf(
        SPAMHAUS_DROP, SPAMHAUS_DROP_V6, PHISHING_DOMAINS, PHISHING_IPS,
        CERT_PL, BLOCKLIST_PROJECT, CYBERHOST, BLOCKLIST_DE,
    )

    fun byId(id: String): FeedDefinition? = ALL.firstOrNull { it.id == id }
}
