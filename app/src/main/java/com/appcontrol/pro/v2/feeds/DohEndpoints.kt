package com.appcontrol.pro.v2.feeds

/**
 * Curated public DNS-over-HTTPS (DoH) endpoints for the DOH_BYPASS
 * network-suspicion rule.
 *
 * Amar's Network Tracking (local VPN) sees DNS only when apps use the
 * system resolver. An app that talks directly to a public DoH endpoint
 * (e.g. `https://dns.google/dns-query`) resolves names inside encrypted
 * HTTPS, bypassing tracking and any Private DNS filtering. Browsers and
 * VPN/DNS apps do this legitimately, so they are exempt; for any other
 * app it is worth a low-severity note.
 *
 * Only well-known public resolver hostnames/IPs are listed (Cloudflare,
 * Google, Quad9, AdGuard, NextDNS, OpenDNS, CleanBrowsing, Control D,
 * dns0.eu, plus retired Mullvad). The table follows the provider-published
 * addresses cross-checked in `feasibility-feeds.md` §6 (Dec 2026) and
 * must be re-verified quarterly. Matching is by destination host (exact
 * or parent-domain, which also covers per-profile `*.dns.nextdns.io`) or
 * IP, because FlowRecord carries the SNI/DNS host when known and always
 * the IP. Port context (DoH :443 / DoT :853) is not present in
 * FlowRecord, so matching is host/IP-only — a documented limitation.
 */
object DohEndpoints {

    /** One public DoH provider: display name + its hostnames and IPs. */
    data class DohProvider(
        val name: String,
        val hosts: Set<String>,
        val ips: Set<String>,
        /** True when the provider discontinued public DNS (Mullvad, 2026-11-02). */
        val retired: Boolean = false,
    )

    /** Curation date of this table (re-verify quarterly). */
    const val CURATED_ON = "2026-12-07"

    val PROVIDERS: List<DohProvider> = listOf(
        DohProvider(
            name = "Cloudflare",
            hosts = setOf(
                "cloudflare-dns.com", "one.one.one.one", "mozilla.cloudflare-dns.com",
                "dns.cloudflare.com", "family.cloudflare-dns.com", "security.cloudflare-dns.com",
            ),
            ips = setOf(
                "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
                "1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002",
                "1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003",
            ),
        ),
        DohProvider(
            name = "Google",
            hosts = setOf("dns.google", "dns.google.com"),
            ips = setOf(
                "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
            ),
        ),
        DohProvider(
            name = "Quad9",
            hosts = setOf("dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net"),
            ips = setOf(
                "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
                "9.9.9.10", "149.112.112.10", "2620:fe::10", "2620:fe::fe:10",
                "9.9.9.11", "149.112.112.11", "2620:fe::11", "2620:fe::fe:11",
            ),
        ),
        DohProvider(
            name = "AdGuard",
            hosts = setOf(
                "dns.adguard-dns.com", "dns.adguard.com", "family.adguard-dns.com",
                "unfiltered.adguard-dns.com", "dns-unfiltered.adguard.com",
                "dns-family.adguard.com",
            ),
            ips = setOf(
                "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
                "94.140.14.15", "94.140.15.16", "94.140.14.140", "94.140.14.141",
            ),
        ),
        DohProvider(
            name = "NextDNS",
            hosts = setOf("dns.nextdns.io"),
            ips = setOf("45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"),
        ),
        DohProvider(
            name = "OpenDNS",
            hosts = setOf("doh.opendns.com", "doh.familyshield.opendns.com"),
            ips = setOf(
                "208.67.222.222", "208.67.220.220", "208.67.222.123",
                "2620:119:35::35", "2620:119:53::53",
            ),
        ),
        DohProvider(
            name = "CleanBrowsing",
            hosts = setOf(
                "doh.cleanbrowsing.org", "security-filter-dns.cleanbrowsing.org",
                "family-filter-dns.cleanbrowsing.org", "adult-filter-dns.cleanbrowsing.org",
            ),
            ips = setOf(
                "185.228.168.9", "185.228.169.9", "185.228.168.168", "185.228.169.168",
                "185.228.168.10", "185.228.169.10", "2a0d:2a00:1::2", "2a0d:2a00:2::2",
            ),
        ),
        DohProvider(
            name = "Control D",
            hosts = setOf(
                "freedns.controld.com", "p0.freedns.controld.com", "p1.freedns.controld.com",
                "p2.freedns.controld.com", "p3.freedns.controld.com",
                "p4.freedns.controld.com", "p5.freedns.controld.com",
            ),
            ips = setOf(
                "76.76.2.0", "76.76.2.1", "76.76.2.2", "76.76.2.3", "76.76.2.4",
                "76.76.2.5", "76.76.10.0", "2606:1a40::", "2606:1a40:1::",
            ),
        ),
        DohProvider(
            name = "dns0.eu",
            // DoH path/hostname UNVERIFIED in feed research; IPs provider-published.
            hosts = setOf("dns0.eu"),
            ips = setOf("193.110.81.0", "185.253.5.0"),
        ),
        DohProvider(
            name = "Mullvad",
            hosts = setOf(
                "dns.mullvad.net", "doh.mullvad.net", "adblock.dns.mullvad.net",
                "base.dns.mullvad.net", "extended.dns.mullvad.net",
                "family.dns.mullvad.net", "all.dns.mullvad.net",
            ),
            ips = setOf(
                "194.242.2.2", "194.242.2.3", "194.242.2.4", "194.242.2.5",
                "194.242.2.6", "194.242.2.9",
                "2a07:e340::2", "2a07:e340::3", "2a07:e340::4", "2a07:e340::5",
                "2a07:e340::6", "2a07:e340::9",
            ),
            // Public encrypted DNS discontinued 2026-11-02; traffic to these
            // endpoints now indicates a stale hardcoded resolver. IPs may be
            // reassigned later — re-check quarterly, drop if reassigned.
            retired = true,
        ),
    )

    private val providerByHost: Map<String, DohProvider> =
        PROVIDERS.flatMap { provider -> provider.hosts.map { it to provider } }.toMap()

    private val providerByIp: Map<String, DohProvider> =
        PROVIDERS.flatMap { provider -> provider.ips.map { it.lowercase() to provider } }.toMap()

    /**
     * Returns the DoH provider for a destination [ip] / [host], or null.
     * Host matching walks the parent chain (a provider subdomain such as
     * `x.dns.nextdns.io` still resolves to NextDNS).
     */
    fun match(ip: String?, host: String?): DohProvider? {
        val normalizedHost = IpMath.normalizeHost(host)
        if (normalizedHost != null) {
            for (candidate in IpMath.hostChain(normalizedHost)) {
                providerByHost[candidate]?.let { return it }
            }
            // A hostname that is itself an IP literal (host column sometimes
            // carries the IP when no SNI/DNS name was seen).
            providerByIp[normalizedHost]?.let { return it }
        }
        val normalizedIp = ip?.trim()?.lowercase()
        if (!normalizedIp.isNullOrEmpty()) {
            providerByIp[normalizedIp]?.let { return it }
        }
        return null
    }

    fun isDohDestination(ip: String?, host: String?): Boolean = match(ip, host) != null

    // -----------------------------------------------------------------------
    // Exemptions: apps for which direct DoH is expected behavior
    // -----------------------------------------------------------------------

    /** Browsers with built-in DoH (Chrome/Firefox enable it by default). */
    val KNOWN_BROWSER_PACKAGES: Set<String> = setOf(
        "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary",
        "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix",
        "org.mozilla.focus", "org.mozilla.klar",
        "com.brave.browser", "com.brave.browser_beta", "com.brave.browser_nightly",
        "com.opera.browser", "com.opera.mini.native", "com.opera.touch",
        "com.sec.android.app.sbrowser", "com.sec.android.app.sbrowser.beta",
        "com.microsoft.emmx",
        "com.duckduckgo.mobile.android",
        "org.torproject.torbrowser", "org.torproject.torbrowser_alpha",
        "com.vivaldi.browser",
        "com.kiwibrowser.browser",
        "com.ecosia.android",
        "com.yandex.browser",
        "com.mi.globalbrowser", "com.miui.browser",
        "com.huawei.browser",
        "com.heytap.browser", "com.coloros.browser",
        "com.vivo.browser", "com.bbk.browser",
        "com.samsung.android.app.sbrowser",
        "org.chromium.chrome",
        "com.google.android.apps.chrome",
        "com.android.browser",
    )

    /** VPN / DNS / firewall apps whose job is encrypted DNS or tunneling. */
    val KNOWN_VPN_DNS_PACKAGES: Set<String> = setOf(
        "com.wireguard.android",
        "de.blinkt.openvpn", "net.openvpn.openvpn", "it.colucciweb.vpndemo",
        "app.intra", "com.jigsaw.intra",
        "com.frostnerd.smokescreen", // Nebulo
        "com.adguard.android", "com.adguard.android.contentblocker",
        "io.nextdns.app", "io.nextdns.app.android",
        "net.mullvad.mullvadvpn",
        "ch.protonvpn.android", "com.protonvpn.android",
        "com.cloudflare.onedotonedotonedotone", // WARP 1.1.1.1
        "com.nordvpn.android", "com.expressvpn.vpn", "com.surfshark.vpnclient.android",
        "com.windscribe.vpn", "com.privateinternetaccess.android",
        "com.tunnelbear.android", "com.cyberghostvpn.android",
        "org.torproject.android", "org.torproject.android.beta", // Orbot
        "com.github.shadowsocks", "com.github.shadowsocks.tv",
        "eu.faircode.netguard",
        "com.luckypray.clash", "com.github.kr328.clash",
        "moe.nb4a", // NekoBox
        "io.nekohasekai.sagernet",
        "com.v2ray.ang",
        "dev.clash.android",
        "com.surfboard",
        "app.hiddify.com",
        "org.outline.android.client",
        "com.psiphon3.subscription",
        "free.vpn.unblock.proxy.vpn",
    )

    /** Amar itself and Shizuku never count as DoH-bypass suspects. */
    val OWN_PACKAGES: Set<String> = setOf("com.appcontrol.pro", "moe.shizuku.privileged.api")

    /**
     * True when [packageName] is exempt from the DOH_BYPASS rule: a known
     * browser/VPN/DNS app, Amar/Shizuku, or the device's current default
     * browser ([defaultBrowserPackage], resolved by the caller).
     */
    fun isExemptPackage(packageName: String, defaultBrowserPackage: String? = null): Boolean =
        packageName in OWN_PACKAGES ||
            packageName in KNOWN_BROWSER_PACKAGES ||
            packageName in KNOWN_VPN_DNS_PACKAGES ||
            (defaultBrowserPackage != null && packageName == defaultBrowserPackage)
}
