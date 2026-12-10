package com.appcontrol.pro.v2.offline

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.URI

/**
 * Conversions from upstream indicator formats into the on-device pack format.
 *
 * This is a faithful Kotlin port of `scripts/build-offline-pack.py` (the
 * reference implementation that builds the starter pack), so on-device
 * updates produce the same indicator sets as a fresh pack build:
 *
 *  - ESET malware-ioc (BSD-2-Clause): Android-family sample hashes + network
 *    IOCs from samples lists, AsciiDoc IOC documents and MISP JSON. Its YARA
 *    rules target Windows/Linux only (verified) and are excluded.
 *  - Amnesty International investigations (CC BY 2.0): STIX2 bundles + plain
 *    indicator lists (domains/IPs/hashes/packages/certs).
 *  - Échap stalkerware-indicators (CC BY 4.0): ioc.yaml/watchware.yaml,
 *    samples.csv, rules.yar (meta-injected).
 *
 * A per-source intermediate ([SourceContribution]) is persisted after every
 * successful fetch; the pack is rebuilt by merging intermediates + the
 * bundled Amar heuristic rules.
 */

/** One indicator entry destined for indicators.json. */
data class IndicatorEntry(
    val value: String,
    val source: String,
    val label: String,
    val severity: String, // CRITICAL | HIGH | MEDIUM | LOW
)

/** Everything one upstream source contributes to the pack. */
data class SourceContribution(
    val sourceId: String,
    val sourceName: String,
    val license: String,
    val commit: String,
    val fetchedMs: Long,
    val rulesText: String? = null,
    val sha256Hashes: Set<String> = emptySet(),
    val sha1Hashes: Set<String> = emptySet(),
    val md5Hashes: Set<String> = emptySet(),
    val packages: List<IndicatorEntry> = emptyList(),
    val certs: List<IndicatorEntry> = emptyList(),
    val domains: List<IndicatorEntry> = emptyList(),
    val ips: List<IndicatorEntry> = emptyList(),
) {
    val ruleCount: Int get() = rulesText?.let { countYaraRules(it) } ?: 0
    val hashCount: Int get() = sha256Hashes.size + sha1Hashes.size + md5Hashes.size

    fun counts(): Map<String, Int> = mapOf(
        "rules" to ruleCount,
        "hashes" to hashCount,
        "packages" to packages.size,
        "certs" to certs.size,
        "domains" to domains.size,
        "ips" to ips.size,
    )

    fun toJson(): JSONObject = JSONObject().apply {
        put("sourceId", sourceId)
        put("sourceName", sourceName)
        put("license", license)
        put("commit", commit)
        put("fetchedMs", fetchedMs)
        rulesText?.let { put("rulesText", it) }
        put("sha256", JSONArray(sha256Hashes.toList()))
        put("sha1", JSONArray(sha1Hashes.toList()))
        put("md5", JSONArray(md5Hashes.toList()))
        put("packages", entriesToJson(packages))
        put("certs", entriesToJson(certs))
        put("domains", entriesToJson(domains))
        put("ips", entriesToJson(ips))
    }

    companion object {
        fun fromJson(json: JSONObject): SourceContribution {
            fun hashes(key: String): Set<String> {
                val array = json.optJSONArray(key) ?: return emptySet()
                val out = mutableSetOf<String>()
                for (i in 0 until array.length()) out += array.optString(i)
                return out
            }
            return SourceContribution(
                sourceId = json.optString("sourceId"),
                sourceName = json.optString("sourceName"),
                license = json.optString("license"),
                commit = json.optString("commit"),
                fetchedMs = json.optLong("fetchedMs"),
                rulesText = json.optString("rulesText").ifBlank { null },
                sha256Hashes = hashes("sha256"),
                sha1Hashes = hashes("sha1"),
                md5Hashes = hashes("md5"),
                packages = entriesFromJson(json.optJSONArray("packages")),
                certs = entriesFromJson(json.optJSONArray("certs")),
                domains = entriesFromJson(json.optJSONArray("domains")),
                ips = entriesFromJson(json.optJSONArray("ips")),
            )
        }

        private fun entriesToJson(entries: List<IndicatorEntry>): JSONArray {
            val array = JSONArray()
            entries.forEach { entry ->
                array.put(JSONObject().apply {
                    put("value", entry.value)
                    put("source", entry.source)
                    put("label", entry.label)
                    put("severity", entry.severity)
                })
            }
            return array
        }

        private fun entriesFromJson(array: JSONArray?): List<IndicatorEntry> {
            if (array == null) return emptyList()
            val out = mutableListOf<IndicatorEntry>()
            for (i in 0 until array.length()) {
                val entry = array.optJSONObject(i) ?: continue
                out += IndicatorEntry(
                    value = entry.optString("value"),
                    source = entry.optString("source"),
                    label = entry.optString("label"),
                    severity = entry.optString("severity", "HIGH"),
                )
            }
            return out
        }
    }
}

/** Counts `rule Name` declarations in a YARA source text. */
fun countYaraRules(text: String): Int =
    Regex("""(?m)^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*""").findAll(text).count()

// ---------------------------------------------------------------------------
// Shared indicator filters (port of build-offline-pack.py helpers)
// ---------------------------------------------------------------------------

object IndicatorFilters {

    private val HEX_RE = mapOf(
        64 to Regex("""\b[0-9a-fA-F]{64}\b"""),
        40 to Regex("""\b[0-9a-fA-F]{40}\b"""),
        32 to Regex("""\b[0-9a-fA-F]{32}\b"""),
    )
    private val DOMAIN_RE =
        Regex("""^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$""")
    private val IPV4_RE =
        Regex("""(?<![A-Za-z0-9._])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9._])""")
    private val PACKAGE_RE = Regex("""^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$""")

    /** File-extension "TLDs" that are never real domains in these sources. */
    val EXT_DENY = setOf(
        "exe", "dll", "sys", "apk", "dex", "jar", "zip", "rar", "pdf",
        "doc", "docx", "xls", "xlsx", "ppt", "pptx", "bat", "ps1",
        "vbs", "scr", "msi", "cab", "iso", "img", "bin", "dat", "tmp",
        "log", "txt", "png", "jpg", "jpeg", "gif", "bmp", "ico", "mp3",
        "mp4", "avi", "mov", "wav", "ogg", "7z", "gz", "tar", "xz",
        "php", "asp", "aspx", "jsp", "html", "htm", "xml", "json",
        "ini", "cfg", "reg", "lnk", "com_", "py", "js", "ocx", "src",
        "pl", "rb", "sh", "c", "cpp", "cs", "java", "class", "so",
        "o", "a", "lib", "vxd", "drv", "cmd", "war", "ear", "dmg",
        "pkg", "deb", "rpm", "ipa", "xpi", "crx", "vsix", "nupkg",
        "gem", "whl", "egg", "pyc", "pyd", "wasm",
    )

    /** Benign infrastructure that must never become a network indicator. */
    val BENIGN_SUFFIXES = listOf(
        "welivesecurity.com", "eset.com", "eset.sk", "eset.eu",
        "github.com", "githubusercontent.com",
        "mitre.org", "snort.org", "example.com", "example.org",
        "example.net", "w3.org", "schema.org", "google.com",
        "gstatic.com", "googleapis.com", "microsoft.com",
        "windows.com", "apple.com", "mozilla.org",
        "creativecommons.org", "amnesty.org", "echap.eu.org",
        "stopstalkerware.org", "mvt.re", "occrp.org",
        "pypi.org", "pythonhosted.org",
    )

    /** Fallback TLD set when the bundled IANA list is unavailable. */
    val FALLBACK_TLDS = (
        "com org net info biz name pro aero asia cat coop edu gov int jobs " +
            "mil mobi museum travel tel xxx post geo onion xyz top shop world " +
            "website online site store tech app dev cloud digital network " +
            "systems solutions services company agency center group global " +
            "today life live news media press blog wiki fun club vip finance " +
            "money market trade games play video photo design studio zone " +
            "space city land green eco energy health care clinic dental " +
            "fitness beauty fashion style gifts toys kids family social chat " +
            "forum community email mail host hosting server data software " +
            "technology web sale deals free best international"
        ).split(" ").toSet()

    val SPECIAL_USE_TLDS = setOf(
        "test", "example", "invalid", "localhost",
        "internal", "local", "home", "corp", "lan",
    )

    /** Free-text tokens whose first label is an AV detection name. */
    val DETECTION_PREFIXES = setOf(
        "agent", "trojan", "backdoor", "win32", "win64",
        "osx", "linux", "android", "hacktool", "riskware",
        "adware", "spyware", "worm", "virus",
        "trojandownloader", "trojandropper", "psw", "nve",
        "downloader", "dropper", "injector", "keylogger",
        "rootkit", "bootkit", "exploit", "generic",
        "heuristic", "variant", "malware", "win", "macos",
        "unix", "elf", "pe", "dll", "exe", "spy", "kryptik",
        "generik", "genkryptik", "marvel", "killdisk",
        "killfiles", "pterodo", "banload", "wauchos",
        "delf", "banker", "coinminer", "phishing",
        "shellcoderunner", "ransomware", "stealer", "rat",
        "bot",
    )

    fun defang(s: String): String {
        var out = s.replace("++[++.++]++", ".")
        out = out.replace(Regex("""\s*\[\.\]\s*"""), ".")
        out = out.replace(Regex("""\s*\(\.\)\s*"""), ".")
        out = out.replace("[dot]", ".").replace("{.}", ".")
        out = out.replace(Regex("""(?i)\bhxxps?://"""), "http://")
        out = out.replace(Regex("""(?i)\bhxxp://"""), "http://")
        return out
    }

    /**
     * Normalised domain or null. [structured] = curated domain field
     * (Échap YAML, Amnesty lists, MISP typed domains, STIX patterns):
     * extension/benign denylists do not apply, except the bare-platform-root
     * guard. Free-text mode applies TLD plausibility + detection-name +
     * benign-suffix filters.
     */
    fun normDomain(raw: String?, structured: Boolean, tlds: Set<String>): String? {
        if (raw.isNullOrBlank()) return null
        var d = defang(raw.trim().trim('`', '\'', '"', '<', '>', '(', ')', '[', ']', '{', '}', ',', ';'))
            .lowercase()
        if ("://" in d) {
            d = runCatching { URI(d).host }.getOrNull() ?: ""
        }
        d = d.split("/")[0].split(":")[0].split("?")[0].split("#")[0]
        d = d.trim('.')
        if (d.startsWith("*.")) d = d.substring(2)
        if (d.isEmpty() || "." !in d) return null
        if (IPV4_RE.matches(d)) return null
        if (!structured) {
            val tld = d.substringAfterLast(".")
            if (tld in EXT_DENY || tld in SPECIAL_USE_TLDS) return null
            if (tld.length != 2 && tld !in tlds) return null
            val labels = d.split(".")
            if (labels[0] in DETECTION_PREFIXES) return null
        }
        if (!DOMAIN_RE.matches(d)) return null
        if (structured) {
            for (suf in BENIGN_SUFFIXES) {
                if (d == suf || d == "www.$suf") return null
            }
        } else {
            for (suf in BENIGN_SUFFIXES) {
                if (d == suf || d.endsWith(".$suf")) return null
            }
        }
        return d
    }

    /** Normalised public IPv4 (or IPv6 literal) or null. */
    fun normIp(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        var s = defang(raw.trim().trim('`', '\'', '"', '<', '>', '(', ')', '[', ']', '{', '}', ',', ';'))
        if ("://" in s) {
            s = runCatching { URI(s).host }.getOrNull() ?: ""
        }
        s = if (s.count { it == ':' } < 2) s.split("/")[0].split(":")[0] else s.split("/")[0]
        if (":" in s) {
            return if (s.matches(Regex("""[0-9a-fA-F:]+""")) && ("::" in s || s.count { it == ':' } >= 2)) {
                s.lowercase()
            } else {
                null
            }
        }
        if (!IPV4_RE.matches(s)) return null
        val parts = s.split(".").map { it.toIntOrNull() ?: return null }
        if (parts.any { it > 255 }) return null
        val a = parts[0]
        val b = parts[1]
        if (a == 0 || a == 127 || a >= 224) return null
        if (a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168)) return null
        if (a == 169 && b == 254) return null
        if (s == "255.255.255.255") return null
        return s
    }

    /** (domain, ip) from a URL-ish string; either may be null. */
    fun hostOfUrl(url: String?, structured: Boolean, tlds: Set<String>): Pair<String?, String?> {
        if (url.isNullOrBlank()) return null to null
        var u = defang(url.trim())
        if ("://" !in u) u = "http://$u"
        val host = runCatching { URI(u).host }.getOrNull() ?: return null to null
        val ip = normIp(host)
        if (ip != null) return null to ip
        return normDomain(host, structured, tlds) to null
    }

    /** Word-boundary hex hash extraction into length-keyed sets. */
    fun extractHashesFromText(text: String, into: MutableMap<Int, MutableSet<String>>) {
        for (len in listOf(64, 40, 32)) {
            HEX_RE[len]?.findAll(text)?.forEach { match ->
                into.getOrPut(len) { mutableSetOf() } += match.value.lowercase()
            }
        }
    }

    /** Domain/IP extraction from free text (defanged forms handled). */
    fun extractNetworkFromText(
        text: String,
        domains: MutableSet<String>,
        ips: MutableSet<String>,
        tlds: Set<String>,
    ) {
        val t = defang(text)
        IPV4_RE.findAll(t).forEach { match ->
            normIp(match.value)?.let { ips += it }
        }
        Regex("""(?i)\bhttps?://[^\s<>()\[\]{}'"`]+""").findAll(t).forEach { match ->
            val (d, ip) = hostOfUrl(match.value, structured = false, tlds = tlds)
            if (d != null) domains += d
            if (ip != null) ips += ip
        }
        Regex("""\b[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+\b""").findAll(t).forEach { match ->
            normDomain(match.value, structured = false, tlds = tlds)?.let { domains += it }
        }
    }

    fun isPackageName(value: String): Boolean = PACKAGE_RE.matches(value.trim())

    /** Hex-only lowercase token of length 40/64, else null. */
    fun normCertHex(raw: String): String? {
        val hex = raw.replace(Regex("""[^0-9a-fA-F]"""), "").lowercase()
        return if (hex.length == 40 || hex.length == 64) hex else null
    }
}

// ---------------------------------------------------------------------------
// ESET malware-ioc conversion
// ---------------------------------------------------------------------------

object EsetConverter {

    /** Verified Android families at commit 1889c1d8 (eset-curation.md). */
    val ANDROID_VERIFIED = setOf(
        "aridspy", "callphantom", "evilvideo", "ghostchat", "gravityrat",
        "gref", "kamran", "kryptocibule", "ngate", "promptspy",
        "prospytospy", "pwa_phishing", "scarcruft", "spyloan",
        "thewizards", "tzrat", "vajraspy", "virtual_invaders",
    )

    /** Desktop families whose names sound mobile but are not (verified). */
    val TRAPS = setOf("xdspy", "dazzlespy")

    private val NET_HEADING = Regex(
        "(?i)network|c&c|c2|domain|ip address|server|url|indicator|ioc|" +
            "download|exfiltration|host based|dns",
    )
    private val HASH_HEADING = Regex("(?i)file|sample|hash|sha|md5|ioc|indicator")

    private val MISP_HASH_TYPES = mapOf("md5" to 32, "sha1" to 40, "sha256" to 64)
    private val MISP_DOMAIN_TYPES = setOf("domain", "hostname")
    private val MISP_IP_TYPES = setOf("ip-dst", "ip-src", "ip")
    private val MISP_URL_TYPES = setOf("url", "uri", "link")

    data class Result(
        val sha256Hashes: Set<String>,
        val sha1Hashes: Set<String>,
        val md5Hashes: Set<String>,
        val domains: List<IndicatorEntry>,
        val ips: List<IndicatorEntry>,
        val includedFamilies: List<String>,
    )

    /**
     * Extracts Android-family indicators from a path→text map of the ESET
     * tarball. Paths look like `<top>/<family>/<file>`.
     */
    fun extract(files: Map<String, String>, tlds: Set<String>): Result {
        val byFamily = files.entries.groupBy { (path, _) ->
            path.split('/').getOrNull(1)?.lowercase() ?: ""
        }
        val families = includedFamilies(byFamily)

        val hashes = mutableMapOf<Int, MutableSet<String>>(
            64 to mutableSetOf(), 40 to mutableSetOf(), 32 to mutableSetOf(),
        )
        val domLabels = linkedMapOf<String, String>()
        val ipLabels = linkedMapOf<String, String>()

        fun addDom(domain: String?, family: String) {
            if (domain == null) return
            val label = "ESET $family C2"
            val existing = domLabels[domain]
            domLabels[domain] = when {
                existing == null -> label
                label in existing -> existing
                else -> "$existing; $label".take(160)
            }
        }

        fun addIp(ip: String?, family: String) {
            if (ip == null) return
            val label = "ESET $family C2"
            val existing = ipLabels[ip]
            ipLabels[ip] = when {
                existing == null -> label
                label in existing -> existing
                else -> "$existing; $label".take(160)
            }
        }

        for (family in families) {
            val familyFiles = byFamily[family].orEmpty()
            for ((path, text) in familyFiles) {
                val name = path.substringAfterLast('/')
                when {
                    name.endsWith(".sha256") || name.endsWith(".sha1") || name.endsWith(".md5") -> {
                        val len = when {
                            name.endsWith(".sha256") -> 64
                            name.endsWith(".sha1") -> 40
                            else -> 32
                        }
                        parseHashList(text, len).forEach { hashes[len]?.add(it) }
                    }
                    name.endsWith(".adoc") -> {
                        val parsed = parseAdoc(text, tlds)
                        parsed.hashes.forEach { (len, set) -> hashes[len]?.addAll(set) }
                        parsed.domains.forEach { addDom(it, family) }
                        parsed.ips.forEach { addIp(it, family) }
                    }
                    name.endsWith(".json") -> {
                        if (name == "rqz-dnsduvel_blocklist.json") continue
                        val parsed = parseJson(text, tlds)
                        parsed.hashes.forEach { (len, set) -> hashes[len]?.addAll(set) }
                        parsed.domains.forEach { addDom(it, family) }
                        parsed.ips.forEach { addIp(it, family) }
                    }
                    name.endsWith(".ioc") -> {
                        IndicatorFilters.extractHashesFromText(text, hashes)
                        val domains = mutableSetOf<String>()
                        val ips = mutableSetOf<String>()
                        IndicatorFilters.extractNetworkFromText(text, domains, ips, tlds)
                        domains.forEach { addDom(it, family) }
                        ips.forEach { addIp(it, family) }
                    }
                }
            }
        }

        return Result(
            sha256Hashes = hashes[64].orEmpty(),
            sha1Hashes = hashes[40].orEmpty(),
            md5Hashes = hashes[32].orEmpty(),
            domains = domLabels.map { (value, label) -> IndicatorEntry(value, "eset", label, "HIGH") },
            ips = ipLabels.map { (value, label) -> IndicatorEntry(value, "eset", label, "HIGH") },
            includedFamilies = families.sorted(),
        )
    }

    /** Verified set + README-mentions-Android dirs, minus traps. */
    fun includedFamilies(byFamily: Map<String, List<Map.Entry<String, String>>>): Set<String> {
        val included = ANDROID_VERIFIED.toMutableSet()
        for ((family, entries) in byFamily) {
            if (family.isBlank()) continue
            val readme = entries.firstOrNull { it.key.substringAfterLast('/') == "README.adoc" }?.value
            if (readme != null && readme.contains("android", ignoreCase = true)) {
                included += family
            }
        }
        included -= TRAPS
        return included
    }

    fun parseHashList(text: String, expectedHexLength: Int): Set<String> {
        val out = mutableSetOf<String>()
        for (line in text.lineSequence()) {
            val token = line.trim().split(Regex("\\s+")).firstOrNull()?.lowercase() ?: continue
            if (token.length == expectedHexLength && token.all { it in "0123456789abcdef" }) {
                out += token
            }
        }
        return out
    }

    data class AdocResult(
        val hashes: Map<Int, Set<String>>,
        val domains: Set<String>,
        val ips: Set<String>,
    )

    /** AsciiDoc IOC extraction: code blocks + network-heading bullets. */
    fun parseAdoc(text: String, tlds: Set<String>): AdocResult {
        val hashes = mutableMapOf<Int, MutableSet<String>>(
            64 to mutableSetOf(), 40 to mutableSetOf(), 32 to mutableSetOf(),
        )
        val domains = mutableSetOf<String>()
        val ips = mutableSetOf<String>()
        var inCode = false
        var netCtx = false
        for (line in text.lineSequence()) {
            val stripped = line.trim()
            if (stripped == "----") {
                inCode = !inCode
                continue
            }
            if (line.startsWith("=") && stripped.trim('=').isNotBlank()) {
                val heading = stripped.trimStart('=').trim()
                when {
                    NET_HEADING.containsMatchIn(heading) -> netCtx = true
                    HASH_HEADING.containsMatchIn(heading) -> netCtx = false
                }
                continue
            }
            if (inCode) {
                IndicatorFilters.extractHashesFromText(line, hashes)
                IndicatorFilters.extractNetworkFromText(line, domains, ips, tlds)
                continue
            }
            Regex("""`([0-9a-fA-F]{32,64})`""").findAll(line).forEach { match ->
                val token = match.groupValues[1].lowercase()
                hashes[token.length]?.add(token)
            }
            if (netCtx && (stripped.startsWith("-") || stripped.startsWith("*") ||
                    stripped.startsWith("|") || "`" in line)
            ) {
                IndicatorFilters.extractNetworkFromText(line, domains, ips, tlds)
                IndicatorFilters.extractHashesFromText(line, hashes)
            }
        }
        return AdocResult(hashes, domains, ips)
    }

    data class JsonResult(
        val hashes: Map<Int, Set<String>>,
        val domains: Set<String>,
        val ips: Set<String>,
    )

    /** MISP-aware JSON extraction with generic + invalid-JSON fallbacks. */
    fun parseJson(text: String, tlds: Set<String>): JsonResult {
        val hashes = mutableMapOf<Int, MutableSet<String>>(
            64 to mutableSetOf(), 40 to mutableSetOf(), 32 to mutableSetOf(),
        )
        val domains = mutableSetOf<String>()
        val ips = mutableSetOf<String>()

        val root = runCatching { JSONObject(text) }.getOrNull()
        if (root == null) {
            // Truncated MISP export: recover from "value" fields only.
            IndicatorFilters.extractHashesFromText(text, hashes)
            Regex(""""value"\s*:\s*"((?:[^"\\]|\\.)*)"""").findAll(text).forEach { match ->
                val value = runCatching {
                    JSONObject("""{"v":"${match.groupValues[1]}"}""").getString("v")
                }.getOrNull()?.trim() ?: return@forEach
                val ip = IndicatorFilters.normIp(value)
                if (ip != null) {
                    ips += ip
                    return@forEach
                }
                val domain = IndicatorFilters.normDomain(value, structured = false, tlds = tlds)
                if (domain != null) {
                    domains += domain
                    return@forEach
                }
                if ("://" in value) {
                    val (d, i) = IndicatorFilters.hostOfUrl(value, structured = false, tlds = tlds)
                    if (d != null) domains += d
                    if (i != null) ips += i
                }
            }
            return JsonResult(hashes, domains, ips)
        }

        val attrs = mutableListOf<Pair<String, String>>()
        fun collect(node: Any?) {
            when (node) {
                is JSONObject -> {
                    val type = node.optString("type")
                    if (type.isNotBlank() && node.has("value")) {
                        attrs += type to node.optString("value")
                    }
                    node.keys().forEach { key -> collect(node.opt(key)) }
                }
                is JSONArray -> for (i in 0 until node.length()) collect(node.opt(i))
            }
        }
        collect(root)
        val mispAttrs = attrs.filter { (type, _) ->
            type in MISP_HASH_TYPES || type in MISP_DOMAIN_TYPES ||
                type in MISP_IP_TYPES || type in MISP_URL_TYPES || "|" in type
        }
        if (mispAttrs.isNotEmpty()) {
            for ((rawType, rawValue) in mispAttrs) {
                val type = rawType.lowercase()
                val value = rawValue.trim()
                when {
                    type in MISP_HASH_TYPES -> {
                        val len = MISP_HASH_TYPES.getValue(type)
                        if (value.matches(Regex("[0-9a-fA-F]{$len}"))) {
                            hashes[len]?.add(value.lowercase())
                        }
                    }
                    type in MISP_DOMAIN_TYPES ->
                        IndicatorFilters.normDomain(value, structured = true, tlds = tlds)
                            ?.let { domains += it }
                    type in MISP_IP_TYPES ->
                        IndicatorFilters.normIp(value)?.let { ips += it }
                    type in MISP_URL_TYPES -> {
                        val (d, i) = IndicatorFilters.hostOfUrl(value, structured = false, tlds = tlds)
                        if (d != null) domains += d
                        if (i != null) ips += i
                    }
                    "|" in type -> {
                        val parts = type.split("|")
                        val values = value.split("|")
                        for ((partType, partValue) in parts.zip(values)) {
                            val pt = partType.trim()
                            val pv = partValue.trim()
                            when {
                                pt in MISP_HASH_TYPES -> {
                                    val len = MISP_HASH_TYPES.getValue(pt)
                                    if (pv.matches(Regex("[0-9a-fA-F]{$len}"))) {
                                        hashes[len]?.add(pv.lowercase())
                                    }
                                }
                                pt in MISP_DOMAIN_TYPES ->
                                    IndicatorFilters.normDomain(pv, structured = true, tlds = tlds)
                                        ?.let { domains += it }
                                pt in MISP_IP_TYPES ->
                                    IndicatorFilters.normIp(pv)?.let { ips += it }
                            }
                        }
                    }
                }
            }
        } else {
            fun strings(node: Any?): List<String> = when (node) {
                is String -> listOf(node)
                is JSONObject -> node.keys().asSequence().flatMap { strings(node.opt(it)) }.toList()
                is JSONArray -> (0 until node.length()).flatMap { strings(node.opt(it)) }
                else -> emptyList()
            }
            strings(root).forEach { value ->
                IndicatorFilters.extractHashesFromText(value, hashes)
                IndicatorFilters.extractNetworkFromText(value, domains, ips, tlds)
            }
        }
        return JsonResult(hashes, domains, ips)
    }
}

// ---------------------------------------------------------------------------
// Amnesty International investigations conversion (CC BY 2.0)
// ---------------------------------------------------------------------------

object AmnestyConverter {

    val LABELS = mapOf(
        "2018-08-01_nso" to "Pegasus spyware (NSO Group)",
        "2018-12-19_best_practice" to "Targeted-threat indicators (Amnesty 2018)",
        "2019-03-06_egypt_oauth" to "OAuth phishing (Egypt, Amnesty 2019)",
        "2019-08-16_evolving_phishing" to "Targeted phishing (Amnesty 2019)",
        "2019-10-10_nso_morocco" to "Pegasus spyware (NSO Group)",
        "2020-03-12_uzbekistan" to "Targeted threats (Uzbekistan, Amnesty 2020)",
        "2020-06-15_india" to "Coordinated spyware operation (India, Amnesty 2020)",
        "2020-09-25_finfisher" to "FinFisher / FinSpy spyware",
        "2021-02-24_vietnam" to "OceanLotus targeted threats (Vietnam, Amnesty 2021)",
        "2021-05-28_qatar" to "Targeted threats (Qatar, Amnesty 2021)",
        "2021-07-18_nso" to "Pegasus spyware (NSO Group)",
        "2021-10-07_donot" to "DONOT Team spyware (Amnesty 2021)",
        "2021-12-16_cytrox" to "Predator spyware (Cytrox)",
        "2023-03-29_android_campaign" to "Android mercenary spyware campaign (Amnesty 2023)",
        "2024-05-02_wintego_helios" to "Helios spyware (Wintego)",
        "2024-12-16_serbia_novispy" to "NoviSpy Android spyware (Serbia)",
    )

    private val STIX_PAT = Regex("""(?i)\[([a-z0-9-]+):([a-z0-9.\-_'"]+)\s*=\s*'([^']*)'\]""")

    data class Result(
        val sha256Hashes: Set<String>,
        val sha1Hashes: Set<String>,
        val md5Hashes: Set<String>,
        val packages: List<IndicatorEntry>,
        val certs: List<IndicatorEntry>,
        val domains: List<IndicatorEntry>,
        val ips: List<IndicatorEntry>,
    )

    /**
     * Extracts indicators from a path→text map of the Amnesty tarball.
     * Paths look like `<top>/<investigation>/<file>`; new dated dirs are
     * picked up automatically with a generic label.
     */
    fun extract(files: Map<String, String>, tlds: Set<String>): Result {
        val hashes = mutableMapOf<Int, MutableSet<String>>(
            64 to mutableSetOf(), 40 to mutableSetOf(), 32 to mutableSetOf(),
        )
        val packages = linkedMapOf<String, IndicatorEntry>()
        val certs = linkedMapOf<String, IndicatorEntry>()
        val domLabels = linkedMapOf<String, String>()
        val ipLabels = linkedMapOf<String, String>()

        fun labelFor(path: String): String {
            val top = path.split('/').getOrNull(1) ?: ""
            return LABELS[top] ?: "Amnesty investigation $top"
        }

        fun addDom(domain: String?, label: String) {
            if (domain != null && domain !in domLabels) domLabels[domain] = label
        }

        fun addIp(ip: String?, label: String) {
            if (ip != null && ip !in ipLabels) ipLabels[ip] = label
        }

        for ((path, text) in files) {
            val name = path.substringAfterLast('/')
            val lname = name.lowercase()
            val label = labelFor(path)
            when {
                lname.endsWith(".stix2") -> parseStix(
                    text, label, tlds, hashes, packages, certs,
                    { d -> addDom(d, label) }, { i -> addIp(i, label) },
                )
                "package_names" in lname -> {
                    for (line in text.lineSequence()) {
                        val pkg = line.trim()
                        if (IndicatorFilters.isPackageName(pkg)) {
                            packages[pkg] = IndicatorEntry(pkg, "amnesty", label, "CRITICAL")
                        }
                    }
                }
                "package_cert_hashes" in lname -> {
                    for (line in text.lineSequence()) {
                        IndicatorFilters.normCertHex(line.trim())?.let { hex ->
                            certs[hex] = IndicatorEntry(hex, "amnesty", label, "CRITICAL")
                        }
                    }
                }
                lname.startsWith("domains") || "_domains" in lname -> {
                    for (line in text.lineSequence()) {
                        addDom(IndicatorFilters.normDomain(line, structured = true, tlds = tlds), label)
                    }
                }
                lname.startsWith("ips") -> {
                    for (line in text.lineSequence()) {
                        addIp(IndicatorFilters.normIp(line), label)
                    }
                }
                "sha256" in lname || "samples" in lname ->
                    IndicatorFilters.extractHashesFromText(text, hashes)
                lname == "indicators.csv" -> {
                    for (line in text.lineSequence().drop(1)) {
                        for (value in line.split(",")) {
                            val v = value.trim().trim('"')
                            if (v.isBlank()) continue
                            val ip = IndicatorFilters.normIp(v)
                            if (ip != null) {
                                addIp(ip, label)
                            } else {
                                addDom(IndicatorFilters.normDomain(v, structured = true, tlds = tlds), label)
                            }
                        }
                    }
                }
                // emails/processes/files/android_properties/config_profiles/
                // android_tlv_list.csv: device-level indicators with no pack
                // field — intentionally excluded (see handoff).
                else -> Unit
            }
        }

        return Result(
            sha256Hashes = hashes[64].orEmpty(),
            sha1Hashes = hashes[40].orEmpty(),
            md5Hashes = hashes[32].orEmpty(),
            packages = packages.values.toList(),
            certs = certs.values.toList(),
            domains = domLabels.map { (value, label) -> IndicatorEntry(value, "amnesty", label, "HIGH") },
            ips = ipLabels.map { (value, label) -> IndicatorEntry(value, "amnesty", label, "HIGH") },
        )
    }

    private fun parseStix(
        text: String,
        label: String,
        tlds: Set<String>,
        hashes: MutableMap<Int, MutableSet<String>>,
        packages: MutableMap<String, IndicatorEntry>,
        certs: MutableMap<String, IndicatorEntry>,
        addDom: (String?) -> Unit,
        addIp: (String?) -> Unit,
    ) {
        val bundle = runCatching { JSONObject(text) }.getOrNull() ?: return
        val objects = bundle.optJSONArray("objects") ?: return
        for (i in 0 until objects.length()) {
            val obj = objects.optJSONObject(i) ?: continue
            if (obj.optString("type") != "indicator") continue
            val match = STIX_PAT.find(obj.optString("pattern")) ?: continue
            val type = match.groupValues[1].lowercase()
            val field = match.groupValues[2].lowercase()
                .replace("'", "")
                .replace("\"", "")
                .replace("sha-256", "sha256")
                .replace("sha-1", "sha1")
            val value = match.groupValues[3]
            when {
                type == "domain-name" ->
                    addDom(IndicatorFilters.normDomain(value, structured = true, tlds = tlds))
                type == "ipv4-addr" || type == "ipv6-addr" ->
                    addIp(IndicatorFilters.normIp(value))
                type == "app" && field == "id" -> {
                    val pkg = value.trim()
                    if (IndicatorFilters.isPackageName(pkg)) {
                        packages[pkg] = IndicatorEntry(pkg, "amnesty", label, "CRITICAL")
                    }
                }
                type == "app" && field.startsWith("cert.") ->
                    IndicatorFilters.normCertHex(value)?.let { hex ->
                        certs[hex] = IndicatorEntry(hex, "amnesty", label, "CRITICAL")
                    }
                type == "file" && field.startsWith("hashes.") -> {
                    val hex = value.replace(Regex("""[^0-9a-fA-F]"""), "").lowercase()
                    hashes[hex.length]?.add(hex)
                }
                type == "url" -> {
                    val (d, ip) = IndicatorFilters.hostOfUrl(value, structured = false, tlds = tlds)
                    addDom(d)
                    addIp(ip)
                }
                // process / file paths / email-addr / android-property /
                // configuration-profile: excluded (no pack field).
                else -> Unit
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Échap stalkerware-indicators conversion (CC BY 4.0)
// ---------------------------------------------------------------------------

object EchapConverter {

    data class YamlApp(
        var name: String,
        var type: String = "stalkerware",
        val packages: MutableList<String> = mutableListOf(),
        val certificates: MutableList<String> = mutableListOf(),
        val websites: MutableList<String> = mutableListOf(),
        val distribution: MutableList<String> = mutableListOf(),
        val c2Domains: MutableList<String> = mutableListOf(),
        val c2Ips: MutableList<String> = mutableListOf(),
    )

    data class Result(
        val sha256Hashes: Set<String>,
        val packages: List<IndicatorEntry>,
        val certs: List<IndicatorEntry>,
        val domains: List<IndicatorEntry>,
        val ips: List<IndicatorEntry>,
        val appCount: Int,
    )

    /** Minimal parser for the fixed ioc.yaml / watchware.yaml schema. */
    fun parseYaml(text: String): List<YamlApp> {
        val apps = mutableListOf<YamlApp>()
        var current: YamlApp? = null
        var key: String? = null
        var subkey: String? = null
        val nameStart = Regex("""^- name\s*:""")
        val keyLine = Regex("""^([a-zA-Z0-9_]+):[ \t]*(.*)$""")
        for (raw in text.lineSequence()) {
            if (raw.isBlank() || raw.trimStart().startsWith("#")) continue
            val indent = raw.length - raw.trimStart().length
            val line = raw.trim()
            if (nameStart.containsMatchIn(line)) {
                val app = YamlApp(
                    name = line.substringAfter(":").trim().trim('\'', '"'),
                )
                apps += app
                current = app
                key = null
                subkey = null
                continue
            }
            val app = current ?: continue
            if (line.startsWith("- ") || line == "-") {
                val value = line.substring(1).trim()
                    .split(Regex("""\s+#"""))[0].trim().trim('\'', '"')
                when {
                    key == "c2" && subkey == "domains" -> app.c2Domains += value
                    key == "c2" && subkey == "ips" -> app.c2Ips += value
                    key == "packages" -> app.packages += value
                    key == "certificates" -> app.certificates += value
                    key == "websites" -> app.websites += value
                    key == "distribution" -> app.distribution += value
                }
                continue
            }
            val match = keyLine.matchEntire(line) ?: continue
            val k = match.groupValues[1]
            val v = match.groupValues[2].trim().trim('\'', '"')
            when {
                indent >= 4 && key == "c2" && k in setOf("domains", "ips", "ip") ->
                    subkey = if (k == "ip") "ips" else k
                k == "name" -> {
                    app.name = v
                    key = null
                    subkey = null
                }
                k == "type" -> {
                    if (v.isNotBlank()) app.type = v
                    key = null
                    subkey = null
                }
                k in setOf("packages", "certificates", "websites", "distribution", "names") -> {
                    key = k
                    subkey = null
                }
                k == "c2" -> {
                    key = "c2"
                    subkey = null
                }
                else -> {
                    key = k
                    subkey = null
                }
            }
        }
        return apps
    }

    fun extract(
        iocYaml: String?,
        watchwareYaml: String?,
        samplesCsv: String?,
        tlds: Set<String>,
    ): Result {
        val hashes = mutableSetOf<String>()
        val packages = linkedMapOf<String, IndicatorEntry>()
        val certs = linkedMapOf<String, IndicatorEntry>()
        val domLabels = linkedMapOf<String, String>()
        val ipLabels = linkedMapOf<String, String>()
        var appCount = 0

        fun addDom(domain: String?, label: String) {
            if (domain != null && domain !in domLabels) domLabels[domain] = label
        }

        fun addIp(ip: String?, label: String) {
            if (ip != null && ip !in ipLabels) ipLabels[ip] = label
        }

        fun addHost(raw: String, label: String) {
            val domain = IndicatorFilters.normDomain(raw, structured = true, tlds = tlds)
            if (domain != null) addDom(domain, label) else addIp(IndicatorFilters.normIp(raw), label)
        }

        for ((yamlText, defaultType) in listOf(iocYaml to "stalkerware", watchwareYaml to "watchware")) {
            if (yamlText == null) continue
            for (app in parseYaml(yamlText)) {
                appCount++
                val isWatch = app.type.lowercase() == "watchware" ||
                    (app.type.isBlank() && defaultType == "watchware")
                val severity = if (isWatch) "HIGH" else "CRITICAL"
                val kind = if (isWatch) "watchware" else "stalkerware"
                val baseLabel = "${app.name} $kind (Échap)"
                for (pkg in app.packages) {
                    val trimmed = pkg.trim()
                    if (IndicatorFilters.isPackageName(trimmed)) {
                        packages[trimmed] = IndicatorEntry(trimmed, "echap", baseLabel, severity)
                    }
                }
                for (cert in app.certificates) {
                    IndicatorFilters.normCertHex(cert)?.let { hex ->
                        certs[hex] = IndicatorEntry(hex, "echap", baseLabel, severity)
                    }
                }
                app.websites.forEach { addHost(it, "${app.name} $kind website (Échap)") }
                app.distribution.forEach { addHost(it, "${app.name} $kind distribution (Échap)") }
                app.c2Domains.forEach { addHost(it, "${app.name} $kind C2 (Échap)") }
                app.c2Ips.forEach { addIp(IndicatorFilters.normIp(it), "${app.name} $kind C2 (Échap)") }
            }
        }

        if (samplesCsv != null) {
            val lines = samplesCsv.lineSequence().toList()
            val header = lines.firstOrNull()?.split(",")?.map { it.trim() } ?: emptyList()
            val shaIdx = header.indexOf("SHA256")
            val pkgIdx = header.indexOf("Package Name")
            val certIdx = header.indexOf("Certificate")
            val appIdx = header.indexOf("App")
            for (line in lines.drop(1)) {
                if (line.isBlank()) continue
                val cols = splitCsvLine(line)
                fun col(idx: Int): String = if (idx in cols.indices) cols[idx].trim() else ""
                val sha = col(shaIdx).lowercase()
                if (sha.matches(Regex("[0-9a-f]{64}"))) hashes += sha
                val appName = col(appIdx).ifBlank { "stalkerware" }
                val pkg = col(pkgIdx)
                if (IndicatorFilters.isPackageName(pkg) && pkg !in packages) {
                    packages[pkg] = IndicatorEntry(pkg, "echap", "$appName stalkerware (Échap)", "CRITICAL")
                }
                IndicatorFilters.normCertHex(col(certIdx))?.let { hex ->
                    if (hex !in certs) {
                        certs[hex] = IndicatorEntry(hex, "echap", "$appName stalkerware (Échap)", "CRITICAL")
                    }
                }
            }
        }

        return Result(
            sha256Hashes = hashes,
            packages = packages.values.toList(),
            certs = certs.values.toList(),
            domains = domLabels.map { (value, label) -> IndicatorEntry(value, "echap", label, "HIGH") },
            ips = ipLabels.map { (value, label) -> IndicatorEntry(value, "echap", label, "HIGH") },
            appCount = appCount,
        )
    }

    private fun splitCsvLine(line: String): List<String> {
        val out = mutableListOf<String>()
        var current = StringBuilder()
        var inQuotes = false
        var i = 0
        while (i < line.length) {
            val c = line[i]
            when {
                inQuotes && c == '"' && i + 1 < line.length && line[i + 1] == '"' -> {
                    current.append('"')
                    i++
                }
                c == '"' -> inQuotes = !inQuotes
                c == ',' && !inQuotes -> {
                    out += current.toString()
                    current = StringBuilder()
                }
                else -> current.append(c)
            }
            i++
        }
        out += current.toString()
        return out
    }

    // -- YARA rule meta injection (port of split_yara_rules + inject_meta) ---

    private val RULE_START = Regex(
        """(?m)^[ \t]*(private[ \t]+)?(global[ \t]+)?rule[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::[ \t]*([A-Za-z0-9_ \t]+?))?[ \t]*\{""",
    )

    /** Splits a YARA source into (name, body) with lexer-safe spans. */
    fun splitYaraRules(text: String): List<Pair<String, String>> {
        val rules = mutableListOf<Pair<String, String>>()
        for (match in RULE_START.findAll(text)) {
            val start = match.range.first
            var i = match.range.last // at '{'
            var depth = 0
            var state = "normal"
            var lastSig = ""
            var j = i
            val n = text.length
            while (j < n) {
                val c = text[j]
                val next = if (j + 1 < n) text[j + 1] else ' '
                when (state) {
                    "normal" -> when {
                        c == '/' && next == '/' -> {
                            state = "line_comment"; j += 2; continue
                        }
                        c == '/' && next == '*' -> {
                            state = "block_comment"; j += 2; continue
                        }
                        c == '"' -> {
                            state = "string"; j += 1; continue
                        }
                        c == '/' && lastSig == "=" -> {
                            state = "regex"; j += 1; continue
                        }
                        c == '{' -> {
                            if (lastSig == "=") {
                                state = "hex"; j += 1; continue
                            }
                            depth += 1; j += 1; lastSig = "{"; continue
                        }
                        c == '}' -> {
                            depth -= 1; j += 1; lastSig = "}"
                            if (depth == 0) break
                            continue
                        }
                        else -> {
                            if (!c.isWhitespace()) lastSig = c.toString()
                            j += 1; continue
                        }
                    }
                    "string" -> {
                        if (c == '\\') {
                            j += 2; continue
                        }
                        if (c == '"') {
                            state = "normal"; lastSig = "\""
                        }
                        j += 1; continue
                    }
                    "regex" -> {
                        if (c == '\\') {
                            j += 2; continue
                        }
                        if (c == '/') {
                            state = "normal"; lastSig = "/"
                        }
                        j += 1; continue
                    }
                    "hex" -> {
                        if (c == '}') {
                            state = "normal"; lastSig = "}"
                        }
                        j += 1; continue
                    }
                    "line_comment" -> {
                        if (c == '\n') state = "normal"
                        j += 1; continue
                    }
                    "block_comment" -> {
                        if (c == '*' && next == '/') {
                            state = "normal"; j += 2; continue
                        }
                        j += 1; continue
                    }
                }
            }
            rules += match.groupValues[3] to text.substring(start, j)
        }
        return rules
    }

    private fun ruleMetaEntries(body: String): List<Pair<String, String>> {
        val metaBlock = Regex("""(?ms)^[ \t]*meta:[ \t]*\n(.*?)^[ \t]*(?:strings|condition):""")
            .find(body)?.groupValues?.get(1) ?: return emptyList()
        val entries = mutableListOf<Pair<String, String>>()
        for (line in metaBlock.lineSequence()) {
            val m = Regex("""^[ \t]*([A-Za-z0-9_]+)[ \t]*=[ \t]*(.+?)[ \t]*$""").matchEntire(line)
            if (m != null) entries += m.groupValues[1] to m.groupValues[2]
        }
        return entries
    }

    private fun yaraEscape(value: String): String =
        value.replace("\\", "\\\\").replace("\"", "\\\"")

    /** Returns the rule body with source/severity/description meta guaranteed. */
    fun injectMeta(
        body: String,
        source: String,
        severity: String,
        description: String,
        extra: List<Pair<String, String>> = emptyList(),
    ): String {
        val have = ruleMetaEntries(body).map { it.first.lowercase() }.toSet()
        val add = mutableListOf<Pair<String, String>>()
        if ("source" !in have) add += "source" to "\"$source\""
        if ("severity" !in have) add += "severity" to "\"$severity\""
        if ("description" !in have) add += "description" to "\"${yaraEscape(description)}\""
        for ((k, v) in extra) {
            if (k.lowercase() !in have) add += k to "\"${yaraEscape(v)}\""
        }
        if (add.isEmpty()) return body
        val addText = add.joinToString("") { (k, v) -> "        $k = $v\n" }
        val metaMatch = Regex("""(?m)^([ \t]*meta:[ \t]*\n)""").find(body)
        if (metaMatch != null) {
            return body.substring(0, metaMatch.range.last + 1) + addText +
                body.substring(metaMatch.range.last + 1)
        }
        val braceMatch = Regex("""\{[ \t]*\n""").find(body)
        if (braceMatch != null) {
            return body.substring(0, braceMatch.range.last + 1) + "\n    meta:\n" + addText +
                body.substring(braceMatch.range.last + 1)
        }
        return body
    }

    /** Échap rules.yar → meta-injected rule bodies joined as one text. */
    fun rulesWithMeta(rulesText: String): String {
        val bodies = splitYaraRules(rulesText).map { (name, body) ->
            injectMeta(
                body, "echap", "CRITICAL",
                "Échap stalkerware YARA rule '$name' (DEX string signature)",
                extra = listOf("source_file" to "rules.yar"),
            )
        }
        return bodies.joinToString("\n\n") { it.trim() }
    }
}

// ---------------------------------------------------------------------------
// Pack building
// ---------------------------------------------------------------------------

object PackBuilder {

    const val HASH_MAGIC = "ACPH"

    /**
     * Builds hashes.bin bytes in the Rust `acp-offline` layout: magic "ACPH",
     * then per section (SHA-256, SHA-1, MD5) a little-endian u32 count and
     * that many raw digests, sorted ascending and deduplicated (the parser
     * rejects non-ascending sections).
     */
    fun buildHashesBin(sha256: Set<String>, sha1: Set<String>, md5: Set<String>): ByteArray {
        val buffer = ByteArrayOutputStream()
        buffer.write(HASH_MAGIC.toByteArray(Charsets.US_ASCII))
        writeSection(buffer, sha256, 32)
        writeSection(buffer, sha1, 20)
        writeSection(buffer, md5, 16)
        return buffer.toByteArray()
    }

    private fun writeSection(out: ByteArrayOutputStream, hashes: Set<String>, byteLen: Int) {
        val decoded = hashes.mapNotNull { hexToBytes(it) }.filter { it.size == byteLen }
            .sortedWith { a, b -> compareBytes(a, b) }
            .distinctBy { it.toList() }
        out.write(decoded.size and 0xFF)
        out.write((decoded.size ushr 8) and 0xFF)
        out.write((decoded.size ushr 16) and 0xFF)
        out.write((decoded.size ushr 24) and 0xFF)
        decoded.forEach { out.write(it) }
    }

    private fun compareBytes(a: ByteArray, b: ByteArray): Int {
        for (i in a.indices) {
            val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (diff != 0) return diff
        }
        return 0
    }

    fun hexToBytes(hex: String): ByteArray? {
        if (hex.length % 2 != 0) return null
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(hex[i * 2], 16)
            val lo = Character.digit(hex[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private fun severityRank(severity: String): Int = when (severity.uppercase()) {
        "CRITICAL" -> 4
        "HIGH" -> 3
        "MEDIUM" -> 2
        "LOW" -> 1
        else -> 0
    }

    /**
     * Keyed merge for packages/certs: on cross-source conflict the higher
     * severity wins and the losing source is appended to the label.
     */
    fun mergeKeyed(entries: List<IndicatorEntry>): List<IndicatorEntry> {
        val byValue = linkedMapOf<String, IndicatorEntry>()
        for (entry in entries) {
            val key = entry.value.lowercase()
            val existing = byValue[key]
            if (existing == null) {
                byValue[key] = entry
            } else if (existing.source != entry.source) {
                val winner = if (severityRank(entry.severity) > severityRank(existing.severity)) {
                    entry
                } else {
                    existing
                }
                val loser = if (winner === entry) existing else entry
                byValue[key] = winner.copy(label = "${winner.label}; also ${loser.source}")
            }
        }
        return byValue.values.toList()
    }

    /**
     * Builds indicators.json in the Rust `acp-offline` shape: packages/certs
     * are objects keyed by value (with severity); domains/ips are arrays of
     * objects without a severity field (the engine applies its policy),
     * one entry per (value, source) for attribution.
     */
    fun buildIndicatorsJson(
        packages: List<IndicatorEntry>,
        certs: List<IndicatorEntry>,
        domains: List<IndicatorEntry>,
        ips: List<IndicatorEntry>,
    ): String {
        fun keyed(list: List<IndicatorEntry>): JSONObject {
            val obj = JSONObject()
            mergeKeyed(list).forEach { entry ->
                obj.put(entry.value, JSONObject().apply {
                    put("source", entry.source)
                    put("label", entry.label)
                    put("severity", entry.severity)
                })
            }
            return obj
        }
        fun netEntries(list: List<IndicatorEntry>, key: String): JSONArray {
            val array = JSONArray()
            list.distinctBy { "${it.value.lowercase()}|${it.source}" }.forEach { entry ->
                array.put(JSONObject().apply {
                    put(key, entry.value)
                    put("source", entry.source)
                    put("label", entry.label)
                })
            }
            return array
        }
        return JSONObject().apply {
            put("packages", keyed(packages))
            put("certs", keyed(certs))
            put("domains", netEntries(domains, "domain"))
            put("ips", netEntries(ips, "ip"))
        }.toString()
    }

    /**
     * Writes a complete pack into [dir] and returns its manifest. The caller
     * verifies the result with [OfflineDbManager.verifyPackDir] before
     * promotion.
     *
     * [trustedAppsJson] (v2.1.2 trusted-apps rule) rides in the
     * pack as `trusted-apps.json` with manifest SHA-256 coverage,
     * versioned with the pack; null/blank omits it (the runtime
     * loader then falls back to the bundled asset).
     */
    fun writePack(
        dir: File,
        packVersion: String,
        builtMs: Long,
        amarRulesText: String,
        contributions: List<SourceContribution>,
        noticesText: String,
        sha256Hex: (ByteArray) -> String,
        trustedAppsJson: String? = null,
    ): OfflineManifest {
        dir.mkdirs()
        dir.listFiles()?.forEach { it.deleteRecursively() }

        // rules.yar: Amar heuristics first, then source rules (Échap).
        val rulesBuilder = StringBuilder()
        rulesBuilder.appendLine("// Amar Security offline rules — built $builtMs")
        rulesBuilder.appendLine(amarRulesText.trim())
        contributions.forEach { contribution ->
            contribution.rulesText?.let { rules ->
                rulesBuilder.appendLine()
                rulesBuilder.appendLine("// ---- ${contribution.sourceName} (${contribution.license}) ----")
                rulesBuilder.appendLine(rules.trim())
            }
        }
        val rulesText = rulesBuilder.toString()

        val sha256 = contributions.flatMap { it.sha256Hashes }.toSet()
        val sha1 = contributions.flatMap { it.sha1Hashes }.toSet()
        val md5 = contributions.flatMap { it.md5Hashes }.toSet()
        val hashesBin = buildHashesBin(sha256, sha1, md5)

        val indicatorsJson = buildIndicatorsJson(
            packages = contributions.flatMap { it.packages },
            certs = contributions.flatMap { it.certs },
            domains = contributions.flatMap { it.domains },
            ips = contributions.flatMap { it.ips },
        )

        val files = linkedMapOf<String, ByteArray>(
            "rules.yar" to rulesText.toByteArray(Charsets.UTF_8),
            "hashes.bin" to hashesBin,
            "indicators.json" to indicatorsJson.toByteArray(Charsets.UTF_8),
            "NOTICES.txt" to noticesText.toByteArray(Charsets.UTF_8),
        )
        val trustedCount = trustedAppsJson?.takeIf { it.isNotBlank() }?.let { json ->
            files["trusted-apps.json"] = json.toByteArray(Charsets.UTF_8)
            runCatching {
                JSONObject(json).optJSONArray("entries")?.length() ?: 0
            }.getOrDefault(0)
        } ?: 0
        files.forEach { (name, bytes) -> File(dir, name).writeBytes(bytes) }

        val sources = mutableListOf(
            OfflineSourceMeta(
                id = "amar",
                name = "Amar Security heuristic rules",
                license = "Amar Security (bundled)",
                commit = "bundled",
                fetchedMs = builtMs,
                counts = mapOf(
                    "rules" to countYaraRules(amarRulesText),
                    "hashes" to 0, "packages" to 0, "certs" to 0, "domains" to 0, "ips" to 0,
                ),
            ),
        )
        if (trustedCount > 0) {
            sources += OfflineSourceMeta(
                id = "amar-trusted",
                name = "Amar Security trusted-apps list",
                license = "Amar Security (bundled)",
                commit = "bundled",
                fetchedMs = builtMs,
                counts = mapOf("trusted" to trustedCount),
            )
        }
        contributions.forEach { contribution ->
            sources += OfflineSourceMeta(
                id = contribution.sourceId,
                name = contribution.sourceName,
                license = contribution.license,
                commit = contribution.commit,
                fetchedMs = contribution.fetchedMs,
                counts = contribution.counts(),
            )
        }

        val fileHashes = files.mapValues { (_, bytes) -> sha256Hex(bytes) }
        val manifest = OfflineManifest(
            packVersion = packVersion,
            builtMs = builtMs,
            sources = sources,
            files = fileHashes,
        )
        File(dir, "manifest.json").writeText(manifestToJson(manifest))
        return manifest
    }

    fun manifestToJson(manifest: OfflineManifest): String {
        val sourcesArray = JSONArray()
        manifest.sources.forEach { source ->
            sourcesArray.put(JSONObject().apply {
                put("id", source.id)
                put("name", source.name)
                put("license", source.license)
                put("commit", source.commit)
                put("fetchedMs", source.fetchedMs)
                put("counts", JSONObject(source.counts))
            })
        }
        val filesJson = JSONObject()
        manifest.files.forEach { (name, sha) -> filesJson.put(name, sha) }
        return JSONObject().apply {
            put("packVersion", manifest.packVersion)
            put("builtMs", manifest.builtMs)
            put("sources", sourcesArray)
            put("files", filesJson)
        }.toString()
    }
}
