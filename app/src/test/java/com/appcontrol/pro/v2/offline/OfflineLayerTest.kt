package com.appcontrol.pro.v2.offline

import com.appcontrol.pro.v2.data.ApkHashing
import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * v2.1 offline layer tests: pack format (must match the Rust parser),
 * pack verification/rollback inputs, upstream converters, and the
 * verdict → danger mapping.
 */
class OfflineLayerTest {

    @get:Rule
    val tmp = TemporaryFolder()

    // -- hashes.bin layout ---------------------------------------------------

    @Test
    fun `hashes bin uses rust layout - LE counts sorted deduped`() {
        val sha256 = setOf("ff".repeat(32), "00".repeat(32), "11".repeat(32))
        val sha1 = setOf("ab".repeat(20))
        val md5 = emptySet<String>()
        val bytes = PackBuilder.buildHashesBin(sha256, sha1, md5)

        assertEquals("ACPH", String(bytes.copyOfRange(0, 4), Charsets.US_ASCII))
        val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        buffer.position(4)
        assertEquals(3, buffer.int)
        val first = ByteArray(32).also { buffer.get(it) }
        assertTrue(first.all { it == 0.toByte() }) // 00… sorts first
        buffer.position(buffer.position() + 64)
        assertEquals(1, buffer.int)
        buffer.position(buffer.position() + 20)
        assertEquals(0, buffer.int)
        assertEquals(bytes.size, buffer.position()) // no trailing bytes
    }

    @Test
    fun `indicators json uses rust shape - keyed packages and certs`() {
        val json = JSONObject(
            PackBuilder.buildIndicatorsJson(
                packages = listOf(IndicatorEntry("com.evil.app", "echap", "Evil", "CRITICAL")),
                certs = listOf(IndicatorEntry("ab".repeat(20), "amnesty", "Spy", "CRITICAL")),
                domains = listOf(IndicatorEntry("c2.example", "eset", "Fam", "HIGH")),
                ips = listOf(IndicatorEntry("203.0.113.7", "eset", "Fam", "HIGH")),
            ),
        )
        val packages = json.getJSONObject("packages")
        assertEquals("echap", packages.getJSONObject("com.evil.app").getString("source"))
        assertEquals("CRITICAL", packages.getJSONObject("com.evil.app").getString("severity"))
        val certs = json.getJSONObject("certs")
        assertEquals("amnesty", certs.getJSONObject("ab".repeat(20)).getString("source"))
        val domains = json.getJSONArray("domains")
        assertEquals("c2.example", domains.getJSONObject(0).getString("domain"))
        // Domain/IP entries carry no severity field; the engine applies policy.
        assertFalse(domains.getJSONObject(0).has("severity"))
        val ips = json.getJSONArray("ips")
        assertEquals("203.0.113.7", ips.getJSONObject(0).getString("ip"))
    }

    // -- pack verification ----------------------------------------------------

    private fun writeValidPack(dir: File): OfflineManifest {
        val contributions = listOf(
            SourceContribution(
                sourceId = "eset",
                sourceName = "ESET",
                license = "BSD-2-Clause",
                commit = "abc",
                fetchedMs = 1L,
                sha256Hashes = setOf("11".repeat(32)),
                domains = listOf(IndicatorEntry("c2.example", "eset", "Fam", "HIGH")),
            ),
        )
        return PackBuilder.writePack(
            dir = dir,
            packVersion = "test-1",
            builtMs = 123L,
            amarRulesText = "rule Amar_Test { condition: true }",
            contributions = contributions,
            noticesText = "notices",
            sha256Hex = { bytes -> ApkHashing.sha256Hex(bytes) },
        )
    }

    @Test
    fun `valid pack verifies`() {
        val dir = tmp.newFolder("pack")
        writeValidPack(dir)
        val manifest = OfflineDbManager.verifyPackDir(dir)
        assertNotNull(manifest)
        assertEquals("test-1", manifest!!.packVersion)
    }

    @Test
    fun `tampered pack file fails verification`() {
        val dir = tmp.newFolder("pack")
        writeValidPack(dir)
        File(dir, "rules.yar").appendText("\n// tampered")
        assertNull(OfflineDbManager.verifyPackDir(dir))
    }

    @Test
    fun `missing pack file fails verification`() {
        val dir = tmp.newFolder("pack")
        writeValidPack(dir)
        File(dir, "hashes.bin").delete()
        assertNull(OfflineDbManager.verifyPackDir(dir))
    }

    @Test
    fun `empty pack fails verification`() {
        val dir = tmp.newFolder("pack")
        PackBuilder.writePack(
            dir = dir,
            packVersion = "empty",
            builtMs = 1L,
            amarRulesText = "",
            contributions = emptyList(),
            noticesText = "n",
            sha256Hex = { bytes -> ApkHashing.sha256Hex(bytes) },
        )
        // Amar source contributes 0 rules here and no other signatures exist.
        assertNull(OfflineDbManager.verifyPackDir(dir))
    }

    // -- converters -----------------------------------------------------------

    @Test
    fun `amnesty converter parses stix app cert domain and hash patterns`() {
        val bundle = """
        {"type":"bundle","objects":[
          {"type":"indicator","pattern":"[domain-name:value='c2.example']"},
          {"type":"indicator","pattern":"[file:hashes.'SHA-256' = '${"a".repeat(64)}']"},
          {"type":"indicator","pattern":"[app:id = 'com.spy.app']"},
          {"type":"indicator","pattern":"[app:cert.sha1 = '${"B".repeat(40)}']"},
          {"type":"indicator","pattern":"[process:name = 'evilproc']"}
        ]}
        """.trimIndent()
        val files = mapOf("top/2021-07-18_nso/malware.stix2" to bundle)
        val result = AmnestyConverter.extract(files, IndicatorFilters.FALLBACK_TLDS)
        assertEquals(1, result.domains.size)
        assertEquals("c2.example", result.domains[0].value)
        assertEquals("Pegasus spyware (NSO Group)", result.domains[0].label)
        assertEquals(setOf("a".repeat(64)), result.sha256Hashes)
        assertEquals(1, result.packages.size)
        assertEquals("com.spy.app", result.packages[0].value)
        assertEquals("CRITICAL", result.packages[0].severity)
        assertEquals(1, result.certs.size)
        assertEquals("b".repeat(40), result.certs[0].value)
    }

    @Test
    fun `echap converter parses yaml with watchware severity and c2`() {
        val ioc = """
        - name: TheTruthSpy
          type: stalkerware
          packages:
          - com.apspy.app
          - com.mxspy
          certificates:
          - 31A6ECECD97CF39BC4126B8745CD94A7C30BF81C
          websites:
          - copy9.com
          c2:
            domains:
            - c2.thetruthspy.example
            ips:
            - 203.0.113.5
          ios_bundles:
          - com.ios.bundle
        """.trimIndent()
        val watchware = """
        - name : Life360
          type: watchware
          packages:
          - com.life360.android.safetymapd
        """.trimIndent()
        val result = EchapConverter.extract(ioc, watchware, null, IndicatorFilters.FALLBACK_TLDS)
        assertEquals(3, result.packages.size)
        assertEquals("CRITICAL", result.packages.first { it.value == "com.mxspy" }.severity)
        assertEquals("HIGH", result.packages.first { it.value == "com.life360.android.safetymapd" }.severity)
        assertTrue(result.packages.none { it.value == "com.ios.bundle" })
        assertEquals(1, result.certs.size)
        assertEquals("31a6ececd97cf39bc4126b8745cd94a7c30bf81c", result.certs[0].value)
        assertTrue(result.domains.any { it.value == "copy9.com" })
        assertTrue(result.domains.any { it.value == "c2.thetruthspy.example" })
        assertEquals(listOf("203.0.113.5"), result.ips.map { it.value })
    }

    @Test
    fun `echap samples csv adds hashes packages and certs`() {
        val csv = """
        SHA256,Package Name,Certificate,Version,App
        ${"c".repeat(64)},com.sample.spy,${"D".repeat(40)},1.0,SampleSpy
        """.trimIndent()
        val result = EchapConverter.extract(null, null, csv, IndicatorFilters.FALLBACK_TLDS)
        assertEquals(setOf("c".repeat(64)), result.sha256Hashes)
        assertEquals("com.sample.spy", result.packages[0].value)
        assertEquals("d".repeat(40), result.certs[0].value)
    }

    @Test
    fun `eset family filter keeps android families and drops desktop traps`() {
        fun entries(readme: String?): List<Map.Entry<String, String>> =
            if (readme == null) emptyList()
            else listOf(object : Map.Entry<String, String> {
                override val key: String = "top/fam/README.adoc"
                override val value: String = readme
            })
        val byFamily = mapOf(
            "aridspy" to entries("Android spyware"),
            "newfam" to entries("Android RAT"),
            "xdspy" to entries("Android mentioned but Win32"),
            "dazzlespy" to entries("macOS"),
            "turla" to entries("Windows backdoor"),
            "unknown" to entries(null),
        )
        val included = EsetConverter.includedFamilies(byFamily)
        assertTrue("aridspy" in included)
        assertTrue("newfam" in included)
        assertFalse("xdspy" in included)
        assertFalse("dazzlespy" in included)
        assertFalse("turla" in included)
        assertFalse("unknown" in included)
    }

    @Test
    fun `eset hash list parser validates hex length`() {
        val text = """
        ${"a".repeat(64)}
        not-a-hash
        ${"b".repeat(63)}
        ${"C".repeat(64)}  trailing comment
        """.trimIndent()
        val hashes = EsetConverter.parseHashList(text, 64)
        assertEquals(setOf("a".repeat(64), "c".repeat(64)), hashes)
    }

    @Test
    fun `eset misp json extracts typed domains ips and hashes`() {
        val misp = """
        {"Event":{"Attribute":[
          {"type":"domain","value":"C2.Badhost.com"},
          {"type":"ip-dst","value":"203.0.113.9"},
          {"type":"url","value":"https://bad.badhost.net/path"},
          {"type":"sha256","value":"${"d".repeat(64)}"},
          {"type":"domain|ip","value":"combo.badhost.org|198.51.100.4"}
        ]}}
        """.trimIndent()
        val result = EsetConverter.parseJson(misp, IndicatorFilters.FALLBACK_TLDS)
        assertTrue("c2.badhost.com" in result.domains)
        assertTrue("bad.badhost.net" in result.domains)
        assertTrue("combo.badhost.org" in result.domains)
        assertTrue("203.0.113.9" in result.ips)
        assertTrue("198.51.100.4" in result.ips)
        assertEquals(setOf("d".repeat(64)), result.hashes[64])
    }

    @Test
    fun `free text filters reject detection names and benign hosts`() {
        val tlds = IndicatorFilters.FALLBACK_TLDS
        assertNull(IndicatorFilters.normDomain("Agent.ABNX", structured = false, tlds = tlds))
        assertNull(IndicatorFilters.normDomain("evil.github.com", structured = false, tlds = tlds))
        assertNull(IndicatorFilters.normDomain("file.pdb", structured = false, tlds = tlds))
        assertNull(IndicatorFilters.normDomain("host.local", structured = false, tlds = tlds))
        assertEquals(
            "c2.badhost.com",
            IndicatorFilters.normDomain("hxxp://c2[.]badhost[.]com/path", structured = false, tlds = tlds),
        )
        // Structured mode: curated subdomains of platforms stay allowed.
        assertEquals(
            "evil.github.com",
            IndicatorFilters.normDomain("evil.github.com", structured = true, tlds = tlds),
        )
        assertNull(IndicatorFilters.normDomain("github.com", structured = true, tlds = tlds))
    }

    @Test
    fun `ip filter rejects private and version-like tokens`() {
        assertNull(IndicatorFilters.normIp("192.168.1.1"))
        assertNull(IndicatorFilters.normIp("10.0.0.5"))
        assertNull(IndicatorFilters.normIp("127.0.0.1"))
        assertEquals("203.0.113.9", IndicatorFilters.normIp("203.0.113.9"))
    }

    @Test
    fun `echap rules meta injection adds source severity description`() {
        val rules = """
        rule snoopza : stalkerware {
            strings:
                ${'$'}a = "snoopza"
            condition:
                ${'$'}a
        }
        """.trimIndent()
        val injected = EchapConverter.rulesWithMeta(rules)
        assertTrue(injected.contains("source = \"echap\""))
        assertTrue(injected.contains("severity = \"CRITICAL\""))
        assertTrue(injected.contains("description ="))
        assertEquals(1, countYaraRules(injected))
    }

    @Test
    fun `keyed merge keeps higher severity and notes losing source`() {
        val merged = PackBuilder.mergeKeyed(
            listOf(
                IndicatorEntry("com.x", "echap", "Watch", "HIGH"),
                IndicatorEntry("com.x", "amnesty", "Spy", "CRITICAL"),
            ),
        )
        assertEquals(1, merged.size)
        assertEquals("CRITICAL", merged[0].severity)
        assertTrue(merged[0].label.contains("echap"))
    }

    // -- danger mapping ---------------------------------------------------------

    private fun app(pkg: String = "com.example.app") = AppRef(
        packageName = pkg,
        label = "Example",
        uid = 10001,
        isSystem = false,
        versionCode = 1L,
        installer = null,
        firstInstallMs = 0L,
        lastUpdateMs = 0L,
        hasLauncher = true,
    )

    @Test
    fun `amnesty match becomes critical known spyware danger`() {
        val verdict = OfflineVerdict(
            packageName = "com.example.app",
            sha256 = "11".repeat(32),
            matches = listOf(
                OfflineMatch("amnesty", "package", "com.example.app", DangerSeverity.CRITICAL, "Pegasus"),
            ),
            scannedMs = 1L,
            error = null,
        )
        val dangers = OfflineDangerMapping.dangersFor(app(), verdict)
        assertEquals(1, dangers.size)
        assertEquals(DangerKind.KNOWN_SPYWARE, dangers[0].kind)
        assertEquals(DangerSeverity.CRITICAL, dangers[0].severity)
    }

    @Test
    fun `echap match becomes critical stalkerware danger`() {
        val verdict = OfflineVerdict(
            packageName = "com.example.app",
            sha256 = "11".repeat(32),
            matches = listOf(
                OfflineMatch("echap", "cert", "ab".repeat(20), DangerSeverity.CRITICAL, "TheTruthSpy"),
            ),
            scannedMs = 1L,
            error = null,
        )
        val dangers = OfflineDangerMapping.dangersFor(app(), verdict)
        assertEquals(DangerKind.KNOWN_STALKERWARE, dangers[0].kind)
        assertEquals(DangerSeverity.CRITICAL, dangers[0].severity)
    }

    @Test
    fun `watchware match stays high with consent guidance`() {
        val verdict = OfflineVerdict(
            packageName = "com.life360.android.safetymapd",
            sha256 = "11".repeat(32),
            matches = listOf(
                OfflineMatch("echap", "package", "com.life360.android.safetymapd", DangerSeverity.HIGH, "Life360"),
            ),
            scannedMs = 1L,
            error = null,
        )
        val dangers = OfflineDangerMapping.dangersFor(app("com.life360.android.safetymapd"), verdict)
        assertEquals(DangerKind.KNOWN_STALKERWARE, dangers[0].kind)
        assertEquals(DangerSeverity.HIGH, dangers[0].severity)
        assertTrue(dangers[0].title.contains("consent", ignoreCase = true))
    }

    @Test
    fun `hash match is critical malware, yara keeps rule severity`() {
        val hashVerdict = OfflineVerdict(
            packageName = "com.example.app",
            sha256 = "11".repeat(32),
            matches = listOf(
                OfflineMatch("eset", "hash", "11".repeat(32), DangerSeverity.HIGH, "aridspy sample"),
            ),
            scannedMs = 1L,
            error = null,
        )
        val hashDangers = OfflineDangerMapping.dangersFor(app(), hashVerdict)
        assertEquals(DangerKind.OFFLINE_MALWARE, hashDangers[0].kind)
        assertEquals(DangerSeverity.CRITICAL, hashDangers[0].severity)

        val yaraVerdict = OfflineVerdict(
            packageName = "com.example.app",
            sha256 = "22".repeat(32),
            matches = listOf(
                OfflineMatch("amar", "yara", "Amar_Android_CryptoMiner", DangerSeverity.HIGH, "stratum"),
            ),
            scannedMs = 1L,
            error = null,
        )
        val yaraDangers = OfflineDangerMapping.dangersFor(app(), yaraVerdict)
        assertEquals(DangerSeverity.HIGH, yaraDangers[0].severity)
    }

    @Test
    fun `offline danger evidence carries source rule and apk sha256`() {
        val sha = "11".repeat(32)
        val verdict = OfflineVerdict(
            packageName = "com.example.app",
            sha256 = sha,
            matches = listOf(
                OfflineMatch("eset", "hash", sha, DangerSeverity.HIGH, "aridspy sample"),
                OfflineMatch("amar", "yara", "Amar_Android_CryptoMiner", DangerSeverity.HIGH, "stratum"),
                OfflineMatch("amnesty", "package", "com.example.app", DangerSeverity.CRITICAL, "Pegasus"),
            ),
            scannedMs = 1L,
            error = null,
        )
        val dangers = OfflineDangerMapping.dangersFor(app(), verdict)
        assertEquals(2, dangers.size)
        for (danger in dangers) {
            // Threat Details must show WHAT matched: source DB, match
            // kind, rule/indicator, and the matched APK fingerprint.
            assertTrue("evidence blank for ${danger.kind}", danger.evidence.isNotBlank())
            assertTrue("sha missing for ${danger.kind}", danger.evidence.contains("SHA-256): $sha"))
        }
        val malware = dangers.first { it.kind == DangerKind.OFFLINE_MALWARE }
        assertTrue(malware.evidence.contains("ESET (exact file match"))
        assertTrue(malware.evidence.contains("Amar rules (pattern match: Amar_Android_CryptoMiner)"))
        val spyware = dangers.first { it.kind == DangerKind.KNOWN_SPYWARE }
        assertTrue(spyware.evidence.contains("Amnesty (match: com.example.app)"))
    }

    @Test
    fun `clean and errored verdicts produce no dangers`() {
        val clean = OfflineVerdict("com.example.app", "11".repeat(32), emptyList(), 1L, null)
        assertTrue(OfflineDangerMapping.dangersFor(app(), clean).isEmpty())
        val errored = OfflineVerdict("com.example.app", "11".repeat(32), emptyList(), 1L, "timeout")
        assertTrue(OfflineDangerMapping.dangersFor(app(), errored).isEmpty())
    }

    @Test
    fun `contribution json round trips`() {
        val contribution = SourceContribution(
            sourceId = "echap",
            sourceName = "Échap",
            license = "CC BY 4.0",
            commit = "xyz",
            fetchedMs = 42L,
            rulesText = "rule R { condition: true }",
            sha256Hashes = setOf("11".repeat(32)),
            packages = listOf(IndicatorEntry("com.evil", "echap", "Evil", "CRITICAL")),
        )
        val restored = SourceContribution.fromJson(contribution.toJson())
        assertEquals(contribution.sourceId, restored.sourceId)
        assertEquals(contribution.sha256Hashes, restored.sha256Hashes)
        assertEquals(contribution.packages, restored.packages)
        assertEquals(1, restored.ruleCount)
    }
}
