package com.appcontrol.pro.v2.engine

import com.appcontrol.pro.v2.domain.AppRef
import com.appcontrol.pro.v2.domain.Danger
import com.appcontrol.pro.v2.domain.DangerAction
import com.appcontrol.pro.v2.domain.DangerKind
import com.appcontrol.pro.v2.domain.DangerSeverity
import com.appcontrol.pro.v2.domain.InfoNote
import org.json.JSONArray
import org.json.JSONObject

/**
 * Trusted-apps rule (Jit, 8 Dec 2026 01:25 + clarification
 * 01:26): Google apps and trusted apps must NEVER be declared
 * threats for PERMISSIONS. "Google app" means Google's fully
 * official verified apps only.
 *
 * Trust is decided ONLY by (package + signing-certificate
 * SHA-256) match against the curated list shipped in the
 * offline DB pack (`trusted-apps.json`, manifest-verified;
 * sources in `offline-db-src/trusted/SOURCES.md`). Package
 * name, app label, or developer-name claims alone NEVER
 * qualify:
 *  - [TrustedVerdict.TRUSTED]: package matches and one of the
 *    installed app's signing-certificate SHA-256s equals an
 *    official cert for that package (per-package entry, or the
 *    Google rule: `com.google.*` / `com.android.*` signed with
 *    a Google cert).
 *  - [TrustedVerdict.SPOOF]: the package claims a trusted
 *    identity (list entry, or a Google namespace on a
 *    user-installed app) but the signer does not match. No
 *    exemption; normal rules apply and the impostor itself is
 *    flagged ([TrustedPolicy.spoofDanger]).
 *  - [TrustedVerdict.UNTRUSTED]: everything else, including
 *    unreadable certificates (fail-safe toward flagging, never
 *    toward exempting).
 *
 * Effects ([TrustedPolicy]): verified trusted apps are exempt
 * from permission-combination dangers; their behavior findings
 * become info-level [InfoNote]s (never threats, never score
 * deductions, never alerts). The malware exception is absolute:
 * a database/rule malware match flags ANY app — trusted status
 * never suppresses it.
 *
 * Relation to existing rules: system-app rules are unchanged
 * ([ThreatPolicy] still governs core/OEM presentation). The
 * device-admin allowlist ([AdminAllowlist]) is subsumed for
 * Google entries — cert-SHA-256 verification is stricter than
 * its signer-subject token check, and the engine's admin
 * allowlist check accepts a TRUSTED verdict too. OEM
 * find-my-phone entries stay on the allowlist (their certs are
 * not in the trusted list).
 *
 * Pure: no Android, no I/O (loading lives in
 * `TrustedAppsStore`), fully unit-tested.
 */
enum class TrustedVerdict { TRUSTED, SPOOF, UNTRUSTED }

/** One curated trusted app: official package + official signer cert(s). */
data class TrustedEntry(
    val packageName: String,
    /** Display name used in spoof warnings ("WhatsApp"). */
    val name: String,
    /** google / meta / microsoft / browser / payments / banking / commerce. */
    val category: String,
    /** Official signing-certificate SHA-256s (lowercase hex; rotation pairs included). */
    val certSha256s: Set<String>,
)

/**
 * The curated trusted list. Parsed from the pack's
 * `trusted-apps.json`; any parse failure yields [EMPTY] so a
 * corrupt list exempts nothing.
 */
class TrustedList(
    val entries: List<TrustedEntry>,
    /** Google's official signing-certificate SHA-256s. */
    val googleCertSha256s: Set<String>,
    /** Google package namespaces (dot-boundary prefixes, e.g. "com.google"). */
    val googlePrefixes: List<String>,
    val listVersion: String,
) {
    private val byPackage: Map<String, TrustedEntry> =
        entries.associateBy { it.packageName }

    fun entryFor(packageName: String): TrustedEntry? = byPackage[packageName]

    /** True when [packageName] sits under a Google namespace. */
    fun isGooglePackage(packageName: String): Boolean =
        googlePrefixes.any { prefix ->
            packageName == prefix || packageName.startsWith("$prefix.")
        }


    /**
     * The trust decision for one installed app. [certSha256s]
     * are the app's signing-certificate SHA-256s (all certs,
     * rotation history included). [isSystemApp] matters only
     * for the Google-namespace spoof signal: AOSP/OEM platform
     * system apps legitimately carry non-Google certs, so a
     * system app under a Google namespace with a non-Google
     * signer is UNTRUSTED (system-app policy governs), while a
     * user-installed one is an impostor (SPOOF).
     */
    fun verdictFor(
        packageName: String,
        certSha256s: Set<String>,
        isSystemApp: Boolean,
    ): TrustedVerdict {
        val certs = certSha256s.mapNotNull { normalizeCert(it) }.toSet()
        val entry = byPackage[packageName]
        if (entry != null) {
            if (certs.isEmpty()) return TrustedVerdict.UNTRUSTED
            // Google-namespace entries also accept the general
            // Google certs, so a future rotation onto a standard
            // Google key still verifies.
            val accepted = if (isGooglePackage(packageName)) {
                entry.certSha256s + googleCertSha256s
            } else {
                entry.certSha256s
            }
            if (certs.any { it in accepted }) return TrustedVerdict.TRUSTED
            // A SYSTEM app carrying a trusted package name with a
            // non-official signer is the OEM's shipped build of
            // that component (OEMs sign platform/Google-package
            // preloads with their platform key) — not an
            // impostor. The impostor vector is a user-installed
            // app claiming the identity. System apps fall to
            // system-app policy (UNTRUSTED), never SPOOF
            // (v2.1.4: Vivo preloads — Files, Play Music,
            // Passpoint, Edge Gallery — were listed as
            // "impostor" dangers).
            return if (isSystemApp) {
                TrustedVerdict.UNTRUSTED
            } else {
                TrustedVerdict.SPOOF
            }
        }
        if (isGooglePackage(packageName)) {
            if (certs.isEmpty()) return TrustedVerdict.UNTRUSTED
            if (certs.any { it in googleCertSha256s }) return TrustedVerdict.TRUSTED
            return if (isSystemApp) TrustedVerdict.UNTRUSTED else TrustedVerdict.SPOOF
        }
        return TrustedVerdict.UNTRUSTED
    }

    companion object {
        val EMPTY = TrustedList(emptyList(), emptySet(), emptyList(), "")

        /** Lowercase 64-hex cert, or null when malformed (never matches). */
        fun normalizeCert(raw: String): String? {
            val cert = raw.trim().lowercase()
            return cert.takeIf {
                it.length == 64 && it.all { ch -> ch in '0'..'9' || ch in 'a'..'f' }
            }
        }

        /**
         * Parses `trusted-apps.json`. Tolerant per entry (a bad
         * entry is skipped, never fatal); a wholly unparseable
         * document yields [EMPTY].
         */
        fun parse(json: String): TrustedList = runCatching {
            val root = JSONObject(json)
            val googleCerts = root.optJSONArray("googleCertSha256")
                .toCertSet()
            val prefixes = root.optJSONArray("googlePrefixes")
                .toStringList()
                .map { it.trim().trimEnd('.') }
                .filter { it.isNotEmpty() }
            val entries = mutableListOf<TrustedEntry>()
            val entriesArray = root.optJSONArray("entries")
            if (entriesArray != null) {
                for (i in 0 until entriesArray.length()) {
                    val obj = entriesArray.optJSONObject(i) ?: continue
                    val pkg = obj.optString("package").trim()
                    val certs = obj.optJSONArray("certSha256").toCertSet()
                    if (pkg.isEmpty() || certs.isEmpty()) continue
                    entries += TrustedEntry(
                        packageName = pkg,
                        name = obj.optString("name").ifBlank { pkg },
                        category = obj.optString("category"),
                        certSha256s = certs,
                    )
                }
            }
            TrustedList(
                entries = entries.distinctBy { it.packageName },
                googleCertSha256s = googleCerts,
                googlePrefixes = prefixes,
                listVersion = root.optString("listVersion"),
            )
        }.getOrDefault(EMPTY)

        private fun JSONArray?.toCertSet(): Set<String> {
            if (this == null) return emptySet()
            val out = mutableSetOf<String>()
            for (i in 0 until length()) {
                normalizeCert(optString(i))?.let(out::add)
            }
            return out
        }

        private fun JSONArray?.toStringList(): List<String> {
            if (this == null) return emptyList()
            return List(length()) { optString(it) }
        }
    }
}

/**
 * Applies the trusted-apps rule to a danger list: permission
 * exemptions + behavior→info conversion for verified trusted
 * apps, spoof dangers for impostors, malware always kept.
 */
object TrustedPolicy {

    /** Permission/special-access kinds a verified trusted app is exempt from. */
    val PERMISSION_EXEMPT_KINDS: Set<DangerKind> = setOf(
        DangerKind.SENSITIVE_COMBO,
        DangerKind.ACCESSIBILITY_ACTIVE,
        DangerKind.DEVICE_ADMIN_ACTIVE,
    )

    /** Behavior kinds that become info notes (never threats) for trusted apps. */
    val BEHAVIOR_INFO_KINDS: Set<DangerKind> = setOf(
        DangerKind.EXCESS_NOTIFICATIONS,
        DangerKind.EXCESS_BG_DATA,
        DangerKind.EXCESS_BG_BATTERY,
        DangerKind.BEHAVIOR_ANOMALY,
    )

    /**
     * SIDELOADED_RISK sub-cases that are permission/quality
     * findings (exempt for trusted apps). Integrity signals
     * (`certdrift-`, `threat-`) are NOT exempt: a trusted app
     * whose cert changed or that matches the local threat list
     * stays flagged.
     */
    val EXEMPT_SIDELOAD_PREFIXES: List<String> = listOf(
        "sideload-", "debuggable-", "exported-", "oldsdk-",
    )

    data class Outcome(
        val dangers: List<Danger>,
        val infoNotes: List<InfoNote>,
    )

    /**
     * Filters [dangers] by trust verdict and adds spoof dangers
     * for [spoofCandidates] (apps to check for impostors; pass
     * every scanned app so a spoof with no other danger still
     * flags). [verdictOf] is consulted per app (cache inside
     * the caller or rely on the per-call cache here).
     * [trustedNameOf] names the impersonated app for spoof
     * wording (list entry name, or null → "a Google app").
     *
     * Kept for trusted apps (never exempt): every malware match
     * ([ThreatCategoryClassifier.isMalware] — OFFLINE_MALWARE,
     * KNOWN_SPYWARE, KNOWN_STALKERWARE, strong feed matches,
     * local threat-list matches), NETWORK_THREAT_FEED
     * destination findings, FLAGGED_COUNTRY, HIDDEN_APP, and
     * cert-drift integrity signals. The rule exempts
     * *permission* threats; network/malware evidence is not a
     * permission finding.
     */
    fun apply(
        dangers: List<Danger>,
        spoofCandidates: List<AppRef>,
        verdictOf: (AppRef) -> TrustedVerdict,
        trustedNameOf: (String) -> String?,
    ): Outcome {
        val verdictCache = mutableMapOf<String, TrustedVerdict>()
        fun verdict(app: AppRef): TrustedVerdict =
            verdictCache.getOrPut(app.packageName) { verdictOf(app) }

        val kept = mutableListOf<Danger>()
        val notes = mutableListOf<InfoNote>()
        for (danger in dangers) {
            val app = danger.app
            if (app == null || verdict(app) != TrustedVerdict.TRUSTED) {
                kept += danger
                continue
            }
            when {
                danger.kind in PERMISSION_EXEMPT_KINDS -> Unit // exempt: never a threat
                danger.kind == DangerKind.SIDELOADED_RISK &&
                    EXEMPT_SIDELOAD_PREFIXES.any { danger.id.startsWith(it) } -> Unit
                danger.kind in BEHAVIOR_INFO_KINDS -> notes += infoNoteFor(danger)
                else -> kept += danger // malware / network / integrity: always kept
            }
        }

        // Spoof dangers: impostors flag even with no other finding.
        val existingIds = kept.map { it.id }.toSet()
        for (app in spoofCandidates) {
            if (verdict(app) != TrustedVerdict.SPOOF) continue
            val spoof = spoofDanger(app, trustedNameOf(app.packageName))
            if (spoof.id !in existingIds) kept += spoof
        }
        // v2.1.3: permission findings leave this boundary capped at
        // HIGH (red is malware-DB only), whoever produced them.
        return Outcome(PermissionSeverityCap.cappedAll(kept), notes.distinctBy { it.id })
    }

    /** Behavior danger → info note (trusted apps only). */
    fun infoNoteFor(danger: Danger): InfoNote = InfoNote(
        id = "info-${danger.id}",
        packageName = danger.app?.packageName ?: "",
        appLabel = danger.app?.label ?: "",
        title = danger.title,
        reason = danger.reason,
        evidence = danger.evidence,
        sourceKind = danger.kind,
        // Checker 1 D-1 (Role 2): structured facts for
        // localized plain rendering; English stays fallback.
        permissionRisk = danger.permissionRisk,
        targetPermissions = danger.targetPermissions,
        evidenceFacts = danger.evidenceFacts,
    )

    /**
     * The impostor danger: trusted package name, wrong signer.
     * WARNING category (not a database malware match), HIGH
     * severity — a fake banking/messaging app is dangerous even
     * before it matches a malware fingerprint. If it also
     * matches the malware DB, the malware danger lists beside
     * it in the MALWARE category.
     */
    fun spoofDanger(app: AppRef, trustedName: String?): Danger {
        val impersonated = trustedName ?: "a Google app"
        return Danger(
            id = "spoof-${app.packageName}",
            app = app,
            kind = DangerKind.SIDELOADED_RISK,
            severity = DangerSeverity.HIGH,
            title = "Impostor app detected",
            reason = "${app.label} uses the package name of $impersonated " +
                "but is not signed with its official certificate. " +
                "It is not the real $impersonated — do not sign in or " +
                "enter passwords or payment details in it.",
            evidence = "This app uses the same identity as the real $impersonated, " +
                "but its signing certificate is different — it is not the genuine app.",
            action = DangerAction.DISABLE_APP,
            evidenceFacts = com.appcontrol.pro.v2.domain.EvidenceFacts(
                impersonatedName = impersonated,
            ),
        )
    }
}

/** JSON persistence for [InfoNote] lists (scan_reports.info_notes_json). */
object InfoNoteCodec {

    fun encode(notes: List<InfoNote>): String {
        val array = JSONArray()
        for (note in notes) {
            array.put(
                JSONObject().apply {
                    put("id", note.id)
                    put("pkg", note.packageName)
                    put("label", note.appLabel)
                    put("title", note.title)
                    put("reason", note.reason)
                    put("evidence", note.evidence)
                    put("kind", note.sourceKind.name)
                    // D-7 residual round 2: EvidenceFacts JSON
                    // so rehydrated notes keep localized details.
                    put(
                        "efacts",
                        EvidenceFactsCodec.encode(note.evidenceFacts)
                            ?: JSONObject.NULL,
                    )
                },
            )
        }
        return array.toString()
    }

    /** Tolerant decode: malformed rows are skipped, never fatal. */
    fun decode(json: String?): List<InfoNote> = runCatching {
        val array = JSONArray(json ?: "[]")
        val out = mutableListOf<InfoNote>()
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            val kind = runCatching {
                DangerKind.valueOf(obj.optString("kind"))
            }.getOrNull() ?: continue
            val id = obj.optString("id")
            if (id.isBlank()) continue
            out += InfoNote(
                id = id,
                packageName = obj.optString("pkg"),
                appLabel = obj.optString("label"),
                title = obj.optString("title"),
                reason = obj.optString("reason"),
                evidence = obj.optString("evidence"),
                sourceKind = kind,
                evidenceFacts = obj.optString("efacts")
                    .takeIf { it.isNotBlank() && it != "null" }
                    ?.let { EvidenceFactsCodec.decode(it) },
            )
        }
        out
    }.getOrDefault(emptyList())
}
