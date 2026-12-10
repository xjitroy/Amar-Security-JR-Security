//! Offline malware detection engine for Amar Security v2.1.
//!
//! Loads a versioned DB pack (`manifest.json`, `rules.yar`, `hashes.bin`,
//! `indicators.json`) and provides:
//! - YARA-X scanning of APK files (whole-file mmap scan + decompressed
//!   `classes*.dex` and `AndroidManifest.xml` entry scans) with per-target
//!   timeout budgets and match caps,
//! - known-malware hash lookup (SHA-256/SHA-1/MD5),
//! - spyware/stalkerware indicator matching (package, signing cert),
//! - network destination matching (domain suffix + IP/CIDR).
//!
//! Execution mode: YARA-X compiles rule conditions to WebAssembly and
//! runs them under wasmtime. This crate enables wasmtime's **Pulley
//! interpreter** (`yara-x/pulley` feature → `config.target("pulley64")`
//! in yara-x's engine config). Pulley never maps executable memory, so
//! it works under Android's W^X / SELinux `execmem` policy for
//! targetSdk 29+ apps, where the Cranelift JIT's executable mappings
//! can be denied. The speed cost is limited to rule-condition
//! evaluation; pattern search (Aho-Corasick) stays native Rust.
//! Cranelift has no 32-bit ARM host backend, so on armeabi-v7a the
//! YARA engine is compiled out and only hash/indicator matching runs;
//! [`PackInfo::engine_available`] reports this honestly.
//!
//! Memory discipline: APK files are hashed in 64 KiB streaming chunks
//! and whole-file YARA scans use wasmtime-side mmap (`scan_file`), so a
//! large APK is never read fully into RAM. Decompressed zip entries are
//! capped at [`MAX_ENTRY_BYTES`].

pub mod hashset;
pub mod indicators;

use hashset::HashSet;
use indicators::{IndicatorHit, Indicators};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Whether the YARA-X engine is compiled into this build.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub const YARA_COMPILED: bool = true;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub const YARA_COMPILED: bool = false;

/// Maximum decompressed size of a single zip entry we will scan in RAM.
pub const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum rule matches collected from one scanned buffer.
pub const MAX_MATCHES_PER_BUFFER: usize = 20;
/// Maximum matches kept in one verdict.
pub const MAX_MATCHES_TOTAL: usize = 100;
/// Maximum pattern matches tracked per pattern. Evidence only needs the
/// first match, but rule conditions may count matches (`#pattern >= N`),
/// so the cap must stay well above realistic count thresholds — a small
/// cap would silently break count-based rules. 1000 bounds match-storage
/// memory while preserving count semantics for any sane rule.
#[cfg_attr(not(any(target_arch = "aarch64", target_arch = "x86_64")), allow(dead_code))]
const MAX_MATCHES_PER_PATTERN: usize = 1000;
/// Default per-target scan budget when the caller passes 0.
pub const DEFAULT_TIMEOUT_MS: u64 = 2000;

#[derive(Debug, Clone)]
pub struct ScanTarget {
    pub package: String,
    pub apk_paths: Vec<PathBuf>,
    /// Caller-provided SHA-256 of the base APK (hex, may be empty).
    pub sha256: String,
    pub cert_sha256: Option<String>,
    /// Optional SHA-1 cert fingerprint; some indicator sources key certs
    /// by SHA-1, which cannot be derived from the SHA-256 fingerprint.
    pub cert_sha1: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineMatch {
    /// "eset" | "amnesty" | "echap" | "amar" | "offline-db" (hash hits;
    /// hashes.bin merges sources without per-entry attribution)
    pub source: String,
    /// "yara" | "hash" | "package" | "cert" | "domain" | "ip"
    pub match_kind: String,
    pub rule_or_indicator: String,
    /// CRITICAL | HIGH | MEDIUM | LOW
    pub severity: String,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineVerdict {
    pub package: String,
    pub sha256: String,
    pub matches: Vec<OfflineMatch>,
    pub scanned_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackCounts {
    pub rules: usize,
    pub rules_skipped: usize,
    pub hashes_sha256: usize,
    pub hashes_sha1: usize,
    pub hashes_md5: usize,
    pub packages: usize,
    pub certs: usize,
    pub domains: usize,
    pub ips: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackInfo {
    pub version: String,
    pub built_ms: i64,
    pub counts: PackCounts,
    pub engine_available: bool,
    pub engine_note: String,
}

#[derive(Debug, Default, Deserialize)]
struct Manifest {
    #[serde(default, rename = "packVersion", alias = "version")]
    pack_version: String,
    #[serde(default, rename = "builtMs")]
    built_ms: i64,
    #[serde(default)]
    files: HashMap<String, String>,
}

/// Loaded offline detection engine. Immutable after [`OfflineEngine::load`];
/// `scan_apk` creates a fresh YARA scanner per call.
pub struct OfflineEngine {
    version: String,
    built_ms: i64,
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    rules: Option<yara_x::Rules>,
    rules_count: usize,
    rules_skipped: usize,
    hashes: HashSet,
    indicators: Indicators,
    engine_available: bool,
    engine_note: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn parse_hex_digest<const N: usize>(hex_str: &str) -> Option<[u8; N]> {
    let cleaned: String = hex_str
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase();
    if cleaned.len() != N * 2 {
        return None;
    }
    let bytes = hex::decode(cleaned).ok()?;
    bytes.try_into().ok()
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

fn normalize_severity(value: Option<&str>, default: &str) -> String {
    let candidate = value
        .map(|v| v.trim().to_ascii_uppercase())
        .filter(|v| severity_rank(v) > 0)
        .unwrap_or_else(|| default.to_string());
    candidate
}

/// Severity policy: an explicit severity (rule meta or per-indicator
/// `severity`) always wins — the pack deliberately marks Échap
/// *watchware* indicators (overt parental-control tools) HIGH, and
/// forcing those to CRITICAL would false-alarm legitimate apps. Only
/// when no explicit severity exists do spyware (amnesty) and
/// stalkerware (echap) sources floor to CRITICAL; everything else
/// uses the caller's default.
fn resolve_severity(source: &str, explicit: Option<&str>, default: &str) -> String {
    if let Some(explicit) = explicit {
        if severity_rank(&explicit.trim().to_ascii_uppercase()) > 0 {
            return normalize_severity(Some(explicit), default);
        }
    }
    if source == "amnesty" || source == "echap" {
        "CRITICAL".to_string()
    } else {
        default.to_string()
    }
}

#[cfg_attr(not(any(target_arch = "aarch64", target_arch = "x86_64")), allow(dead_code))]
fn normalize_source(value: Option<&str>, default: &str) -> String {
    value
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

#[cfg_attr(not(any(target_arch = "aarch64", target_arch = "x86_64")), allow(dead_code))]
fn is_dex_entry_name(name: &str) -> bool {
    if name.contains('/') {
        return false;
    }
    let Some(stem) = name.strip_suffix(".dex") else {
        return false;
    };
    if stem == "classes" {
        return true;
    }
    match stem.strip_prefix("classes") {
        Some(rest) => !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

struct FileDigests {
    sha256: [u8; 32],
    sha1: Option<[u8; 20]>,
    md5: Option<[u8; 16]>,
}

/// Stream-hash a file in 64 KiB chunks. Returns `Err("timeout")` when the
/// deadline/cancel flag trips mid-file so callers can stop cooperatively.
fn hash_file_streaming(
    path: &Path,
    want_sha1: bool,
    want_md5: bool,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<FileDigests, String> {
    let mut file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h256 = Sha256::new();
    let mut h1 = want_sha1.then(sha1::Sha1::new);
    let mut hm = want_md5.then(md5::Md5::new);
    let mut chunk = [0u8; 64 * 1024];
    let mut chunks = 0u64;
    loop {
        if chunks % 16 == 0 && (cancel.load(Ordering::Relaxed) || Instant::now() >= deadline) {
            return Err("timeout".to_string());
        }
        let n = file
            .read(&mut chunk)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h256.update(&chunk[..n]);
        if let Some(h) = h1.as_mut() {
            use sha1::Digest as _;
            h.update(&chunk[..n]);
        }
        if let Some(h) = hm.as_mut() {
            use md5::Digest as _;
            h.update(&chunk[..n]);
        }
        chunks += 1;
    }
    Ok(FileDigests {
        sha256: h256.finalize().into(),
        sha1: h1.map(|h| {
            use sha1::Digest as _;
            h.finalize().into()
        }),
        md5: hm.map(|h| {
            use md5::Digest as _;
            h.finalize().into()
        }),
    })
}

impl OfflineEngine {
    /// Load a DB pack directory. Reads `manifest.json` (required),
    /// verifies every file listed in the manifest against its recorded
    /// SHA-256, compiles (or cache-loads) `rules.yar`, and loads
    /// `hashes.bin` + `indicators.json`. Missing data files degrade to
    /// empty components; corrupt data files are hard errors so the
    /// caller can keep the previous pack.
    pub fn load(pack_dir: &Path) -> Result<OfflineEngine, String> {
        let manifest_path = pack_dir.join("manifest.json");
        let manifest_raw = std::fs::read_to_string(&manifest_path)
            .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
        let manifest: Manifest =
            serde_json::from_str(&manifest_raw).map_err(|e| format!("manifest.json: {e}"))?;

        // Integrity: every file the manifest lists must exist and hash-match.
        for (name, expected) in &manifest.files {
            let path = pack_dir.join(name);
            let bytes = std::fs::read(&path)
                .map_err(|e| format!("pack file {name} listed in manifest unreadable: {e}"))?;
            let actual = sha256_hex(&bytes);
            if !actual.eq_ignore_ascii_case(expected.trim()) {
                return Err(format!(
                    "pack file {name} hash mismatch: manifest {expected}, actual {actual}"
                ));
            }
        }

        let hashes = match std::fs::read(pack_dir.join("hashes.bin")) {
            Ok(bytes) => HashSet::from_bytes(&bytes).map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashSet::empty(),
            Err(e) => return Err(format!("read hashes.bin: {e}")),
        };

        let indicators = match std::fs::read_to_string(pack_dir.join("indicators.json")) {
            Ok(raw) => Indicators::from_json(&raw)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Indicators::empty(),
            Err(e) => return Err(format!("read indicators.json: {e}")),
        };

        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        let (rules, rules_count, rules_skipped, engine_available, engine_note) =
            load_rules(pack_dir)?;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        let (rules_count, rules_skipped, engine_available, engine_note) = (
            0usize,
            0usize,
            false,
            "YARA engine unavailable on this 32-bit CPU architecture; \
             hash and indicator matching only."
                .to_string(),
        );

        Ok(OfflineEngine {
            version: if manifest.pack_version.trim().is_empty() {
                "unknown".to_string()
            } else {
                manifest.pack_version
            },
            built_ms: manifest.built_ms,
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
            rules,
            rules_count,
            rules_skipped,
            hashes,
            indicators,
            engine_available,
            engine_note,
        })
    }

    pub fn info(&self) -> PackInfo {
        PackInfo {
            version: self.version.clone(),
            built_ms: self.built_ms,
            counts: PackCounts {
                rules: self.rules_count,
                rules_skipped: self.rules_skipped,
                hashes_sha256: self.hashes.sha256_count(),
                hashes_sha1: self.hashes.sha1_count(),
                hashes_md5: self.hashes.md5_count(),
                packages: self.indicators.package_count(),
                certs: self.indicators.cert_count(),
                domains: self.indicators.domain_count(),
                ips: self.indicators.ip_count(),
            },
            engine_available: self.engine_available,
            engine_note: self.engine_note.clone(),
        }
    }

    /// Scan one app (base + split APKs). `timeout_ms` is the total budget
    /// for the target (0 = [`DEFAULT_TIMEOUT_MS`]); each buffer scan gets
    /// the remaining budget as its YARA scanner timeout. Partial results
    /// are returned with `error` set when the budget runs out.
    pub fn scan_apk(&self, target: &ScanTarget, timeout_ms: u64) -> OfflineVerdict {
        self.scan_apk_cancellable(target, timeout_ms, &AtomicBool::new(false))
    }

    /// Like [`OfflineEngine::scan_apk`], with a cooperative cancel flag
    /// checked between files, zip entries and hash chunks.
    pub fn scan_apk_cancellable(
        &self,
        target: &ScanTarget,
        timeout_ms: u64,
        cancel: &AtomicBool,
    ) -> OfflineVerdict {
        let started = Instant::now();
        let budget = if timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            timeout_ms
        };
        let deadline = started + Duration::from_millis(budget);

        let mut matches: Vec<OfflineMatch> = Vec::new();
        let mut seen: HashMap<(String, String, String), usize> = HashMap::new();
        let mut errors: Vec<String> = Vec::new();
        let mut timed_out = false;

        let push_match = |m: OfflineMatch,
                              matches: &mut Vec<OfflineMatch>,
                              seen: &mut HashMap<(String, String, String), usize>| {
            let key = (
                m.source.clone(),
                m.match_kind.clone(),
                m.rule_or_indicator.clone(),
            );
            if let Some(&idx) = seen.get(&key) {
                // Same finding in another location: extend evidence once.
                let existing = &mut matches[idx];
                if !existing.evidence.contains(&m.evidence) {
                    existing.evidence =
                        truncate_chars(&format!("{}; {}", existing.evidence, m.evidence), 400);
                }
                return;
            }
            if matches.len() >= MAX_MATCHES_TOTAL {
                return;
            }
            seen.insert(key, matches.len());
            matches.push(m);
        };

        // 1) Package / cert indicators (no file access needed).
        if let Some(hit) = self.indicators.match_package(&target.package) {
            push_match(
                indicator_match(&hit, "package", &target.package, "CRITICAL"),
                &mut matches,
                &mut seen,
            );
        }
        if let Some(cert) = target.cert_sha256.as_deref() {
            if let Some(hit) = self.indicators.match_cert_sha256(cert) {
                push_match(
                    indicator_match(&hit, "cert", &hit.indicator.clone(), "CRITICAL"),
                    &mut matches,
                    &mut seen,
                );
            }
        }
        if let Some(cert) = target.cert_sha1.as_deref() {
            if let Some(hit) = self.indicators.match_cert_sha1(cert) {
                push_match(
                    indicator_match(&hit, "cert", &hit.indicator.clone(), "CRITICAL"),
                    &mut matches,
                    &mut seen,
                );
            }
        }

        // 2) Provided SHA-256 hash lookup (before touching files).
        let provided_sha256 = parse_hex_digest::<32>(&target.sha256);
        let mut hash_hit_sha256 = false;
        if let Some(digest) = provided_sha256 {
            if self.hashes.contains_sha256(&digest) {
                hash_hit_sha256 = true;
                push_match(
                    hash_match("SHA-256", &hex::encode(digest), "reported APK hash"),
                    &mut matches,
                    &mut seen,
                );
            }
        }

        // 3) Per-file hashing + YARA scans.
        let mut computed_sha256: Option<String> = None;
        let mut hash_hit_sha1 = false;
        let mut hash_hit_md5 = false;

        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        let mut scanner = self.rules.as_ref().map(|rules| {
            let mut s = yara_x::Scanner::new(rules);
            s.max_matches_per_pattern(MAX_MATCHES_PER_PATTERN);
            s.fast_scan(true);
            s
        });
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        let mut scanner: Option<()> = None;

        for path in &target.apk_paths {
            if cancel.load(Ordering::Relaxed) {
                errors.push("scan cancelled".to_string());
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            if !path.exists() {
                errors.push(format!("APK file not found: {}", path.display()));
                continue;
            }

            // Streaming hashes for this file.
            match hash_file_streaming(
                path,
                self.hashes.sha1_count() > 0,
                self.hashes.md5_count() > 0,
                deadline,
                cancel,
            ) {
                Ok(digests) => {
                    if computed_sha256.is_none() {
                        computed_sha256 = Some(hex::encode(digests.sha256));
                    }
                    if !hash_hit_sha256 && self.hashes.contains_sha256(&digests.sha256) {
                        hash_hit_sha256 = true;
                        push_match(
                            hash_match(
                                "SHA-256",
                                &hex::encode(digests.sha256),
                                &format!("file {}", path.display()),
                            ),
                            &mut matches,
                            &mut seen,
                        );
                    }
                    if !hash_hit_sha1 {
                        if let Some(d) = digests.sha1 {
                            if self.hashes.contains_sha1(&d) {
                                hash_hit_sha1 = true;
                                push_match(
                                    hash_match(
                                        "SHA-1",
                                        &hex::encode(d),
                                        &format!("file {}", path.display()),
                                    ),
                                    &mut matches,
                                    &mut seen,
                                );
                            }
                        }
                    }
                    if !hash_hit_md5 {
                        if let Some(d) = digests.md5 {
                            if self.hashes.contains_md5(&d) {
                                hash_hit_md5 = true;
                                push_match(
                                    hash_match(
                                        "MD5",
                                        &hex::encode(d),
                                        &format!("file {}", path.display()),
                                    ),
                                    &mut matches,
                                    &mut seen,
                                );
                            }
                        }
                    }
                }
                Err(e) if e == "timeout" => {
                    timed_out = true;
                    break;
                }
                Err(e) => {
                    errors.push(e);
                    continue;
                }
            }

            // YARA scans for this file.
            #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
            {
                if let Some(scanner) = scanner.as_mut() {
                    if self.rules_count > 0 {
                        let outcome = self.scan_one_file_yara(
                            scanner,
                            path,
                            deadline,
                            cancel,
                            &mut matches,
                            &mut seen,
                            &mut errors,
                        );
                        if outcome == ScanOutcome::TimedOut {
                            timed_out = true;
                            break;
                        }
                    }
                }
            }
            #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
            {
                let _ = &mut scanner;
            }
        }

        if timed_out {
            errors.push(format!(
                "timeout after {budget}ms (partial scan; results may be incomplete)"
            ));
        }

        OfflineVerdict {
            package: target.package.clone(),
            sha256: if !target.sha256.trim().is_empty() {
                target.sha256.trim().to_ascii_lowercase()
            } else {
                computed_sha256.unwrap_or_default()
            },
            matches,
            scanned_ms: started.elapsed().as_millis() as u64,
            error: if errors.is_empty() {
                None
            } else {
                Some(truncate_chars(&errors.join("; "), 600))
            },
        }
    }

    /// All destination indicators for the firewall blocklist:
    /// (domains, IP/CIDR texts).
    pub fn destination_indicators(&self) -> (Vec<String>, Vec<String>) {
        self.indicators.destination_lists()
    }

    /// Match a network destination against domain/IP indicators.
    pub fn match_destination(&self, host: Option<&str>, ip: &str) -> Vec<OfflineMatch> {
        let mut out = Vec::new();
        if let Some(host) = host {
            for hit in self.indicators.match_host(host) {
                out.push(OfflineMatch {
                    severity: resolve_severity(&hit.source, hit.severity.as_deref(), "HIGH"),
                    source: hit.source.clone(),
                    match_kind: "domain".to_string(),
                    rule_or_indicator: hit.indicator.clone(),
                    evidence: truncate_chars(
                        &format!(
                            "host {} matches known-bad domain {}{}",
                            indicators::normalize_host(host),
                            hit.indicator,
                            label_suffix(&hit)
                        ),
                        300,
                    ),
                });
            }
        }
        for hit in self.indicators.match_ip(ip) {
            out.push(OfflineMatch {
                severity: resolve_severity(&hit.source, hit.severity.as_deref(), "HIGH"),
                source: hit.source.clone(),
                match_kind: "ip".to_string(),
                rule_or_indicator: hit.indicator.clone(),
                evidence: truncate_chars(
                    &format!(
                        "IP {} matches known-bad indicator {}{}",
                        ip.trim(),
                        hit.indicator,
                        label_suffix(&hit)
                    ),
                    300,
                ),
            });
        }
        out
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    #[allow(clippy::too_many_arguments)]
    fn scan_one_file_yara(
        &self,
        scanner: &mut yara_x::Scanner<'_>,
        path: &Path,
        deadline: Instant,
        cancel: &AtomicBool,
        matches: &mut Vec<OfflineMatch>,
        seen: &mut HashMap<(String, String, String), usize>,
        errors: &mut Vec<String>,
    ) -> ScanOutcome {
        let file_label = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());

        // Whole-file scan via mmap (scan_file): covers stored zip entries,
        // native libraries and any plain-file target without loading the
        // APK into RAM.
        match self.run_scanner_file(scanner, deadline, path) {
            Ok(found) => {
                self.merge_yara_matches(found, &file_label, matches, seen);
            }
            Err(ScanFailure::Timeout) => return ScanOutcome::TimedOut,
            Err(ScanFailure::Other(e)) => {
                errors.push(format!("whole-file scan {file_label}: {e}"));
            }
        }

        // Decompressed entry scans (dex entries are often deflated, so the
        // whole-file scan cannot see their content patterns).
        let Ok(file) = File::open(path) else {
            return ScanOutcome::Done;
        };
        let Ok(mut archive) = zip::ZipArchive::new(file) else {
            return ScanOutcome::Done; // Not a zip: whole-file scan already covered it.
        };
        for i in 0..archive.len() {
            if cancel.load(Ordering::Relaxed) {
                errors.push("scan cancelled".to_string());
                return ScanOutcome::Done;
            }
            if Instant::now() >= deadline {
                return ScanOutcome::TimedOut;
            }
            let Ok(mut entry) = archive.by_index(i) else {
                continue;
            };
            let name = entry.name().to_string();
            if !is_dex_entry_name(&name) && name != "AndroidManifest.xml" {
                continue;
            }
            if entry.size() > MAX_ENTRY_BYTES {
                errors.push(format!(
                    "skipped oversized entry {name} ({} bytes)",
                    entry.size()
                ));
                continue;
            }
            let mut bytes = Vec::with_capacity(entry.size() as usize);
            let read_result = entry
                .by_ref()
                .take(MAX_ENTRY_BYTES + 1)
                .read_to_end(&mut bytes);
            if read_result.is_err() || bytes.len() as u64 > MAX_ENTRY_BYTES {
                errors.push(format!("could not read entry {name}"));
                continue;
            }
            match self.run_scanner_bytes(scanner, deadline, &bytes) {
                Ok(found) => {
                    self.merge_yara_matches(found, &name, matches, seen);
                }
                Err(ScanFailure::Timeout) => return ScanOutcome::TimedOut,
                Err(ScanFailure::Other(e)) => {
                    errors.push(format!("entry scan {name}: {e}"));
                }
            }
        }
        ScanOutcome::Done
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn arm_scanner(
        &self,
        scanner: &mut yara_x::Scanner<'_>,
        deadline: Instant,
    ) -> Result<(), ScanFailure> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ScanFailure::Timeout);
        }
        scanner.set_timeout(remaining);
        Ok(())
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn run_scanner_file(
        &self,
        scanner: &mut yara_x::Scanner<'_>,
        deadline: Instant,
        path: &Path,
    ) -> Result<Vec<YaraHit>, ScanFailure> {
        self.arm_scanner(scanner, deadline)?;
        match scanner.scan_file(path) {
            Ok(results) => Ok(extract_yara_hits(&results)),
            Err(yara_x::ScanError::Timeout) => Err(ScanFailure::Timeout),
            Err(e) => Err(ScanFailure::Other(e.to_string())),
        }
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn run_scanner_bytes(
        &self,
        scanner: &mut yara_x::Scanner<'_>,
        deadline: Instant,
        bytes: &[u8],
    ) -> Result<Vec<YaraHit>, ScanFailure> {
        self.arm_scanner(scanner, deadline)?;
        match scanner.scan(bytes) {
            Ok(results) => Ok(extract_yara_hits(&results)),
            Err(yara_x::ScanError::Timeout) => Err(ScanFailure::Timeout),
            Err(e) => Err(ScanFailure::Other(e.to_string())),
        }
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    fn merge_yara_matches(
        &self,
        hits: Vec<YaraHit>,
        location: &str,
        matches: &mut Vec<OfflineMatch>,
        seen: &mut HashMap<(String, String, String), usize>,
    ) {
        for hit in hits.into_iter().take(MAX_MATCHES_PER_BUFFER) {
            let evidence = match &hit.pattern_evidence {
                Some(p) => format!("{location}: {p}"),
                None => format!("{location}: rule condition matched"),
            };
            let evidence = match &hit.description {
                Some(d) if !d.is_empty() => format!("{evidence} — {d}"),
                _ => evidence,
            };
            let m = OfflineMatch {
                severity: resolve_severity(&hit.source, hit.severity.as_deref(), "HIGH"),
                source: hit.source.clone(),
                match_kind: "yara".to_string(),
                rule_or_indicator: hit.rule.clone(),
                evidence: truncate_chars(&evidence, 400),
            };
            let key = (
                m.source.clone(),
                m.match_kind.clone(),
                m.rule_or_indicator.clone(),
            );
            if let Some(&idx) = seen.get(&key) {
                let existing = &mut matches[idx];
                if !existing.evidence.contains(location) {
                    existing.evidence = truncate_chars(
                        &format!("{}; also matched in {location}", existing.evidence),
                        400,
                    );
                }
                continue;
            }
            if matches.len() >= MAX_MATCHES_TOTAL {
                return;
            }
            seen.insert(key, matches.len());
            matches.push(m);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(target_arch = "aarch64", target_arch = "x86_64")), allow(dead_code))]
enum ScanOutcome {
    Done,
    TimedOut,
}

#[cfg_attr(not(any(target_arch = "aarch64", target_arch = "x86_64")), allow(dead_code))]
enum ScanFailure {
    Timeout,
    Other(String),
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
struct YaraHit {
    rule: String,
    source: String,
    severity: Option<String>,
    description: Option<String>,
    pattern_evidence: Option<String>,
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
fn meta_value_string(value: &yara_x::MetaValue<'_>) -> String {
    match value {
        yara_x::MetaValue::String(s) => s.to_string(),
        yara_x::MetaValue::Bytes(b) => b.to_string(),
        yara_x::MetaValue::Integer(i) => i.to_string(),
        yara_x::MetaValue::Float(f) => f.to_string(),
        yara_x::MetaValue::Bool(b) => b.to_string(),
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
fn extract_yara_hits(results: &yara_x::ScanResults<'_, '_>) -> Vec<YaraHit> {
    let mut hits = Vec::new();
    for rule in results.matching_rules() {
        let mut source: Option<String> = None;
        let mut severity: Option<String> = None;
        let mut description: Option<String> = None;
        for (key, value) in rule.metadata() {
            match key {
                "source" => source = Some(meta_value_string(&value)),
                "severity" => severity = Some(meta_value_string(&value)),
                "description" => description = Some(meta_value_string(&value)),
                _ => {}
            }
        }
        let mut pattern_evidence: Option<String> = None;
        for pattern in rule.patterns() {
            let mut it = pattern.matches();
            if let Some(first) = it.next() {
                let count = 1 + it.count();
                pattern_evidence = Some(format!(
                    "pattern {} matched at offset {} ({} match{})",
                    pattern.identifier(),
                    first.range().start,
                    count,
                    if count == 1 { "" } else { "es" }
                ));
                break;
            }
        }
        hits.push(YaraHit {
            rule: rule.identifier().to_string(),
            source: normalize_source(source.as_deref(), "amar"),
            severity,
            description,
            pattern_evidence,
        });
        if hits.len() >= MAX_MATCHES_PER_BUFFER {
            break;
        }
    }
    hits
}

/// Compile `rules.yar` or load the serialized-rules cache keyed by the
/// SHA-256 of the rules source. A cache deserialize failure falls back
/// to recompiling. Individual bad rules are skipped (counted in
/// `rules_skipped`); a pack whose rules all fail is a hard error.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
fn load_rules(
    pack_dir: &Path,
) -> Result<(Option<yara_x::Rules>, usize, usize, bool, String), String> {
    let rules_path = pack_dir.join("rules.yar");
    let source_bytes = match std::fs::read(&rules_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let empty = yara_x::Compiler::new().build();
            return Ok((
                Some(empty),
                0,
                0,
                true,
                "YARA engine ready (Pulley interpreter); pack contains no rules.yar.".to_string(),
            ));
        }
        Err(e) => return Err(format!("read rules.yar: {e}")),
    };

    let rules_sha = sha256_hex(&source_bytes);
    let cache_path = pack_dir
        .join("cache")
        .join(format!("rules-{rules_sha}.bin"));

    if let Ok(cache_bytes) = std::fs::read(&cache_path) {
        if let Ok(rules) = yara_x::Rules::deserialize(&cache_bytes) {
            let count = rules.iter().len();
            return Ok((
                Some(rules),
                count,
                0,
                true,
                "YARA engine ready (Pulley interpreter); compiled-rules cache loaded."
                    .to_string(),
            ));
        }
        // Corrupt/stale cache: fall through to recompile.
    }

    let source = String::from_utf8(source_bytes)
        .map_err(|e| format!("rules.yar is not valid UTF-8: {e}"))?;
    let mut compiler = yara_x::Compiler::new();
    // add_source returns Result<&mut Self, _>; collapse it to a bool so
    // the mutable borrow ends before we inspect errors / build.
    let add_failed = compiler.add_source(source.as_str()).is_err();
    let compile_errors = compiler.errors().len();
    let first_error = compiler
        .errors()
        .first()
        .map(|e| e.to_string())
        .unwrap_or_default();
    let rules = compiler.build();
    let count = rules.iter().len();

    if count == 0 && !source.trim().is_empty() && add_failed {
        return Err(format!(
            "rules.yar failed to compile (0 usable rules): {}",
            truncate_chars(&first_error, 400)
        ));
    }

    // Best-effort cache write; failure only costs a recompile next load.
    if let Ok(serialized) = rules.serialize() {
        if let Some(parent) = cache_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&cache_path, serialized);
    }

    let note = if compile_errors > 0 {
        format!(
            "YARA engine ready (Pulley interpreter); {compile_errors} rule compile error(s) skipped."
        )
    } else {
        "YARA engine ready (Pulley interpreter).".to_string()
    };
    Ok((Some(rules), count, compile_errors, true, note))
}

fn label_suffix(hit: &IndicatorHit) -> String {
    if hit.label.trim().is_empty() {
        String::new()
    } else {
        format!(" ({})", hit.label.trim())
    }
}

fn indicator_match(hit: &IndicatorHit, kind: &str, subject: &str, default_severity: &str) -> OfflineMatch {
    let evidence = match kind {
        "package" => format!(
            "package {subject} is a known {} indicator{}",
            hit.source,
            label_suffix(hit)
        ),
        "cert" => format!(
            "signing certificate {subject} is a known {} indicator{}",
            hit.source,
            label_suffix(hit)
        ),
        _ => format!("{kind} {subject} matches {}{}", hit.indicator, label_suffix(hit)),
    };
    OfflineMatch {
        severity: resolve_severity(&hit.source, hit.severity.as_deref(), default_severity),
        source: hit.source.clone(),
        match_kind: kind.to_string(),
        rule_or_indicator: hit.indicator.clone(),
        evidence: truncate_chars(&evidence, 300),
    }
}

fn hash_match(algorithm: &str, digest_hex: &str, subject: &str) -> OfflineMatch {
    // hashes.bin merges ESET + Amnesty + Échap sample hashes without
    // per-entry attribution, so hash hits carry the neutral source id
    // "offline-db" rather than claiming a single upstream source.
    OfflineMatch {
        source: "offline-db".to_string(),
        match_kind: "hash".to_string(),
        rule_or_indicator: format!("{algorithm}:{digest_hex}"),
        severity: "CRITICAL".to_string(),
        evidence: format!(
            "{subject} {algorithm} {digest_hex} is in the known-malware hash set"
        ),
    }
}

pub fn crate_version() -> &'static str {
    CRATE_VERSION
}
