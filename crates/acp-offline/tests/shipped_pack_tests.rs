//! Authoritative compile + false-positive gate against the SHIPPED
//! offline DB pack (`app/src/main/assets/offline-db/`) and the rules
//! curation fixtures (`hidden_files/v2/offline-rules/fixtures/`).
//!
//! Asserts:
//! - the shipped pack loads with all 25 rules compiled (13 Amar +
//!   12 Échap), zero skipped — this is the proof the Échap rules
//!   compile under yara-x with this crate's feature set;
//! - every fixture produces exactly the expected rule set
//!   (positives fire their Amar rule, negatives fire nothing —
//!   including no Échap rule firing on any fixture);
//! - shipped indicator severities survive end-to-end (Échap watchware
//!   HIGH stays HIGH, stalkerware CRITICAL stays CRITICAL);
//! - shipped hash set parses with the manifest's counts.
//!
//! Skips (with a printed note) when the pack/fixtures are absent, e.g.
//! in a bare crate checkout; in this repo both exist and the gate runs.

use acp_offline::{OfflineEngine, ScanTarget};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn pack_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../app/src/main/assets/offline-db")
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../hidden_files/v2/offline-rules/fixtures")
}

fn load_shipped() -> Option<OfflineEngine> {
    let pack = pack_dir();
    if !pack.join("manifest.json").exists() {
        eprintln!("shipped pack missing at {pack:?}; skipping shipped-pack gate");
        return None;
    }
    // Load from a temp copy: OfflineEngine::load writes its
    // compiled-rules cache under the pack dir, and the APK assets
    // tree must not accumulate a cache/ directory.
    let copy = std::env::temp_dir().join(format!(
        "acp-offline-shipped-pack-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&copy);
    std::fs::create_dir_all(&copy).unwrap();
    for entry in std::fs::read_dir(&pack).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), copy.join(entry.file_name())).unwrap();
        }
    }
    Some(OfflineEngine::load(&copy).expect("shipped pack must load"))
}

#[test]
fn shipped_pack_compiles_all_25_rules() {
    let Some(engine) = load_shipped() else { return };
    let info = engine.info();
    println!(
        "shipped pack {}: rules={} skipped={} hashes(sha256={}, sha1={}, md5={}) packages={} certs={} domains={} ips={}",
        info.version,
        info.counts.rules,
        info.counts.rules_skipped,
        info.counts.hashes_sha256,
        info.counts.hashes_sha1,
        info.counts.hashes_md5,
        info.counts.packages,
        info.counts.certs,
        info.counts.domains,
        info.counts.ips,
    );
    // v2.1.2: pack 2026.12.08-1 adds trusted-apps.json (counts below
    // unchanged — the trusted list is not an engine count).
    // v2.1.3: pack 2026.12.08-2 adds 4 verified trusted-signer
    // entries (MyJio, BookMyShow, Muse, Amazon India; 40 total).
    assert_eq!(info.version, "2026.12.08-2");
    assert!(info.engine_available);
    assert_eq!(
        info.counts.rules, 25,
        "all 25 shipped rules (13 Amar + 12 Échap) must compile"
    );
    assert_eq!(
        info.counts.rules_skipped, 0,
        "no shipped rule may be skipped: {}",
        info.engine_note
    );
    // Manifest totals: sha256 177+273+3228, sha1 209, md5 177.
    assert_eq!(info.counts.hashes_sha256, 3678);
    assert_eq!(info.counts.hashes_sha1, 209);
    assert_eq!(info.counts.hashes_md5, 177);
    assert_eq!(info.counts.packages, 704);
    assert_eq!(info.counts.certs, 999);
    assert_eq!(info.counts.domains, 6294);
    assert_eq!(info.counts.ips, 756);
}

#[test]
fn shipped_fixtures_match_expectations() {
    let Some(engine) = load_shipped() else { return };
    let fixtures = fixtures_dir();
    let manifest_path = fixtures.join("fixtures.json");
    if !manifest_path.exists() {
        eprintln!("fixtures missing at {manifest_path:?}; skipping fixture gate");
        return;
    }
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let entries = manifest.as_array().expect("fixtures.json must be an array");
    assert_eq!(entries.len(), 26, "expected 13 positive + 13 negative fixtures");

    let mut passed = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for entry in entries {
        let file = entry["file"].as_str().unwrap();
        let expect: BTreeSet<String> = entry["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let target = ScanTarget {
            package: "com.example.fixture".to_string(),
            apk_paths: vec![fixtures.join(file)],
            sha256: String::new(),
            cert_sha256: None,
            cert_sha1: None,
        };
        let verdict = engine.scan_apk(&target, 10_000);
        let got: BTreeSet<String> = verdict
            .matches
            .iter()
            .filter(|m| m.match_kind == "yara")
            .map(|m| m.rule_or_indicator.clone())
            .collect();
        let non_yara: Vec<_> = verdict
            .matches
            .iter()
            .filter(|m| m.match_kind != "yara")
            .collect();
        if got == expect && non_yara.is_empty() && verdict.error.is_none() {
            passed += 1;
            println!("[fixture] {file}: PASS got={got:?}");
        } else {
            failures.push(format!(
                "{file}: got={got:?} want={expect:?} non_yara={non_yara:?} error={:?}",
                verdict.error
            ));
            println!("[fixture] {file}: FAIL got={got:?} want={expect:?}");
        }
    }
    println!("fixture gate: {passed}/{} PASS", entries.len());
    assert!(
        failures.is_empty(),
        "fixture failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn shipped_indicator_severities_pass_through() {
    let Some(engine) = load_shipped() else { return };

    // Échap watchware (overt parental control): explicit HIGH stays HIGH.
    let verdict = engine.scan_apk(
        &ScanTarget {
            package: "app.gpsme".to_string(),
            apk_paths: vec![],
            sha256: String::new(),
            cert_sha256: None,
            cert_sha1: None,
        },
        1000,
    );
    let watch = verdict
        .matches
        .iter()
        .find(|m| m.match_kind == "package")
        .unwrap_or_else(|| panic!("watchware package must match: {:?}", verdict.matches));
    assert_eq!(watch.source, "echap");
    assert_eq!(watch.severity, "HIGH", "watchware must not be forced CRITICAL");

    // Amnesty spyware package (NoviSpy): explicit CRITICAL.
    let verdict = engine.scan_apk(
        &ScanTarget {
            package: "com.accesibilityservice".to_string(),
            apk_paths: vec![],
            sha256: String::new(),
            cert_sha256: None,
            cert_sha1: None,
        },
        1000,
    );
    let spy = verdict
        .matches
        .iter()
        .find(|m| m.match_kind == "package")
        .unwrap_or_else(|| panic!("amnesty package must match: {:?}", verdict.matches));
    assert_eq!(spy.source, "amnesty");
    assert_eq!(spy.severity, "CRITICAL");

    // Échap watchware cert (FamiSafe, SHA-1): explicit HIGH stays HIGH.
    let verdict = engine.scan_apk(
        &ScanTarget {
            package: "com.example.fine".to_string(),
            apk_paths: vec![],
            sha256: String::new(),
            cert_sha256: None,
            cert_sha1: Some("095514ba4f28dbe521c74abf77972be3c86a50a5".to_string()),
        },
        1000,
    );
    let cert = verdict
        .matches
        .iter()
        .find(|m| m.match_kind == "cert")
        .unwrap_or_else(|| panic!("watchware cert must match: {:?}", verdict.matches));
    assert_eq!(cert.source, "echap");
    assert_eq!(cert.severity, "HIGH", "watchware cert must not be forced CRITICAL");

    // Amnesty cert (NoviSpy, SHA-256): explicit CRITICAL.
    let verdict = engine.scan_apk(
        &ScanTarget {
            package: "com.example.fine".to_string(),
            apk_paths: vec![],
            sha256: String::new(),
            cert_sha256: Some(
                "35926e966186c8f2deec66864389d73989c75c85cb6668da2f455db6fe67e91f".to_string(),
            ),
            cert_sha1: None,
        },
        1000,
    );
    let cert = verdict
        .matches
        .iter()
        .find(|m| m.match_kind == "cert")
        .unwrap_or_else(|| panic!("amnesty cert must match: {:?}", verdict.matches));
    assert_eq!(cert.source, "amnesty");
    assert_eq!(cert.severity, "CRITICAL");

    // Domains/IPs carry no explicit severity in the shipped pack:
    // amnesty/echap floor to CRITICAL, eset defaults to HIGH.
    let hits = engine.match_destination(Some("www.123tramites.com"), "192.0.2.1");
    assert_eq!(hits.len(), 1, "hits: {hits:?}");
    assert_eq!(hits[0].source, "amnesty");
    assert_eq!(hits[0].severity, "CRITICAL");

    let hits = engine.match_destination(Some("11111.pl"), "192.0.2.1");
    assert_eq!(hits.len(), 1, "hits: {hits:?}");
    assert_eq!(hits[0].source, "echap");
    assert_eq!(hits[0].severity, "CRITICAL");

    let hits = engine.match_destination(Some("13d.pw"), "192.0.2.1");
    assert_eq!(hits.len(), 1, "hits: {hits:?}");
    assert_eq!(hits[0].source, "eset");
    assert_eq!(hits[0].severity, "HIGH");

    let hits = engine.match_destination(None, "103.114.161.122");
    assert_eq!(hits.len(), 1, "hits: {hits:?}");
    assert_eq!(hits[0].source, "amnesty");
    assert_eq!(hits[0].severity, "CRITICAL");
}
