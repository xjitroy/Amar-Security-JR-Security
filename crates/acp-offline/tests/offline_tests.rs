//! Integration tests for acp-offline: pack loading, YARA rule harness
//! (EICAR + DEX heuristics + clean-corpus gate), hash/indicator matching,
//! timeout behaviour and the compiled-rules cache.
//!
//! DEX fixtures are built byte-by-byte below (valid header, sorted
//! string/type tables, correct Adler-32 checksum and SHA-1 signature)
//! so the yara-x `dex` module parses them as real DEX files.

use acp_offline::hashset::HashSet;
use acp_offline::{OfflineEngine, ScanTarget};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Temp dirs / pack builder
// ---------------------------------------------------------------------------

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "acp-offline-test-{}-{tag}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Write a complete pack (manifest with correct file hashes) into `dir`.
fn write_pack(dir: &Path, rules: &str, hashes: &HashSet, indicators_json: &str) {
    let hashes_bytes = hashes.to_bytes();
    std::fs::write(dir.join("rules.yar"), rules).unwrap();
    std::fs::write(dir.join("hashes.bin"), &hashes_bytes).unwrap();
    std::fs::write(dir.join("indicators.json"), indicators_json).unwrap();
    std::fs::write(dir.join("NOTICES.txt"), "test pack notices").unwrap();
    let manifest = serde_json::json!({
        "packVersion": "2026.12.07-test",
        "builtMs": 1765152000000i64,
        "sources": [],
        "files": {
            "rules.yar": sha256_hex(rules.as_bytes()),
            "hashes.bin": sha256_hex(&hashes_bytes),
            "indicators.json": sha256_hex(indicators_json.as_bytes()),
            "NOTICES.txt": sha256_hex(b"test pack notices"),
        }
    });
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

const STARTER_RULES: &str = r#"
import "dex"

rule Amar_EICAR_Test {
    meta:
        source = "amar"
        severity = "HIGH"
        description = "EICAR antivirus test file detected (harmless drill)."
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Amar_Dynamic_Code_Loading {
    meta:
        source = "amar"
        severity = "HIGH"
        description = "App loads code dynamically and can execute shell commands or decrypt payloads."
    condition:
        dex.is_dex and
        dex.has_string("Ldalvik/system/DexClassLoader;") and
        (dex.has_method("Ljava/lang/Runtime;", "exec") or
         dex.has_string("getRuntime") or
         dex.has_string("Ljavax/crypto/Cipher;"))
}

rule Amar_Runtime_Exec {
    meta:
        source = "amar"
        severity = "HIGH"
        description = "App references Runtime.exec (shell command execution)."
    condition:
        dex.is_dex and dex.has_method("Ljava/lang/Runtime;", "exec")
}

rule Amar_Suspicious_Permission_Combo {
    meta:
        source = "amar"
        severity = "MEDIUM"
        description = "App requests both SEND_SMS and accessibility service access."
    strings:
        $sms = "android.permission.SEND_SMS" ascii wide
        $a11y = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
    condition:
        $sms and $a11y
}

rule Test_Spyware_Marker {
    meta:
        source = "amnesty"
        severity = "LOW"
        description = "Test spyware marker (explicit LOW must pass through unchanged)."
    strings:
        $m = "SPYWARE-TEST-MARKER"
    condition:
        $m
}

rule Test_Spyware_NoSeverity {
    meta:
        source = "amnesty"
        description = "Test spyware marker without severity (must floor to CRITICAL)."
    strings:
        $m = "SPYWARE-NOSEV-MARKER"
    condition:
        $m
}
"#;

const STARTER_INDICATORS: &str = r#"{
  "packages": {
    "com.evil.stalker": {"source": "echap", "label": "StalkerApp"},
    "com.evil.spy": {"source": "amnesty", "label": "Spyware X"},
    "com.example.kidscontrol": {"source": "echap", "label": "KidsControl watchware", "severity": "HIGH"}
  },
  "certs": {
    "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD": {"source": "amnesty", "label": "spy cert"},
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff": {"source": "eset", "label": "malware cert"}
  },
  "domains": [
    "evil.example",
    {"domain": "c2.bad.example", "source": "amnesty", "label": "spy C2"}
  ],
  "ips": [
    "203.0.113.7",
    {"ip": "198.51.100.0/24", "source": "amnesty"}
  ]
}"#;

fn starter_engine(tag: &str) -> (PathBuf, OfflineEngine) {
    let dir = temp_dir(tag);
    write_pack(&dir, STARTER_RULES, &HashSet::empty(), STARTER_INDICATORS);
    let engine = OfflineEngine::load(&dir).expect("starter pack must load");
    (dir, engine)
}

fn target(package: &str, paths: Vec<PathBuf>) -> ScanTarget {
    ScanTarget {
        package: package.to_string(),
        apk_paths: paths,
        sha256: String::new(),
        cert_sha256: None,
        cert_sha1: None,
    }
}

// ---------------------------------------------------------------------------
// Minimal DEX builder
// ---------------------------------------------------------------------------

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

fn uleb128(mut value: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
    out
}

struct ProtoSpec {
    shorty: &'static str,
    return_type: &'static str,
    params: Vec<&'static str>,
}

/// Build a structurally valid DEX file.
///
/// - `extra_strings`: plain strings for the string pool.
/// - `types`: type descriptors (also added to the string pool).
/// - `methods`: (class descriptor, proto index, method name).
/// - `classes`: (class descriptor, superclass descriptor) defined classes.
fn build_dex(
    extra_strings: &[&str],
    types: &[&str],
    protos: &[ProtoSpec],
    methods: &[(&str, usize, &str)],
    classes: &[(&str, &str)],
) -> Vec<u8> {
    // Collect + sort strings (DEX requires string_ids sorted by content).
    let mut strings: Vec<String> = Vec::new();
    let add_string = |s: &str, strings: &mut Vec<String>| {
        if !strings.iter().any(|x| x == s) {
            strings.push(s.to_string());
        }
    };
    for s in extra_strings {
        add_string(s, &mut strings);
    }
    for t in types {
        add_string(t, &mut strings);
    }
    for p in protos {
        add_string(p.shorty, &mut strings);
        add_string(p.return_type, &mut strings);
        for param in &p.params {
            add_string(param, &mut strings);
        }
    }
    for (_, _, name) in methods {
        add_string(name, &mut strings);
    }
    for (cls, sup) in classes {
        add_string(cls, &mut strings);
        add_string(sup, &mut strings);
    }
    add_string("V", &mut strings);
    strings.sort();
    let string_idx = |s: &str| strings.iter().position(|x| x == s).unwrap() as u32;

    // Types sorted by descriptor string index (DEX requirement).
    let mut type_descriptors: Vec<&str> = types.to_vec();
    for p in protos {
        if !type_descriptors.contains(&p.return_type) {
            type_descriptors.push(p.return_type);
        }
        for param in &p.params {
            if !type_descriptors.contains(param) {
                type_descriptors.push(param);
            }
        }
    }
    for (cls, _, _) in methods {
        if !type_descriptors.contains(cls) {
            type_descriptors.push(cls);
        }
    }
    for (cls, sup) in classes {
        if !type_descriptors.contains(cls) {
            type_descriptors.push(cls);
        }
        if !type_descriptors.contains(sup) {
            type_descriptors.push(sup);
        }
    }
    type_descriptors.sort_by_key(|t| string_idx(t));
    let type_idx = |t: &str| type_descriptors.iter().position(|x| x == &t).unwrap() as u32;

    let header_size = 112u32;
    let string_ids_off = header_size;
    let type_ids_off = string_ids_off + strings.len() as u32 * 4;
    let proto_ids_off = type_ids_off + type_descriptors.len() as u32 * 4;
    let field_ids_off = proto_ids_off + protos.len() as u32 * 12;
    let method_ids_off = field_ids_off; // no fields
    let class_defs_off = method_ids_off + methods.len() as u32 * 8;
    let data_off = class_defs_off + classes.len() as u32 * 32;

    // Data section: string_data items, then type_lists, then map_list.
    let mut data: Vec<u8> = Vec::new();
    let mut string_offsets: Vec<u32> = Vec::new();
    for s in &strings {
        string_offsets.push(data_off + data.len() as u32);
        data.extend_from_slice(&uleb128(s.chars().count() as u32));
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    let mut proto_param_offsets: Vec<u32> = Vec::new();
    for p in protos {
        if p.params.is_empty() {
            proto_param_offsets.push(0);
        } else {
            while (data_off as usize + data.len()) % 4 != 0 {
                data.push(0);
            }
            proto_param_offsets.push(data_off + data.len() as u32);
            data.extend_from_slice(&(p.params.len() as u32).to_le_bytes());
            for param in &p.params {
                data.extend_from_slice(&(type_idx(param) as u16).to_le_bytes());
            }
        }
    }
    while (data_off as usize + data.len()) % 4 != 0 {
        data.push(0);
    }
    let map_off = data_off + data.len() as u32;
    let mut map_items: Vec<(u16, u32, u32)> = vec![
        (0x0000, 1, 0),
        (0x0001, strings.len() as u32, string_ids_off),
        (0x0002, type_descriptors.len() as u32, type_ids_off),
        (0x0003, protos.len() as u32, proto_ids_off),
    ];
    if !methods.is_empty() {
        map_items.push((0x0005, methods.len() as u32, method_ids_off));
    }
    if !classes.is_empty() {
        map_items.push((0x0006, classes.len() as u32, class_defs_off));
    }
    map_items.push((0x1000, 1, map_off));
    if protos.iter().any(|p| !p.params.is_empty()) {
        let first_list = *proto_param_offsets.iter().find(|o| **o != 0).unwrap();
        let list_count = protos.iter().filter(|p| !p.params.is_empty()).count() as u32;
        map_items.push((0x1001, list_count, first_list));
    }
    map_items.push((0x2002, strings.len() as u32, data_off));
    data.extend_from_slice(&(map_items.len() as u32).to_le_bytes());
    for (ty, size, off) in &map_items {
        data.extend_from_slice(&ty.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&size.to_le_bytes());
        data.extend_from_slice(&off.to_le_bytes());
    }

    let file_size = data_off + data.len() as u32;
    let mut out: Vec<u8> = Vec::with_capacity(file_size as usize);
    // Header (checksum/signature patched at the end).
    out.extend_from_slice(b"dex\n035\0");
    out.extend_from_slice(&[0u8; 4]); // checksum
    out.extend_from_slice(&[0u8; 20]); // signature
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&header_size.to_le_bytes());
    out.extend_from_slice(&0x12345678u32.to_le_bytes()); // endian_tag
    out.extend_from_slice(&0u32.to_le_bytes()); // link_size
    out.extend_from_slice(&0u32.to_le_bytes()); // link_off
    out.extend_from_slice(&map_off.to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&string_ids_off.to_le_bytes());
    out.extend_from_slice(&(type_descriptors.len() as u32).to_le_bytes());
    out.extend_from_slice(&type_ids_off.to_le_bytes());
    out.extend_from_slice(&(protos.len() as u32).to_le_bytes());
    out.extend_from_slice(&proto_ids_off.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // field_ids_size
    out.extend_from_slice(&field_ids_off.to_le_bytes());
    out.extend_from_slice(&(methods.len() as u32).to_le_bytes());
    out.extend_from_slice(&method_ids_off.to_le_bytes());
    out.extend_from_slice(&(classes.len() as u32).to_le_bytes());
    out.extend_from_slice(&class_defs_off.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // data_size
    out.extend_from_slice(&data_off.to_le_bytes());
    debug_assert_eq!(out.len(), 112);

    for off in &string_offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    for t in &type_descriptors {
        out.extend_from_slice(&string_idx(t).to_le_bytes());
    }
    for (i, p) in protos.iter().enumerate() {
        out.extend_from_slice(&string_idx(p.shorty).to_le_bytes());
        out.extend_from_slice(&type_idx(p.return_type).to_le_bytes());
        out.extend_from_slice(&proto_param_offsets[i].to_le_bytes());
    }
    for (cls, proto_i, name) in methods {
        out.extend_from_slice(&(type_idx(cls) as u16).to_le_bytes());
        out.extend_from_slice(&(*proto_i as u16).to_le_bytes());
        out.extend_from_slice(&string_idx(name).to_le_bytes());
    }
    for (cls, sup) in classes {
        out.extend_from_slice(&type_idx(cls).to_le_bytes());
        out.extend_from_slice(&0x1u32.to_le_bytes()); // ACC_PUBLIC
        out.extend_from_slice(&type_idx(sup).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // interfaces_off
        out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // source_file_idx = NO_INDEX
        out.extend_from_slice(&0u32.to_le_bytes()); // annotations_off
        out.extend_from_slice(&0u32.to_le_bytes()); // class_data_off
        out.extend_from_slice(&0u32.to_le_bytes()); // static_values_off
    }
    out.extend_from_slice(&data);
    debug_assert_eq!(out.len() as u32, file_size);

    // Patch signature (SHA-1 of bytes[32..]) then checksum (Adler-32 of bytes[12..]).
    let signature: [u8; 20] = {
        use sha1::Digest as _;
        sha1::Sha1::digest(&out[32..]).into()
    };
    out[12..32].copy_from_slice(&signature);
    let checksum = adler32(&out[12..]);
    out[8..12].copy_from_slice(&checksum.to_le_bytes());
    out
}

fn benign_dex() -> Vec<u8> {
    build_dex(
        &["onCreate", "setContentView", "MainActivity", "hello world"],
        &[
            "Lcom/example/good/MainActivity;",
            "Landroid/app/Activity;",
            "Landroid/util/Log;",
            "Ljava/lang/String;",
        ],
        &[
            ProtoSpec { shorty: "V", return_type: "V", params: vec![] },
            ProtoSpec { shorty: "II", return_type: "I", params: vec!["Ljava/lang/String;", "Ljava/lang/String;"] },
        ],
        &[
            ("Landroid/util/Log;", 1, "d"),
            ("Lcom/example/good/MainActivity;", 0, "onCreate"),
        ],
        &[("Lcom/example/good/MainActivity;", "Landroid/app/Activity;")],
    )
}

fn dynamic_loading_dex() -> Vec<u8> {
    build_dex(
        &["getRuntime", "loadClass", "/data/data/com.evil/payload.dex"],
        &[
            "Lcom/example/evil/MainActivity;",
            "Landroid/app/Activity;",
            "Ldalvik/system/DexClassLoader;",
            "Ljava/lang/Runtime;",
            "Ljavax/crypto/Cipher;",
            "Ljava/lang/String;",
        ],
        &[
            ProtoSpec { shorty: "V", return_type: "V", params: vec![] },
            ProtoSpec { shorty: "LL", return_type: "Ljava/lang/Process;", params: vec!["Ljava/lang/String;"] },
        ],
        &[
            ("Ljava/lang/Runtime;", 1, "exec"),
            ("Lcom/example/evil/MainActivity;", 0, "onCreate"),
        ],
        &[("Lcom/example/evil/MainActivity;", "Landroid/app/Activity;")],
    )
}

fn dexclassloader_only_dex() -> Vec<u8> {
    // Legit plugin loading: DexClassLoader present, but no exec/crypto combo.
    build_dex(
        &["loadClass", "plugin.apk"],
        &[
            "Lcom/example/plugins/Loader;",
            "Landroid/app/Activity;",
            "Ldalvik/system/DexClassLoader;",
            "Ljava/lang/String;",
        ],
        &[ProtoSpec { shorty: "V", return_type: "V", params: vec![] }],
        &[("Lcom/example/plugins/Loader;", 0, "onCreate")],
        &[("Lcom/example/plugins/Loader;", "Landroid/app/Activity;")],
    )
}

/// UTF-16LE manifest-like bytes (binary AXML string pools are UTF-16LE
/// or UTF-8; the starter rule uses `ascii wide` to cover both).
fn manifest_bytes(permissions: &[&str]) -> Vec<u8> {
    let mut out = vec![0x03, 0x00, 0x08, 0x00]; // AXML magic-ish prefix
    for p in permissions {
        for unit in p.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
    }
    out
}

fn write_apk(path: &Path, entries: &[(&str, &[u8], bool)]) {
    // (name, bytes, deflate)
    let file = std::fs::File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(file);
    for (name, bytes, deflate) in entries {
        let opts = if *deflate {
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
        } else {
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored)
        };
        zw.start_file(name, opts).unwrap();
        zw.write_all(bytes).unwrap();
    }
    zw.finish().unwrap();
}

const EICAR: &[u8] =
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn pack_load_info_counts_and_cache() {
    let (dir, engine) = starter_engine("info");
    let info = engine.info();
    assert_eq!(info.version, "2026.12.07-test");
    assert_eq!(info.built_ms, 1765152000000);
    assert!(info.engine_available, "host build must have the YARA engine");
    assert_eq!(info.counts.rules, 6);
    assert_eq!(info.counts.rules_skipped, 0);
    assert_eq!(info.counts.packages, 3);
    assert_eq!(info.counts.certs, 2);
    assert_eq!(info.counts.domains, 2);
    assert_eq!(info.counts.ips, 2);

    // Compiled-rules cache written, keyed by rules source hash.
    let cache = dir
        .join("cache")
        .join(format!("rules-{}.bin", sha256_hex(STARTER_RULES.as_bytes())));
    assert!(cache.exists(), "cache file must exist after first load");

    // Second load uses the cache and still scans correctly.
    let engine2 = OfflineEngine::load(&dir).unwrap();
    assert_eq!(engine2.info().counts.rules, 6);

    // Corrupt cache falls back to recompiling.
    std::fs::write(&cache, b"corrupt-cache-bytes").unwrap();
    let engine3 = OfflineEngine::load(&dir).unwrap();
    assert_eq!(engine3.info().counts.rules, 6);

    // Manifest hash mismatch is a hard error (pack integrity).
    std::fs::write(dir.join("rules.yar"), "rule tampered { condition: true }").unwrap();
    assert!(OfflineEngine::load(&dir).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn eicar_matches_and_clean_file_does_not() {
    let (dir, engine) = starter_engine("eicar");
    let work = temp_dir("eicar-work");

    // EICAR inside an APK (stored entry → whole-file scan sees it).
    let apk = work.join("eicar.apk");
    write_apk(
        &apk,
        &[
            ("AndroidManifest.xml", &manifest_bytes(&["android.permission.INTERNET"]), false),
            ("classes.dex", &benign_dex(), false),
            ("eicar.txt", EICAR, false),
        ],
    );
    let verdict = engine.scan_apk(&target("com.example.eicar", vec![apk.clone()]), 5000);
    assert!(verdict.error.is_none(), "error: {:?}", verdict.error);
    let eicar_hits: Vec<_> = verdict
        .matches
        .iter()
        .filter(|m| m.rule_or_indicator == "Amar_EICAR_Test")
        .collect();
    assert_eq!(eicar_hits.len(), 1, "matches: {:?}", verdict.matches);
    assert_eq!(eicar_hits[0].match_kind, "yara");
    assert_eq!(eicar_hits[0].source, "amar");
    assert_eq!(eicar_hits[0].severity, "HIGH");
    assert!(!verdict.sha256.is_empty());
    assert_eq!(verdict.package, "com.example.eicar");

    // Raw (non-zip) EICAR file target.
    let raw = work.join("eicar.com");
    std::fs::write(&raw, EICAR).unwrap();
    let verdict = engine.scan_apk(&target("com.example.raw", vec![raw]), 5000);
    assert!(
        verdict.matches.iter().any(|m| m.rule_or_indicator == "Amar_EICAR_Test"),
        "raw EICAR must match: {:?}",
        verdict.matches
    );

    // Clean APK: zero matches (false-positive gate).
    let clean = work.join("clean.apk");
    write_apk(
        &clean,
        &[
            ("AndroidManifest.xml", &manifest_bytes(&["android.permission.INTERNET"]), false),
            ("classes.dex", &benign_dex(), false),
        ],
    );
    let verdict = engine.scan_apk(&target("com.example.good", vec![clean]), 5000);
    assert!(verdict.error.is_none(), "error: {:?}", verdict.error);
    assert!(verdict.matches.is_empty(), "clean APK matched: {:?}", verdict.matches);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn dynamic_loading_dex_matches_heuristic() {
    let (dir, engine) = starter_engine("dynload");
    let work = temp_dir("dynload-work");
    let apk = work.join("evil.apk");
    write_apk(
        &apk,
        &[
            ("AndroidManifest.xml", &manifest_bytes(&["android.permission.INTERNET"]), false),
            ("classes.dex", &dynamic_loading_dex(), false),
        ],
    );
    let verdict = engine.scan_apk(&target("com.example.evil", vec![apk]), 5000);
    assert!(verdict.error.is_none(), "error: {:?}", verdict.error);
    let rules: Vec<&str> = verdict
        .matches
        .iter()
        .map(|m| m.rule_or_indicator.as_str())
        .collect();
    assert!(
        rules.contains(&"Amar_Dynamic_Code_Loading"),
        "dynamic-loading heuristic must match, got {rules:?} ({:?})",
        verdict.matches
    );
    assert!(rules.contains(&"Amar_Runtime_Exec"), "got {rules:?}");
    let dyn_hit = verdict
        .matches
        .iter()
        .find(|m| m.rule_or_indicator == "Amar_Dynamic_Code_Loading")
        .unwrap();
    assert_eq!(dyn_hit.severity, "HIGH");
    assert!(dyn_hit.evidence.contains("classes.dex"), "evidence: {}", dyn_hit.evidence);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn dexclassloader_alone_and_benign_dex_do_not_match() {
    let (dir, engine) = starter_engine("negatives");
    let work = temp_dir("negatives-work");

    let plugin_apk = work.join("plugins.apk");
    write_apk(&plugin_apk, &[("classes.dex", &dexclassloader_only_dex(), false)]);
    let verdict = engine.scan_apk(&target("com.example.plugins", vec![plugin_apk]), 5000);
    assert!(
        verdict.matches.is_empty(),
        "DexClassLoader alone must not match the combo heuristic: {:?}",
        verdict.matches
    );

    let benign_apk = work.join("benign.apk");
    write_apk(
        &benign_apk,
        &[
            (
                "AndroidManifest.xml",
                &manifest_bytes(&[
                    "android.permission.INTERNET",
                    "android.permission.ACCESS_NETWORK_STATE",
                    "android.permission.CAMERA",
                ]),
                false,
            ),
            ("classes.dex", &benign_dex(), false),
            ("classes2.dex", &benign_dex(), true),
        ],
    );
    let verdict = engine.scan_apk(&target("com.example.good", vec![benign_apk]), 5000);
    assert!(verdict.error.is_none(), "error: {:?}", verdict.error);
    assert!(verdict.matches.is_empty(), "benign corpus matched: {:?}", verdict.matches);

    // Non-DEX garbage must not trip dex rules.
    let garbage = work.join("garbage.apk");
    write_apk(&garbage, &[("classes.dex", b"not a dex file at all, just text", false)]);
    let verdict = engine.scan_apk(&target("com.example.garbage", vec![garbage]), 5000);
    assert!(verdict.matches.is_empty(), "garbage matched: {:?}", verdict.matches);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn multidex_deflated_entry_is_scanned() {
    let (dir, engine) = starter_engine("multidex");
    let work = temp_dir("multidex-work");
    let apk = work.join("multi.apk");
    // classes2.dex is DEFLATED: only the decompressed entry scan can see it.
    write_apk(
        &apk,
        &[
            ("classes.dex", &benign_dex(), false),
            ("classes2.dex", &dynamic_loading_dex(), true),
        ],
    );
    let verdict = engine.scan_apk(&target("com.example.multi", vec![apk]), 5000);
    let hit = verdict
        .matches
        .iter()
        .find(|m| m.rule_or_indicator == "Amar_Dynamic_Code_Loading")
        .unwrap_or_else(|| panic!("deflated classes2.dex must be scanned: {:?}", verdict.matches));
    assert!(hit.evidence.contains("classes2.dex"), "evidence: {}", hit.evidence);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn permission_combo_and_severity_floor() {
    let (dir, engine) = starter_engine("severity");
    let work = temp_dir("severity-work");
    let apk = work.join("combo.apk");
    write_apk(
        &apk,
        &[
            (
                "AndroidManifest.xml",
                &manifest_bytes(&[
                    "android.permission.SEND_SMS",
                    "android.permission.BIND_ACCESSIBILITY_SERVICE",
                ]),
                false,
            ),
            ("classes.dex", &benign_dex(), false),
            ("marker.txt", b"prefix SPYWARE-TEST-MARKER SPYWARE-NOSEV-MARKER suffix", false),
        ],
    );
    let verdict = engine.scan_apk(&target("com.example.combo", vec![apk]), 5000);
    let combo = verdict
        .matches
        .iter()
        .find(|m| m.rule_or_indicator == "Amar_Suspicious_Permission_Combo")
        .unwrap_or_else(|| panic!("permission combo must match: {:?}", verdict.matches));
    assert_eq!(combo.severity, "MEDIUM");
    assert!(combo.evidence.contains("AndroidManifest.xml"), "evidence: {}", combo.evidence);

    // Explicit severity wins: amnesty rule with explicit LOW stays LOW
    // (Échap watchware indicators rely on this — HIGH must not become
    // CRITICAL). Only a missing severity floors amnesty/echap to CRITICAL.
    let spy = verdict
        .matches
        .iter()
        .find(|m| m.rule_or_indicator == "Test_Spyware_Marker")
        .unwrap_or_else(|| panic!("spyware marker must match: {:?}", verdict.matches));
    assert_eq!(spy.source, "amnesty");
    assert_eq!(spy.severity, "LOW");
    let spy_nosev = verdict
        .matches
        .iter()
        .find(|m| m.rule_or_indicator == "Test_Spyware_NoSeverity")
        .unwrap_or_else(|| panic!("no-severity spyware marker must match: {:?}", verdict.matches));
    assert_eq!(spy_nosev.source, "amnesty");
    assert_eq!(spy_nosev.severity, "CRITICAL");

    // Only one of the two permissions → no combo match.
    let half = work.join("half.apk");
    write_apk(
        &half,
        &[(
            "AndroidManifest.xml",
            &manifest_bytes(&["android.permission.SEND_SMS"]),
            false,
        )],
    );
    let verdict = engine.scan_apk(&target("com.example.half", vec![half]), 5000);
    assert!(
        !verdict.matches.iter().any(|m| m.rule_or_indicator == "Amar_Suspicious_Permission_Combo"),
        "single permission must not match combo: {:?}",
        verdict.matches
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn hash_set_matches_all_algorithms() {
    let work = temp_dir("hash-work");
    let apk = work.join("known.apk");
    write_apk(&apk, &[("classes.dex", &benign_dex(), false)]);
    let apk_bytes = std::fs::read(&apk).unwrap();
    let d256: [u8; 32] = Sha256::digest(&apk_bytes).into();
    let d1: [u8; 20] = {
        use sha1::Digest as _;
        sha1::Sha1::digest(&apk_bytes).into()
    };
    let dm: [u8; 16] = {
        use md5::Digest as _;
        md5::Md5::digest(&apk_bytes).into()
    };

    let dir = temp_dir("hash-pack");
    write_pack(
        &dir,
        STARTER_RULES,
        &HashSet::from_digests(vec![d256], vec![d1], vec![dm]),
        STARTER_INDICATORS,
    );
    let engine = OfflineEngine::load(&dir).unwrap();
    assert_eq!(engine.info().counts.hashes_sha256, 1);
    assert_eq!(engine.info().counts.hashes_sha1, 1);
    assert_eq!(engine.info().counts.hashes_md5, 1);

    // File-based lookup hits all three algorithms.
    let verdict = engine.scan_apk(&target("com.example.known", vec![apk.clone()]), 5000);
    let hash_kinds: Vec<&str> = verdict
        .matches
        .iter()
        .filter(|m| m.match_kind == "hash")
        .map(|m| m.rule_or_indicator.as_str())
        .collect();
    assert_eq!(hash_kinds.len(), 3, "matches: {:?}", verdict.matches);
    for m in verdict.matches.iter().filter(|m| m.match_kind == "hash") {
        assert_eq!(m.severity, "CRITICAL");
        assert_eq!(m.source, "offline-db");
    }
    assert_eq!(verdict.sha256, hex::encode(d256));

    // Provided-hash lookup works without any file access.
    let mut t = target("com.example.known", vec![]);
    t.sha256 = hex::encode(d256);
    let verdict = engine.scan_apk(&t, 5000);
    assert_eq!(
        verdict.matches.iter().filter(|m| m.match_kind == "hash").count(),
        1,
        "matches: {:?}",
        verdict.matches
    );

    // Unknown file: no hash match.
    let other = work.join("other.apk");
    write_apk(&other, &[("classes.dex", &dexclassloader_only_dex(), false)]);
    let verdict = engine.scan_apk(&target("com.example.other", vec![other]), 5000);
    assert!(
        !verdict.matches.iter().any(|m| m.match_kind == "hash"),
        "unknown hash matched: {:?}",
        verdict.matches
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn package_and_cert_indicators() {
    let (dir, engine) = starter_engine("indicators");

    let mut t = target("com.evil.stalker", vec![]);
    let verdict = engine.scan_apk(&t, 1000);
    let pkg = verdict
        .matches
        .iter()
        .find(|m| m.match_kind == "package")
        .unwrap_or_else(|| panic!("stalker package must match: {:?}", verdict.matches));
    assert_eq!(pkg.source, "echap");
    assert_eq!(pkg.severity, "CRITICAL");

    // Watchware: explicit HIGH severity must pass through unchanged
    // (overt parental-control tools are not critical stalkerware).
    let verdict = engine.scan_apk(&target("com.example.kidscontrol", vec![]), 1000);
    let watch = verdict
        .matches
        .iter()
        .find(|m| m.match_kind == "package")
        .unwrap_or_else(|| panic!("watchware package must match: {:?}", verdict.matches));
    assert_eq!(watch.source, "echap");
    assert_eq!(watch.severity, "HIGH");

    // SHA-256 cert (eset) with uppercase + colons input.
    t = target("com.example.fine", vec![]);
    t.cert_sha256 = Some(
        "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
            .to_string(),
    );
    let verdict = engine.scan_apk(&t, 1000);
    let cert = verdict
        .matches
        .iter()
        .find(|m| m.match_kind == "cert")
        .unwrap_or_else(|| panic!("cert must match: {:?}", verdict.matches));
    assert_eq!(cert.source, "eset");
    assert_eq!(cert.severity, "CRITICAL");

    // SHA-1 cert (amnesty).
    t = target("com.example.fine", vec![]);
    t.cert_sha1 = Some("aabbccddeeff00112233445566778899aabbccdd".to_string());
    let verdict = engine.scan_apk(&t, 1000);
    let cert = verdict
        .matches
        .iter()
        .find(|m| m.match_kind == "cert")
        .unwrap_or_else(|| panic!("sha1 cert must match: {:?}", verdict.matches));
    assert_eq!(cert.source, "amnesty");
    assert_eq!(cert.severity, "CRITICAL");

    // Clean package + unknown cert → no matches.
    t = target("com.example.fine", vec![]);
    t.cert_sha256 = Some("ff".repeat(32));
    let verdict = engine.scan_apk(&t, 1000);
    assert!(verdict.matches.is_empty(), "matches: {:?}", verdict.matches);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn match_destination_domain_and_ip() {
    let (dir, engine) = starter_engine("dest");

    let hits = engine.match_destination(Some("sub.evil.example"), "192.0.2.1");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].match_kind, "domain");
    assert_eq!(hits[0].rule_or_indicator, "evil.example");
    assert_eq!(hits[0].severity, "HIGH"); // eset domain default

    let hits = engine.match_destination(Some("x.c2.bad.example"), "192.0.2.1");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].source, "amnesty");
    assert_eq!(hits[0].severity, "CRITICAL");

    assert!(engine.match_destination(Some("notevil.example"), "192.0.2.1").is_empty());
    assert!(engine.match_destination(Some("good.example"), "192.0.2.1").is_empty());

    let hits = engine.match_destination(None, "203.0.113.7");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].match_kind, "ip");

    let hits = engine.match_destination(None, "198.51.100.200");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_or_indicator, "198.51.100.0/24");
    assert_eq!(hits[0].severity, "CRITICAL");

    assert!(engine.match_destination(None, "198.51.101.1").is_empty());
    assert!(engine.match_destination(None, "not-an-ip").is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bad_rule_is_skipped_good_rules_still_work() {
    let dir = temp_dir("badrule");
    let rules = format!(
        "{STARTER_RULES}\nrule Broken_Rule {{\n    strings:\n        $x = \"unterminated\n    condition:\n        $x\n}}\n"
    );
    write_pack(&dir, &rules, &HashSet::empty(), STARTER_INDICATORS);
    let engine = OfflineEngine::load(&dir).expect("pack with one bad rule must still load");
    assert_eq!(engine.info().counts.rules, 6);
    assert!(engine.info().counts.rules_skipped >= 1);

    let work = temp_dir("badrule-work");
    let raw = work.join("eicar.com");
    std::fs::write(&raw, EICAR).unwrap();
    let verdict = engine.scan_apk(&target("com.example.eicar", vec![raw]), 5000);
    assert!(
        verdict.matches.iter().any(|m| m.rule_or_indicator == "Amar_EICAR_Test"),
        "good rules must keep working: {:?}",
        verdict.matches
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn timeout_budget_returns_promptly() {
    // Pathological rule: nested loop over every byte offset. Without the
    // scanner timeout this would run effectively forever under Pulley.
    let dir = temp_dir("timeout");
    let rules = r#"
rule Pathological_Loop {
    meta:
        source = "amar"
        severity = "LOW"
    condition:
        for any i in (0..filesize) : (
            for any j in (0..filesize) : (uint8(j) == 0xFF)
        )
}
"#;
    write_pack(&dir, rules, &HashSet::empty(), "{}");
    let engine = OfflineEngine::load(&dir).unwrap();

    let work = temp_dir("timeout-work");
    let big = work.join("big.bin");
    std::fs::write(&big, vec![b'A'; 2 * 1024 * 1024]).unwrap();

    let started = Instant::now();
    let verdict = engine.scan_apk(&target("com.example.big", vec![big]), 300);
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_millis() < 10_000,
        "scan must respect the timeout budget, took {elapsed:?}"
    );
    let err = verdict.error.clone().unwrap_or_default();
    assert!(err.contains("timeout"), "verdict error must report timeout: {err}");
    // The pathological condition is false for 'A' bytes (no 0xFF), and the
    // scan was aborted — either way it must not report a match.
    assert!(verdict.matches.is_empty(), "matches: {:?}", verdict.matches);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn missing_file_and_verdict_shape() {
    let (dir, engine) = starter_engine("missing");
    let verdict = engine.scan_apk(
        &target("com.example.ghost", vec![PathBuf::from("/nonexistent/ghost.apk")]),
        1000,
    );
    assert_eq!(verdict.package, "com.example.ghost");
    assert!(verdict.matches.is_empty());
    assert!(verdict.error.is_some());
    assert!(verdict.error.as_ref().unwrap().contains("not found"));

    // JSON shape (JNI contract): camelCase keys.
    let json = serde_json::to_value(&verdict).unwrap();
    assert!(json.get("package").is_some());
    assert!(json.get("sha256").is_some());
    assert!(json.get("matches").is_some());
    assert!(json.get("scannedMs").is_some());
    assert!(json.get("error").is_some());

    let info_json = serde_json::to_value(engine.info()).unwrap();
    assert_eq!(info_json["version"], "2026.12.07-test");
    assert_eq!(info_json["counts"]["rules"], 6);
    assert_eq!(info_json["engineAvailable"], true);

    let _ = std::fs::remove_dir_all(&dir);
}
