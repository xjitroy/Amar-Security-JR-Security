//! APK archive inspection, SHA-256 verification, X.509 certificate parsing, and archive-path safety (F097, T11, T21).

use crate::{sha256_hex, SecurityError};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use x509_parser::prelude::*;
use zip::ZipArchive;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkSplitInfo {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub entry_count: usize,
    pub has_manifest: bool,
    pub has_signature_v1_or_meta: bool,
    pub dangerous_archive_entries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCertInfo {
    pub sha256_fingerprint: String,
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
}

/// Validates an archive entry path against zip-slip / directory traversal.
pub fn is_safe_archive_entry_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') || name.contains('\0') {
        return false;
    }
    !name.split(['/', '\\']).any(|seg| seg == "..")
}

/// Inspects an APK file (base or split): computes SHA-256, checks archive entry path safety,
/// and inspects AndroidManifest.xml + META-INF presence.
pub fn inspect_apk_file(path: impl AsRef<Path>) -> Result<ApkSplitInfo, SecurityError> {
    let p = path.as_ref();
    let mut f = File::open(p)?;
    let meta = f.metadata()?;
    // Cap buffered hash read in chunks so huge APKs don't allocate unboundedly
    let mut chunk = [0u8; 64 * 1024];
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    loop {
        let n = f.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    let sha256 = hex::encode(hasher.finalize());

    let archive_file = File::open(p)?;
    let mut archive = ZipArchive::new(archive_file)
        .map_err(|e| SecurityError::Archive(format!("invalid APK zip: {e}")))?;

    let mut has_manifest = false;
    let mut has_sig = false;
    let mut dangerous = Vec::new();
    let entry_count = archive.len();

    for i in 0..entry_count {
        let entry = archive
            .by_index(i)
            .map_err(|e| SecurityError::Archive(format!("entry error: {e}")))?;
        let name = entry.name();
        if !is_safe_archive_entry_name(name) {
            dangerous.push(name.to_string());
        }
        if name == "AndroidManifest.xml" {
            has_manifest = true;
        }
        if name.starts_with("META-INF/") && (name.ends_with(".RSA") || name.ends_with(".EC") || name.ends_with(".DSA")) {
            has_sig = true;
        }
    }

    Ok(ApkSplitInfo {
        path: p.display().to_string(),
        size_bytes: meta.len(),
        sha256,
        entry_count,
        has_manifest,
        has_signature_v1_or_meta: has_sig,
        dangerous_archive_entries: dangerous,
    })
}

/// Parses a DER-encoded X.509 certificate (from PackageManager SigningInfo).
pub fn parse_x509_der(der_bytes: &[u8]) -> Result<ParsedCertInfo, SecurityError> {
    let (_, cert) = X509Certificate::from_der(der_bytes)
        .map_err(|e| SecurityError::Archive(format!("X.509 parse error: {e}")))?;
    Ok(ParsedCertInfo {
        sha256_fingerprint: sha256_hex(der_bytes),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial_hex: cert.raw_serial_as_string(),
        not_before: cert.validity().not_before.to_string(),
        not_after: cert.validity().not_after.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn rejects_zip_slip_paths_and_inspects_valid_apk_archive() {
        assert!(!is_safe_archive_entry_name("../evil.so"));
        assert!(!is_safe_archive_entry_name("/etc/passwd"));
        assert!(is_safe_archive_entry_name("lib/arm64-v8a/libacp_jni.so"));

        let tmp = std::env::temp_dir().join("acp_fixture_test.apk");
        {
            let file = File::create(&tmp).unwrap();
            let mut zw = zip::ZipWriter::new(file);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("AndroidManifest.xml", opts).unwrap();
            zw.write_all(b"manifest-stub").unwrap();
            zw.finish().unwrap();
        }
        let info = inspect_apk_file(&tmp).unwrap();
        assert!(info.has_manifest);
        assert!(info.dangerous_archive_entries.is_empty());
        assert_eq!(info.sha256.len(), 64);
        let _ = std::fs::remove_file(&tmp);
    }
}
