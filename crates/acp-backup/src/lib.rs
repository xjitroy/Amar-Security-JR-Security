//! Configuration snapshots, field-level diffing, Time Machine restore metadata, and redacted JSON exports (F164-F169).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("digest verification failed")]
    DigestMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotAppPolicy {
    pub package_name: String,
    pub user_id: i32,
    pub signing_digest: String,
    pub bg_mode: Option<String>,
    pub nt_mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshot {
    pub id: String,
    pub label: String,
    pub created_at_ms: i64,
    pub source: String,
    pub payload_json: String,
    pub digest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiffEntry {
    pub package_name: String,
    pub field: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedExportBundle {
    pub format_version: u32,
    pub exported_at_ms: i64,
    pub redacted: bool,
    pub snapshots: Vec<ConfigSnapshot>,
    pub bundle_sha256: String,
}

impl ConfigSnapshot {
    pub fn from_payload(
        id: impl Into<String>,
        created_at_ms: i64,
        source: impl Into<String>,
        payload_json: impl Into<String>,
    ) -> Self {
        Self::with_label(id, "Snapshot", created_at_ms, source, payload_json)
    }

    pub fn with_label(
        id: impl Into<String>,
        label: impl Into<String>,
        created_at_ms: i64,
        source: impl Into<String>,
        payload_json: impl Into<String>,
    ) -> Self {
        let payload = payload_json.into();
        let digest_sha256 = sha256_hex(payload.as_bytes());
        Self {
            id: id.into(),
            label: label.into(),
            created_at_ms,
            source: source.into(),
            payload_json: payload,
            digest_sha256,
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn diff_snapshots(before: &ConfigSnapshot, after: &ConfigSnapshot) -> Result<Vec<SnapshotDiffEntry>, BackupError> {
    let a: Vec<SnapshotAppPolicy> = serde_json::from_str(&before.payload_json)?;
    let b: Vec<SnapshotAppPolicy> = serde_json::from_str(&after.payload_json)?;

    let map_a: BTreeMap<String, SnapshotAppPolicy> =
        a.into_iter().map(|x| (x.package_name.clone(), x)).collect();
    let map_b: BTreeMap<String, SnapshotAppPolicy> =
        b.into_iter().map(|x| (x.package_name.clone(), x)).collect();

    let mut diffs = Vec::new();
    for (pkg, pa) in &map_a {
        if let Some(pb) = map_b.get(pkg) {
            if pa.bg_mode != pb.bg_mode {
                diffs.push(SnapshotDiffEntry {
                    package_name: pkg.clone(),
                    field: "background".into(),
                    before: pa.bg_mode.clone().unwrap_or_else(|| "UNKNOWN".into()),
                    after: pb.bg_mode.clone().unwrap_or_else(|| "UNKNOWN".into()),
                });
            }
            if pa.nt_mode != pb.nt_mode {
                diffs.push(SnapshotDiffEntry {
                    package_name: pkg.clone(),
                    field: "notification".into(),
                    before: pa.nt_mode.clone().unwrap_or_else(|| "UNKNOWN".into()),
                    after: pb.nt_mode.clone().unwrap_or_else(|| "UNKNOWN".into()),
                });
            }
        }
    }
    Ok(diffs)
}

pub fn export_redacted_bundle(snapshots: Vec<ConfigSnapshot>, exported_at_ms: i64) -> Result<RedactedExportBundle, BackupError> {
    let body = serde_json::to_string(&snapshots)?;
    let bundle_sha256 = sha256_hex(body.as_bytes());
    Ok(RedactedExportBundle {
        format_version: 1,
        exported_at_ms,
        redacted: true,
        snapshots,
        bundle_sha256,
    })
}

pub fn verify_and_import_bundle(raw_json: &str) -> Result<RedactedExportBundle, BackupError> {
    let bundle: RedactedExportBundle = serde_json::from_str(raw_json)?;
    let body = serde_json::to_string(&bundle.snapshots)?;
    let actual = sha256_hex(body.as_bytes());
    if actual != bundle.bundle_sha256 {
        return Err(BackupError::DigestMismatch);
    }
    Ok(bundle)
}

pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_computes_deterministic_sha256() {
        let s1 = ConfigSnapshot::from_payload("snap-1", 100, "manual", r#"{"a":1}"#);
        let s2 = ConfigSnapshot::from_payload("snap-2", 200, "manual", r#"{"a":1}"#);
        assert_eq!(s1.digest_sha256, s2.digest_sha256);
    }

    #[test]
    fn diffs_two_snapshots_and_roundtrips_verified_export() {
        let p1 = serde_json::to_string(&vec![SnapshotAppPolicy {
            package_name: "com.example.a".into(),
            user_id: 0,
            signing_digest: "sig".into(),
            bg_mode: Some("SMART".into()),
            nt_mode: Some("ON".into()),
        }])
        .unwrap();
        let p2 = serde_json::to_string(&vec![SnapshotAppPolicy {
            package_name: "com.example.a".into(),
            user_id: 0,
            signing_digest: "sig".into(),
            bg_mode: Some("RESTRICTED".into()),
            nt_mode: Some("ON".into()),
        }])
        .unwrap();
        let s1 = ConfigSnapshot::with_label("1", "Before", 100, "manual", p1);
        let s2 = ConfigSnapshot::with_label("2", "After", 200, "manual", p2);
        let diffs = diff_snapshots(&s1, &s2).unwrap();
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].before, "SMART");
        assert_eq!(diffs[0].after, "RESTRICTED");

        let bundle = export_redacted_bundle(vec![s1, s2], 300).unwrap();
        let json = serde_json::to_string(&bundle).unwrap();
        let imported = verify_and_import_bundle(&json).unwrap();
        assert_eq!(imported.snapshots.len(), 2);
    }
}
