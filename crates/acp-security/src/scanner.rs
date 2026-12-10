//! Evidence-based local security & privacy scanner (F124-F147, T15-T16).
//! Never labels unknown apps as malware; reports evidence, confidence, coverage, and transparent formula.

use crate::{sha256_hex, Confidence, SecurityFinding, Severity};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityScanAppInput {
    pub package_name: String,
    pub label: String,
    pub is_system: bool,
    pub is_debuggable: bool,
    pub has_launcher: bool,
    pub target_sdk: i32,
    pub install_source: Option<String>,
    pub signing_digest: String,
    pub previous_signing_digest: Option<String>,
    pub granted_permissions: Vec<String>,
    pub exported_unprotected_components: Vec<String>,
    pub component_class_names: Vec<String>,
    pub is_accessibility_enabled: bool,
    pub is_device_admin_enabled: bool,
    pub is_notification_listener_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSecurityInput {
    pub security_patch: String,
    pub build_tags: String,
    pub adb_enabled: bool,
    pub active_vpn_present: bool,
    pub http_proxy_configured: bool,
    pub sdk_int: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityScanReport {
    pub findings: Vec<SecurityFinding>,
    pub trackers_detected: Vec<(String, String)>, // (package_name, tracker_name)
    pub apps_scanned: usize,
    pub transparent_risk_index: u32,
    pub formula_description: String,
    pub coverage_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatListBundle {
    pub source: String,
    pub version: String,
    pub retrieved_at_ms: i64,
    pub license: String,
    pub sha256_digest: String,
    pub indicators: Vec<String>,
}

const KNOWN_TRUSTED_INSTALLERS: &[&str] = &[
    "com.android.vending",
    "com.google.android.packageinstaller",
    "com.vivo.appstore",
    "com.bbk.appstore",
    "com.sec.android.app.samsungapps",
];

const TRACKER_SIGNATURES: &[(&str, &str)] = &[
    ("com.google.firebase.analytics", "Firebase Analytics"),
    ("com.facebook.appevents", "Meta App Events"),
    ("com.appsflyer", "AppsFlyer"),
    ("com.adjust.sdk", "Adjust"),
    ("com.mixpanel", "Mixpanel"),
    ("com.unity3d.ads", "Unity Ads"),
    ("com.applovin", "AppLovin"),
    ("com.bytedance.sdk.openadsdk", "Pangle Ads"),
    ("com.umeng", "Umeng"),
];

pub fn run_security_scan(
    apps: &[SecurityScanAppInput],
    device: &DeviceSecurityInput,
    threat_list: Option<&ThreatListBundle>,
) -> SecurityScanReport {
    let mut findings = Vec::new();
    let mut trackers = Vec::new();
    let threat_set: HashSet<&str> = threat_list
        .map(|tl| tl.indicators.iter().map(String::as_str).collect())
        .unwrap_or_default();

    // Device-level checks (F136-F140)
    if device.adb_enabled {
        findings.push(SecurityFinding {
            id: "dev-adb".into(),
            package_name: None,
            category: "ADB Security".into(),
            severity: Severity::Low,
            confidence: Confidence::Observed,
            evidence: "ADB debugging is currently enabled (expected if using Shizuku ADB mode)".into(),
            remediation: "Disable USB/Wireless debugging when not using Shizuku or development tools.".into(),
        });
    }
    if device.build_tags.contains("test-keys") {
        findings.push(SecurityFinding {
            id: "dev-test-keys".into(),
            package_name: None,
            category: "Verified Boot / Build".into(),
            severity: Severity::Medium,
            confidence: Confidence::Observed,
            evidence: format!("Build tags report '{}'", device.build_tags),
            remediation: "Verify OS build integrity; release builds normally carry release-keys.".into(),
        });
    }
    if device.http_proxy_configured {
        findings.push(SecurityFinding {
            id: "dev-proxy".into(),
            package_name: None,
            category: "Proxy Audit".into(),
            severity: Severity::Low,
            confidence: Confidence::Observed,
            evidence: "System HTTP proxy property is configured".into(),
            remediation: "Verify proxy settings in Wi-Fi configuration.".into(),
        });
    }
    findings.push(SecurityFinding {
        id: "dev-patch".into(),
        package_name: None,
        category: "Security Patch".into(),
        severity: Severity::Info,
        confidence: Confidence::Observed,
        evidence: format!("Android security patch level: {} (SDK {})", device.security_patch, device.sdk_int),
        remediation: "Check OEM System Update settings regularly.".into(),
    });

    for app in apps {
        let pkg = &app.package_name;
        let perms: HashSet<&str> = app.granted_permissions.iter().map(String::as_str).collect();

        // F128: Debuggable non-system app
        if app.is_debuggable && !app.is_system {
            findings.push(SecurityFinding {
                id: format!("dbg-{pkg}"),
                package_name: Some(pkg.clone()),
                category: "Debuggable App".into(),
                severity: Severity::Medium,
                confidence: Confidence::Observed,
                evidence: "This app is marked as a test (debuggable) build".into(),
                remediation: "Avoid keeping sensitive information in test builds; replace it with the normal release version.".into(),
            });
        }

        // F127 / F143: Signing certificate change drift
        if let Some(prev) = &app.previous_signing_digest {
            if prev != &app.signing_digest {
                findings.push(SecurityFinding {
                    id: format!("cert-drift-{pkg}"),
                    package_name: Some(pkg.clone()),
                    category: "Signature Drift".into(),
                    severity: Severity::High,
                    confidence: Confidence::Observed,
                    evidence: "The app's digital signature is different from the one Amar saw before".into(),
                    remediation: "Check where this app came from before trusting it again.".into(),
                });
            }
        }

        // F124 / F142 (v2.1.3): permission-combination judgment moved
        // to the Kotlin context-aware verification model
        // (PermissionRiskModel), which sees roles, purpose, signer
        // and install source. The old context-free "SMS/Call-Log +
        // INTERNET" rule flagged legitimate banking/telecom/dialer
        // apps, so Rust no longer emits permission findings.
        let _ = &perms;

        // F125: Hidden non-system app
        if !app.is_system && !app.has_launcher {
            findings.push(SecurityFinding {
                id: format!("hidden-{pkg}"),
                package_name: Some(pkg.clone()),
                category: "Hidden App".into(),
                severity: Severity::Low,
                confidence: Confidence::Observed,
                evidence: "This app has no icon in the app list".into(),
                remediation: "Check where it came from; hidden apps are unusual.".into(),
            });
        }

        // F129: Unprotected exported components
        if !app.is_system && !app.exported_unprotected_components.is_empty() {
            findings.push(SecurityFinding {
                id: format!("exp-{pkg}"),
                package_name: Some(pkg.clone()),
                category: "Exported Components".into(),
                severity: Severity::Low,
                confidence: Confidence::Observed,
                evidence: format!(
                    "{} part(s) of this app can be used by other apps without a permission check",
                    app.exported_unprotected_components.len()
                ),
                remediation: "Only keep this app if you trust where it came from.".into(),
            });
        }

        // F130: Outdated target SDK
        if !app.is_system && app.target_sdk > 0 && app.target_sdk < 30 {
            findings.push(SecurityFinding {
                id: format!("sdk-{pkg}"),
                package_name: Some(pkg.clone()),
                category: "Outdated Target SDK".into(),
                severity: Severity::Low,
                confidence: Confidence::Observed,
                evidence: format!("Built for Android version {} (older than Android 11)", app.target_sdk),
                remediation: "Prefer apps that are still updated for modern Android versions.".into(),
            });
        }

        // F131 / F133: Sideload / unknown installer
        if !app.is_system {
            let unknown_src = app
                .install_source
                .as_deref()
                .map(|s| !KNOWN_TRUSTED_INSTALLERS.contains(&s))
                .unwrap_or(true);
            if unknown_src {
                findings.push(SecurityFinding {
                    id: format!("src-{pkg}"),
                    package_name: Some(pkg.clone()),
                    category: "Sideload / Unknown Installer".into(),
                    severity: Severity::Info,
                    confidence: Confidence::Observed,
                    evidence: format!(
                        "Install source: {}",
                        app.install_source.as_deref().unwrap_or("Unavailable/Unknown")
                    ),
                    remediation: "Verify APK SHA-256 and signing certificate if sideloaded manually.".into(),
                });
            }
        }

        // F132 (v2.1.3): elevated special access (accessibility /
        // device admin / notification listener) is judged by the
        // Kotlin context-aware model with purpose + source context
        // (a verified accessibility tool or MDM holding its service
        // is not a finding). Rust no longer emits it context-free.

        // F126: Tracker signature fingerprints from component class names
        for (sig, name) in TRACKER_SIGNATURES {
            if app.component_class_names.iter().any(|c| c.contains(sig)) {
                trackers.push((pkg.clone(), (*name).to_string()));
            }
        }

        // F141: Offline threat list indicator match (evidence only, never auto-classify unknown)
        if threat_set.contains(pkg.as_str()) || threat_set.contains(app.signing_digest.as_str()) {
            findings.push(SecurityFinding {
                id: format!("threat-{pkg}"),
                package_name: Some(pkg.clone()),
                category: "Local Threat Indicator Match".into(),
                severity: Severity::High,
                confidence: Confidence::Observed,
                evidence: "Matched an entry on the threat list stored on this phone".into(),
                remediation: "Review it, and uninstall it if you cannot verify it.".into(),
            });
        }
    }

    // Transparent weighted risk index (0..=100, NOT an antivirus score)
    let raw_points: u32 = findings
        .iter()
        .map(|f| match f.severity {
            Severity::High => 15,
            Severity::Medium => 6,
            Severity::Low => 2,
            Severity::Info => 0,
        })
        .sum();
    let transparent_risk_index = raw_points.min(100);

    SecurityScanReport {
        findings,
        trackers_detected: trackers,
        apps_scanned: apps.len(),
        transparent_risk_index,
        formula_description: "Index = min(100, 15*High + 6*Medium + 2*Low + 0*Info). Measures exposed indicators only; not malware detection.".into(),
        coverage_note: format!(
            "Static manifest/permission/role audit across {} installed app(s) + device properties; runtime payload scanning is not performed.",
            apps.len()
        ),
    }
}

/// Validates an offline threat list bundle against size cap and SHA-256 digest (T15).
pub fn validate_threat_list_bundle(raw_json: &str, expected_sha256: Option<&str>) -> Result<ThreatListBundle, String> {
    if raw_json.len() > 2 * 1024 * 1024 {
        return Err("Threat list exceeds 2 MB safety limit".into());
    }
    if let Some(expected) = expected_sha256 {
        let actual = sha256_hex(raw_json.as_bytes());
        if !actual.eq_ignore_ascii_case(expected) {
            return Err("Threat list SHA-256 verification failed".into());
        }
    }
    let bundle: ThreatListBundle = serde_json::from_str(raw_json).map_err(|e| e.to_string())?;
    if bundle.indicators.len() > 50_000 {
        return Err("Threat list indicator count exceeds limit".into());
    }
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_known_indicators_without_fake_malware_claims_and_validates_threat_list() {
        let apps = vec![SecurityScanAppInput {
            package_name: "com.fixture.risky".into(),
            label: "Fixture".into(),
            is_system: false,
            is_debuggable: true,
            has_launcher: false,
            target_sdk: 28,
            install_source: None,
            signing_digest: "new_sig".into(),
            previous_signing_digest: Some("old_sig".into()),
            granted_permissions: vec![
                "android.permission.INTERNET".into(),
                "android.permission.READ_SMS".into(),
            ],
            exported_unprotected_components: vec!["com.fixture.risky/.ExportedSvc".into()],
            component_class_names: vec!["com.google.firebase.analytics.FirebaseAnalyticsReceiver".into()],
            is_accessibility_enabled: false,
            is_device_admin_enabled: false,
            is_notification_listener_enabled: false,
        }];
        let dev = DeviceSecurityInput {
            security_patch: "2026-11-05".into(),
            build_tags: "release-keys".into(),
            adb_enabled: true,
            active_vpn_present: false,
            http_proxy_configured: false,
            sdk_int: 36,
        };
        let report = run_security_scan(&apps, &dev, None);
        assert!(report.findings.iter().any(|f| f.category == "Signature Drift"));
        assert!(report.findings.iter().any(|f| f.category == "Debuggable App"));
        // v2.1.3: permission-combination findings come from the
        // Kotlin context-aware model only; Rust must not emit them.
        assert!(!report.findings.iter().any(|f| f.category == "Sensitive Permission Exposure"));
        assert!(!report.findings.iter().any(|f| f.category == "Elevated Special Access"));
        assert_eq!(report.trackers_detected.len(), 1);
        assert!(report.formula_description.contains("15*High"));

        let bad_digest = validate_threat_list_bundle(
            r#"{"source":"local","version":"1","retrieved_at_ms":1,"license":"MIT","sha256_digest":"x","indicators":["a"]}"#,
            Some("0000"),
        );
        assert!(bad_digest.is_err());
    }
}
