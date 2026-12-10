//! Indicator sets (`indicators.json`): known-spyware/stalkerware/malware
//! package names, signing-certificate hashes, domains and IPs.
//!
//! File shape (per v2.1 spec):
//! ```json
//! {
//!   "packages": {"com.evil.app": {"source": "echap", "label": "…"}},
//!   "certs":    {"<sha1|sha256 hex>": {"source": "amnesty", "label": "…"}},
//!   "domains":  ["evil.example", {"domain": "c2.example", "source": "eset"}],
//!   "ips":      ["203.0.113.7", {"ip": "198.51.100.0/24", "source": "amnesty"}]
//! }
//! ```
//! Domain/IP entries accept either a bare string (source defaults to
//! "eset") or an object with `domain`/`ip` (or `value`), `source`,
//! `label` and optional `severity`. Package/cert values accept an object
//! or a bare label string.
//!
//! Matching rules:
//! - package: exact match.
//! - cert: exact match after normalization (lowercase, colons/spaces
//!   stripped). SHA-1 (40 hex) and SHA-256 (64 hex) keys are kept apart.
//! - domain: host equals the indicator domain or ends with
//!   ".<indicator>" (suffix match on a label boundary, so
//!   "notevil.example" never matches "evil.example").
//! - ip: exact address match, plus CIDR prefix match when the indicator
//!   carries a `/prefix` (IPv4 and IPv6).

use serde::Deserialize;
use std::collections::HashMap;
use std::net::IpAddr;

/// One indicator hit, before severity policy is applied by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndicatorHit {
    pub source: String,
    pub label: String,
    pub severity: Option<String>,
    /// The indicator value that matched (package, cert hex, domain, IP/CIDR).
    pub indicator: String,
}

#[derive(Debug, Clone, Default)]
struct Meta {
    source: String,
    label: String,
    severity: Option<String>,
}

#[derive(Debug, Clone)]
struct DomainEntry {
    domain: String,
    meta: Meta,
}

#[derive(Debug, Clone)]
struct IpEntry {
    network: IpAddr,
    prefix_len: u32,
    /// Original text ("203.0.113.7" or "198.51.100.0/24") for evidence.
    text: String,
    meta: Meta,
}

/// Loaded indicator sets. Immutable after construction.
#[derive(Debug, Clone, Default)]
pub struct Indicators {
    packages: HashMap<String, Meta>,
    certs_sha256: HashMap<String, Meta>,
    certs_sha1: HashMap<String, Meta>,
    domains: Vec<DomainEntry>,
    ips: Vec<IpEntry>,
    /// Cert keys that were neither 40 nor 64 hex chars after normalization.
    pub ignored_certs: usize,
    /// IP entries that did not parse as an address or CIDR.
    pub ignored_ips: usize,
}

#[derive(Debug, Deserialize)]
struct RawMeta {
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    severity: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawMetaOrLabel {
    Meta(RawMeta),
    Label(String),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawNetEntry {
    Simple(String),
    Detailed {
        #[serde(default, alias = "value")]
        domain: Option<String>,
        #[serde(default)]
        ip: Option<String>,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        severity: Option<String>,
    },
}

#[derive(Debug, Default, Deserialize)]
struct RawIndicators {
    #[serde(default)]
    packages: HashMap<String, RawMetaOrLabel>,
    #[serde(default)]
    certs: HashMap<String, RawMetaOrLabel>,
    #[serde(default)]
    domains: Vec<RawNetEntry>,
    #[serde(default)]
    ips: Vec<RawNetEntry>,
}

fn meta_of(raw: RawMetaOrLabel, default_source: &str) -> Meta {
    match raw {
        RawMetaOrLabel::Meta(m) => Meta {
            source: m
                .source
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| default_source.to_string()),
            label: m.label.unwrap_or_default(),
            severity: m.severity,
        },
        RawMetaOrLabel::Label(label) => Meta {
            source: default_source.to_string(),
            label,
            severity: None,
        },
    }
}

/// Normalize a certificate fingerprint: lowercase hex without separators.
pub fn normalize_cert_hex(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Normalize a host for domain matching: lowercase, no trailing dot,
/// no `:port` suffix.
pub fn normalize_host(host: &str) -> String {
    let h = host.trim().to_ascii_lowercase();
    let h = h.strip_suffix('.').unwrap_or(&h);
    // Strip a trailing :port (but leave bare IPv6 literals alone; those
    // are matched through the IP path, not the domain path).
    if h.matches(':').count() == 1 {
        if let Some((name, port)) = h.rsplit_once(':') {
            if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                return name.to_string();
            }
        }
    }
    h.to_string()
}

fn parse_ip_entry(text: &str) -> Option<(IpAddr, u32)> {
    let text = text.trim();
    if let Some((addr, prefix)) = text.split_once('/') {
        let addr: IpAddr = addr.trim().parse().ok()?;
        let prefix: u32 = prefix.trim().parse().ok()?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return None;
        }
        Some((addr, prefix))
    } else {
        let addr: IpAddr = text.parse().ok()?;
        let prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Some((addr, prefix))
    }
}

fn ip_in_network(ip: IpAddr, network: IpAddr, prefix_len: u32) -> bool {
    match (ip, network) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix_len);
            (u32::from(ip) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            // IPv4-mapped IPv6 addresses compare as IPv4.
            if let Some(v4) = ip.to_ipv4_mapped() {
                if let Some(net4) = net.to_ipv4_mapped() {
                    return ip_in_network(IpAddr::V4(v4), IpAddr::V4(net4), prefix_len.min(32));
                }
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix_len);
            (u128::from(ip) & mask) == (u128::from(net) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V4(net)) => match ip.to_ipv4_mapped() {
            Some(v4) => ip_in_network(IpAddr::V4(v4), IpAddr::V4(net), prefix_len),
            None => false,
        },
        (IpAddr::V4(ip), IpAddr::V6(net)) => match net.to_ipv4_mapped() {
            Some(net4) => ip_in_network(IpAddr::V4(ip), IpAddr::V4(net4), prefix_len.min(32)),
            None => false,
        },
    }
}

impl Indicators {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Parse `indicators.json` content.
    pub fn from_json(json: &str) -> Result<Self, String> {
        let raw: RawIndicators =
            serde_json::from_str(json).map_err(|e| format!("indicators.json: {e}"))?;
        let mut out = Indicators::default();

        for (pkg, meta) in raw.packages {
            let pkg = pkg.trim().to_string();
            if pkg.is_empty() {
                continue;
            }
            out.packages.insert(pkg, meta_of(meta, "eset"));
        }

        for (cert, meta) in raw.certs {
            let normalized = normalize_cert_hex(&cert);
            let meta = meta_of(meta, "eset");
            match normalized.len() {
                64 => {
                    out.certs_sha256.insert(normalized, meta);
                }
                40 => {
                    out.certs_sha1.insert(normalized, meta);
                }
                _ => {
                    out.ignored_certs += 1;
                }
            }
        }

        for entry in raw.domains {
            let (value, meta) = match entry {
                RawNetEntry::Simple(s) => (
                    s,
                    Meta {
                        source: "eset".to_string(),
                        label: String::new(),
                        severity: None,
                    },
                ),
                RawNetEntry::Detailed {
                    domain,
                    ip,
                    source,
                    label,
                    severity,
                } => (
                    domain.or(ip).unwrap_or_default(),
                    Meta {
                        source: source
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| "eset".to_string()),
                        label: label.unwrap_or_default(),
                        severity,
                    },
                ),
            };
            let domain = normalize_host(&value);
            if domain.is_empty() {
                continue;
            }
            out.domains.push(DomainEntry { domain, meta });
        }

        for entry in raw.ips {
            let (value, meta) = match entry {
                RawNetEntry::Simple(s) => (
                    s,
                    Meta {
                        source: "eset".to_string(),
                        label: String::new(),
                        severity: None,
                    },
                ),
                RawNetEntry::Detailed {
                    domain,
                    ip,
                    source,
                    label,
                    severity,
                } => (
                    ip.or(domain).unwrap_or_default(),
                    Meta {
                        source: source
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| "eset".to_string()),
                        label: label.unwrap_or_default(),
                        severity,
                    },
                ),
            };
            match parse_ip_entry(&value) {
                Some((network, prefix_len)) => out.ips.push(IpEntry {
                    network,
                    prefix_len,
                    text: value.trim().to_string(),
                    meta,
                }),
                None => out.ignored_ips += 1,
            }
        }

        Ok(out)
    }

    pub fn match_package(&self, package: &str) -> Option<IndicatorHit> {
        self.packages.get(package.trim()).map(|m| IndicatorHit {
            source: m.source.clone(),
            label: m.label.clone(),
            severity: m.severity.clone(),
            indicator: package.trim().to_string(),
        })
    }

    pub fn match_cert_sha256(&self, cert_sha256_hex: &str) -> Option<IndicatorHit> {
        let normalized = normalize_cert_hex(cert_sha256_hex);
        if normalized.len() != 64 {
            return None;
        }
        self.certs_sha256.get(&normalized).map(|m| IndicatorHit {
            source: m.source.clone(),
            label: m.label.clone(),
            severity: m.severity.clone(),
            indicator: normalized,
        })
    }

    pub fn match_cert_sha1(&self, cert_sha1_hex: &str) -> Option<IndicatorHit> {
        let normalized = normalize_cert_hex(cert_sha1_hex);
        if normalized.len() != 40 {
            return None;
        }
        self.certs_sha1.get(&normalized).map(|m| IndicatorHit {
            source: m.source.clone(),
            label: m.label.clone(),
            severity: m.severity.clone(),
            indicator: normalized,
        })
    }

    /// All domain indicators matching `host` (exact or parent-domain
    /// suffix on a label boundary).
    pub fn match_host(&self, host: &str) -> Vec<IndicatorHit> {
        let host = normalize_host(host);
        if host.is_empty() {
            return Vec::new();
        }
        self.domains
            .iter()
            .filter(|e| host == e.domain || host.ends_with(&format!(".{}", e.domain)))
            .map(|e| IndicatorHit {
                source: e.meta.source.clone(),
                label: e.meta.label.clone(),
                severity: e.meta.severity.clone(),
                indicator: e.domain.clone(),
            })
            .collect()
    }

    /// All IP indicators (exact or CIDR) matching `ip`.
    pub fn match_ip(&self, ip: &str) -> Vec<IndicatorHit> {
        let Ok(parsed) = ip.trim().parse::<IpAddr>() else {
            return Vec::new();
        };
        self.ips
            .iter()
            .filter(|e| ip_in_network(parsed, e.network, e.prefix_len))
            .map(|e| IndicatorHit {
                source: e.meta.source.clone(),
                label: e.meta.label.clone(),
                severity: e.meta.severity.clone(),
                indicator: e.text.clone(),
            })
            .collect()
    }

    /// All destination indicators (domains, IP/CIDR texts) for the
    /// firewall policy builder. Order is file order; duplicates kept
    /// out by the caller's set semantics.
    pub fn destination_lists(&self) -> (Vec<String>, Vec<String>) {
        (
            self.domains.iter().map(|e| e.domain.clone()).collect(),
            self.ips.iter().map(|e| e.text.clone()).collect(),
        )
    }

    pub fn package_count(&self) -> usize {
        self.packages.len()
    }

    pub fn cert_count(&self) -> usize {
        self.certs_sha256.len() + self.certs_sha1.len()
    }

    pub fn domain_count(&self) -> usize {
        self.domains.len()
    }

    pub fn ip_count(&self) -> usize {
        self.ips.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Indicators {
        Indicators::from_json(
            r#"{
              "packages": {
                "com.evil.stalker": {"source": "echap", "label": "StalkerApp"},
                "com.evil.spy": {"source": "amnesty", "label": "Spyware X"}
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
                {"ip": "198.51.100.0/24", "source": "amnesty"},
                {"ip": "2001:db8:abcd::/48", "source": "eset"},
                "not-an-ip"
              ]
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn package_exact_match_only() {
        let ind = fixture();
        let hit = ind.match_package("com.evil.stalker").unwrap();
        assert_eq!(hit.source, "echap");
        assert_eq!(hit.label, "StalkerApp");
        assert!(ind.match_package("com.evil.stalker2").is_none());
        assert!(ind.match_package("com.good.app").is_none());
    }

    #[test]
    fn cert_normalization_and_length_split() {
        let ind = fixture();
        // SHA-1 cert stored with colons/uppercase; query lowercase plain.
        let hit = ind
            .match_cert_sha1("aabbccddeeff00112233445566778899aabbccdd")
            .unwrap();
        assert_eq!(hit.source, "amnesty");
        // Query with colons + uppercase also matches.
        assert!(ind
            .match_cert_sha1("AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD")
            .is_some());
        // SHA-256 cert.
        assert_eq!(
            ind.match_cert_sha256("00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF")
                .unwrap()
                .source,
            "eset"
        );
        // Wrong length / unknown.
        assert!(ind.match_cert_sha256("aabb").is_none());
        assert!(ind
            .match_cert_sha256("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
            .is_none());
        assert_eq!(ind.cert_count(), 2);
    }

    #[test]
    fn domain_suffix_on_label_boundary() {
        let ind = fixture();
        assert_eq!(ind.match_host("evil.example").len(), 1);
        assert_eq!(ind.match_host("sub.evil.example").len(), 1);
        assert_eq!(ind.match_host("deep.sub.evil.example").len(), 1);
        // Not a label-boundary suffix.
        assert!(ind.match_host("notevil.example").is_empty());
        assert!(ind.match_host("evil.example.org").is_empty());
        assert!(ind.match_host("good.example").is_empty());
        // Case, trailing dot and port are normalized.
        assert_eq!(ind.match_host("SUB.Evil.Example.").len(), 1);
        assert_eq!(ind.match_host("evil.example:443").len(), 1);
        // Detailed entry keeps its source.
        let hits = ind.match_host("x.c2.bad.example");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source, "amnesty");
        assert_eq!(hits[0].indicator, "c2.bad.example");
    }

    #[test]
    fn ip_exact_and_cidr() {
        let ind = fixture();
        assert_eq!(ind.ignored_ips, 1);
        assert_eq!(ind.match_ip("203.0.113.7").len(), 1);
        assert!(ind.match_ip("203.0.113.8").is_empty());
        let hits = ind.match_ip("198.51.100.200");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].source, "amnesty");
        assert_eq!(hits[0].indicator, "198.51.100.0/24");
        assert!(ind.match_ip("198.51.101.1").is_empty());
        assert_eq!(ind.match_ip("2001:db8:abcd::1").len(), 1);
        assert!(ind.match_ip("2001:db8:abce::1").is_empty());
        assert!(ind.match_ip("garbage").is_empty());
        assert_eq!(ind.ip_count(), 3);
    }

    #[test]
    fn empty_and_malformed() {
        assert!(Indicators::from_json("{}").unwrap().match_host("x.example").is_empty());
        assert!(Indicators::from_json("not json").is_err());
    }
}
