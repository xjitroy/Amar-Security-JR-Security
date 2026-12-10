//! Firewall rule evaluator with MonitorOnly default, temporary access, and rollback stack (F116-F123, T14).
//!
//! v2.1 unified engine adds [DestinationPolicy]: threat-feed / offline-DB
//! destination indicators enforced at the pipeline level. Precedence is
//! always: user allow > user block > feed block (enforce mode) > monitor.
//! A feed match in monitor mode is surfaced as a threat event but never
//! blocks silently; in enforce mode the block is recorded on the flow so
//! the dashboard can show it and offer a one-tap allow.

use crate::{FirewallAction, FirewallRule};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallDecision {
    pub action: FirewallAction,
    pub matched_rule_id: Option<String>,
    pub collateral_warning: Option<String>,
}

/// Evaluates firewall rules deterministically. Default when no rule matches is `MonitorOnly` (never silent block).
pub fn evaluate_firewall(
    rules: &[FirewallRule],
    uid: Option<i32>,
    dst_ip: &str,
    hostname: Option<&str>,
    now_ms: i64,
) -> FirewallDecision {
    for rule in rules {
        if let Some(until) = rule.temporary_until_ms {
            if now_ms > until {
                continue;
            }
        }
        let uid_matches = rule.uid.map(|ru| Some(ru) == uid).unwrap_or(true);
        let endpoint_matches = match &rule.endpoint {
            None => true,
            Some(ep) => {
                ep == dst_ip
                    || hostname
                        .map(|h| {
                            h == ep
                                || (h.len() > ep.len()
                                    && h.ends_with(ep.as_str())
                                    && h.as_bytes()[h.len() - ep.len() - 1] == b'.')
                        })
                        .unwrap_or(false)
            }
        };
        if uid_matches && endpoint_matches {
            let collateral_warning = if rule.action == FirewallAction::Block
                && rule.uid.is_none()
                && rule.endpoint.as_deref() == Some(dst_ip)
            {
                Some("IP-based block may affect other domains sharing this CDN/IP".to_string())
            } else {
                None
            };
            return FirewallDecision {
                action: rule.action,
                matched_rule_id: Some(rule.id.clone()),
                collateral_warning,
            };
        }
    }

    FirewallDecision {
        action: FirewallAction::MonitorOnly,
        matched_rule_id: None,
        collateral_warning: None,
    }
}

/// What the destination policy decided for one flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    /// No threat match (or explicitly allowed): forward normally.
    Allow,
    /// Threat-list match, monitor mode: forward, but flag the flow.
    ThreatMonitored,
    /// Threat-list match, enforce mode: block (TCP RST / UDP drop).
    ThreatBlocked,
    /// Explicit user block rule matched: block.
    UserBlocked,
    /// Explicit user allow matched: forward even if threat-listed.
    UserAllowed,
    /// Destination country is on the user's flagged list (enforce
    /// mode): block until the user decides (Allow once / Always
    /// allow / Keep blocked). Distinct from a threat match — the
    /// destination is not known-bad, it is awaiting review.
    FlaggedBlocked,
}

impl PolicyDecision {
    pub fn is_blocked(&self) -> bool {
        matches!(
            self,
            PolicyDecision::ThreatBlocked
                | PolicyDecision::UserBlocked
                | PolicyDecision::FlaggedBlocked
        )
    }

    pub fn is_threat(&self) -> bool {
        matches!(
            self,
            PolicyDecision::ThreatBlocked | PolicyDecision::ThreatMonitored
        )
    }
}

#[derive(Debug, Clone)]
struct IpNet {
    network: IpAddr,
    prefix_len: u32,
}

fn parse_ip_net(text: &str) -> Option<IpNet> {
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
        Some(IpNet {
            network: addr,
            prefix_len: prefix,
        })
    } else {
        let addr: IpAddr = text.parse().ok()?;
        let prefix_len = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Some(IpNet {
            network: addr,
            prefix_len,
        })
    }
}

/// Legacy linear membership test, retained as the reference oracle for
/// the compiled-list equivalence tests (v2.1.3 Worker F).
#[allow(dead_code)]
fn ip_in_net(ip: IpAddr, net: &IpNet) -> bool {
    match (ip, net.network) {
        (IpAddr::V4(ip), IpAddr::V4(network)) => {
            if net.prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - net.prefix_len);
            (u32::from(ip) & mask) == (u32::from(network) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(network)) => {
            if let (Some(v4), Some(net4)) = (ip.to_ipv4_mapped(), network.to_ipv4_mapped()) {
                return ip_in_net(
                    IpAddr::V4(v4),
                    &IpNet {
                        network: IpAddr::V4(net4),
                        prefix_len: net.prefix_len.min(32),
                    },
                );
            }
            if net.prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - net.prefix_len);
            (u128::from(ip) & mask) == (u128::from(network) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V4(network)) => match ip.to_ipv4_mapped() {
            Some(v4) => ip_in_net(
                IpAddr::V4(v4),
                &IpNet {
                    network: IpAddr::V4(network),
                    prefix_len: net.prefix_len,
                },
            ),
            None => false,
        },
        (IpAddr::V4(ip), IpAddr::V6(network)) => match network.to_ipv4_mapped() {
            Some(net4) => ip_in_net(
                IpAddr::V4(ip),
                &IpNet {
                    network: IpAddr::V4(net4),
                    prefix_len: net.prefix_len.min(32),
                },
            ),
            None => false,
        },
    }
}

fn normalize_domain(domain: &str) -> String {
    let d = domain.trim().to_ascii_lowercase();
    d.strip_suffix('.').unwrap_or(&d).to_string()
}

/// Legacy per-domain matcher, retained as the reference oracle for the
/// compiled-list equivalence tests (v2.1.3 Worker F).
#[allow(dead_code)]
fn domain_matches(host: &str, domain: &str) -> bool {
    let host = normalize_domain(host);
    let domain = normalize_domain(domain);
    !domain.is_empty() && (host == domain || host.ends_with(&format!(".{domain}")))
}

/// One destination list compiled for O(log n) / O(labels) lookup
/// (v2.1.3 Worker F): domains in a hash set probed by parent-walk,
/// IPs as merged sorted ranges probed by binary search. Verdicts are
/// identical to the previous linear scans — see the equivalence tests.
#[derive(Debug, Clone, Default)]
struct CompiledList {
    domains: std::collections::HashSet<String>,
    /// Merged v4 ranges: v4 nets + v4-mapped v6 nets (prefix clamped
    /// to 32, preserving the legacy mapped-net semantics).
    v4_ranges: Vec<(u32, u32)>,
    /// Merged u128 ranges of ALL v6 nets (non-mapped-IP lookups).
    v6_ranges_all: Vec<(u128, u128)>,
    /// Merged u128 ranges of non-mapped v6 nets only (mapped-IP lookups
    /// compare against mapped nets in v4 space instead — legacy rule).
    v6_ranges_nonmapped: Vec<(u128, u128)>,
}

fn merge_ranges<T: Copy + Ord + std::ops::Add<Output = T> + MaxValue>(
    mut ranges: Vec<(T, T)>,
    one: T,
) -> Vec<(T, T)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    let mut cur = ranges[0];
    for next in ranges.into_iter().skip(1) {
        // Overlap or adjacency (next.start <= cur.end + 1); the +1 can
        // overflow only when cur.end == MAX, in which case next.start
        // <= cur.end already holds.
        let overlaps = next.0 <= cur.1 || (cur.1 != T::MAX_VALUE && next.0 == cur.1 + one);
        if overlaps {
            if next.1 > cur.1 {
                cur.1 = next.1;
            }
        } else {
            merged.push(cur);
            cur = next;
        }
    }
    merged.push(cur);
    merged
}

trait MaxValue {
    const MAX_VALUE: Self;
}
impl MaxValue for u32 {
    const MAX_VALUE: Self = u32::MAX;
}
impl MaxValue for u128 {
    const MAX_VALUE: Self = u128::MAX;
}

fn v4_range_of(net: &IpNet) -> Option<(u32, u32)> {
    match net.network {
        IpAddr::V4(v4) => {
            let n = u32::from(v4);
            let mask = if net.prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - net.prefix_len)
            };
            Some((n & mask, (n & mask) | !mask))
        }
        IpAddr::V6(v6) => {
            let v4 = v6.to_ipv4_mapped()?;
            let prefix = net.prefix_len.min(32);
            let n = u32::from(v4);
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            Some((n & mask, (n & mask) | !mask))
        }
    }
}

fn v6_range_of(net: &IpNet) -> Option<(u128, u128)> {
    match net.network {
        IpAddr::V6(v6) => {
            let n = u128::from(v6);
            let mask = if net.prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - net.prefix_len)
            };
            Some((n & mask, (n & mask) | !mask))
        }
        IpAddr::V4(_) => None,
    }
}

fn in_ranges<T: Copy + Ord>(ranges: &[(T, T)], key: T) -> bool {
    let idx = ranges.partition_point(|r| r.0 <= key);
    idx > 0 && key <= ranges[idx - 1].1
}

impl CompiledList {
    fn compile(domains: &[String], nets: &[IpNet]) -> Self {
        let mut v4: Vec<(u32, u32)> = Vec::new();
        let mut v6_all: Vec<(u128, u128)> = Vec::new();
        let mut v6_nonmapped: Vec<(u128, u128)> = Vec::new();
        for net in nets {
            if let Some(r) = v4_range_of(net) {
                v4.push(r);
            }
            if let Some(r) = v6_range_of(net) {
                v6_all.push(r);
                let mapped = matches!(net.network, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
                if !mapped {
                    v6_nonmapped.push(r);
                }
            }
        }
        Self {
            domains: domains.iter().cloned().collect(),
            v4_ranges: merge_ranges(v4, 1),
            v6_ranges_all: merge_ranges(v6_all, 1),
            v6_ranges_nonmapped: merge_ranges(v6_nonmapped, 1),
        }
    }

    /// Parent-walk domain probe over an already-normalized host:
    /// `a.b.evil.com` probes `a.b.evil.com`, `b.evil.com`,
    /// `evil.com`, `com` — exactly the suffixes the legacy
    /// `host == d || host.ends_with(".{d}")` scan could match.
    fn host_in_normalized(&self, normalized: &str) -> bool {
        if self.domains.is_empty() {
            return false;
        }
        let mut candidate: &str = normalized;
        loop {
            if self.domains.contains(candidate) {
                return true;
            }
            match candidate.find('.') {
                Some(idx) => candidate = &candidate[idx + 1..],
                None => return false,
            }
        }
    }

    fn ip_in(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => in_ranges(&self.v4_ranges, u32::from(v4)),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => {
                    in_ranges(&self.v4_ranges, u32::from(v4))
                        || in_ranges(&self.v6_ranges_nonmapped, u128::from(v6))
                }
                None => in_ranges(&self.v6_ranges_all, u128::from(v6)),
            },
        }
    }
}

/// Destination blocklist policy pushed from Kotlin (threat feeds +
/// offline DB indicators + user allow/block choices). Immutable once
/// built; the engine swaps the whole policy atomically.
#[derive(Debug, Clone, Default)]
pub struct DestinationPolicy {
    /// True: threat matches block. False: threat matches only flag.
    pub enforce: bool,
    block: CompiledList,
    allow: CompiledList,
    user_block: CompiledList,
    /// ISO country codes the user flagged for review: destinations
    /// there block at packet time (enforce mode) until the user
    /// decides. Normalized uppercase 2-letter codes.
    flagged_countries: Vec<[u8; 2]>,
    /// Per-app country exceptions ("Always Allow" on a flagged
    /// block): (uid, country) pairs exempt from the flagged-
    /// country rule only — threat blocks still win, and the
    /// country stays blocked for every other app.
    app_country_allows: Vec<(i32, [u8; 2])>,
    /// Pre-dedup indicator counts (diagnostics; matches legacy counts).
    domain_total: usize,
    ip_total: usize,
}

impl DestinationPolicy {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        enforce: bool,
        block_domains: Vec<String>,
        block_ips: Vec<String>,
        allow_domains: Vec<String>,
        allow_ips: Vec<String>,
        user_block_domains: Vec<String>,
        user_block_ips: Vec<String>,
        flagged_countries: Vec<String>,
        app_country_allows: Vec<(i32, String)>,
    ) -> Self {
        let norm = |ds: &[String]| -> Vec<String> {
            ds.iter()
                .map(|d| normalize_domain(d))
                .filter(|d| !d.is_empty())
                .collect()
        };
        let parse = |ts: &[String]| -> Vec<IpNet> {
            ts.iter().filter_map(|t| parse_ip_net(t)).collect()
        };
        let block_domains = norm(&block_domains);
        let block_ips = parse(&block_ips);
        let allow_domains = norm(&allow_domains);
        let allow_ips = parse(&allow_ips);
        let user_block_domains = norm(&user_block_domains);
        let user_block_ips = parse(&user_block_ips);
        let norm_country = |c: &str| -> Option<[u8; 2]> {
            let c = c.trim().to_ascii_uppercase();
            let bytes = c.as_bytes();
            if bytes.len() == 2 && bytes.iter().all(|b| b.is_ascii_alphabetic()) {
                Some([bytes[0], bytes[1]])
            } else {
                None
            }
        };
        let flagged_countries: Vec<[u8; 2]> =
            flagged_countries.iter().filter_map(|c| norm_country(c)).collect();
        let app_country_allows: Vec<(i32, [u8; 2])> = app_country_allows
            .iter()
            .filter_map(|(uid, c)| norm_country(c).map(|code| (*uid, code)))
            .collect();
        Self {
            enforce,
            domain_total: block_domains.len() + user_block_domains.len(),
            ip_total: block_ips.len() + user_block_ips.len(),
            block: CompiledList::compile(&block_domains, &block_ips),
            allow: CompiledList::compile(&allow_domains, &allow_ips),
            user_block: CompiledList::compile(&user_block_domains, &user_block_ips),
            flagged_countries,
            app_country_allows,
        }
    }

    pub fn counts(&self) -> (usize, usize) {
        (self.domain_total, self.ip_total)
    }

    fn ip_in(&self, ip: IpAddr, list: &CompiledList) -> bool {
        list.ip_in(ip)
    }

    /// Decide one destination. User allow wins over everything; user
    /// block wins over feed policy; feed matches block only in enforce
    /// mode, otherwise they are flagged for the dashboard. A
    /// destination in a user-flagged country blocks in enforce mode
    /// until the user decides (allow lists above are the decision
    /// overrides, so Allow once / Always allow pass immediately).
    /// [country] is the GeoIP country of [ip], resolved by the
    /// engine; unknown country never blocks on this rule.
    pub fn decide(
        &self,
        host: Option<&str>,
        ip: IpAddr,
        country: Option<[u8; 2]>,
    ) -> PolicyDecision {
        self.decide_for_uid(host, ip, country, None)
    }

    /// [decide] with the flow's app uid: a per-app country
    /// exception exempts that app from the flagged-country
    /// rule (and nothing else).
    pub fn decide_for_uid(
        &self,
        host: Option<&str>,
        ip: IpAddr,
        country: Option<[u8; 2]>,
        uid: Option<i32>,
    ) -> PolicyDecision {
        // Normalize once for all three lists; the common case (DNS
        // parser already lowercased, no trailing dot) borrows.
        let normalized: Option<std::borrow::Cow<'_, str>> = host.map(|h| {
            let trimmed = h.trim();
            let needs_work = trimmed.len() != h.len()
                || trimmed.ends_with('.')
                || trimmed.bytes().any(|b| b.is_ascii_uppercase());
            if needs_work {
                std::borrow::Cow::Owned(normalize_domain(h))
            } else {
                std::borrow::Cow::Borrowed(trimmed)
            }
        });
        let host_in = |list: &CompiledList| match &normalized {
            Some(n) => list.host_in_normalized(n),
            None => false,
        };
        if host_in(&self.allow) || self.ip_in(ip, &self.allow) {
            return PolicyDecision::UserAllowed;
        }
        if host_in(&self.user_block) || self.ip_in(ip, &self.user_block) {
            return PolicyDecision::UserBlocked;
        }
        if host_in(&self.block) || self.ip_in(ip, &self.block) {
            return if self.enforce {
                PolicyDecision::ThreatBlocked
            } else {
                PolicyDecision::ThreatMonitored
            };
        }
        if self.enforce {
            if let Some(code) = country {
                if self.flagged_countries.contains(&code) {
                    let excepted = uid.is_some_and(|u| {
                        self.app_country_allows.contains(&(u, code))
                    });
                    if !excepted {
                        return PolicyDecision::FlaggedBlocked;
                    }
                }
            }
        }
        PolicyDecision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_monitor_only_and_respects_expiry_and_rollback() {
        let rules = vec![FirewallRule {
            id: "r1".into(),
            uid: Some(10123),
            endpoint: Some("tracker.example.com".into()),
            action: FirewallAction::Block,
            temporary_until_ms: Some(1000),
        }];
        let d_block = evaluate_firewall(&rules, Some(10123), "1.2.3.4", Some("tracker.example.com"), 500);
        assert_eq!(d_block.action, FirewallAction::Block);

        // Expired temporary rule reverts to MonitorOnly
        let d_expired = evaluate_firewall(&rules, Some(10123), "1.2.3.4", Some("tracker.example.com"), 1500);
        assert_eq!(d_expired.action, FirewallAction::MonitorOnly);

        // Unmatched UID remains MonitorOnly
        let d_other = evaluate_firewall(&rules, Some(10199), "1.2.3.4", Some("tracker.example.com"), 500);
        assert_eq!(d_other.action, FirewallAction::MonitorOnly);
    }

    fn policy(enforce: bool) -> DestinationPolicy {
        DestinationPolicy::new(
            enforce,
            vec!["evil.example".into()],
            vec!["203.0.113.7".into(), "198.51.100.0/24".into()],
            vec!["allowed.evil.example".into()],
            vec!["203.0.113.9".into()],
            vec!["user-blocked.example".into()],
            vec![],
            vec!["RU".into(), "cn".into()],
            vec![],
        )
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn destination_policy_enforce_blocks_threat_matches() {
        let p = policy(true);
        assert_eq!(p.decide(Some("evil.example"), ip("1.2.3.4"), None), PolicyDecision::ThreatBlocked);
        assert_eq!(p.decide(Some("sub.evil.example"), ip("1.2.3.4"), None), PolicyDecision::ThreatBlocked);
        // Label-boundary: lookalike domains do not match.
        assert_eq!(p.decide(Some("notevil.example"), ip("1.2.3.4"), None), PolicyDecision::Allow);
        // Exact IP and CIDR matches.
        assert_eq!(p.decide(None, ip("203.0.113.7"), None), PolicyDecision::ThreatBlocked);
        assert_eq!(p.decide(None, ip("198.51.100.200"), None), PolicyDecision::ThreatBlocked);
        assert_eq!(p.decide(None, ip("198.51.101.1"), None), PolicyDecision::Allow);
        assert_eq!(p.decide(Some("good.example"), ip("93.184.216.34"), None), PolicyDecision::Allow);
    }

    #[test]
    fn destination_policy_monitor_mode_flags_without_blocking() {
        let p = policy(false);
        let d = p.decide(Some("evil.example"), ip("1.2.3.4"), None);
        assert_eq!(d, PolicyDecision::ThreatMonitored);
        assert!(d.is_threat());
        assert!(!d.is_blocked());
    }

    #[test]
    fn destination_policy_user_allow_overrides_threat_block() {
        let p = policy(true);
        // Allow-listed subdomain of a blocked domain is allowed.
        assert_eq!(
            p.decide(Some("allowed.evil.example"), ip("1.2.3.4"), None),
            PolicyDecision::UserAllowed
        );
        // Allow-listed IP inside a blocked CIDR neighborhood is allowed.
        let p2 = DestinationPolicy::new(
            true,
            vec![],
            vec!["203.0.113.0/24".into()],
            vec![],
            vec!["203.0.113.9".into()],
            vec![],
            vec![],
            vec![],
            vec![],
        );
        assert_eq!(p2.decide(None, ip("203.0.113.9"), None), PolicyDecision::UserAllowed);
        assert_eq!(p2.decide(None, ip("203.0.113.10"), None), PolicyDecision::ThreatBlocked);
    }

    #[test]
    fn destination_policy_user_block_and_precedence() {
        let p = policy(true);
        assert_eq!(
            p.decide(Some("user-blocked.example"), ip("1.2.3.4"), None),
            PolicyDecision::UserBlocked
        );
        // User allow beats user block for the same host.
        let p2 = DestinationPolicy::new(
            true,
            vec![],
            vec![],
            vec!["both.example".into()],
            vec![],
            vec!["both.example".into()],
            vec![],
            vec![],
            vec![],
        );
        assert_eq!(p2.decide(Some("both.example"), ip("1.2.3.4"), None), PolicyDecision::UserAllowed);
        // IPv6 CIDR + v4-mapped handling.
        let p3 = DestinationPolicy::new(
            true,
            vec![],
            vec!["2001:db8:abcd::/48".into()],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
        assert_eq!(p3.decide(None, ip("2001:db8:abcd::1"), None), PolicyDecision::ThreatBlocked);
        assert_eq!(p3.decide(None, ip("2001:db8:abce::1"), None), PolicyDecision::Allow);
        // Malformed indicator entries are dropped, never panic.
        let p4 = DestinationPolicy::new(true, vec!["".into()], vec!["garbage".into(), "1.2.3.4/99".into()], vec![], vec![], vec![], vec![], vec![], vec![]);
        assert_eq!(p4.decide(Some("x.example"), ip("1.2.3.4"), None), PolicyDecision::Allow);
    }

    #[test]
    fn destination_policy_flagged_country_blocks_until_decided() {
        // policy() flags RU + CN (lowercase input normalized).
        let p = policy(true);
        // Flagged country blocks at packet time in enforce mode.
        let d = p.decide(Some("news.example"), ip("37.9.64.225"), Some(*b"RU"));
        assert_eq!(d, PolicyDecision::FlaggedBlocked);
        assert!(d.is_blocked());
        assert!(!d.is_threat());
        assert_eq!(
            p.decide(None, ip("2a02:6b8:a::a"), Some(*b"CN")),
            PolicyDecision::FlaggedBlocked
        );
        // Unflagged and unknown countries pass.
        assert_eq!(p.decide(None, ip("93.184.216.34"), Some(*b"US")), PolicyDecision::Allow);
        assert_eq!(p.decide(None, ip("93.184.216.34"), None), PolicyDecision::Allow);
        // v2.1.9 (Jit, 10 Dec 2026): a malicious-feed match
        // blocks regardless of country — India included.
        // Country never exempts a threat verdict.
        assert_eq!(
            p.decide(Some("evil.example"), ip("103.5.140.10"), Some(*b"IN")),
            PolicyDecision::ThreatBlocked
        );
        assert_eq!(
            p.decide(None, ip("203.0.113.7"), Some(*b"IN")),
            PolicyDecision::ThreatBlocked
        );
        // A clean Indian destination passes (no country rule
        // against IN by default).
        assert_eq!(
            p.decide(Some("good.example"), ip("103.5.140.10"), Some(*b"IN")),
            PolicyDecision::Allow
        );
        // Threat match outranks the flagged rule (stronger verdict).
        assert_eq!(
            p.decide(Some("evil.example"), ip("37.9.64.225"), Some(*b"RU")),
            PolicyDecision::ThreatBlocked
        );
        // Monitor mode never blocks on the flagged rule alone.
        let pm = policy(false);
        assert_eq!(
            pm.decide(Some("news.example"), ip("37.9.64.225"), Some(*b"RU")),
            PolicyDecision::Allow
        );
        // User allow (Allow once / Always allow) overrides the
        // flagged block immediately.
        let pa = DestinationPolicy::new(
            true,
            vec![],
            vec![],
            vec!["news.example".into()],
            vec!["37.9.64.225".into()],
            vec![],
            vec![],
            vec!["RU".into()],
            vec![],
        );
        assert_eq!(
            pa.decide(Some("news.example"), ip("37.9.64.225"), Some(*b"RU")),
            PolicyDecision::UserAllowed
        );
        assert_eq!(
            pa.decide(None, ip("37.9.64.225"), Some(*b"RU")),
            PolicyDecision::UserAllowed
        );
        // Keep blocked: the user's own block persists over the rule.
        let pk = DestinationPolicy::new(
            true,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec!["37.9.64.225".into()],
            vec!["RU".into()],
            vec![],
        );
        assert_eq!(
            pk.decide(None, ip("37.9.64.225"), Some(*b"RU")),
            PolicyDecision::UserBlocked
        );
    }

    #[test]
    fn destination_policy_app_country_exception_is_per_app_only() {
        // CN/KP/RU/IR blocked; uid 10123 holds a CN exception.
        let p = DestinationPolicy::new(
            true,
            vec!["evil.example".into()],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec!["CN".into(), "KP".into(), "RU".into(), "IR".into()],
            vec![(10123, "cn".into())],
        );
        // Default list blocks all four at packet time.
        for code in [b"CN", b"KP", b"RU", b"IR"] {
            assert_eq!(
                p.decide_for_uid(None, ip("93.184.216.34"), Some(*code), Some(10999)),
                PolicyDecision::FlaggedBlocked,
                "{:?} must block by default",
                std::str::from_utf8(code).unwrap()
            );
        }
        // The excepted app reaches CN; other apps stay blocked.
        assert_eq!(
            p.decide_for_uid(None, ip("93.184.216.34"), Some(*b"CN"), Some(10123)),
            PolicyDecision::Allow
        );
        // The exception covers CN only — RU still blocks that app.
        assert_eq!(
            p.decide_for_uid(None, ip("93.184.216.34"), Some(*b"RU"), Some(10123)),
            PolicyDecision::FlaggedBlocked
        );
        // Unknown uid never inherits an exception.
        assert_eq!(
            p.decide_for_uid(None, ip("93.184.216.34"), Some(*b"CN"), None),
            PolicyDecision::FlaggedBlocked
        );
        // Threat blocks still win over the exception.
        assert_eq!(
            p.decide_for_uid(Some("evil.example"), ip("93.184.216.34"), Some(*b"CN"), Some(10123)),
            PolicyDecision::ThreatBlocked
        );
        // Unblocking CN (policy without CN) allows every app.
        let p2 = DestinationPolicy::new(
            true,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec!["KP".into(), "RU".into(), "IR".into()],
            vec![],
        );
        assert_eq!(
            p2.decide_for_uid(None, ip("93.184.216.34"), Some(*b"CN"), Some(10999)),
            PolicyDecision::Allow
        );
    }

    // -- v2.1.3 Worker F: compiled-list equivalence ---------------------------
    //
    // The reference oracle below is the legacy linear-scan policy. The
    // compiled policy must return the identical verdict for every
    // (host, ip) pair — speed must not change protection.

    struct LegacyPolicy {
        enforce: bool,
        block_domains: Vec<String>,
        block_ips: Vec<IpNet>,
        allow_domains: Vec<String>,
        allow_ips: Vec<IpNet>,
        user_block_domains: Vec<String>,
        user_block_ips: Vec<IpNet>,
    }

    impl LegacyPolicy {
        fn new(
            enforce: bool,
            block_domains: Vec<String>,
            block_ips: Vec<String>,
            allow_domains: Vec<String>,
            allow_ips: Vec<String>,
            user_block_domains: Vec<String>,
            user_block_ips: Vec<String>,
        ) -> Self {
            let norm = |ds: &[String]| -> Vec<String> {
                ds.iter()
                    .map(|d| normalize_domain(d))
                    .filter(|d| !d.is_empty())
                    .collect()
            };
            let parse = |ts: &[String]| -> Vec<IpNet> {
                ts.iter().filter_map(|t| parse_ip_net(t)).collect()
            };
            Self {
                enforce,
                block_domains: norm(&block_domains),
                block_ips: parse(&block_ips),
                allow_domains: norm(&allow_domains),
                allow_ips: parse(&allow_ips),
                user_block_domains: norm(&user_block_domains),
                user_block_ips: parse(&user_block_ips),
            }
        }

        fn decide(&self, host: Option<&str>, ip: IpAddr) -> PolicyDecision {
            let host_in = |domains: &[String]| match host {
                Some(h) => domains.iter().any(|d| domain_matches(h, d)),
                None => false,
            };
            let ip_in = |nets: &[IpNet]| nets.iter().any(|n| ip_in_net(ip, n));
            if host_in(&self.allow_domains) || ip_in(&self.allow_ips) {
                return PolicyDecision::UserAllowed;
            }
            if host_in(&self.user_block_domains) || ip_in(&self.user_block_ips) {
                return PolicyDecision::UserBlocked;
            }
            if host_in(&self.block_domains) || ip_in(&self.block_ips) {
                return if self.enforce {
                    PolicyDecision::ThreatBlocked
                } else {
                    PolicyDecision::ThreatMonitored
                };
            }
            PolicyDecision::Allow
        }
    }

    fn assert_equivalent(
        enforce: bool,
        block_domains: Vec<String>,
        block_ips: Vec<String>,
        allow_domains: Vec<String>,
        allow_ips: Vec<String>,
        user_block_domains: Vec<String>,
        user_block_ips: Vec<String>,
        cases: &[(Option<&str>, &str)],
    ) {
        let fast = DestinationPolicy::new(
            enforce,
            block_domains.clone(),
            block_ips.clone(),
            allow_domains.clone(),
            allow_ips.clone(),
            user_block_domains.clone(),
            user_block_ips.clone(),
            vec![],
            vec![],
        );
        let legacy = LegacyPolicy::new(
            enforce,
            block_domains,
            block_ips,
            allow_domains,
            allow_ips,
            user_block_domains,
            user_block_ips,
        );
        for (host, ip_text) in cases {
            let addr = ip(ip_text);
            assert_eq!(
                fast.decide(*host, addr, None),
                legacy.decide(*host, addr),
                "verdict divergence for host={host:?} ip={ip_text} enforce={enforce}"
            );
        }
    }

    #[test]
    fn compiled_policy_matches_legacy_on_fixture_matrix() {
        let hosts: Vec<Option<&str>> = vec![
            None,
            Some("evil.example"),
            Some("sub.evil.example"),
            Some("a.b.c.evil.example"),
            Some("notevil.example"),
            Some("EVIL.EXAMPLE"),
            Some("evil.example."),
            Some("evil.example.."),
            Some("allowed.evil.example"),
            Some("x.allowed.evil.example"),
            Some("user-blocked.example"),
            Some("good.example"),
            Some(""),
            Some("com"),
            Some("example"),
            Some("1.2.3.4"),
            Some("a.1.2.3.4"),
            Some("phish.example"),
            Some("www.phish.example"),
            Some("notphish.example"),
            Some("deep.sub.phish.example"),
        ];
        let ips = [
            "1.2.3.4",
            "203.0.113.7",
            "203.0.113.9",
            "203.0.113.10",
            "198.51.100.0",
            "198.51.100.77",
            "198.51.100.255",
            "198.51.101.1",
            "0.0.0.0",
            "255.255.255.255",
            "2001:db8:abcd::1",
            "2001:db8:abce::1",
            "2001:db8:abcd:ffff::ffff",
            "::ffff:203.0.113.7",
            "::ffff:203.0.113.9",
            "::ffff:198.51.100.200",
            "::ffff:1.2.3.4",
            "::1",
            "::1:0:0:0",
            "fe80::1",
        ];
        let mut cases: Vec<(Option<&str>, &str)> = Vec::new();
        for h in &hosts {
            for i in &ips {
                cases.push((*h, i));
            }
        }
        for enforce in [true, false] {
            assert_equivalent(
                enforce,
                vec![
                    "evil.example".into(),
                    "phish.example".into(),
                    "EVIL.EXAMPLE".into(), // duplicate after normalize
                    "3.4".into(),          // IP-suffix domain quirk
                ],
                vec![
                    "203.0.113.7".into(),
                    "198.51.100.77/24".into(), // unaligned network address
                    "2001:db8:abcd::/48".into(),
                    "::ffff:203.0.113.0/120".into(), // mapped net, prefix clamp quirk
                    "::ffff:0.0.0.0/80".into(),      // mapped net, short prefix
                    "garbage".into(),
                ],
                vec!["allowed.evil.example".into()],
                vec!["203.0.113.9".into(), "::ffff:198.51.100.200".into()],
                vec!["user-blocked.example".into()],
                vec![],
                &cases,
            );
        }
    }

    #[test]
    fn compiled_policy_matches_legacy_on_generated_cases() {
        // Deterministic pseudo-random sweep over generated lists/cases.
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let labels = ["a", "b", "www", "api", "cdn", "x1", "evil", "good", "phish"];
        let tlds = ["example", "com", "net", "org"];
        let gen_host = |next: &mut dyn FnMut() -> u64| -> String {
            let n = 1 + (next() % 4) as usize;
            let mut parts: Vec<&str> = (0..n).map(|_| labels[(next() % labels.len() as u64) as usize]).collect();
            parts.push(tlds[(next() % tlds.len() as u64) as usize]);
            parts.join(".")
        };
        let block_domains: Vec<String> = (0..300).map(|_| gen_host(&mut next)).collect();
        let allow_domains: Vec<String> = (0..40).map(|_| gen_host(&mut next)).collect();
        let user_block_domains: Vec<String> = (0..40).map(|_| gen_host(&mut next)).collect();
        let gen_net = |next: &mut dyn FnMut() -> u64| -> String {
            match next() % 4 {
                0 => format!("{}.{}.{}.{}", next() % 256, next() % 256, next() % 256, next() % 256),
                1 => format!("{}.{}.{}.0/{}", next() % 256, next() % 256, next() % 256, next() % 33),
                2 => format!("2001:db8:{:x}::/{}", next() % 0x10000, 32 + next() % 65),
                _ => format!("::ffff:{}.{}.{}.0/{}", next() % 256, next() % 256, next() % 256, 96 + next() % 33),
            }
        };
        let block_ips: Vec<String> = (0..200).map(|_| gen_net(&mut next)).collect();
        let allow_ips: Vec<String> = (0..30).map(|_| gen_net(&mut next)).collect();
        let user_block_ips: Vec<String> = (0..30).map(|_| gen_net(&mut next)).collect();

        let mut cases: Vec<(Option<String>, String)> = Vec::new();
        for _ in 0..3000 {
            let host = if next() % 5 == 0 {
                None
            } else {
                Some(gen_host(&mut next))
            };
            let ip_text = match next() % 3 {
                0 => format!("{}.{}.{}.{}", next() % 256, next() % 256, next() % 256, next() % 256),
                1 => format!("2001:db8:{:x}::{:x}", next() % 0x10000, next() % 0x10000),
                _ => format!("::ffff:{}.{}.{}.{}", next() % 256, next() % 256, next() % 256, next() % 256),
            };
            cases.push((host, ip_text));
        }
        let case_refs: Vec<(Option<&str>, &str)> = cases
            .iter()
            .map(|(h, i)| (h.as_deref(), i.as_str()))
            .collect();
        for enforce in [true, false] {
            assert_equivalent(
                enforce,
                block_domains.clone(),
                block_ips.clone(),
                allow_domains.clone(),
                allow_ips.clone(),
                user_block_domains.clone(),
                user_block_ips.clone(),
                &case_refs,
            );
        }
    }
}
