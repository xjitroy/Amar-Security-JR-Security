//! Userspace TUN forwarding loop: poll() multiplexer over TUN + UDP relay
//! sockets + TCP relay sockets, per-flow aggregation, UID cache, and
//! DNS-answer hostname correlation.
//!
//! v2 changes over v1 (audit B10 + tracking brief):
//! - One poll() over every fd; multiple packets drained per wakeup.
//! - Flows aggregated per (uid, protocol, dst_ip, dst_port, host) with
//!   tx/rx byte counters and first/last seen; `drain_flows()` hands the
//!   aggregates to Kotlin (Room/SQLite persistence lives there).
//! - `getConnectionOwnerUid` results cached per 5-tuple, max 3 attempts
//!   per flow, with a reply-direction retry when the first response
//!   arrives (the app socket exists by then even if the SYN raced it).
//! - DNS A/AAAA answers (UDP and TCP/53, compression + CNAME aware) feed
//!   an IP→host cache with TTL clamping; later data flows inherit the
//!   hostname. Metadata only — payloads are forwarded, never stored.
//! - Firewall Block on TCP sends RST (fail fast) instead of silent drop.
//!   Default remains MonitorOnly; v2 tracking is observe-only.

use crate::firewall::{evaluate_firewall, DestinationPolicy, PolicyDecision};
use crate::packet::{
    build_ipv4_udp_packet, build_ipv6_udp_packet, parse_dns_message, parse_ip_packet,
    ParsedPacket,
};
use crate::socks5::{unwrap_udp_datagram, Socks5Handshake};
use crate::tcp_relay::{build_tcp_packet, TcpFlowKey, TcpRelayTable, TCP_ACK, TCP_RST, TCP_SYN};
use crate::{
    AttributionConfidence, EgressConfig, FirewallAction, FirewallRule, FlowMetadata, Protocol,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub type ProtectSocketFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;
pub type LookupUidFn = Arc<dyn Fn(i32, &str, u16, &str, u16) -> (Option<i32>, AttributionConfidence) + Send + Sync>;

const MAX_UID_ATTEMPTS: u8 = 3;
const UID_RETRY_MIN_INTERVAL_MS: i64 = 100;
/// Quiet gap after which a flow's UID-lookup budget refills (v2.1.9).
const UID_RETRY_RESET_MS: i64 = 2_000;
const MAX_AGG_FLOWS: usize = 8192;
const MAX_UID_CACHE: usize = 4096;
const MAX_DNS_CACHE: usize = 4096;
const MAX_UDP_RELAYS: usize = 1024;
const UDP_IDLE_MS: i64 = 30_000;
/// Poll timeout while TCP relays exist (RTO/connect timers
/// need this granularity). Readiness wakes poll instantly
/// regardless of timeout, so the timeout only bounds timer
/// latency — never packet latency.
const POLL_TIMEOUT_MS: i32 = 50;
/// Poll timeout with UDP relays only (no TCP timers).
const POLL_TIMEOUT_UDP_MS: i32 = 250;
/// Poll timeout with no relays at all (v2.1.9 battery:
/// an idle protection loop must not wake the CPU 20×/s;
/// housekeeping — 5 s purge, agg flush — is unaffected).
const POLL_TIMEOUT_IDLE_MS: i32 = 1_000;

/// Adaptive poll timeout for the TUN loop (v2.1.9).
fn poll_timeout_ms(tcp_active: bool, udp_active: bool) -> i32 {
    if tcp_active {
        POLL_TIMEOUT_MS
    } else if udp_active {
        POLL_TIMEOUT_UDP_MS
    } else {
        POLL_TIMEOUT_IDLE_MS
    }
}
const TUN_READ_BATCH: usize = 64;
const UDP_READ_BATCH: usize = 16;
/// Thread-local → shared aggregator merge cadence (v2.1.3 Worker F).
const AGG_FLUSH_INTERVAL_MS: i64 = 100;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VpnRuntimeStats {
    pub running: bool,
    pub packets_in: u64,
    pub packets_forwarded: u64,
    pub packets_blocked: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub active_udp_flows: usize,
    pub active_tcp_flows: usize,
    #[serde(default)]
    pub fragments_dropped: u64,
    /// True while flows egress through the VPN tunnel (SOCKS5).
    #[serde(default)]
    pub egress_tunnel: bool,
}

// ---------------------------------------------------------------------------
// Flow aggregation
// ---------------------------------------------------------------------------

/// Aggregation key (Copy — no per-packet allocation, v2.1.3 Worker F).
/// The hostname lives in the value list so the hot-path lookup never
/// clones a String; a destination normally has exactly one host entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct AggKey {
    uid: i32, // -1 = unknown
    protocol: Protocol,
    dst_ip: IpAddr,
    dst_port: u16,
}

#[derive(Debug, Clone)]
struct AggFlow {
    attribution: AttributionConfidence,
    evidence: Option<String>,
    tx_bytes: u64,
    rx_bytes: u64,
    first_seen_ms: i64,
    last_seen_ms: i64,
    threat_match: bool,
    blocked: bool,
    flagged_blocked: bool,
    via_tunnel: bool,
}

#[derive(Debug, Clone)]
struct HostAgg {
    host: Option<String>,
    flow: AggFlow,
}

/// Per-observation firewall/egress flags merged (OR) into aggregates.
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowFlags {
    pub threat_match: bool,
    pub blocked: bool,
    /// Blocked by the flagged-country rule (awaiting user review).
    pub flagged_blocked: bool,
    pub via_tunnel: bool,
}

/// Aggregates per-packet observations into per-destination flows.
/// Bounded: at capacity the oldest entries move to a pending list that
/// the next drain returns first, so bytes are never silently lost.
pub struct FlowAggregator {
    map: HashMap<AggKey, Vec<HostAgg>>,
    entry_count: usize,
    pending: Vec<FlowMetadata>,
}

impl Default for FlowAggregator {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            entry_count: 0,
            pending: Vec::new(),
        }
    }
}

impl FlowAggregator {
    pub fn record(
        &mut self,
        uid: Option<i32>,
        attribution: AttributionConfidence,
        protocol: Protocol,
        dst_ip: IpAddr,
        dst_port: u16,
        host: Option<String>,
        evidence: Option<String>,
        tx_delta: u64,
        rx_delta: u64,
        now_ms: i64,
    ) {
        self.record_with_flags(
            uid,
            attribution,
            protocol,
            dst_ip,
            dst_port,
            host,
            evidence,
            tx_delta,
            rx_delta,
            now_ms,
            FlowFlags::default(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_with_flags(
        &mut self,
        uid: Option<i32>,
        attribution: AttributionConfidence,
        protocol: Protocol,
        dst_ip: IpAddr,
        dst_port: u16,
        host: Option<String>,
        evidence: Option<String>,
        tx_delta: u64,
        rx_delta: u64,
        now_ms: i64,
        flags: FlowFlags,
    ) {
        self.record_ref(
            uid,
            attribution,
            protocol,
            dst_ip,
            dst_port,
            host.as_deref(),
            evidence.as_deref(),
            tx_delta,
            rx_delta,
            now_ms,
            flags,
        );
    }

    /// Hot-path record: borrowed host/evidence, zero allocation when
    /// the (key, host) entry already exists.
    #[allow(clippy::too_many_arguments)]
    pub fn record_ref(
        &mut self,
        uid: Option<i32>,
        attribution: AttributionConfidence,
        protocol: Protocol,
        dst_ip: IpAddr,
        dst_port: u16,
        host: Option<&str>,
        evidence: Option<&str>,
        tx_delta: u64,
        rx_delta: u64,
        now_ms: i64,
        flags: FlowFlags,
    ) {
        let key = AggKey {
            uid: uid.unwrap_or(-1),
            protocol,
            dst_ip,
            dst_port,
        };
        let entry = self.entry_for(key, host, attribution, evidence, now_ms, now_ms);
        entry.tx_bytes += tx_delta;
        entry.rx_bytes += rx_delta;
        entry.last_seen_ms = now_ms;
        entry.threat_match |= flags.threat_match;
        entry.blocked |= flags.blocked;
        entry.flagged_blocked |= flags.flagged_blocked;
        entry.via_tunnel |= flags.via_tunnel;
        if entry.evidence.is_none() && evidence.is_some() {
            entry.evidence = evidence.map(|e| e.to_string());
        }
        if attribution == AttributionConfidence::ExactUid {
            entry.attribution = attribution;
        }
    }

    /// Merge a drained aggregate (thread-local → shared flush),
    /// preserving its first/last window.
    pub fn merge_metadata(&mut self, m: &FlowMetadata) {
        let key = AggKey {
            uid: m.uid.unwrap_or(-1),
            protocol: m.protocol,
            dst_ip: m.dst_ip.parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            dst_port: m.dst_port,
        };
        let entry = self.entry_for(
            key,
            m.hostname.as_deref(),
            m.attribution,
            m.hostname_evidence.as_deref(),
            m.first_seen_ms,
            m.last_seen_ms,
        );
        entry.tx_bytes += m.tx_bytes;
        entry.rx_bytes += m.rx_bytes;
        entry.first_seen_ms = entry.first_seen_ms.min(m.first_seen_ms);
        entry.last_seen_ms = entry.last_seen_ms.max(m.last_seen_ms);
        entry.threat_match |= m.threat_match;
        entry.blocked |= m.blocked;
        entry.flagged_blocked |= m.flagged_blocked;
        entry.via_tunnel |= m.via_tunnel;
        if entry.evidence.is_none() && m.hostname_evidence.is_some() {
            entry.evidence = m.hostname_evidence.clone();
        }
        if m.attribution == AttributionConfidence::ExactUid {
            entry.attribution = m.attribution;
        }
    }

    fn entry_for(
        &mut self,
        key: AggKey,
        host: Option<&str>,
        attribution: AttributionConfidence,
        evidence: Option<&str>,
        first_seen_ms: i64,
        last_seen_ms: i64,
    ) -> &mut AggFlow {
        let exists = self
            .map
            .get(&key)
            .map(|hosts| hosts.iter().any(|h| h.host.as_deref() == host))
            .unwrap_or(false);
        if !exists && self.entry_count >= MAX_AGG_FLOWS {
            self.evict_oldest(512);
        }
        let hosts = self.map.entry(key).or_default();
        if let Some(pos) = hosts.iter().position(|h| h.host.as_deref() == host) {
            return &mut hosts[pos].flow;
        }
        hosts.push(HostAgg {
            host: host.map(|h| h.to_string()),
            flow: AggFlow {
                attribution,
                evidence: evidence.map(|e| e.to_string()),
                tx_bytes: 0,
                rx_bytes: 0,
                first_seen_ms,
                last_seen_ms,
                threat_match: false,
                blocked: false,
                flagged_blocked: false,
                via_tunnel: false,
            },
        });
        self.entry_count += 1;
        &mut hosts.last_mut().unwrap().flow
    }

    /// A DNS answer just attributed `host` to `ip`: merge any host-less
    /// entries for that IP into host-keyed entries so one destination
    /// stays one row.
    pub fn set_host_for_ip(&mut self, ip: IpAddr, host: &str) {
        let keys: Vec<AggKey> = self
            .map
            .iter()
            .filter(|(k, hosts)| k.dst_ip == ip && hosts.iter().any(|h| h.host.is_none()))
            .map(|(k, _)| *k)
            .collect();
        for key in keys {
            let Some(hosts) = self.map.get_mut(&key) else {
                continue;
            };
            let Some(pos) = hosts.iter().position(|h| h.host.is_none()) else {
                continue;
            };
            let moved = hosts.remove(pos);
            self.entry_count -= 1;
            let target = match hosts.iter().position(|h| h.host.as_deref() == Some(host)) {
                Some(p) => &mut hosts[p].flow,
                None => {
                    hosts.push(HostAgg {
                        host: Some(host.to_string()),
                        flow: AggFlow {
                            attribution: moved.flow.attribution,
                            evidence: Some("DNS ANSWER".to_string()),
                            tx_bytes: 0,
                            rx_bytes: 0,
                            first_seen_ms: moved.flow.first_seen_ms,
                            last_seen_ms: moved.flow.last_seen_ms,
                            threat_match: false,
                            blocked: false,
                            flagged_blocked: false,
                            via_tunnel: false,
                        },
                    });
                    self.entry_count += 1;
                    &mut hosts.last_mut().unwrap().flow
                }
            };
            target.tx_bytes += moved.flow.tx_bytes;
            target.rx_bytes += moved.flow.rx_bytes;
            target.threat_match |= moved.flow.threat_match;
            target.blocked |= moved.flow.blocked;
            target.flagged_blocked |= moved.flow.flagged_blocked;
            target.via_tunnel |= moved.flow.via_tunnel;
            target.first_seen_ms = target.first_seen_ms.min(moved.flow.first_seen_ms);
            target.last_seen_ms = target.last_seen_ms.max(moved.flow.last_seen_ms);
            target.evidence = Some("DNS ANSWER".to_string());
        }
    }

    fn evict_oldest(&mut self, count: usize) {
        let mut victims: Vec<(i64, AggKey, Option<String>)> = self
            .map
            .iter()
            .flat_map(|(k, hosts)| {
                hosts
                    .iter()
                    .map(move |h| (h.flow.last_seen_ms, *k, h.host.clone()))
            })
            .collect();
        victims.sort_by_key(|v| v.0);
        for (_, key, host) in victims.into_iter().take(count) {
            let Some(hosts) = self.map.get_mut(&key) else {
                continue;
            };
            let Some(pos) = hosts.iter().position(|h| h.host == host) else {
                continue;
            };
            let removed = hosts.remove(pos);
            self.entry_count -= 1;
            self.pending.push(to_metadata(&key, &removed.host, &removed.flow));
            if hosts.is_empty() {
                self.map.remove(&key);
            }
        }
        // Bound pending too: if nobody drains for a very long time, drop
        // the oldest evicted aggregates rather than growing without limit.
        if self.pending.len() > MAX_AGG_FLOWS {
            self.pending.drain(..1024);
        }
    }

    /// Return all aggregates (pending evictions first, then current map
    /// sorted by first seen) and clear the aggregator.
    pub fn drain(&mut self) -> Vec<FlowMetadata> {
        let mut out = std::mem::take(&mut self.pending);
        let mut current: Vec<FlowMetadata> = self
            .map
            .iter()
            .flat_map(|(k, hosts)| hosts.iter().map(move |h| to_metadata(k, &h.host, &h.flow)))
            .collect();
        current.sort_by_key(|f| f.first_seen_ms);
        out.extend(current);
        self.map.clear();
        self.entry_count = 0;
        out
    }

    pub fn snapshot(&self) -> Vec<FlowMetadata> {
        let mut out = self.pending.clone();
        let mut current: Vec<FlowMetadata> = self
            .map
            .iter()
            .flat_map(|(k, hosts)| hosts.iter().map(move |h| to_metadata(k, &h.host, &h.flow)))
            .collect();
        current.sort_by_key(|f| f.first_seen_ms);
        out.extend(current);
        out
    }

    pub fn len(&self) -> usize {
        self.entry_count + self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entry_count == 0 && self.pending.is_empty()
    }
}

fn to_metadata(key: &AggKey, host: &Option<String>, flow: &AggFlow) -> FlowMetadata {
    FlowMetadata {
        uid: if key.uid < 0 { None } else { Some(key.uid) },
        attribution: flow.attribution,
        protocol: key.protocol,
        dst_ip: key.dst_ip.to_string(),
        dst_port: key.dst_port,
        hostname: host.clone(),
        hostname_evidence: flow.evidence.clone(),
        tx_bytes: flow.tx_bytes,
        rx_bytes: flow.rx_bytes,
        first_seen_ms: flow.first_seen_ms,
        last_active_ms: flow.last_seen_ms,
        last_seen_ms: flow.last_seen_ms,
        threat_match: flow.threat_match,
        blocked: flow.blocked,
        flagged_blocked: flow.flagged_blocked,
        via_tunnel: flow.via_tunnel,
    }
}

// ---------------------------------------------------------------------------
// UID cache
// ---------------------------------------------------------------------------

type Tuple5 = (i32, IpAddr, u16, IpAddr, u16); // proto, client_ip, client_port, remote_ip, remote_port

#[derive(Debug, Clone)]
struct UidEntry {
    uid: Option<i32>,
    attribution: AttributionConfidence,
    attempts: u8,
    last_attempt_ms: i64,
}

/// Per-flow owner-UID cache. `getConnectionOwnerUid` crosses JNI, so it
/// runs at most 3 times per retry window (and at most once per 100 ms),
/// never per packet. Attempts reset after a quiet window (v2.1.9) so a
/// long-lived flow whose early lookups missed (QUIC/UDP registration
/// races) keeps retrying instead of staying unattributed forever.
pub struct UidCache {
    map: HashMap<Tuple5, UidEntry>,
}

impl Default for UidCache {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
        }
    }
}

impl UidCache {
    /// Resolve the owner of an outbound (client→remote) tuple.
    pub fn resolve(
        &mut self,
        proto: i32,
        client_ip: IpAddr,
        client_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
        now_ms: i64,
        lookup: &LookupUidFn,
    ) -> (Option<i32>, AttributionConfidence) {
        let key: Tuple5 = (proto, client_ip, client_port, remote_ip, remote_port);
        if let Some(entry) = self.map.get_mut(&key) {
            if entry.uid.is_some() {
                return (entry.uid, entry.attribution);
            }
            // Retry window reset (v2.1.9): after a quiet gap the
            // attempt budget refills, so early misses on a
            // long-lived flow do not pin it unattributed.
            if entry.attempts >= MAX_UID_ATTEMPTS
                && now_ms - entry.last_attempt_ms >= UID_RETRY_RESET_MS
            {
                entry.attempts = 0;
            }
            if entry.attempts >= MAX_UID_ATTEMPTS
                || now_ms - entry.last_attempt_ms < UID_RETRY_MIN_INTERVAL_MS
            {
                return (None, AttributionConfidence::Unknown);
            }
        }
        if self.map.len() >= MAX_UID_CACHE && !self.map.contains_key(&key) {
            self.evict_stale(now_ms);
        }
        let (uid, attribution) = lookup(
            proto,
            &client_ip.to_string(),
            client_port,
            &remote_ip.to_string(),
            remote_port,
        );
        let entry = self.map.entry(key).or_insert(UidEntry {
            uid: None,
            attribution: AttributionConfidence::Unknown,
            attempts: 0,
            last_attempt_ms: 0,
        });
        entry.attempts += 1;
        entry.last_attempt_ms = now_ms;
        if uid.is_some() {
            entry.uid = uid;
            entry.attribution = attribution;
        }
        (entry.uid, entry.attribution)
    }

    /// Reply-direction retry: called with the (remote→client) tuple seen
    /// on a response; swaps it to the (client→remote) orientation that
    /// `getConnectionOwnerUid` requires.
    pub fn resolve_for_response(
        &mut self,
        proto: i32,
        remote_ip: IpAddr,
        remote_port: u16,
        client_ip: IpAddr,
        client_port: u16,
        now_ms: i64,
        lookup: &LookupUidFn,
    ) -> (Option<i32>, AttributionConfidence) {
        self.resolve(
            proto,
            client_ip,
            client_port,
            remote_ip,
            remote_port,
            now_ms,
            lookup,
        )
    }

    fn evict_stale(&mut self, now_ms: i64) {
        self.map.retain(|_, e| now_ms - e.last_attempt_ms < 120_000);
        if self.map.len() >= MAX_UID_CACHE {
            // Still full: drop the oldest half by last attempt.
            let mut keys: Vec<Tuple5> = self.map.keys().cloned().collect();
            keys.sort_by_key(|k| self.map.get(k).map(|e| e.last_attempt_ms).unwrap_or(0));
            for k in keys.into_iter().take(MAX_UID_CACHE / 2) {
                self.map.remove(&k);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Per-flow firewall decision cache (v2.1.3 Worker F)
// ---------------------------------------------------------------------------

const MAX_DECISION_CACHE: usize = 8192;

/// One flow's resolved destination decision, borrowed from the cache.
#[derive(Debug, Clone, Copy)]
pub struct ResolvedDecision<'a> {
    pub host: Option<&'a str>,
    pub evidence: Option<&'a str>,
    pub policy: PolicyDecision,
    pub rule_blocked: bool,
}

struct DecisionEntry {
    host: Option<String>,
    evidence: Option<String>,
    policy: PolicyDecision,
    rule_blocked: bool,
    generation: u64,
    /// App uid the decision was made for: per-app country
    /// exceptions make decisions uid-dependent, so a flow
    /// 5-tuple reused by another app must re-decide.
    uid: Option<i32>,
}

/// Decides once per flow instead of once per packet. Correctness rules
/// (protection must not weaken):
/// - A policy/rules generation bump invalidates every entry, so the
///   next packet of every flow re-decides under the new policy.
/// - A DNS query packet (qname present) re-decides whenever the qname
///   differs from the cached host — resolver flows carry many qnames
///   on one 5-tuple, and each query is judged on its own name.
/// - A host-less entry upgrades (and re-decides) as soon as DNS
///   correlation learns the hostname, so domain policy applies from
///   the first packet that can be attributed.
pub struct FlowDecisionCache {
    map: HashMap<Tuple5, DecisionEntry>,
}

impl Default for FlowDecisionCache {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
        }
    }
}

impl FlowDecisionCache {
    pub fn resolve<'a>(
        &'a mut self,
        key: Tuple5,
        qname: Option<&str>,
        generation: u64,
        uid: Option<i32>,
        dns_host: &mut dyn FnMut(IpAddr) -> Option<String>,
        decide: &dyn Fn(Option<&str>, IpAddr) -> (PolicyDecision, bool),
    ) -> ResolvedDecision<'a> {
        let remote_ip = key.3;
        let fresh = self
            .map
            .get(&key)
            .map(|e| e.generation == generation && e.uid == uid)
            .unwrap_or(false);
        if fresh {
            let needs_redecide = {
                let entry = self.map.get(&key).unwrap();
                match qname {
                    Some(q) => entry.host.as_deref() != Some(q),
                    None => entry.host.is_none(),
                }
            };
            if !needs_redecide {
                let entry = self.map.get(&key).unwrap();
                return ResolvedDecision {
                    host: entry.host.as_deref(),
                    evidence: entry.evidence.as_deref(),
                    policy: entry.policy,
                    rule_blocked: entry.rule_blocked,
                };
            }
            if qname.is_none() {
                // Host-less entry: upgrade only when DNS correlation
                // actually learned a host; otherwise keep the cached
                // host-less decision (no re-decide churn).
                match dns_host(remote_ip) {
                    Some(host) => {
                        let (policy, rule_blocked) = decide(Some(&host), remote_ip);
                        let entry = self.map.get_mut(&key).unwrap();
                        entry.host = Some(host);
                        entry.evidence = Some("DNS ANSWER".to_string());
                        entry.policy = policy;
                        entry.rule_blocked = rule_blocked;
                        return ResolvedDecision {
                            host: entry.host.as_deref(),
                            evidence: entry.evidence.as_deref(),
                            policy: entry.policy,
                            rule_blocked: entry.rule_blocked,
                        };
                    }
                    None => {
                        let entry = self.map.get(&key).unwrap();
                        return ResolvedDecision {
                            host: entry.host.as_deref(),
                            evidence: entry.evidence.as_deref(),
                            policy: entry.policy,
                            rule_blocked: entry.rule_blocked,
                        };
                    }
                }
            }
            // Qname changed on this flow: re-decide under the new name.
            let q = qname.unwrap();
            let (policy, rule_blocked) = decide(Some(q), remote_ip);
            let entry = self.map.get_mut(&key).unwrap();
            entry.host = Some(q.to_string());
            entry.evidence = Some("DNS QNAME".to_string());
            entry.policy = policy;
            entry.rule_blocked = rule_blocked;
            return ResolvedDecision {
                host: entry.host.as_deref(),
                evidence: entry.evidence.as_deref(),
                policy: entry.policy,
                rule_blocked: entry.rule_blocked,
            };
        }

        // Miss or stale generation: full resolution.
        let (host, evidence) = match qname {
            Some(q) => (Some(q.to_string()), Some("DNS QNAME".to_string())),
            None => match dns_host(remote_ip) {
                Some(h) => (Some(h), Some("DNS ANSWER".to_string())),
                None => (None, None),
            },
        };
        let (policy, rule_blocked) = decide(host.as_deref(), remote_ip);
        if self.map.len() >= MAX_DECISION_CACHE && !self.map.contains_key(&key) {
            self.map.retain(|_, e| e.generation == generation);
            if self.map.len() >= MAX_DECISION_CACHE {
                self.map.clear();
            }
        }
        self.map.insert(
            key,
            DecisionEntry {
                host,
                evidence,
                policy,
                rule_blocked,
                generation,
                uid,
            },
        );
        let entry = self.map.get(&key).unwrap();
        ResolvedDecision {
            host: entry.host.as_deref(),
            evidence: entry.evidence.as_deref(),
            policy: entry.policy,
            rule_blocked: entry.rule_blocked,
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

// ---------------------------------------------------------------------------
// DNS IP→host cache
// ---------------------------------------------------------------------------

/// IP→hostname correlation from DNS answers. TTLs are clamped to
/// [30 s, 3600 s]: resolver TTLs of 0 would make correlation useless,
/// and multi-day TTLs would keep stale CDN mappings alive.
pub struct DnsHostCache {
    map: HashMap<IpAddr, (String, i64)>, // host, expires_ms
}

impl Default for DnsHostCache {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
        }
    }
}

impl DnsHostCache {
    pub fn insert(&mut self, ip: IpAddr, host: &str, ttl_secs: u32, now_ms: i64) {
        let ttl_ms = (ttl_secs.clamp(30, 3600) as i64) * 1000;
        if self.map.len() >= MAX_DNS_CACHE && !self.map.contains_key(&ip) {
            self.purge(now_ms);
            if self.map.len() >= MAX_DNS_CACHE {
                if let Some((&victim, _)) = self.map.iter().min_by_key(|(_, (_, exp))| *exp) {
                    self.map.remove(&victim);
                }
            }
        }
        self.map.insert(ip, (host.to_string(), now_ms + ttl_ms));
    }

    pub fn get(&mut self, ip: IpAddr, now_ms: i64) -> Option<String> {
        match self.map.get(&ip) {
            Some((host, expires)) if now_ms < *expires => Some(host.clone()),
            Some(_) => {
                self.map.remove(&ip);
                None
            }
            None => None,
        }
    }

    pub fn purge(&mut self, now_ms: i64) {
        self.map.retain(|_, (_, exp)| now_ms < *exp);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Engine handle
// ---------------------------------------------------------------------------

/// Per-flow SOCKS5 UDP association (tunnel egress). One association per
/// UDP flow keeps reply demultiplexing unambiguous (many apps share
/// DNS resolvers); the TCP control connection stays open for the
/// association's lifetime per RFC 1928.
struct SocksUdpAssoc {
    control_fd: i32,
    handshake: Socks5Handshake,
    tcp_established: bool,
    relay: Option<SocketAddr>,
    proxy: SocketAddr,
    /// Payloads queued while the association handshake runs (bounded).
    pending: Vec<Vec<u8>>,
}

impl Drop for SocksUdpAssoc {
    fn drop(&mut self) {
        if self.control_fd >= 0 {
            unsafe { libc::close(self.control_fd) };
        }
    }
}

struct UdpRelayEntry {
    socket: UdpSocket,
    client_ip: IpAddr,
    client_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    uid: Option<i32>,
    attribution: AttributionConfidence,
    hostname: Option<String>,
    last_active_ms: i64,
    via_tunnel: bool,
    socks: Option<SocksUdpAssoc>,
}

pub struct VpnEngineHandle {
    stop_flag: Arc<AtomicBool>,
    packets_in: Arc<AtomicU64>,
    packets_forwarded: Arc<AtomicU64>,
    packets_blocked: Arc<AtomicU64>,
    fragments_dropped: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
    rx_bytes: Arc<AtomicU64>,
    active_udp: Arc<AtomicUsize>,
    active_tcp: Arc<AtomicUsize>,
    aggregator: Arc<Mutex<FlowAggregator>>,
    rules: Arc<Mutex<Vec<FirewallRule>>>,
    egress: Arc<Mutex<EgressConfig>>,
    policy: Arc<Mutex<DestinationPolicy>>,
    /// Offline GeoIP table for flagged-country decisions; loaded
    /// once by Kotlin at engine start. Absent = flagged-country
    /// rule cannot fire (unknown country never blocks).
    geoip: Arc<Mutex<Option<acp_geoip::GeoIpDb>>>,
    /// Bumped on every policy/rules replacement; per-flow decision
    /// cache entries from older generations re-decide (v2.1.3).
    policy_generation: Arc<AtomicU64>,
    /// Set by set_egress; the TUN loop resets relay flows once.
    reset_flows: Arc<AtomicBool>,
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl VpnEngineHandle {
    /// Signal stop and join the TUN thread (bounded by the poll timeout).
    /// Aggregates remain available for a final `drain_flows()`.
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.join_handle.lock() {
            if let Some(join) = guard.take() {
                let _ = join.join();
            }
        }
    }

    pub fn is_running(&self) -> bool {
        !self.stop_flag.load(Ordering::SeqCst)
    }

    pub fn update_rules(&self, new_rules: Vec<FirewallRule>) {
        if let Ok(mut g) = self.rules.lock() {
            *g = new_rules;
        }
        self.policy_generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Current policy/rules generation (decision-cache invalidation).
    pub fn policy_generation(&self) -> u64 {
        self.policy_generation.load(Ordering::Relaxed)
    }

    /// Switch egress (Direct ↔ tunnel SOCKS5). Existing relay flows
    /// are reset by the TUN loop so apps reconnect through the new
    /// egress instead of silently continuing on the old path.
    pub fn set_egress(&self, egress: EgressConfig) {
        if let Ok(mut g) = self.egress.lock() {
            if *g == egress {
                return;
            }
            *g = egress;
        }
        self.reset_flows.store(true, Ordering::SeqCst);
    }

    pub fn egress(&self) -> EgressConfig {
        self.egress.lock().map(|g| *g).unwrap_or_default()
    }

    /// Replace the destination blocklist policy (feeds + user choices).
    pub fn set_policy(&self, policy: DestinationPolicy) {
        if let Ok(mut g) = self.policy.lock() {
            *g = policy;
        }
        self.policy_generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Load the offline GeoIP table used by flagged-country
    /// decisions. Bumps the policy generation so cached flow
    /// decisions re-decide with country data available.
    pub fn set_geoip_db(&self, bytes: &[u8]) -> Result<(), String> {
        let db = acp_geoip::GeoIpDb::load_auto(bytes).map_err(|e| e.to_string())?;
        if let Ok(mut g) = self.geoip.lock() {
            *g = Some(db);
        }
        self.policy_generation.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// GeoIP country of [ip] as an ISO code, when the table is loaded.
    pub fn geoip_country(&self, ip: IpAddr) -> Option<[u8; 2]> {
        self.geoip
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(|db| db.country_of(ip)))
    }

    pub fn stats(&self) -> VpnRuntimeStats {
        VpnRuntimeStats {
            running: self.is_running(),
            packets_in: self.packets_in.load(Ordering::Relaxed),
            packets_forwarded: self.packets_forwarded.load(Ordering::Relaxed),
            packets_blocked: self.packets_blocked.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            active_udp_flows: self.active_udp.load(Ordering::Relaxed),
            active_tcp_flows: self.active_tcp.load(Ordering::Relaxed),
            fragments_dropped: self.fragments_dropped.load(Ordering::Relaxed),
            egress_tunnel: self.egress().is_tunnel(),
        }
    }

    /// Aggregated flows since the last drain; clears the aggregator.
    pub fn drain_flows(&self) -> Vec<FlowMetadata> {
        self.aggregator
            .lock()
            .map(|mut a| a.drain())
            .unwrap_or_default()
    }

    pub fn snapshot_flows(&self) -> Vec<FlowMetadata> {
        self.aggregator
            .lock()
            .map(|a| a.snapshot())
            .unwrap_or_default()
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Spawns the userspace TUN forwarding thread. Takes ownership of `tun_fd` and closes it on stop.
pub fn start_vpn_engine(
    tun_fd: i32,
    initial_rules: Vec<FirewallRule>,
    protect_fn: ProtectSocketFn,
    lookup_uid_fn: LookupUidFn,
) -> Arc<VpnEngineHandle> {
    let handle = Arc::new(VpnEngineHandle {
        stop_flag: Arc::new(AtomicBool::new(false)),
        packets_in: Arc::new(AtomicU64::new(0)),
        packets_forwarded: Arc::new(AtomicU64::new(0)),
        packets_blocked: Arc::new(AtomicU64::new(0)),
        fragments_dropped: Arc::new(AtomicU64::new(0)),
        tx_bytes: Arc::new(AtomicU64::new(0)),
        rx_bytes: Arc::new(AtomicU64::new(0)),
        active_udp: Arc::new(AtomicUsize::new(0)),
        active_tcp: Arc::new(AtomicUsize::new(0)),
        aggregator: Arc::new(Mutex::new(FlowAggregator::default())),
        rules: Arc::new(Mutex::new(initial_rules)),
        egress: Arc::new(Mutex::new(EgressConfig::Direct)),
        policy: Arc::new(Mutex::new(DestinationPolicy::default())),
        geoip: Arc::new(Mutex::new(None)),
        policy_generation: Arc::new(AtomicU64::new(0)),
        reset_flows: Arc::new(AtomicBool::new(false)),
        join_handle: Mutex::new(None),
    });

    let h = Arc::clone(&handle);
    let join = std::thread::Builder::new()
        .name("acp-vpn-tun".into())
        .spawn(move || {
            run_tun_loop(tun_fd, h, protect_fn, lookup_uid_fn);
        })
        .expect("spawn vpn tun thread");
    if let Ok(mut guard) = handle.join_handle.lock() {
        *guard = Some(join);
    }

    handle
}

fn socks_socket_error(fd: i32) -> Option<i32> {
    let mut err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            &mut err as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        Some(err)
    } else {
        None
    }
}

/// Protected non-blocking TCP connect (SOCKS control connections).
/// Returns (fd, already_connected).
fn connect_tcp_nonblocking(addr: SocketAddr, protect_fn: &ProtectSocketFn) -> Option<(i32, bool)> {
    let domain = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return None;
    }
    set_nonblocking(fd);
    // Handshake messages are tiny and latency-sensitive (v2.1.3).
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    if !protect_fn(fd) {
        unsafe { libc::close(fd) };
        return None;
    }
    let rc = match addr {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::connect(
                    fd,
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as u16,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                libc::connect(
                    fd,
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc == 0 {
        return Some((fd, true));
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if errno == libc::EINPROGRESS {
        Some((fd, false))
    } else {
        unsafe { libc::close(fd) };
        None
    }
}

fn set_nonblocking(fd: i32) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

/// Write one whole packet to the TUN fd. Packet devices are message
/// oriented: on EAGAIN (TUN queue full) wait briefly for POLLOUT via
/// poll() instead of sleeping (v2.1.3 Worker F — a 1 ms sleep stalls
/// every flow behind this packet), then retry once.
fn write_tun_packet(tun_fd: i32, pkt: &[u8]) -> bool {
    let mut written_total = 0usize;
    let mut waited = false;
    loop {
        let n = unsafe {
            libc::write(
                tun_fd,
                pkt[written_total..].as_ptr() as *const libc::c_void,
                pkt.len() - written_total,
            )
        };
        if n > 0 {
            written_total += n as usize;
            if written_total >= pkt.len() {
                return true;
            }
            continue;
        }
        if n == 0 {
            return false;
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::EINTR {
            continue;
        }
        if (errno == libc::EAGAIN || errno == libc::EWOULDBLOCK) && !waited {
            waited = true;
            let mut pfd = libc::pollfd {
                fd: tun_fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 2) };
            if rc > 0 && pfd.revents & libc::POLLOUT != 0 {
                continue;
            }
            return false;
        }
        return false;
    }
}

fn run_tun_loop(
    tun_fd: i32,
    h: Arc<VpnEngineHandle>,
    protect_fn: ProtectSocketFn,
    lookup_uid_fn: LookupUidFn,
) {
    set_nonblocking(tun_fd);
    let mut buf = [0u8; 32768];
    let mut recv_buf = [0u8; 65536];
    let mut udp_relays: HashMap<(IpAddr, u16, IpAddr, u16), UdpRelayEntry> = HashMap::new();
    let mut tcp_relays = TcpRelayTable::default();
    let mut uid_cache = UidCache::default();
    let mut decision_cache = FlowDecisionCache::default();
    let mut dns_cache = DnsHostCache::default();
    // Thread-local aggregation (v2.1.3 Worker F): per-packet records
    // land here lock-free and merge into the shared aggregator every
    // AGG_FLUSH_INTERVAL_MS, so the packet path never takes the
    // aggregator Mutex or clones host strings.
    let mut local_agg = FlowAggregator::default();
    let mut last_agg_flush_ms = now_ms();
    // TCP flow key → (uid, attribution, host, evidence, via_tunnel) for rx aggregation.
    let mut tcp_flow_info: HashMap<
        TcpFlowKey,
        (Option<i32>, AttributionConfidence, Option<String>, Option<String>, bool),
    > = HashMap::new();
    // Per-flow DNS-over-TCP reassembly buffers (port 53 only).
    let mut dns_tcp_bufs: HashMap<TcpFlowKey, Vec<u8>> = HashMap::new();
    let mut last_purge_ms = now_ms();
    // Reused poll scaffolding (cleared per iteration, never realloc'd
    // in steady state).
    let mut pollfds: Vec<libc::pollfd> = Vec::with_capacity(1024);
    let mut udp_fds: Vec<(i32, (IpAddr, u16, IpAddr, u16))> = Vec::new();
    let mut udp_ctrl_fds: Vec<(i32, (IpAddr, u16, IpAddr, u16))> = Vec::new();
    let mut tcp_entries: Vec<crate::tcp_relay::PollEntry> = Vec::new();
    let mut ready: HashMap<i32, (bool, bool)> = HashMap::new();
    // Batched TUN writes for one TUN read batch: (flow key for rx
    // aggregation, packet). Blocked-flow RSTs carry no key (legacy:
    // written without rx accounting).
    let mut tun_outbox: Vec<(Option<TcpFlowKey>, Vec<u8>)> = Vec::new();
    let mut wrap_scratch: Vec<u8> = Vec::new();

    while !h.stop_flag.load(Ordering::Relaxed) {
        // ---- Egress switch: reset relay flows so apps reconnect ----
        let egress_now = h.egress();
        if h.reset_flows.swap(false, Ordering::SeqCst) {
            tcp_relays.set_egress(egress_now);
            for (key, rst) in tcp_relays.reset_all() {
                write_tcp_to_tun(key, &rst, tun_fd, &h, &tcp_flow_info, &mut local_agg, now_ms());
            }
            udp_relays.clear();
        } else {
            tcp_relays.set_egress(egress_now);
        }

        // ---- Build poll set: TUN + UDP sockets + SOCKS control + TCP ----
        tcp_relays.poll_entries_into(&mut tcp_entries);
        pollfds.clear();
        pollfds.push(libc::pollfd {
            fd: tun_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        udp_fds.clear();
        for (key, entry) in udp_relays.iter() {
            let fd = entry.socket.as_raw_fd();
            udp_fds.push((fd, *key));
            pollfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        // SOCKS5 UDP-association control connections (handshake + liveness).
        let udp_ctrl_start = pollfds.len();
        udp_ctrl_fds.clear();
        for (key, entry) in udp_relays.iter() {
            if let Some(assoc) = &entry.socks {
                udp_ctrl_fds.push((assoc.control_fd, *key));
                pollfds.push(libc::pollfd {
                    fd: assoc.control_fd,
                    events: libc::POLLIN
                        | if assoc.relay.is_none() { libc::POLLOUT } else { 0 },
                    revents: 0,
                });
            }
        }
        let tcp_poll_start = pollfds.len();
        for entry in &tcp_entries {
            pollfds.push(libc::pollfd {
                fd: entry.fd,
                events: libc::POLLIN | if entry.want_write { libc::POLLOUT } else { 0 },
                revents: 0,
            });
        }

        let poll_timeout = poll_timeout_ms(!tcp_entries.is_empty(), !udp_relays.is_empty());
        let poll_rc = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                poll_timeout,
            )
        };
        let ts = now_ms();

        if poll_rc > 0 {
            // ---- TUN readable: drain a batch of outbound packets ----
            if pollfds[0].revents & libc::POLLIN != 0 {
                for _ in 0..TUN_READ_BATCH {
                    let n = unsafe {
                        libc::read(tun_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                    };
                    if n <= 0 {
                        break;
                    }
                    let pkt = &buf[..n as usize];
                    h.packets_in.fetch_add(1, Ordering::Relaxed);
                    h.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    process_outbound(
                        pkt,
                        &h,
                        &protect_fn,
                        &lookup_uid_fn,
                        &mut uid_cache,
                        &mut decision_cache,
                        &mut dns_cache,
                        &mut udp_relays,
                        &mut tcp_relays,
                        &mut tcp_flow_info,
                        &mut local_agg,
                        &mut tun_outbox,
                        &mut wrap_scratch,
                        egress_now,
                        ts,
                    );
                }
                // One coalesced socket flush for the whole TUN batch,
                // then the batched TUN writes (ACKs/SYN-ACKs/RSTs).
                for (key, pkt) in tcp_relays.flush_all_unsent() {
                    tun_outbox.push((Some(key), pkt));
                }
                flush_tun_outbox(&mut tun_outbox, tun_fd, &h, &tcp_flow_info, &mut local_agg, ts);
            }

            // ---- UDP relay sockets readable ----
            for (i, (fd, key)) in udp_fds.iter().enumerate() {
                let revents = pollfds[1 + i].revents;
                if revents & libc::POLLIN == 0 {
                    continue;
                }
                let _ = fd;
                for _ in 0..UDP_READ_BATCH {
                    let recv = match udp_relays.get(key) {
                        Some(entry) => entry.socket.recv_from(&mut recv_buf),
                        None => break,
                    };
                    let Ok((rn, _)) = recv else { break };
                    if rn == 0 {
                        break;
                    }
                    let Some(entry) = udp_relays.get_mut(key) else { break };
                    entry.last_active_ms = ts;

                    // Tunnel egress: strip the SOCKS5 UDP header. The
                    // per-flow association guarantees the source is this
                    // flow's remote; anything else is dropped. The
                    // payload stays a slice of recv_buf (no copy).
                    let payload_start: usize = if entry.socks.is_some() {
                        match unwrap_udp_datagram(&recv_buf[..rn]) {
                            Some((src, data))
                                if src.ip() == entry.remote_ip
                                    && src.port() == entry.remote_port =>
                            {
                                rn - data.len()
                            }
                            _ => continue,
                        }
                    } else {
                        0
                    };
                    let payload_len = rn - payload_start;

                    // DNS answers feed the IP→host cache before forwarding.
                    if entry.remote_port == 53 {
                        if let Some(msg) = parse_dns_message(&recv_buf[payload_start..rn]) {
                            if msg.is_response {
                                for ans in &msg.answers {
                                    dns_cache.insert(ans.ip, &ans.host, ans.ttl_secs, ts);
                                    local_agg.set_host_for_ip(ans.ip, &ans.host);
                                    if let Ok(mut agg) = h.aggregator.lock() {
                                        agg.set_host_for_ip(ans.ip, &ans.host);
                                    }
                                }
                            }
                        }
                    }
                    // Reply-direction UID retry (socket exists by now).
                    if entry.uid.is_none() {
                        let (uid, attribution) = uid_cache.resolve_for_response(
                            17,
                            entry.remote_ip,
                            entry.remote_port,
                            entry.client_ip,
                            entry.client_port,
                            ts,
                            &lookup_uid_fn,
                        );
                        if uid.is_some() {
                            entry.uid = uid;
                            entry.attribution = attribution;
                        }
                    }

                    let response_pkt = match (entry.remote_ip, entry.client_ip) {
                        (IpAddr::V4(src4), IpAddr::V4(dst4)) => Some(build_ipv4_udp_packet(
                            src4,
                            dst4,
                            entry.remote_port,
                            entry.client_port,
                            &recv_buf[payload_start..payload_start + payload_len],
                        )),
                        (IpAddr::V6(src6), IpAddr::V6(dst6)) => Some(build_ipv6_udp_packet(
                            src6,
                            dst6,
                            entry.remote_port,
                            entry.client_port,
                            &recv_buf[payload_start..payload_start + payload_len],
                        )),
                        _ => None,
                    };
                    if let Some(rp) = response_pkt {
                        let rp_len = rp.len() as u64;
                        if write_tun_packet(tun_fd, &rp) {
                            h.rx_bytes.fetch_add(rp_len, Ordering::Relaxed);
                            h.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                            local_agg.record_ref(
                                entry.uid,
                                entry.attribution,
                                Protocol::Udp,
                                entry.remote_ip,
                                entry.remote_port,
                                entry.hostname.as_deref(),
                                entry.hostname.as_ref().map(|_| "DNS QNAME"),
                                0,
                                rp_len,
                                ts,
                                FlowFlags {
                                    threat_match: false,
                                    blocked: false,
                                    flagged_blocked: false,
                                    via_tunnel: entry.via_tunnel,
                                },
                            );
                        }
                    }
                }
            }

            // ---- SOCKS5 UDP-association control connections ----
            let mut dead_udp: Vec<(IpAddr, u16, IpAddr, u16)> = Vec::new();
            for (i, (_fd, key)) in udp_ctrl_fds.iter().enumerate() {
                let revents = pollfds[udp_ctrl_start + i].revents;
                if revents == 0 {
                    continue;
                }
                let Some(entry) = udp_relays.get_mut(key) else { continue };
                let Some(assoc) = entry.socks.as_mut() else { continue };
                let readable = revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0;
                let writable = revents & (libc::POLLOUT | libc::POLLERR) != 0;
                if assoc.relay.is_some() {
                    // Association established: control conn must stay
                    // open; any EOF/error ends the association.
                    if readable {
                        let mut b = [0u8; 64];
                        let n = unsafe {
                            libc::read(assoc.control_fd, b.as_mut_ptr() as *mut libc::c_void, b.len())
                        };
                        if n <= 0 {
                            dead_udp.push(*key);
                        }
                    }
                    continue;
                }
                if !assoc.tcp_established {
                    if writable || readable {
                        match socks_socket_error(assoc.control_fd) {
                            Some(0) => assoc.tcp_established = true,
                            _ => {
                                dead_udp.push(*key);
                                continue;
                            }
                        }
                    } else {
                        continue;
                    }
                }
                // Drive the UDP ASSOCIATE handshake.
                let mut failed = false;
                if writable {
                    while assoc.handshake.wants_write() {
                        let bytes = assoc.handshake.outgoing().to_vec();
                        let n = unsafe {
                            libc::write(
                                assoc.control_fd,
                                bytes.as_ptr() as *const libc::c_void,
                                bytes.len(),
                            )
                        };
                        if n > 0 {
                            assoc.handshake.wrote(n as usize);
                        } else if n == 0 {
                            break;
                        } else {
                            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                            if errno == libc::EAGAIN
                                || errno == libc::EWOULDBLOCK
                                || errno == libc::EINTR
                            {
                                break;
                            }
                            failed = true;
                            break;
                        }
                    }
                }
                if !failed && readable {
                    let mut b = [0u8; 512];
                    let n = unsafe {
                        libc::read(assoc.control_fd, b.as_mut_ptr() as *mut libc::c_void, b.len())
                    };
                    if n == 0 {
                        failed = true;
                    } else if n > 0 {
                        assoc.handshake.feed(&b[..n as usize]);
                        if assoc.handshake.is_failed() {
                            failed = true;
                        }
                    } else {
                        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        if errno != libc::EAGAIN
                            && errno != libc::EWOULDBLOCK
                            && errno != libc::EINTR
                        {
                            failed = true;
                        }
                    }
                }
                if failed {
                    dead_udp.push(*key);
                    continue;
                }
                if assoc.handshake.is_done() {
                    // BND.ADDR may carry 0.0.0.0; the relay lives at the
                    // proxy's IP with the bound port.
                    let relay = assoc.handshake.bound_addr.map(|bound| {
                        if bound.ip().is_unspecified() {
                            SocketAddr::new(assoc.proxy.ip(), bound.port())
                        } else {
                            bound
                        }
                    });
                    match relay {
                        Some(relay_addr) => {
                            assoc.relay = Some(relay_addr);
                            let remote = SocketAddr::new(entry.remote_ip, entry.remote_port);
                            let queued: Vec<Vec<u8>> = std::mem::take(&mut assoc.pending);
                            for payload in queued {
                                crate::socks5::wrap_udp_datagram_into(
                                    &mut wrap_scratch,
                                    remote,
                                    &payload,
                                );
                                if entry.socket.send_to(&wrap_scratch, relay_addr).is_ok() {
                                    h.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        None => dead_udp.push(*key),
                    }
                }
            }
            for key in dead_udp {
                udp_relays.remove(&key);
            }

            // ---- TCP sockets ready ----
            ready.clear();
            for (i, entry) in tcp_entries.iter().enumerate() {
                let revents = pollfds[tcp_poll_start + i].revents;
                if revents != 0 {
                    ready.insert(
                        entry.fd,
                        (
                            revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0,
                            revents & (libc::POLLOUT | libc::POLLERR) != 0,
                        ),
                    );
                }
            }
            if !ready.is_empty() {
                let out = tcp_relays.service_ready(&ready, ts);
                handle_tcp_output(out, tun_fd, &h, &mut dns_cache, &mut dns_tcp_bufs, &tcp_flow_info, &mut local_agg, ts);
            }
        }

        // ---- TCP timers (connect timeout, RTO, expiry) ----
        let timer_pkts = tcp_relays.service_timers(ts);
        for (key, rp) in timer_pkts {
            write_tcp_to_tun(key, &rp, tun_fd, &h, &tcp_flow_info, &mut local_agg, ts);
        }

        // ---- Periodic housekeeping ----
        udp_relays.retain(|_, e| ts - e.last_active_ms <= UDP_IDLE_MS);
        tcp_flow_info.retain(|k, _| tcp_relays.flows.contains_key(k));
        dns_tcp_bufs.retain(|k, _| tcp_relays.flows.contains_key(k));
        if ts - last_purge_ms > 5_000 {
            dns_cache.purge(ts);
            last_purge_ms = ts;
        }
        if ts - last_agg_flush_ms >= AGG_FLUSH_INTERVAL_MS {
            flush_local_agg(&h, &mut local_agg);
            last_agg_flush_ms = ts;
        }
        h.active_udp.store(udp_relays.len(), Ordering::Relaxed);
        h.active_tcp.store(tcp_relays.active_count(), Ordering::Relaxed);
    }

    // Final merge so the post-stop drain sees every aggregate.
    flush_local_agg(&h, &mut local_agg);
    unsafe {
        libc::close(tun_fd);
    }
}

/// Merge thread-local aggregates into the shared aggregator (one lock).
fn flush_local_agg(h: &Arc<VpnEngineHandle>, local_agg: &mut FlowAggregator) {
    if local_agg.is_empty() {
        return;
    }
    let drained = local_agg.drain();
    if let Ok(mut agg) = h.aggregator.lock() {
        for m in &drained {
            agg.merge_metadata(m);
        }
    }
}

/// Write the batched TUN outbox: keyed packets get rx aggregation,
/// unkeyed packets (blocked-flow RSTs) are written plain.
fn flush_tun_outbox(
    outbox: &mut Vec<(Option<TcpFlowKey>, Vec<u8>)>,
    tun_fd: i32,
    h: &Arc<VpnEngineHandle>,
    tcp_flow_info: &HashMap<
        TcpFlowKey,
        (Option<i32>, AttributionConfidence, Option<String>, Option<String>, bool),
    >,
    local_agg: &mut FlowAggregator,
    ts: i64,
) {
    for (key, pkt) in outbox.drain(..) {
        match key {
            Some(k) => write_tcp_to_tun(k, &pkt, tun_fd, h, tcp_flow_info, local_agg, ts),
            None => {
                write_tun_packet(tun_fd, &pkt);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_outbound(
    pkt: &[u8],
    h: &Arc<VpnEngineHandle>,
    protect_fn: &ProtectSocketFn,
    lookup_uid_fn: &LookupUidFn,
    uid_cache: &mut UidCache,
    decision_cache: &mut FlowDecisionCache,
    dns_cache: &mut DnsHostCache,
    udp_relays: &mut HashMap<(IpAddr, u16, IpAddr, u16), UdpRelayEntry>,
    tcp_relays: &mut TcpRelayTable,
    tcp_flow_info: &mut HashMap<
        TcpFlowKey,
        (Option<i32>, AttributionConfidence, Option<String>, Option<String>, bool),
    >,
    local_agg: &mut FlowAggregator,
    tun_outbox: &mut Vec<(Option<TcpFlowKey>, Vec<u8>)>,
    wrap_scratch: &mut Vec<u8>,
    egress: EgressConfig,
    ts: i64,
) {
    let Ok(parsed) = parse_ip_packet(pkt) else {
        return;
    };
    if parsed.is_fragment {
        h.fragments_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let proto_num = match parsed.protocol {
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
        Protocol::Icmp => {
            // ICMP (incl. echo/PMTU) is not relayed userspace in v2;
            // counted in packets_in only. Documented limitation.
            return;
        }
        Protocol::Other => return,
    };

    let (uid, attribution) = uid_cache.resolve(
        proto_num,
        parsed.src_ip,
        parsed.src_port,
        parsed.dst_ip,
        parsed.dst_port,
        ts,
        lookup_uid_fn,
    );

    // Firewall decision: once per flow (FlowDecisionCache), re-decided
    // on policy generation bumps, qname changes, and DNS host upgrades.
    // The decide closure locks policy/rules in place — no per-packet
    // rules clone, no per-packet policy scan (v2.1.3 Worker F).
    let generation = h.policy_generation();
    let flow_key: Tuple5 = (
        proto_num,
        parsed.src_ip,
        parsed.src_port,
        parsed.dst_ip,
        parsed.dst_port,
    );
    // Aggregation runs inside the cache-borrow scope on borrowed
    // host/evidence refs (zero allocation steady state). Owned host
    // copies are made only when a TCP/UDP flow record is created or
    // upgraded from host-less.
    let (policy_decision, blocked, host_owned, evidence_owned) = {
        let mut dns_host = |ip: IpAddr| dns_cache.get(ip, ts);
        let decide = |host: Option<&str>, ip: IpAddr| {
            let country = h.geoip_country(ip);
            let policy = h
                .policy
                .lock()
                .map(|p| p.decide_for_uid(host, ip, country, uid))
                .unwrap_or(PolicyDecision::Allow);
            let rule_blocked = h
                .rules
                .lock()
                .map(|rules| {
                    evaluate_firewall(&rules, uid, &ip.to_string(), host, ts).action
                        == FirewallAction::Block
                })
                .unwrap_or(false);
            (policy, rule_blocked)
        };
        let resolved = decision_cache.resolve(
            flow_key,
            parsed.dns_qname.as_deref(),
            generation,
            uid,
            &mut dns_host,
            &decide,
        );
        let blocked = resolved.policy != PolicyDecision::UserAllowed
            && (resolved.policy.is_blocked() || resolved.rule_blocked);
        local_agg.record_ref(
            uid,
            attribution,
            parsed.protocol,
            parsed.dst_ip,
            parsed.dst_port,
            resolved.host,
            resolved.evidence,
            pkt.len() as u64,
            0,
            ts,
            FlowFlags {
                threat_match: resolved.policy.is_threat(),
                blocked,
                flagged_blocked: resolved.policy == PolicyDecision::FlaggedBlocked,
                via_tunnel: egress.is_tunnel(),
            },
        );
        let tcp_key: TcpFlowKey = (parsed.src_ip, parsed.src_port, parsed.dst_ip, parsed.dst_port);
        let need_owned = resolved.host.is_some()
            && match parsed.protocol {
                Protocol::Tcp => tcp_flow_info
                    .get(&tcp_key)
                    .map(|info| info.2.is_none())
                    .unwrap_or(true),
                Protocol::Udp => udp_relays
                    .get(&(parsed.src_ip, parsed.src_port, parsed.dst_ip, parsed.dst_port))
                    .map(|e| e.hostname.is_none())
                    .unwrap_or(true),
                _ => false,
            };
        (
            resolved.policy,
            blocked,
            if need_owned {
                resolved.host.map(|s| s.to_string())
            } else {
                None
            },
            if need_owned {
                resolved.evidence.map(|s| s.to_string())
            } else {
                None
            },
        )
    };
    let _ = policy_decision;

    if blocked {
        h.packets_blocked.fetch_add(1, Ordering::Relaxed);
        if parsed.protocol == Protocol::Tcp {
            // Fail fast with RST instead of letting the app hang.
            let ack_seq = parsed
                .tcp_seq
                .wrapping_add(parsed.payload.len() as u32)
                .wrapping_add(if parsed.tcp_flags & TCP_SYN != 0 { 1 } else { 0 });
            let rst = build_tcp_packet(
                parsed.dst_ip,
                parsed.src_ip,
                parsed.dst_port,
                parsed.src_port,
                parsed.tcp_ack,
                ack_seq,
                TCP_RST | TCP_ACK,
                &[],
            );
            tun_outbox.push((None, rst));
        }
        return;
    }

    match parsed.protocol {
        Protocol::Tcp => {
            let key: TcpFlowKey = (parsed.src_ip, parsed.src_port, parsed.dst_ip, parsed.dst_port);
            let info = tcp_flow_info.entry(key).or_insert((
                uid,
                attribution,
                host_owned.clone(),
                evidence_owned.clone(),
                egress.is_tunnel(),
            ));
            if info.0.is_none() && uid.is_some() {
                info.0 = uid;
                info.1 = attribution;
            }
            if info.2.is_none() && host_owned.is_some() {
                info.2 = host_owned.clone();
                info.3 = evidence_owned.clone();
            }
            // flush_now=false: the TUN batch flushes sockets once.
            let responses = tcp_relays.handle_tun_tcp(&parsed, protect_fn, ts, false);
            for (rkey, rp) in responses {
                tun_outbox.push((Some(rkey), rp));
            }
        }
        Protocol::Udp => {
            if parsed.payload.is_empty() {
                return;
            }
            let key = (parsed.src_ip, parsed.src_port, parsed.dst_ip, parsed.dst_port);
            if !udp_relays.contains_key(&key) && udp_relays.len() < MAX_UDP_RELAYS {
                let bind_addr = match parsed.dst_ip {
                    IpAddr::V4(_) => "0.0.0.0:0",
                    IpAddr::V6(_) => "[::]:0",
                };
                if let Ok(sock) = UdpSocket::bind(bind_addr) {
                    let _ = sock.set_nonblocking(true);
                    // Larger kernel buffers absorb DNS/QUIC bursts
                    // between poll cycles (v2.1.3 Worker F).
                    let buf_bytes: libc::c_int = 256 * 1024;
                    unsafe {
                        libc::setsockopt(
                            sock.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_RCVBUF,
                            &buf_bytes as *const libc::c_int as *const libc::c_void,
                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                        );
                        libc::setsockopt(
                            sock.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_SNDBUF,
                            &buf_bytes as *const libc::c_int as *const libc::c_void,
                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                        );
                    }
                    if protect_fn(sock.as_raw_fd()) {
                        // Tunnel egress: open the SOCKS5 UDP association
                        // for this flow (control conn + handshake driven
                        // by the poll loop; payloads queue meanwhile).
                        let socks = match egress {
                            EgressConfig::Direct => None,
                            EgressConfig::Socks5(proxy) => {
                                connect_tcp_nonblocking(proxy, protect_fn).map(|(fd, connected)| {
                                    SocksUdpAssoc {
                                        control_fd: fd,
                                        handshake: Socks5Handshake::udp_associate(),
                                        tcp_established: connected,
                                        relay: None,
                                        proxy,
                                        pending: Vec::new(),
                                    }
                                })
                            }
                        };
                        let socks_ok = egress == EgressConfig::Direct || socks.is_some();
                        if socks_ok {
                            udp_relays.insert(
                                key,
                                UdpRelayEntry {
                                    socket: sock,
                                    client_ip: parsed.src_ip,
                                    client_port: parsed.src_port,
                                    remote_ip: parsed.dst_ip,
                                    remote_port: parsed.dst_port,
                                    uid,
                                    attribution,
                                    hostname: host_owned.clone(),
                                    last_active_ms: ts,
                                    via_tunnel: egress.is_tunnel(),
                                    socks,
                                },
                            );
                        }
                    }
                }
            }
            if let Some(entry) = udp_relays.get_mut(&key) {
                entry.last_active_ms = ts;
                if entry.uid.is_none() && uid.is_some() {
                    entry.uid = uid;
                    entry.attribution = attribution;
                }
                if entry.hostname.is_none() && host_owned.is_some() {
                    entry.hostname = host_owned.clone();
                }
                let dest = SocketAddr::new(parsed.dst_ip, parsed.dst_port);
                match entry.socks.as_mut() {
                    None => {
                        if entry.socket.send_to(parsed.payload, dest).is_ok() {
                            h.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Some(assoc) => match assoc.relay {
                        Some(relay) => {
                            crate::socks5::wrap_udp_datagram_into(wrap_scratch, dest, parsed.payload);
                            if entry.socket.send_to(wrap_scratch, relay).is_ok() {
                                h.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        None => {
                            // Association still handshaking: queue a few
                            // datagrams (DNS retries make drops harmless).
                            if assoc.pending.len() < 8 {
                                assoc.pending.push(parsed.payload.to_vec());
                            }
                        }
                    },
                }
            }
        }
        _ => {}
    }
}

fn handle_tcp_output(
    out: crate::tcp_relay::DownstreamOutput,
    tun_fd: i32,
    h: &Arc<VpnEngineHandle>,
    dns_cache: &mut DnsHostCache,
    dns_tcp_bufs: &mut HashMap<TcpFlowKey, Vec<u8>>,
    tcp_flow_info: &HashMap<
        TcpFlowKey,
        (Option<i32>, AttributionConfidence, Option<String>, Option<String>, bool),
    >,
    local_agg: &mut FlowAggregator,
    ts: i64,
) {
    // DNS-over-TCP answer correlation (length-prefixed messages).
    for (key, chunk) in out.dns_chunks {
        let buf = dns_tcp_bufs.entry(key).or_default();
        buf.extend_from_slice(&chunk);
        if buf.len() > 64 * 1024 {
            buf.clear();
            continue;
        }
        loop {
            if buf.len() < 2 {
                break;
            }
            let msg_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if msg_len == 0 || buf.len() < 2 + msg_len {
                break;
            }
            let msg_bytes: Vec<u8> = buf.drain(..2 + msg_len).collect();
            if let Some(msg) = parse_dns_message(&msg_bytes[2..]) {
                if msg.is_response {
                    for ans in &msg.answers {
                        dns_cache.insert(ans.ip, &ans.host, ans.ttl_secs, ts);
                        local_agg.set_host_for_ip(ans.ip, &ans.host);
                        if let Ok(mut agg) = h.aggregator.lock() {
                            agg.set_host_for_ip(ans.ip, &ans.host);
                        }
                    }
                }
            }
        }
    }

    for (key, rp) in out.packets {
        write_tcp_to_tun(key, &rp, tun_fd, h, tcp_flow_info, local_agg, ts);
    }
}

fn write_tcp_to_tun(
    key: TcpFlowKey,
    rp: &[u8],
    tun_fd: i32,
    h: &Arc<VpnEngineHandle>,
    tcp_flow_info: &HashMap<
        TcpFlowKey,
        (Option<i32>, AttributionConfidence, Option<String>, Option<String>, bool),
    >,
    local_agg: &mut FlowAggregator,
    ts: i64,
) {
    if rp.is_empty() {
        return;
    }
    let rp_len = rp.len() as u64;
    if write_tun_packet(tun_fd, rp) {
        h.rx_bytes.fetch_add(rp_len, Ordering::Relaxed);
        h.packets_forwarded.fetch_add(1, Ordering::Relaxed);
        let (uid, attribution, host, evidence, via_tunnel) = match tcp_flow_info.get(&key) {
            Some((uid, attribution, host, evidence, via_tunnel)) => {
                (*uid, *attribution, host.as_deref(), evidence.as_deref(), *via_tunnel)
            }
            None => (None, AttributionConfidence::Unknown, None, None, false),
        };
        local_agg.record_ref(
            uid,
            attribution,
            Protocol::Tcp,
            key.2,
            key.3,
            host,
            evidence,
            0,
            rp_len,
            ts,
            FlowFlags {
                threat_match: false,
                blocked: false,
                flagged_blocked: false,
                via_tunnel,
            },
        );
    }
}

// Keep ParsedPacket referenced for the public re-export path used by tests.
#[allow(dead_code)]
fn _parsed_marker(_: &ParsedPacket<'_>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn aggregator_merges_bytes_and_drains() {
        let mut agg = FlowAggregator::default();
        agg.record(Some(10123), AttributionConfidence::ExactUid, Protocol::Tcp,
            ip("93.184.216.34"), 443, Some("example.com".into()), Some("DNS ANSWER".into()), 100, 0, 1000);
        agg.record(Some(10123), AttributionConfidence::ExactUid, Protocol::Tcp,
            ip("93.184.216.34"), 443, Some("example.com".into()), Some("DNS ANSWER".into()), 50, 0, 2000);
        agg.record(Some(10123), AttributionConfidence::ExactUid, Protocol::Tcp,
            ip("93.184.216.34"), 443, Some("example.com".into()), Some("DNS ANSWER".into()), 0, 400, 3000);
        // Different uid → separate row.
        agg.record(Some(10456), AttributionConfidence::ExactUid, Protocol::Tcp,
            ip("93.184.216.34"), 443, Some("example.com".into()), Some("DNS ANSWER".into()), 10, 0, 1500);

        let drained = agg.drain();
        assert_eq!(drained.len(), 2);
        let first = &drained[0];
        assert_eq!(first.uid, Some(10123));
        assert_eq!(first.tx_bytes, 150);
        assert_eq!(first.rx_bytes, 400);
        assert_eq!(first.first_seen_ms, 1000);
        assert_eq!(first.last_seen_ms, 3000);
        assert_eq!(first.hostname.as_deref(), Some("example.com"));
        // Drain clears.
        assert!(agg.drain().is_empty());
    }

    #[test]
    fn aggregator_merges_firewall_and_egress_flags() {
        let mut agg = FlowAggregator::default();
        agg.record_with_flags(Some(10123), AttributionConfidence::ExactUid, Protocol::Tcp,
            ip("203.0.113.7"), 443, Some("evil.example".into()), None, 100, 0, 1000,
            FlowFlags { threat_match: true, blocked: true, flagged_blocked: false, via_tunnel: true });
        agg.record_with_flags(Some(10123), AttributionConfidence::ExactUid, Protocol::Tcp,
            ip("203.0.113.7"), 443, Some("evil.example".into()), None, 0, 0, 2000,
            FlowFlags::default());
        let drained = agg.drain();
        assert_eq!(drained.len(), 1);
        assert!(drained[0].threat_match);
        assert!(drained[0].blocked);
        assert!(drained[0].via_tunnel);
    }

    #[test]
    fn aggregator_set_host_merges_hostless_rows() {
        let mut agg = FlowAggregator::default();
        agg.record(Some(10123), AttributionConfidence::ExactUid, Protocol::Tcp,
            ip("93.184.216.34"), 443, None, None, 100, 200, 1000);
        agg.set_host_for_ip(ip("93.184.216.34"), "example.com");
        agg.record(Some(10123), AttributionConfidence::ExactUid, Protocol::Tcp,
            ip("93.184.216.34"), 443, Some("example.com".into()), Some("DNS ANSWER".into()), 10, 0, 2000);
        let drained = agg.drain();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].hostname.as_deref(), Some("example.com"));
        assert_eq!(drained[0].tx_bytes, 110);
        assert_eq!(drained[0].rx_bytes, 200);
    }

    #[test]
    fn uid_cache_caps_attempts_and_caches_hits() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = Arc::clone(&calls);
        let lookup: LookupUidFn = Arc::new(move |_, _, _, _, _| {
            calls2.fetch_add(1, Ordering::SeqCst);
            (None, AttributionConfidence::Unknown)
        });
        let mut cache = UidCache::default();
        let client = ip("10.120.0.1");
        let remote = ip("93.184.216.34");
        // Attempts spaced >100 ms: exactly 3 JNI calls, then capped.
        for i in 0..6 {
            let (uid, _) = cache.resolve(6, client, 50000, remote, 443, i * 200, &lookup);
            assert_eq!(uid, None);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Successful lookup is cached: one call total.
        let calls3 = Arc::new(AtomicUsize::new(0));
        let calls4 = Arc::clone(&calls3);
        let lookup_ok: LookupUidFn = Arc::new(move |_, _, _, _, _| {
            calls4.fetch_add(1, Ordering::SeqCst);
            (Some(10123), AttributionConfidence::ExactUid)
        });
        let mut cache2 = UidCache::default();
        for i in 0..5 {
            let (uid, _) = cache2.resolve(6, client, 50001, remote, 443, i * 10, &lookup_ok);
            assert_eq!(uid, Some(10123));
        }
        assert_eq!(calls3.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn uid_cache_retries_after_quiet_window() {
        // v2.1.9: early misses (registration race) must not pin
        // a long-lived flow unattributed — the attempt budget
        // refills after UID_RETRY_RESET_MS of quiet.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = Arc::clone(&calls);
        let lookup: LookupUidFn = Arc::new(move |_, _, _, _, _| {
            let n = calls2.fetch_add(1, Ordering::SeqCst);
            if n >= 3 {
                (Some(10456), AttributionConfidence::ExactUid)
            } else {
                (None, AttributionConfidence::Unknown)
            }
        });
        let mut cache = UidCache::default();
        let client = ip("10.120.0.1");
        let remote = ip("93.184.216.34");
        // Three misses exhaust the first window.
        for i in 0..3 {
            let (uid, _) = cache.resolve(17, client, 51000, remote, 443, i * 200, &lookup);
            assert_eq!(uid, None);
        }
        // Still capped inside the quiet window.
        let (uid, _) = cache.resolve(17, client, 51000, remote, 443, 1000, &lookup);
        assert_eq!(uid, None);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        // After the reset gap the lookup runs again and hits.
        let (uid, _) = cache.resolve(
            17,
            client,
            51000,
            remote,
            443,
            400 + UID_RETRY_RESET_MS,
            &lookup,
        );
        assert_eq!(uid, Some(10456));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn poll_timeout_adapts_to_activity() {
        // v2.1.9 battery: idle protection must not wake the
        // CPU at TCP-timer cadence.
        assert_eq!(poll_timeout_ms(true, true), POLL_TIMEOUT_MS);
        assert_eq!(poll_timeout_ms(true, false), POLL_TIMEOUT_MS);
        assert_eq!(poll_timeout_ms(false, true), POLL_TIMEOUT_UDP_MS);
        assert_eq!(poll_timeout_ms(false, false), POLL_TIMEOUT_IDLE_MS);
        assert!(POLL_TIMEOUT_IDLE_MS >= 1_000);
    }

    #[test]
    fn uid_cache_reply_direction_swaps_tuple() {
        // Lookup succeeds only when called with (client, remote) orientation.
        let lookup: LookupUidFn = Arc::new(|_, src, sport, dst, dport| {
            if src == "10.120.0.1" && sport == 50000 && dst == "93.184.216.34" && dport == 443 {
                (Some(10123), AttributionConfidence::ExactUid)
            } else {
                (None, AttributionConfidence::Unknown)
            }
        });
        let mut cache = UidCache::default();
        let (uid, _) = cache.resolve_for_response(
            6,
            ip("93.184.216.34"),
            443,
            ip("10.120.0.1"),
            50000,
            1000,
            &lookup,
        );
        assert_eq!(uid, Some(10123));
    }

    #[test]
    fn aggregator_record_ref_and_merge_match_legacy_records() {
        // Same observation sequence through record_with_flags vs
        // record_ref + thread-local merge must drain identically.
        let seq: Vec<(Option<i32>, Protocol, &str, u16, Option<&str>, Option<&str>, u64, u64, i64, FlowFlags)> = vec![
            (Some(10123), Protocol::Tcp, "93.184.216.34", 443, Some("example.com"), Some("DNS ANSWER"), 100, 0, 1000, FlowFlags::default()),
            (Some(10123), Protocol::Tcp, "93.184.216.34", 443, Some("example.com"), Some("DNS ANSWER"), 0, 400, 2000, FlowFlags::default()),
            (Some(10123), Protocol::Tcp, "93.184.216.34", 443, None, None, 50, 0, 1500, FlowFlags::default()),
            (None, Protocol::Udp, "8.8.8.8", 53, Some("example.com"), Some("DNS QNAME"), 60, 120, 1200, FlowFlags::default()),
            (Some(10456), Protocol::Tcp, "203.0.113.7", 443, Some("evil.example"), None, 10, 0, 1100, FlowFlags { threat_match: true, blocked: true, flagged_blocked: false, via_tunnel: true }),
        ];
        let mut legacy = FlowAggregator::default();
        for (uid, proto, addr, port, host, ev, tx, rx, ts, flags) in &seq {
            legacy.record_with_flags(
                *uid,
                AttributionConfidence::ExactUid,
                *proto,
                ip(addr),
                *port,
                host.map(|s| s.to_string()),
                ev.map(|s| s.to_string()),
                *tx,
                *rx,
                *ts,
                *flags,
            );
        }
        // Thread-local path: record_ref into local, flush via merge.
        let mut local = FlowAggregator::default();
        let mut shared = FlowAggregator::default();
        for (i, (uid, proto, addr, port, host, ev, tx, rx, ts, flags)) in seq.iter().enumerate() {
            local.record_ref(
                *uid,
                AttributionConfidence::ExactUid,
                *proto,
                ip(addr),
                *port,
                *host,
                *ev,
                *tx,
                *rx,
                *ts,
                *flags,
            );
            if i == 2 {
                for m in local.drain() {
                    shared.merge_metadata(&m);
                }
            }
        }
        for m in local.drain() {
            shared.merge_metadata(&m);
        }
        let mut a = legacy.drain();
        let mut b = shared.drain();
        let sort_key = |f: &FlowMetadata| (f.uid.unwrap_or(-1), f.dst_ip.clone(), f.hostname.clone());
        a.sort_by_key(sort_key);
        b.sort_by_key(sort_key);
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x.uid, y.uid);
            assert_eq!(x.dst_ip, y.dst_ip);
            assert_eq!(x.hostname, y.hostname);
            assert_eq!(x.tx_bytes, y.tx_bytes);
            assert_eq!(x.rx_bytes, y.rx_bytes);
            assert_eq!(x.first_seen_ms, y.first_seen_ms);
            assert_eq!(x.last_seen_ms, y.last_seen_ms);
            assert_eq!(x.threat_match, y.threat_match);
            assert_eq!(x.blocked, y.blocked);
            assert_eq!(x.via_tunnel, y.via_tunnel);
            assert_eq!(x.hostname_evidence, y.hostname_evidence);
        }
    }

    #[test]
    fn decision_cache_matches_uncached_decisions() {
        // Oracle: decide every packet directly (legacy behavior).
        // Subject: FlowDecisionCache. Per-packet (blocked, threat)
        // must be identical across: steady flows, DNS qname changes
        // on one resolver flow, host upgrades via DNS correlation,
        // and a policy generation bump mid-stream.
        let policy_v1 = DestinationPolicy::new(
            true,
            vec!["evil.example".into()],
            vec!["203.0.113.7".into()],
            vec!["allowed.evil.example".into()],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
        let policy_v2 = DestinationPolicy::new(
            true,
            vec!["evil.example".into(), "newbad.example".into()],
            vec!["203.0.113.7".into()],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        );
        let rules: Vec<FirewallRule> = vec![FirewallRule {
            id: "r1".into(),
            uid: Some(10123),
            endpoint: Some("tracker.example.com".into()),
            action: FirewallAction::Block,
            temporary_until_ms: None,
        }];
        let uid = Some(10123);

        // (key, qname, generation, dns_host_for_remote)
        let client = ip("10.120.0.1");
        let resolver = ip("8.8.8.8");
        let web = ip("93.184.216.34");
        let evil_ip = ip("203.0.113.7");
        let steps: Vec<(Tuple5, Option<&str>, u64, Option<&str>)> = vec![
            // Web flow before DNS correlation: host-less decide.
            ((6, client, 50000, web, 443), None, 1, None),
            ((6, client, 50000, web, 443), None, 1, None),
            // DNS correlation learns the host: upgrade + re-decide.
            ((6, client, 50000, web, 443), None, 1, Some("example.com")),
            ((6, client, 50000, web, 443), None, 1, Some("example.com")),
            // Resolver flow: qname changes per query.
            ((17, client, 51000, resolver, 53), Some("example.com"), 1, None),
            ((17, client, 51000, resolver, 53), Some("evil.example"), 1, None),
            ((17, client, 51000, resolver, 53), Some("sub.evil.example"), 1, None),
            ((17, client, 51000, resolver, 53), Some("allowed.evil.example"), 1, None),
            ((17, client, 51000, resolver, 53), Some("example.com"), 1, None),
            // Threat IP flow.
            ((6, client, 50001, evil_ip, 443), None, 1, None),
            ((6, client, 50001, evil_ip, 443), None, 1, Some("evil.example")),
            // Tracker rule flow.
            ((6, client, 50002, web, 443), None, 1, Some("tracker.example.com")),
            // Generation bump: newbad blocked, allowed.evil no longer allowed.
            ((17, client, 51000, resolver, 53), Some("newbad.example"), 2, None),
            ((17, client, 51000, resolver, 53), Some("allowed.evil.example"), 2, None),
            ((6, client, 50000, web, 443), None, 2, Some("example.com")),
            ((6, client, 50001, evil_ip, 443), None, 2, Some("evil.example")),
        ];

        let mut cache = FlowDecisionCache::default();
        for (i, (key, qname, generation, dns_host)) in steps.iter().enumerate() {
            let policy = if *generation == 1 { &policy_v1 } else { &policy_v2 };
            // Oracle: legacy host resolution + direct decide.
            let (oracle_host, _) = match qname {
                Some(q) => (Some(q.to_string()), ()),
                None => (dns_host.map(|s| s.to_string()), ()),
            };
            let oracle_policy = policy.decide(oracle_host.as_deref(), key.3, None);
            let oracle_rule = evaluate_firewall(
                &rules,
                uid,
                &key.3.to_string(),
                oracle_host.as_deref(),
                0,
            )
            .action
                == FirewallAction::Block;
            let oracle_blocked = oracle_policy != PolicyDecision::UserAllowed
                && (oracle_policy.is_blocked() || oracle_rule);

            // Subject.
            let mut dns_fn = |_ip: IpAddr| dns_host.map(|s| s.to_string());
            let decide = |host: Option<&str>, addr: IpAddr| {
                let p = policy.decide(host, addr, None);
                let rb = evaluate_firewall(&rules, uid, &addr.to_string(), host, 0).action
                    == FirewallAction::Block;
                (p, rb)
            };
            let resolved = cache.resolve(*key, *qname, *generation, None, &mut dns_fn, &decide);
            let cached_blocked = resolved.policy != PolicyDecision::UserAllowed
                && (resolved.policy.is_blocked() || resolved.rule_blocked);
            assert_eq!(
                cached_blocked, oracle_blocked,
                "step {i}: blocked divergence (key={key:?} qname={qname:?} gen={generation})"
            );
            assert_eq!(
                resolved.policy.is_threat(),
                oracle_policy.is_threat(),
                "step {i}: threat divergence (key={key:?} qname={qname:?} gen={generation})"
            );
            assert_eq!(
                resolved.host, oracle_host.as_deref(),
                "step {i}: host divergence (key={key:?} qname={qname:?} gen={generation})"
            );
        }
    }

    #[test]
    fn dns_cache_ttl_clamp_and_expiry() {
        let mut cache = DnsHostCache::default();
        let target = ip("93.184.216.34");
        cache.insert(target, "example.com", 300, 10_000);
        assert_eq!(cache.get(target, 10_001).as_deref(), Some("example.com"));
        // Expired after TTL.
        assert_eq!(cache.get(target, 10_000 + 300_001), None);
        // TTL 0 clamps to 30 s (still resolvable immediately after).
        cache.insert(target, "example.com", 0, 20_000);
        assert_eq!(cache.get(target, 20_001).as_deref(), Some("example.com"));
        assert_eq!(cache.get(target, 20_000 + 30_001), None);
        // Huge TTL clamps to 3600 s.
        cache.insert(target, "example.com", 999_999, 30_000);
        assert_eq!(cache.get(target, 30_000 + 3_600_001), None);
        let _ = Ipv4Addr::new(0, 0, 0, 0);
    }
}
