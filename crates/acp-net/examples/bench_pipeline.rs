//! VM-side benchmark for the acp-net packet decision pipeline (v2.1.3 Worker F).
//!
//! Measures the CPU-side pipeline only (parse → decide → aggregate →
//! packetize). It does NOT measure phone radio throughput; the TCP
//! window/RTT effect is reported as an analytical model at the end.
//!
//! Run: cargo run --release --example bench_pipeline -p acp-net

use acp_net::engine::{DnsHostCache, FlowAggregator, FlowDecisionCache, FlowFlags, UidCache};
use acp_net::firewall::{evaluate_firewall, DestinationPolicy, PolicyDecision};
use acp_net::packet::parse_ip_packet;
use acp_net::tcp_relay::{build_tcp_packet, seg_cap_for, segment_payload, ClientSeqTracker, TCP_ACK, TCP_PSH};
use acp_net::{AttributionConfidence, FirewallAction, FirewallRule, Protocol};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Counting allocator: reports allocations per bench section.
// ---------------------------------------------------------------------------

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn alloc_snapshot() -> (u64, u64) {
    (
        ALLOCS.load(Ordering::Relaxed),
        ALLOC_BYTES.load(Ordering::Relaxed),
    )
}

struct BenchResult {
    name: &'static str,
    ops: u64,
    secs: f64,
    allocs: u64,
    alloc_bytes: u64,
}

fn report(r: &BenchResult) {
    let per_op_ns = r.secs * 1e9 / r.ops as f64;
    let ops_sec = r.ops as f64 / r.secs;
    println!(
        "{:<46} {:>12.0} ops/s  {:>9.1} ns/op  {:>7.2} allocs/op  {:>8.1} B/op",
        r.name,
        ops_sec,
        per_op_ns,
        r.allocs as f64 / r.ops as f64,
        r.alloc_bytes as f64 / r.ops as f64,
    );
}

fn bench<F: FnMut() -> u64>(name: &'static str, mut f: F) -> BenchResult {
    // Warmup.
    let _ = f();
    let (a0, b0) = alloc_snapshot();
    let t0 = Instant::now();
    let ops = f();
    let secs = t0.elapsed().as_secs_f64();
    let (a1, b1) = alloc_snapshot();
    let r = BenchResult {
        name,
        ops,
        secs,
        allocs: a1 - a0,
        alloc_bytes: b1 - b0,
    };
    report(&r);
    r
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Policy sized like production: Phishing.Database-scale domain list +
/// Spamhaus-scale CIDRs + small user lists.
fn big_policy() -> DestinationPolicy {
    let mut block_domains: Vec<String> = (0..50_000)
        .map(|i| format!("bad{i}.phish-example-{}.com", i % 977))
        .collect();
    block_domains.push("evil.example".into());
    let mut block_ips: Vec<String> = (0..2_000)
        .map(|i| format!("203.0.{}.0/24", i % 256))
        .collect();
    block_ips.push("198.51.100.0/24".into());
    DestinationPolicy::new(
        true,
        block_domains,
        block_ips,
        vec!["allowed.evil.example".into()],
        vec!["203.0.113.9".into()],
        vec!["user-blocked.example".into()],
        vec![],
        vec![],
        vec![],
    )
}

fn sample_rules() -> Vec<FirewallRule> {
    (0..8)
        .map(|i| FirewallRule {
            id: format!("r{i}"),
            uid: Some(10100 + i),
            endpoint: Some(format!("tracker{i}.example.com")),
            action: FirewallAction::Block,
            temporary_until_ms: None,
        })
        .collect()
}

fn main() {
    println!("== acp-net pipeline benchmark (VM, CPU-side only) ==");
    let policy = big_policy();
    let rules = sample_rules();

    // -- 1. decide(): realistic mix, mostly misses with a host present ------
    bench("decide: miss w/ host (50k domains)", || {
        let n = 100_000u64;
        let mut hits = 0u64;
        for i in 0..n {
            let host = format!("www.site{}.example.org", i % 500);
            let d = policy.decide(Some(&host), ip("93.184.216.34"), None);
            if d != PolicyDecision::Allow {
                hits += 1;
            }
        }
        black_box(hits);
        n
    });

    bench("decide: subdomain hit (late in list)", || {
        let n = 100_000u64;
        let mut hits = 0u64;
        for _ in 0..n {
            let d = policy.decide(Some("x.evil.example"), ip("93.184.216.34"), None);
            if d.is_blocked() {
                hits += 1;
            }
        }
        black_box(hits);
        n
    });

    bench("decide: IP-only miss (2k CIDRs)", || {
        let n = 100_000u64;
        let mut hits = 0u64;
        for i in 0..n {
            let addr = IpAddr::V4(Ipv4Addr::new(93, 184, (i % 250) as u8, 34));
            let d = policy.decide(None, addr, None);
            if d != PolicyDecision::Allow {
                hits += 1;
            }
        }
        black_box(hits);
        n
    });

    // -- 2. Legacy per-packet pipeline (what process_outbound did) ----------
    // parse + uid-cache hit + dns get + policy decide + rules clone+eval
    // + aggregator record, per packet.
    let pkt = build_tcp_packet(
        ip("10.120.0.1"),
        ip("93.184.216.34"),
        50000,
        443,
        1000,
        2000,
        TCP_PSH | TCP_ACK,
        &[7u8; 1200],
    );
    let lookup: acp_net::engine::LookupUidFn =
        std::sync::Arc::new(|_, _, _, _, _| (Some(10123), AttributionConfidence::ExactUid));

    bench("legacy per-packet pipeline (parse+decide+agg)", || {
        let mut uid_cache = UidCache::default();
        let mut dns_cache = DnsHostCache::default();
        dns_cache.insert(ip("93.184.216.34"), "example.com", 300, 0);
        let mut agg = FlowAggregator::default();
        let n = 100_000u64;
        for i in 0..n {
            let parsed = parse_ip_packet(&pkt).unwrap();
            let (uid, attribution) = uid_cache.resolve(
                6,
                parsed.src_ip,
                parsed.src_port,
                parsed.dst_ip,
                parsed.dst_port,
                i as i64,
                &lookup,
            );
            let host = dns_cache.get(parsed.dst_ip, i as i64);
            let decision = policy.decide(host.as_deref(), parsed.dst_ip, None);
            let rules_clone = rules.clone();
            let rule_decision = evaluate_firewall(
                &rules_clone,
                uid,
                &parsed.dst_ip.to_string(),
                host.as_deref(),
                i as i64,
            );
            let blocked = decision != PolicyDecision::UserAllowed
                && (decision.is_blocked() || rule_decision.action == FirewallAction::Block);
            agg.record_with_flags(
                uid,
                attribution,
                Protocol::Tcp,
                parsed.dst_ip,
                parsed.dst_port,
                host,
                Some("DNS ANSWER".into()),
                pkt.len() as u64,
                0,
                i as i64,
                FlowFlags {
                    threat_match: decision.is_threat(),
                    blocked,
                    flagged_blocked: false,
                    via_tunnel: false,
                },
            );
        }
        black_box(agg.len());
        n
    });

    // -- 2b. Cached per-packet pipeline (v2.1.3 engine path) -----------------
    // parse + uid-cache hit + FlowDecisionCache hit + record_ref.
    bench("cached per-packet pipeline (parse+cache+agg)", || {
        let mut uid_cache = UidCache::default();
        let mut dns_cache = DnsHostCache::default();
        dns_cache.insert(ip("93.184.216.34"), "example.com", 300, 0);
        let mut decision_cache = FlowDecisionCache::default();
        let mut agg = FlowAggregator::default();
        let n = 200_000u64;
        let mut blocked_count = 0u64;
        for i in 0..n {
            let parsed = parse_ip_packet(&pkt).unwrap();
            let (uid, attribution) = uid_cache.resolve(
                6,
                parsed.src_ip,
                parsed.src_port,
                parsed.dst_ip,
                parsed.dst_port,
                i as i64,
                &lookup,
            );
            let key = (6, parsed.src_ip, parsed.src_port, parsed.dst_ip, parsed.dst_port);
            let mut dns_host = |addr: IpAddr| dns_cache.get(addr, i as i64);
            let decide = |host: Option<&str>, addr: IpAddr| {
                let p = policy.decide(host, addr, None);
                let rb = evaluate_firewall(&rules, uid, &addr.to_string(), host, i as i64).action
                    == FirewallAction::Block;
                (p, rb)
            };
            let resolved = decision_cache.resolve(key, None, 1, uid, &mut dns_host, &decide);
            let blocked = resolved.policy != PolicyDecision::UserAllowed
                && (resolved.policy.is_blocked() || resolved.rule_blocked);
            if blocked {
                blocked_count += 1;
            }
            agg.record_ref(
                uid,
                attribution,
                Protocol::Tcp,
                parsed.dst_ip,
                parsed.dst_port,
                resolved.host,
                resolved.evidence,
                pkt.len() as u64,
                0,
                i as i64,
                FlowFlags {
                    threat_match: resolved.policy.is_threat(),
                    blocked,
                    flagged_blocked: false,
                    via_tunnel: false,
                },
            );
        }
        black_box(blocked_count);
        black_box(agg.len());
        n
    });

    // -- 3. Aggregator alone -------------------------------------------------
    bench("aggregator record (same flow)", || {
        let mut agg = FlowAggregator::default();
        let n = 200_000u64;
        for i in 0..n {
            agg.record_with_flags(
                Some(10123),
                AttributionConfidence::ExactUid,
                Protocol::Tcp,
                ip("93.184.216.34"),
                443,
                Some("example.com".into()),
                Some("DNS ANSWER".into()),
                1200,
                0,
                i as i64,
                FlowFlags::default(),
            );
        }
        black_box(agg.len());
        n
    });

    // -- 4. Downstream packetization (segment + build) -----------------------
    let payload = vec![9u8; 64 * 1024];
    let cap = seg_cap_for(Some(1460), false);
    println!("(segment cap in use: {cap} bytes)");
    let r = bench("downstream packetize 64KiB (seg+build)", || {
        let rounds = 200u64;
        let mut total_pkts = 0u64;
        for _ in 0..rounds {
            for chunk in segment_payload(&payload, cap) {
                let p = build_tcp_packet(
                    ip("93.184.216.34"),
                    ip("10.120.0.1"),
                    443,
                    50000,
                    1000,
                    2000,
                    TCP_PSH | TCP_ACK,
                    chunk,
                );
                total_pkts += p.len() as u64;
            }
        }
        black_box(total_pkts);
        rounds
    });
    let mbps = (64.0 * 1024.0 * 8.0 * r.ops as f64) / r.secs / 1e6;
    println!("   -> packetization throughput: {mbps:.0} Mbit/s of payload (CPU-side)");

    // -- 5. ClientSeqTracker accept ------------------------------------------
    bench("seq tracker accept (1200B segments)", || {
        let mut t = ClientSeqTracker::new(1000);
        let n = 100_000u64;
        let mut seq = 1000u32;
        let seg = [3u8; 1200];
        for _ in 0..n {
            let out = t.accept(seq, &seg, false);
            seq = seq.wrapping_add(1200);
            black_box(out.ack);
        }
        n
    });

    bench("seq tracker accept_into (reused buffer)", || {
        let mut t = ClientSeqTracker::new(1000);
        let n = 100_000u64;
        let mut seq = 1000u32;
        let seg = [3u8; 1200];
        let mut out: Vec<u8> = Vec::with_capacity(1200);
        for _ in 0..n {
            out.clear();
            let (ack, _, _) = t.accept_into(seq, &seg, false, &mut out);
            seq = seq.wrapping_add(1200);
            black_box(ack);
        }
        n
    });

    // -- 6. Window/RTT analytical model --------------------------------------
    println!("\n== TCP window model: max per-flow throughput = window / RTT ==");
    for (label, window) in [
        ("unscaled 64KiB (v2.1.2)", 65_535f64),
        ("scaled ~4MiB (v2.1.3 target)", 4_194_304f64),
    ] {
        for rtt_ms in [20.0f64, 50.0, 100.0] {
            let mbps = window * 8.0 / (rtt_ms / 1000.0) / 1e6;
            println!("{label:<32} RTT {rtt_ms:>5.0}ms -> {mbps:>8.1} Mbit/s per flow");
        }
    }
}
