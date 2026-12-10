//! Userspace TCP relay for TUN packets (IPv4 & IPv6) over protected
//! non-blocking sockets.
//!
//! v2 correctness fixes over v1 (audit B10):
//! - Non-blocking `connect()` with a pending-connect state completed via
//!   POLLOUT + `SO_ERROR`; one unreachable host can no longer stall the TUN.
//! - MSS handling: client MSS parsed from its SYN, downstream payload
//!   segmented to the TUN-MTU family cap (1460 v4 / 1440 v6, v2.1.3).
//! - Sequence-tracked client stream: retransmit dedupe, overlap trimming,
//!   small reorder buffer, unsent-byte queue for partial/WouldBlock writes.
//! - Half-close both ways; downstream unacked-segment store with
//!   duplicate-ACK fast retransmit + 300 ms RTO retransmit.
//! - RFC 7323 window scaling (v2.1.3 Worker F): the client's WScale is
//!   honored and ours (shift 7) advertised, so per-flow throughput is
//!   no longer capped at 64 KiB per RTT in either direction. Relay
//!   sockets run TCP_NODELAY with enlarged kernel buffers.
//!
//! The relay never stores payload beyond the in-flight queues above.

use crate::packet::{internet_checksum, ParsedPacket};
use crate::socks5::Socks5Handshake;
use crate::EgressConfig;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

pub type ProtectFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// (client_ip, client_port, remote_ip, remote_port)
pub type TcpFlowKey = (IpAddr, u16, IpAddr, u16);

/// Downstream segment caps for a 1500-MTU TUN (v2.1.3 Worker F: the
/// previous 1200 cap wasted ~18% of every packet). IPv4 header 20 B +
/// TCP 20 B → 1460; IPv6 header 40 B + TCP 20 B → 1440. Every emitted
/// IP packet still fits the 1500-byte TUN MTU.
const MAX_SEG_CAP_V4: usize = 1460;
const MAX_SEG_CAP_V6: usize = 1440;
const CONNECT_TIMEOUT_MS: i64 = 10_000;
/// SOCKS5 egress adds proxy + tunnel round-trips before the SYN-ACK.
const SOCKS_CONNECT_TIMEOUT_MS: i64 = 15_000;
const IDLE_TIMEOUT_MS: i64 = 300_000;
const LINGER_TIMEOUT_MS: i64 = 30_000;
/// Downstream segments cross only the local TUN hop; a 300 ms RTO
/// recovers TUN-queue drops faster than the previous 1 s (duplicate-ACK
/// fast retransmit remains the primary loss signal).
const RTO_MS: i64 = 300;
/// Client→server receive buffer (advertised window ceiling). With
/// RFC 7323 scaling this is what the client may have in flight.
const MAX_UNSENT_BYTES: usize = 2 * 1024 * 1024;
/// Server→client unacked ceiling; the client's scaled window is the
/// usual binding limit below this.
const MAX_UNACKED_BYTES: usize = 4 * 1024 * 1024;
const MAX_REORDER_SEGS: usize = 128;
const MAX_REORDER_BYTES: usize = 1024 * 1024;
const MAX_FLOWS: usize = 1024;
/// Our Window Scale shift (advertised in the SYN-ACK when the client
/// offered scaling): 65535 << 7 ≈ 8.4 MiB maximum window.
const OUR_WSCALE: u8 = 7;
/// Max downstream bytes moved per flow per service cycle; ACKs clock
/// further cycles, so bursts into the TUN queue stay bounded.
const DOWNSTREAM_BURST_CAP: usize = 256 * 1024;
/// Relay socket kernel buffers (SO_SNDBUF/SO_RCVBUF request).
const SOCKET_BUFFER_BYTES: i32 = 512 * 1024;

fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn seq_leq(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

// ---------------------------------------------------------------------------
// Client→server sequence tracking (pure, unit-tested)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AcceptOutcome {
    /// In-order bytes to append to the unsent queue.
    pub write: Vec<u8>,
    /// ACK number to send back (next expected byte).
    pub ack: u32,
    /// True when this segment's FIN was consumed in-order.
    pub fin_consumed: bool,
    /// True when the segment carried no new bytes (pure retransmit).
    pub duplicate: bool,
}

/// Tracks the client→server byte stream: dedupes retransmits, trims
/// overlaps, buffers small out-of-order gaps, consumes FIN in-order.
#[derive(Debug)]
pub struct ClientSeqTracker {
    expected: u32,
    reorder: BTreeMap<u32, Vec<u8>>,
    reorder_bytes: usize,
    fin_seq: Option<u32>,
    fin_consumed: bool,
}

impl ClientSeqTracker {
    pub fn new(next_expected: u32) -> Self {
        Self {
            expected: next_expected,
            reorder: BTreeMap::new(),
            reorder_bytes: 0,
            fin_seq: None,
            fin_consumed: false,
        }
    }

    pub fn expected(&self) -> u32 {
        self.expected
    }

    pub fn accept(&mut self, seq: u32, payload: &[u8], fin: bool) -> AcceptOutcome {
        let mut write = Vec::new();
        let (ack, fin_consumed, duplicate) = self.accept_into(seq, payload, fin, &mut write);
        AcceptOutcome {
            write,
            ack,
            fin_consumed,
            duplicate,
        }
    }

    /// Zero-allocation hot path (v2.1.3 Worker F): appends in-order
    /// bytes directly to `out` (the flow's unsent queue) instead of
    /// allocating an intermediate Vec per segment. Returns
    /// (ack, fin_consumed, duplicate).
    pub fn accept_into(
        &mut self,
        seq: u32,
        payload: &[u8],
        fin: bool,
        out: &mut Vec<u8>,
    ) -> (u32, bool, bool) {
        let seg_end = seq.wrapping_add(payload.len() as u32);
        if fin {
            self.fin_seq = Some(seg_end);
        }

        if payload.is_empty() {
            // Pure ACK / FIN-only segment.
            let fin_consumed = self.try_consume_fin();
            return (self.expected, fin_consumed, false);
        }

        if seq_leq(seg_end, self.expected) {
            // Entirely old bytes: retransmit.
            let fin_consumed = self.try_consume_fin();
            return (self.expected, fin_consumed, true);
        }

        if seq_lt(seq, self.expected) {
            // Overlap: trim the already-seen prefix.
            let skip = self.expected.wrapping_sub(seq) as usize;
            out.extend_from_slice(&payload[skip..]);
            self.expected = seg_end;
        } else if seq == self.expected {
            out.extend_from_slice(payload);
            self.expected = seg_end;
        } else {
            // Gap: buffer for reordering (bounded).
            if self.reorder.len() < MAX_REORDER_SEGS
                && self.reorder_bytes + payload.len() <= MAX_REORDER_BYTES
                && !self.reorder.contains_key(&seq)
            {
                self.reorder_bytes += payload.len();
                self.reorder.insert(seq, payload.to_vec());
            }
            return (self.expected, false, false);
        }

        // Drain any buffered segments that are now contiguous.
        while let Some(buf) = self.reorder.remove(&self.expected) {
            self.reorder_bytes -= buf.len();
            self.expected = self.expected.wrapping_add(buf.len() as u32);
            out.extend_from_slice(&buf);
        }
        // Drop buffered segments fully covered by the new expected point.
        let covered: Vec<u32> = self
            .reorder
            .iter()
            .filter(|(s, b)| seq_leq(s.wrapping_add(b.len() as u32), self.expected))
            .map(|(s, _)| *s)
            .collect();
        for s in covered {
            if let Some(b) = self.reorder.remove(&s) {
                self.reorder_bytes -= b.len();
            }
        }

        let fin_consumed = self.try_consume_fin();
        (self.expected, fin_consumed, false)
    }

    /// Bytes currently held in the reorder buffer (window accounting).
    pub fn reorder_bytes(&self) -> usize {
        self.reorder_bytes
    }

    fn try_consume_fin(&mut self) -> bool {
        if !self.fin_consumed && self.fin_seq == Some(self.expected) {
            self.fin_consumed = true;
            self.expected = self.expected.wrapping_add(1);
            return true;
        }
        false
    }
}

/// Split downstream payload into MSS-capped segments.
pub fn segment_payload(data: &[u8], cap: usize) -> Vec<&[u8]> {
    let cap = cap.max(1);
    data.chunks(cap).collect()
}

/// Effective downstream segment cap for a flow: the client's MSS
/// clamped to the TUN-MTU-derived family cap.
pub fn seg_cap_for(client_mss: Option<u16>, is_v6: bool) -> usize {
    let family_cap = if is_v6 { MAX_SEG_CAP_V6 } else { MAX_SEG_CAP_V4 };
    match client_mss {
        Some(m) if m > 0 => (m as usize).min(family_cap).max(256),
        _ => family_cap,
    }
}

/// MSS we advertise in the SYN-ACK (max segment the client may send
/// us over the 1500-MTU TUN).
pub fn advertised_mss(is_v6: bool) -> u16 {
    if is_v6 {
        MAX_SEG_CAP_V6 as u16
    } else {
        MAX_SEG_CAP_V4 as u16
    }
}

// ---------------------------------------------------------------------------
// Flow state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlowState {
    Connecting,
    Established,
    /// Client FIN consumed; server→client data may still flow.
    ClientClosed,
    /// Server EOF seen; client→server data may still flow.
    ServerClosed,
    /// Both sides closed; lingering briefly for final ACKs.
    Closing,
}

struct UnackedSeg {
    seq: u32,
    data: Vec<u8>,
    sent_ms: i64,
}

pub struct TcpFlow {
    fd: i32,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    state: FlowState,
    seg_cap: usize,
    isn: u32,
    local_seq_next: u32,
    tracker: ClientSeqTracker,
    unsent: Vec<u8>,
    unsent_off: usize,
    unacked: VecDeque<UnackedSeg>,
    unacked_bytes: usize,
    /// Effective client receive window in bytes (already scaled by
    /// `client_wscale` when scaling is on).
    client_window: u32,
    /// Client's Window Scale shift from its SYN; `None` = scaling off
    /// (RFC 7323: scaling applies only when both SYNs carry the option).
    client_wscale: Option<u8>,
    /// Last window field we advertised (for zero-window update ACKs).
    last_advertised_window: u16,
    last_ack_seen: u32,
    dup_ack_count: u32,
    client_fin: bool,
    server_eof: bool,
    fin_sent: bool,
    write_shutdown: bool,
    created_ms: i64,
    last_active_ms: i64,
    state_since_ms: i64,
    /// SOCKS5 handshake while egressing through the tunnel proxy.
    /// `Some` only during FlowState::Connecting with tunnel egress.
    socks: Option<Socks5Handshake>,
    /// True once the underlying TCP connection (to the server, or to
    /// the SOCKS proxy) completed; SOCKS handshake may still run.
    tcp_established: bool,
}

impl TcpFlow {
    fn unsent_len(&self) -> usize {
        self.unsent.len() - self.unsent_off
    }

    /// Window field to advertise right now: free receive-buffer space
    /// (unsent queue + reorder buffer count against it), scaled by
    /// OUR_WSCALE when scaling is on. The SYN-ACK field itself is
    /// never scaled (RFC 7323 §2.2), so it carries 65535 (≤ buffer).
    fn advertised_window_field(&self) -> u16 {
        let used = self.unsent_len() + self.tracker.reorder_bytes();
        let free = MAX_UNSENT_BYTES.saturating_sub(used);
        match self.client_wscale {
            Some(_) => (free >> OUR_WSCALE).min(65535) as u16,
            None => free.min(65535) as u16,
        }
    }

    fn syn_ack(&self, now_ms: i64) -> Vec<u8> {
        let _ = now_ms;
        build_tcp_packet_opts(
            self.remote_ip,
            self.client_ip,
            self.remote_port,
            self.client_port,
            self.isn,
            self.tracker.expected(),
            TCP_SYN | TCP_ACK,
            &[],
            Some(advertised_mss(self.remote_ip.is_ipv6())),
            self.client_wscale.map(|_| OUR_WSCALE),
            65535,
        )
    }

    fn ack_packet(&self) -> Vec<u8> {
        build_tcp_packet_opts(
            self.remote_ip,
            self.client_ip,
            self.remote_port,
            self.client_port,
            self.local_seq_next,
            self.tracker.expected(),
            TCP_ACK,
            &[],
            None,
            None,
            self.advertised_window_field(),
        )
    }

    fn rst_packet(&self, ack_seq: u32) -> Vec<u8> {
        build_tcp_packet(
            self.remote_ip,
            self.client_ip,
            self.remote_port,
            self.client_port,
            self.local_seq_next,
            ack_seq,
            TCP_RST | TCP_ACK,
            &[],
        )
    }

    /// Try to flush the unsent queue into the socket. Returns false on fatal error.
    fn flush_unsent(&mut self) -> bool {
        while self.unsent_off < self.unsent.len() {
            let slice = &self.unsent[self.unsent_off..];
            let n = unsafe {
                libc::write(
                    self.fd,
                    slice.as_ptr() as *const libc::c_void,
                    slice.len(),
                )
            };
            if n > 0 {
                self.unsent_off += n as usize;
            } else if n == 0 {
                break;
            } else {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK || errno == libc::EINTR {
                    break;
                }
                return false;
            }
        }
        if self.unsent_off == self.unsent.len() {
            self.unsent.clear();
            self.unsent_off = 0;
        } else if self.unsent_off > 64 * 1024 {
            self.unsent.drain(..self.unsent_off);
            self.unsent_off = 0;
        }
        // Client half-close: shut down our write side once the queue is empty.
        if self.client_fin && self.unsent_len() == 0 && !self.write_shutdown {
            unsafe { libc::shutdown(self.fd, libc::SHUT_WR) };
            self.write_shutdown = true;
        }
        true
    }

    /// Send FIN to the client if server EOF reached and everything is ACKed.
    fn maybe_send_fin(&mut self, out: &mut Vec<(TcpFlowKey, Vec<u8>)>, key: TcpFlowKey) {
        if self.server_eof && !self.fin_sent && self.unacked.is_empty() {
            out.push((
                key,
                build_tcp_packet_opts(
                    self.remote_ip,
                    self.client_ip,
                    self.remote_port,
                    self.client_port,
                    self.local_seq_next,
                    self.tracker.expected(),
                    TCP_FIN | TCP_ACK,
                    &[],
                    None,
                    None,
                    self.advertised_window_field(),
                ),
            ));
            self.local_seq_next = self.local_seq_next.wrapping_add(1);
            self.fin_sent = true;
            if self.client_fin {
                self.state = FlowState::Closing;
            } else if self.state == FlowState::Established {
                self.state = FlowState::ServerClosed;
            }
        }
    }

    /// Process a client ACK: release unacked segments, detect dup ACKs.
    fn on_client_ack(&mut self, ack: u32, now_ms: i64, out: &mut Vec<(TcpFlowKey, Vec<u8>)>, key: TcpFlowKey) {
        if seq_lt(self.local_seq_next, ack) {
            return; // ACK for unsent data: ignore.
        }
        let mut advanced = false;
        while let Some(front) = self.unacked.front() {
            let seg_end = front.seq.wrapping_add(front.data.len() as u32);
            if seq_leq(seg_end, ack) {
                self.unacked_bytes -= front.data.len();
                self.unacked.pop_front();
                advanced = true;
            } else {
                break;
            }
        }
        if advanced {
            self.dup_ack_count = 0;
            self.last_ack_seen = ack;
        } else if ack == self.last_ack_seen && !self.unacked.is_empty() {
            self.dup_ack_count += 1;
            if self.dup_ack_count >= 3 {
                // Fast retransmit of the oldest unacked segment.
                let window = self.advertised_window_field();
                if let Some(front) = self.unacked.front_mut() {
                    front.sent_ms = now_ms;
                    out.push((
                        key,
                        build_tcp_packet_opts(
                            self.remote_ip,
                            self.client_ip,
                            self.remote_port,
                            self.client_port,
                            front.seq,
                            self.tracker.expected(),
                            TCP_PSH | TCP_ACK,
                            &front.data,
                            None,
                            None,
                            window,
                        ),
                    ));
                }
                self.dup_ack_count = 0;
            }
        }
        self.maybe_send_fin(out, key);
    }
}

impl Drop for TcpFlow {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
        }
    }
}

pub struct DownstreamOutput {
    pub packets: Vec<(TcpFlowKey, Vec<u8>)>,
    pub rx_payload_bytes: u64,
    /// Raw downstream byte chunks from port-53 flows (DNS-over-TCP parsing).
    pub dns_chunks: Vec<(TcpFlowKey, Vec<u8>)>,
}

pub struct PollEntry {
    pub fd: i32,
    pub want_write: bool,
    pub key: TcpFlowKey,
}

pub struct TcpRelayTable {
    pub flows: HashMap<TcpFlowKey, TcpFlow>,
    /// Egress for NEW flows. Existing flows keep the egress they
    /// started with; the engine resets flows on egress change so apps
    /// reconnect through the newly selected egress.
    pub egress: EgressConfig,
    /// Reused downstream read scratch (64 KiB, allocated once).
    read_scratch: Vec<u8>,
}

impl Default for TcpRelayTable {
    fn default() -> Self {
        Self {
            flows: HashMap::new(),
            egress: EgressConfig::Direct,
            read_scratch: vec![0u8; 64 * 1024],
        }
    }
}

impl TcpRelayTable {
    pub fn active_count(&self) -> usize {
        self.flows.len()
    }

    pub fn set_egress(&mut self, egress: EgressConfig) {
        self.egress = egress;
    }

    /// Drop every flow, returning an RST per flow so client apps fail
    /// fast and reconnect (used on egress switch: direct ↔ tunnel).
    pub fn reset_all(&mut self) -> Vec<(TcpFlowKey, Vec<u8>)> {
        let out: Vec<(TcpFlowKey, Vec<u8>)> = self
            .flows
            .iter()
            .map(|(key, flow)| (*key, flow.rst_packet(flow.tracker.expected())))
            .collect();
        self.flows.clear();
        out
    }

    pub fn poll_entries(&self) -> Vec<PollEntry> {
        let mut out = Vec::new();
        self.poll_entries_into(&mut out);
        out
    }

    /// Allocation-free variant: refills a caller-owned Vec (the engine
    /// reuses one across poll iterations).
    pub fn poll_entries_into(&self, out: &mut Vec<PollEntry>) {
        out.clear();
        out.extend(self.flows.iter().map(|(key, f)| PollEntry {
            fd: f.fd,
            want_write: f.state == FlowState::Connecting || f.unsent_len() > 0,
            key: *key,
        }));
    }

    /// Flush every flow's unsent queue (batched TUN processing: the
    /// engine defers per-packet flushes during a TUN read batch, then
    /// flushes once so socket writes coalesce). Returns RST packets
    /// for flows whose socket failed, plus zero-window update ACKs.
    pub fn flush_all_unsent(&mut self) -> Vec<(TcpFlowKey, Vec<u8>)> {
        let mut out: Vec<(TcpFlowKey, Vec<u8>)> = Vec::new();
        let mut remove_keys: Vec<TcpFlowKey> = Vec::new();
        for (key, flow) in self.flows.iter_mut() {
            if flow.unsent_len() == 0 {
                continue;
            }
            if !flow.flush_unsent() {
                out.push((*key, flow.rst_packet(flow.tracker.expected())));
                remove_keys.push(*key);
                continue;
            }
            // Zero-window recovery: if we last advertised a closed
            // window and space freed up, tell the client at once.
            let field = flow.advertised_window_field();
            if flow.last_advertised_window == 0 && field > 0 {
                out.push((*key, flow.ack_packet()));
            }
            flow.last_advertised_window = field;
        }
        for k in remove_keys {
            self.flows.remove(&k);
        }
        out
    }

    /// Handle one TUN→relay TCP packet. Returns packets to write to the TUN.
    /// With `flush_now` false the unsent queue is left for
    /// [flush_all_unsent] (batched TUN processing coalesces writes).
    pub fn handle_tun_tcp(
        &mut self,
        pkt: &ParsedPacket<'_>,
        protect_fn: &ProtectFn,
        now_ms: i64,
        flush_now: bool,
    ) -> Vec<(TcpFlowKey, Vec<u8>)> {
        let mut out: Vec<(TcpFlowKey, Vec<u8>)> = Vec::new();
        let key: TcpFlowKey = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port);
        let is_syn = (pkt.tcp_flags & TCP_SYN) != 0 && (pkt.tcp_flags & TCP_ACK) == 0;
        let is_rst = (pkt.tcp_flags & TCP_RST) != 0;
        let is_fin = (pkt.tcp_flags & TCP_FIN) != 0;
        let has_ack = (pkt.tcp_flags & TCP_ACK) != 0;

        if is_rst {
            self.flows.remove(&key);
            return out;
        }

        if is_syn {
            if let Some(flow) = self.flows.get_mut(&key) {
                flow.last_active_ms = now_ms;
                match flow.state {
                    FlowState::Connecting => {
                        // SYN retransmit while connecting: SYN-ACK follows on connect.
                    }
                    FlowState::Closing => {
                        // Stale closing flow + new SYN on same tuple: replace.
                        self.flows.remove(&key);
                        self.start_connect(key, pkt, protect_fn, now_ms, &mut out);
                    }
                    _ => {
                        // SYN retransmit after SYN-ACK loss: resend same SYN-ACK.
                        out.push((key, flow.syn_ack(now_ms)));
                    }
                }
                return out;
            }
            self.start_connect(key, pkt, protect_fn, now_ms, &mut out);
            return out;
        }

        let Some(flow) = self.flows.get_mut(&key) else {
            // Data/ACK for unknown flow: fail fast with RST instead of hanging.
            let ack_seq = pkt
                .tcp_seq
                .wrapping_add(pkt.payload.len() as u32)
                .wrapping_add(if is_fin { 1 } else { 0 });
            out.push((
                key,
                build_tcp_packet(
                    pkt.dst_ip,
                    pkt.src_ip,
                    pkt.dst_port,
                    pkt.src_port,
                    pkt.tcp_ack,
                    ack_seq,
                    TCP_RST | TCP_ACK,
                    &[],
                ),
            ));
            return out;
        };

        flow.last_active_ms = now_ms;
        // Effective client window: window field shifted by the client's
        // WScale when scaling is on (the SYN's own field was unscaled;
        // every later segment is scaled — RFC 7323 §2.2).
        flow.client_window = match flow.client_wscale {
            Some(shift) => ((pkt.tcp_window as u32) << shift).max(1),
            None => (pkt.tcp_window as u32).max(1),
        };

        if has_ack && flow.state != FlowState::Connecting {
            flow.on_client_ack(pkt.tcp_ack, now_ms, &mut out, key);
        }

        if flow.state == FlowState::Connecting {
            // Buffer any early data/FIN; delivered after connect completes.
            // Headroom is checked BEFORE accepting so the sequence
            // tracker never advances past bytes we could not queue.
            if !pkt.payload.is_empty() || is_fin {
                let headroom_ok = pkt.payload.is_empty()
                    || flow.unsent_len() + pkt.payload.len() + flow.tracker.reorder_bytes()
                        <= MAX_UNSENT_BYTES;
                if headroom_ok {
                    let (_, fin_consumed, _) = flow.tracker.accept_into(
                        pkt.tcp_seq,
                        pkt.payload,
                        is_fin,
                        &mut flow.unsent,
                    );
                    if fin_consumed {
                        flow.client_fin = true;
                    }
                }
            }
            return out;
        }

        // Backpressure: if the unsent queue is saturated, do not consume new
        // segments (re-ACK current point so the client slows down).
        if !pkt.payload.is_empty() && flow.unsent_len() > MAX_UNSENT_BYTES {
            flow.last_advertised_window = flow.advertised_window_field();
            out.push((key, flow.ack_packet()));
            return out;
        }

        let (_, fin_consumed, duplicate) =
            flow.tracker
                .accept_into(pkt.tcp_seq, pkt.payload, is_fin, &mut flow.unsent);
        if fin_consumed {
            flow.client_fin = true;
            if flow.state == FlowState::Established {
                flow.state = FlowState::ClientClosed;
                flow.state_since_ms = now_ms;
            } else if flow.state == FlowState::ServerClosed {
                flow.state = FlowState::Closing;
                flow.state_since_ms = now_ms;
            }
        }
        if flush_now && !flow.flush_unsent() {
            out.push((key, flow.rst_packet(flow.tracker.expected())));
            self.flows.remove(&key);
            return out;
        }
        if !pkt.payload.is_empty() || fin_consumed || duplicate {
            flow.last_advertised_window = flow.advertised_window_field();
            out.push((key, flow.ack_packet()));
        }
        out
    }

    fn start_connect(
        &mut self,
        key: TcpFlowKey,
        pkt: &ParsedPacket<'_>,
        protect_fn: &ProtectFn,
        now_ms: i64,
        out: &mut Vec<(TcpFlowKey, Vec<u8>)>,
    ) {
        if self.flows.len() >= MAX_FLOWS {
            out.push((
                key,
                build_tcp_packet(
                    pkt.dst_ip,
                    pkt.src_ip,
                    pkt.dst_port,
                    pkt.src_port,
                    0,
                    pkt.tcp_seq.wrapping_add(1),
                    TCP_RST | TCP_ACK,
                    &[],
                ),
            ));
            return;
        }

        let remote = SocketAddr::new(pkt.dst_ip, pkt.dst_port);
        // Tunnel egress: the socket connects to the local SOCKS5 proxy;
        // the real destination travels inside the SOCKS CONNECT request.
        let (addr, socks) = match self.egress {
            EgressConfig::Direct => (remote, None),
            EgressConfig::Socks5(proxy) => (proxy, Some(Socks5Handshake::connect(remote))),
        };
        let (fd, connected) = match connect_nonblocking(addr, protect_fn) {
            Some(v) => v,
            None => {
                out.push((
                    key,
                    build_tcp_packet(
                        pkt.dst_ip,
                        pkt.src_ip,
                        pkt.dst_port,
                        pkt.src_port,
                        0,
                        pkt.tcp_seq.wrapping_add(1),
                        TCP_RST | TCP_ACK,
                        &[],
                    ),
                ));
                return;
            }
        };

        let isn = 0x1000_0000u32.wrapping_add((now_ms as u32) & 0x0FFF_FFFF);
        let mut flow = TcpFlow {
            fd,
            client_ip: pkt.src_ip,
            client_port: pkt.src_port,
            remote_ip: pkt.dst_ip,
            remote_port: pkt.dst_port,
            // With SOCKS egress the SYN-ACK waits for the proxy
            // handshake even when the loopback connect finished inline.
            state: if connected && socks.is_none() {
                FlowState::Established
            } else {
                FlowState::Connecting
            },
            seg_cap: seg_cap_for(pkt.tcp_mss, pkt.dst_ip.is_ipv6()),
            isn,
            local_seq_next: isn.wrapping_add(1),
            tracker: ClientSeqTracker::new(pkt.tcp_seq.wrapping_add(1)),
            unsent: Vec::new(),
            unsent_off: 0,
            unacked: VecDeque::new(),
            unacked_bytes: 0,
            // The SYN window field itself is unscaled (RFC 7323 §2.2).
            client_window: (pkt.tcp_window as u32).max(1),
            client_wscale: pkt.tcp_wscale,
            last_advertised_window: 65535,
            last_ack_seen: isn.wrapping_add(1),
            dup_ack_count: 0,
            client_fin: false,
            server_eof: false,
            fin_sent: false,
            write_shutdown: false,
            created_ms: now_ms,
            last_active_ms: now_ms,
            state_since_ms: now_ms,
            socks,
            tcp_established: connected,
        };
        // SYN payload (TCP Fast Open style): queue it.
        if !pkt.payload.is_empty() {
            flow.tracker.accept_into(
                pkt.tcp_seq.wrapping_add(1),
                pkt.payload,
                false,
                &mut flow.unsent,
            );
        }
        if connected && flow.socks.is_none() {
            out.push((key, flow.syn_ack(now_ms)));
            let _ = flow.flush_unsent();
        }
        self.flows.insert(key, flow);
    }

    /// Service flows whose sockets are ready (from the engine's poll).
    /// `ready` maps fd → (readable, writable).
    pub fn service_ready(
        &mut self,
        ready: &HashMap<i32, (bool, bool)>,
        now_ms: i64,
    ) -> DownstreamOutput {
        let mut output = DownstreamOutput {
            packets: Vec::new(),
            rx_payload_bytes: 0,
            dns_chunks: Vec::new(),
        };
        let mut remove_keys: Vec<TcpFlowKey> = Vec::new();
        // Disjoint field borrows: flows + reused read scratch.
        let Self {
            flows,
            read_scratch,
            ..
        } = self;

        for (key, flow) in flows.iter_mut() {
            let Some(&(readable, writable)) = ready.get(&flow.fd) else {
                continue;
            };
            flow.last_active_ms = now_ms;

            if flow.state == FlowState::Connecting {
                if !flow.tcp_established {
                    if writable || readable {
                        match socket_error(flow.fd) {
                            Some(0) => {
                                flow.tcp_established = true;
                            }
                            _ => {
                                output
                                    .packets
                                    .push((*key, flow.rst_packet(flow.tracker.expected())));
                                remove_keys.push(*key);
                                continue;
                            }
                        }
                    } else {
                        continue;
                    }
                }
                if flow.socks.is_some() {
                    // Tunnel egress: complete the SOCKS5 handshake before
                    // the client sees a SYN-ACK, so "connected" to the
                    // app means the tunnel path really accepted the flow.
                    match drive_socks_handshake(flow, readable, writable) {
                        SocksDrive::Pending => continue,
                        SocksDrive::Failed => {
                            output
                                .packets
                                .push((*key, flow.rst_packet(flow.tracker.expected())));
                            remove_keys.push(*key);
                            continue;
                        }
                        SocksDrive::Done(extra) => {
                            flow.socks = None;
                            flow.state = FlowState::Established;
                            flow.state_since_ms = now_ms;
                            output.packets.push((*key, flow.syn_ack(now_ms)));
                            if !extra.is_empty() {
                                push_downstream(flow, *key, &extra, now_ms, &mut output);
                            }
                            if !flow.flush_unsent() {
                                output
                                    .packets
                                    .push((*key, flow.rst_packet(flow.tracker.expected())));
                                remove_keys.push(*key);
                                continue;
                            }
                        }
                    }
                } else {
                    flow.state = FlowState::Established;
                    flow.state_since_ms = now_ms;
                    output.packets.push((*key, flow.syn_ack(now_ms)));
                    if !flow.flush_unsent() {
                        output
                            .packets
                            .push((*key, flow.rst_packet(flow.tracker.expected())));
                        remove_keys.push(*key);
                        continue;
                    }
                }
            }

            if writable && flow.unsent_len() > 0 {
                if !flow.flush_unsent() {
                    output
                        .packets
                        .push((*key, flow.rst_packet(flow.tracker.expected())));
                    remove_keys.push(*key);
                    continue;
                }
                // Zero-window recovery after the queue drains.
                let field = flow.advertised_window_field();
                if flow.last_advertised_window == 0 && field > 0 {
                    output.packets.push((*key, flow.ack_packet()));
                }
                flow.last_advertised_window = field;
            }

            if readable && !flow.server_eof {
                // Read until EAGAIN, the client's (scaled) window fills,
                // or this cycle's burst cap is hit — ACKs clock the next
                // cycle, so TUN-queue bursts stay bounded. The scratch
                // buffer is reused (no per-read allocation).
                let mut burst = 0usize;
                loop {
                    let window_room = (flow.client_window as usize)
                        .min(MAX_UNACKED_BYTES)
                        .saturating_sub(flow.unacked_bytes);
                    if window_room == 0 || burst >= DOWNSTREAM_BURST_CAP {
                        break;
                    }
                    let want = read_scratch
                        .len()
                        .min(window_room)
                        .min(DOWNSTREAM_BURST_CAP - burst);
                    if want == 0 {
                        break;
                    }
                    let n = unsafe {
                        libc::read(
                            flow.fd,
                            read_scratch.as_mut_ptr() as *mut libc::c_void,
                            want,
                        )
                    };
                    if n == 0 {
                        flow.server_eof = true;
                        flow.maybe_send_fin(&mut output.packets, *key);
                        break;
                    } else if n > 0 {
                        burst += n as usize;
                        push_downstream(
                            flow,
                            *key,
                            &read_scratch[..n as usize],
                            now_ms,
                            &mut output,
                        );
                    } else {
                        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        if errno != libc::EAGAIN && errno != libc::EWOULDBLOCK && errno != libc::EINTR {
                            output
                                .packets
                                .push((*key, flow.rst_packet(flow.tracker.expected())));
                            remove_keys.push(*key);
                        }
                        break;
                    }
                }
                if remove_keys.last() == Some(key) {
                    continue;
                }
            }
        }

        for k in remove_keys {
            self.flows.remove(&k);
        }
        output
    }

    /// Timer work: connect timeouts, RTO retransmits, idle/linger expiry.
    /// Called once per engine loop iteration.
    pub fn service_timers(&mut self, now_ms: i64) -> Vec<(TcpFlowKey, Vec<u8>)> {
        let mut out: Vec<(TcpFlowKey, Vec<u8>)> = Vec::new();
        let mut remove_keys: Vec<TcpFlowKey> = Vec::new();

        for (key, flow) in self.flows.iter_mut() {
            match flow.state {
                FlowState::Connecting => {
                    let timeout = if flow.socks.is_some() {
                        SOCKS_CONNECT_TIMEOUT_MS
                    } else {
                        CONNECT_TIMEOUT_MS
                    };
                    if now_ms - flow.created_ms > timeout {
                        out.push((*key, flow.rst_packet(flow.tracker.expected())));
                        remove_keys.push(*key);
                    }
                }
                FlowState::Closing => {
                    if now_ms - flow.state_since_ms > LINGER_TIMEOUT_MS {
                        remove_keys.push(*key);
                    }
                }
                FlowState::ClientClosed | FlowState::ServerClosed => {
                    if now_ms - flow.last_active_ms > LINGER_TIMEOUT_MS
                        && flow.unacked.is_empty()
                        && flow.unsent_len() == 0
                    {
                        remove_keys.push(*key);
                    } else if now_ms - flow.last_active_ms > IDLE_TIMEOUT_MS {
                        remove_keys.push(*key);
                    }
                }
                FlowState::Established => {
                    if now_ms - flow.last_active_ms > IDLE_TIMEOUT_MS {
                        remove_keys.push(*key);
                    }
                }
            }
            if remove_keys.last() == Some(key) {
                continue;
            }
            // RTO retransmit of the oldest unacked segment.
            let window = flow.advertised_window_field();
            if let Some(front) = flow.unacked.front_mut() {
                if now_ms - front.sent_ms >= RTO_MS {
                    front.sent_ms = now_ms;
                    out.push((
                        *key,
                        build_tcp_packet_opts(
                            flow.remote_ip,
                            flow.client_ip,
                            flow.remote_port,
                            flow.client_port,
                            front.seq,
                            flow.tracker.expected(),
                            TCP_PSH | TCP_ACK,
                            &front.data,
                            None,
                            None,
                            window,
                        ),
                    ));
                }
            }
            // Deferred FIN once unacked drains.
            flow.maybe_send_fin(&mut out, *key);
            if flow.state == FlowState::Closing && flow.state_since_ms == flow.created_ms {
                flow.state_since_ms = now_ms;
            }
        }

        for k in remove_keys {
            self.flows.remove(&k);
        }
        out
    }

    /// Compatibility shim for the v1 polling API (engine now uses
    /// poll_entries + service_ready + service_timers).
    pub fn poll_downstream(&mut self, now_ms: i64) -> (Vec<Vec<u8>>, u64) {
        let ready: HashMap<i32, (bool, bool)> = self
            .flows
            .values()
            .map(|f| (f.fd, (true, f.unsent_len() > 0 || f.state == FlowState::Connecting)))
            .collect();
        let out = self.service_ready(&ready, now_ms);
        let mut packets: Vec<Vec<u8>> = out.packets.into_iter().map(|(_, p)| p).collect();
        packets.extend(self.service_timers(now_ms).into_iter().map(|(_, p)| p));
        (packets, out.rx_payload_bytes)
    }
}

enum SocksDrive {
    Pending,
    Failed,
    /// Handshake done; payload bytes that arrived with the final reply.
    Done(Vec<u8>),
}

/// Drive one SOCKS5 handshake step on a non-blocking socket.
fn drive_socks_handshake(flow: &mut TcpFlow, readable: bool, writable: bool) -> SocksDrive {
    let Some(hs) = flow.socks.as_mut() else {
        return SocksDrive::Done(Vec::new());
    };
    if writable {
        while hs.wants_write() {
            let bytes = hs.outgoing().to_vec();
            let n = unsafe {
                libc::write(
                    flow.fd,
                    bytes.as_ptr() as *const libc::c_void,
                    bytes.len(),
                )
            };
            if n > 0 {
                hs.wrote(n as usize);
            } else if n == 0 {
                break;
            } else {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EAGAIN || errno == libc::EWOULDBLOCK || errno == libc::EINTR {
                    break;
                }
                return SocksDrive::Failed;
            }
        }
    }
    if readable {
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::read(flow.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n == 0 {
            return SocksDrive::Failed;
        }
        if n < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno != libc::EAGAIN && errno != libc::EWOULDBLOCK && errno != libc::EINTR {
                return SocksDrive::Failed;
            }
        } else {
            let extra = hs.feed(&buf[..n as usize]);
            if hs.is_failed() {
                return SocksDrive::Failed;
            }
            if hs.is_done() {
                return SocksDrive::Done(extra);
            }
        }
    }
    SocksDrive::Pending
}

/// Segment server→client payload into TUN packets and track it as
/// unacked (shared by the normal read path and SOCKS handshake spill).
fn push_downstream(
    flow: &mut TcpFlow,
    key: TcpFlowKey,
    data: &[u8],
    now_ms: i64,
    output: &mut DownstreamOutput,
) {
    output.rx_payload_bytes += data.len() as u64;
    if flow.remote_port == 53 {
        output.dns_chunks.push((key, data.to_vec()));
    }
    let window = flow.advertised_window_field();
    flow.last_advertised_window = window;
    for chunk in data.chunks(flow.seg_cap.max(1)) {
        let seq = flow.local_seq_next;
        output.packets.push((
            key,
            build_tcp_packet_opts(
                flow.remote_ip,
                flow.client_ip,
                flow.remote_port,
                flow.client_port,
                seq,
                flow.tracker.expected(),
                TCP_PSH | TCP_ACK,
                chunk,
                None,
                None,
                window,
            ),
        ));
        flow.unacked.push_back(UnackedSeg {
            seq,
            data: chunk.to_vec(),
            sent_ms: now_ms,
        });
        flow.unacked_bytes += chunk.len();
        flow.local_seq_next = flow.local_seq_next.wrapping_add(chunk.len() as u32);
    }
}

fn socket_error(fd: i32) -> Option<i32> {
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

/// Create a protected non-blocking socket and start connecting.
/// Returns (fd, already_connected).
fn connect_nonblocking(addr: SocketAddr, protect_fn: &ProtectFn) -> Option<(i32, bool)> {
    let domain = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return None;
    }
    // Non-blocking BEFORE connect: the v1 blocking-connect stall (B10).
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        // Relay sockets forward interactive streams: disable Nagle so
        // small app writes (TLS records, requests) never wait on a
        // delayed ACK, and give the kernel room to absorb bursts
        // between poll cycles (v2.1.3 Worker F).
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &SOCKET_BUFFER_BYTES as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &SOCKET_BUFFER_BYTES as *const libc::c_int as *const libc::c_void,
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

#[allow(clippy::too_many_arguments)]
pub fn build_tcp_packet(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    build_tcp_packet_opts(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload, None, None, 65535)
}

#[allow(clippy::too_many_arguments)]
pub fn build_tcp_packet_mss(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    mss: Option<u16>,
) -> Vec<u8> {
    build_tcp_packet_opts(src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload, mss, None, 65535)
}

/// Build one TCP/IP packet in a single allocation (v2.1.3 Worker F:
/// previously three allocations + two copies per segment). The TCP
/// checksum is computed over a stack pseudo-header + the in-place
/// segment. `window` is the raw window field (callers apply scaling).
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_packet_opts(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    mss: Option<u16>,
    wscale: Option<u8>,
    window: u16,
) -> Vec<u8> {
    // Options: MSS (4 B) and/or WScale (3 B + NOP pad), 4-byte aligned.
    let mut options = [0u8; 8];
    let mut opt_len = 0usize;
    if let Some(m) = mss {
        options[opt_len] = 2;
        options[opt_len + 1] = 4;
        options[opt_len + 2..opt_len + 4].copy_from_slice(&m.to_be_bytes());
        opt_len += 4;
    }
    if let Some(shift) = wscale {
        options[opt_len] = 3;
        options[opt_len + 1] = 3;
        options[opt_len + 2] = shift.min(14);
        options[opt_len + 3] = 1; // NOP padding to 4-byte boundary
        opt_len += 4;
    }
    let header_len = 20 + opt_len;
    let tcp_len = header_len + payload.len();

    let (ip_header_len, total_len) = match (src_ip, dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => (20usize, 20 + tcp_len),
        (IpAddr::V6(_), IpAddr::V6(_)) => (40usize, 40 + tcp_len),
        _ => return Vec::new(),
    };
    let mut pkt = vec![0u8; total_len];
    let t = ip_header_len; // TCP header offset
    pkt[t..t + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[t + 2..t + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[t + 4..t + 8].copy_from_slice(&seq.to_be_bytes());
    pkt[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
    pkt[t + 12] = ((header_len / 4) as u8) << 4;
    pkt[t + 13] = flags;
    pkt[t + 14..t + 16].copy_from_slice(&window.to_be_bytes());
    if opt_len > 0 {
        pkt[t + 20..t + 20 + opt_len].copy_from_slice(&options[..opt_len]);
    }
    pkt[t + header_len..].copy_from_slice(payload);

    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&s4.octets());
            pseudo[4..8].copy_from_slice(&d4.octets());
            pseudo[9] = 6;
            pseudo[10..12].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            let csum = crate::packet::internet_checksum2(&pseudo, &pkt[t..]);
            pkt[t + 16..t + 18].copy_from_slice(&csum.to_be_bytes());

            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&s4.octets());
            pkt[16..20].copy_from_slice(&d4.octets());
            let ip_csum = internet_checksum(&pkt[0..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            pkt
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&s6.octets());
            pseudo[16..32].copy_from_slice(&d6.octets());
            pseudo[32..36].copy_from_slice(&(tcp_len as u32).to_be_bytes());
            pseudo[39] = 6;
            let csum = crate::packet::internet_checksum2(&pseudo, &pkt[t..]);
            pkt[t + 16..t + 18].copy_from_slice(&csum.to_be_bytes());

            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            pkt[6] = 6;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s6.octets());
            pkt[24..40].copy_from_slice(&d6.octets());
            pkt
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::parse_ip_packet;
    use crate::Protocol;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn builds_and_parses_ipv4_and_ipv6_tcp_packets() {
        let p4 = build_tcp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            50000,
            443,
            100,
            200,
            TCP_SYN | TCP_ACK,
            b"hi",
        );
        let parsed4 = parse_ip_packet(&p4).unwrap();
        assert_eq!(parsed4.protocol, Protocol::Tcp);
        assert_eq!(parsed4.tcp_flags, TCP_SYN | TCP_ACK);
        assert_eq!(parsed4.payload, b"hi");
        assert_eq!(parsed4.tcp_window, 65535);
        assert_eq!(parsed4.tcp_mss, None);

        let p6 = build_tcp_packet(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            50001,
            443,
            10,
            20,
            TCP_ACK,
            b"",
        );
        let parsed6 = parse_ip_packet(&p6).unwrap();
        assert_eq!(parsed6.ip_version, 6);
        assert_eq!(parsed6.protocol, Protocol::Tcp);
        assert_eq!(parsed6.dst_port, 443);
    }

    #[test]
    fn syn_ack_carries_mss_option() {
        let p = build_tcp_packet_mss(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
            443,
            50000,
            1000,
            101,
            TCP_SYN | TCP_ACK,
            &[],
            Some(1200),
        );
        let parsed = parse_ip_packet(&p).unwrap();
        assert_eq!(parsed.tcp_mss, Some(1200));
        assert_eq!(parsed.payload.len(), 0);
    }

    #[test]
    fn segmentation_caps_at_mss() {
        let data = vec![7u8; 5000];
        let segs = segment_payload(&data, seg_cap_for(Some(1460), false));
        assert_eq!(segs.len(), 4); // cap 1460 → 1460*3 + 620
        assert!(segs.iter().all(|s| s.len() <= 1460));
        assert_eq!(seg_cap_for(Some(536), false), 536);
        assert_eq!(seg_cap_for(None, false), 1460);
        assert_eq!(seg_cap_for(Some(9000), false), 1460);
        assert_eq!(seg_cap_for(Some(1460), true), 1440);
        assert_eq!(seg_cap_for(None, true), 1440);
        assert_eq!(advertised_mss(false), 1460);
        assert_eq!(advertised_mss(true), 1440);
        // Every emitted IP packet fits a 1500-MTU TUN (both families).
        for s in &segs {
            let pkt = build_tcp_packet(
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
                443,
                50000,
                0,
                0,
                TCP_PSH | TCP_ACK,
                s,
            );
            assert!(pkt.len() <= 1500, "packet {} bytes", pkt.len());
        }
        let seg6 = vec![7u8; seg_cap_for(Some(1460), true)];
        let pkt6 = build_tcp_packet(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            443,
            50000,
            0,
            0,
            TCP_PSH | TCP_ACK,
            &seg6,
        );
        assert!(pkt6.len() <= 1500, "v6 packet {} bytes", pkt6.len());
    }

    #[test]
    fn syn_ack_carries_mss_and_wscale_options() {
        let p = build_tcp_packet_opts(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
            443,
            50000,
            1000,
            101,
            TCP_SYN | TCP_ACK,
            &[],
            Some(1460),
            Some(7),
            65535,
        );
        let parsed = parse_ip_packet(&p).unwrap();
        assert_eq!(parsed.tcp_mss, Some(1460));
        assert_eq!(parsed.tcp_wscale, Some(7));
        assert_eq!(parsed.tcp_window, 65535);
        assert_eq!(parsed.payload.len(), 0);
        // WScale-only and MSS-only forms also parse.
        let p2 = build_tcp_packet_opts(
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
            443,
            50000,
            1000,
            101,
            TCP_SYN | TCP_ACK,
            &[],
            None,
            Some(3),
            4096,
        );
        let parsed2 = parse_ip_packet(&p2).unwrap();
        assert_eq!(parsed2.tcp_mss, None);
        assert_eq!(parsed2.tcp_wscale, Some(3));
        assert_eq!(parsed2.tcp_window, 4096);
    }

    #[test]
    fn built_tcp_packets_have_valid_checksums() {
        for (src, dst) in [
            (
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
            ),
            (
                IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ),
        ] {
            let pkt = build_tcp_packet_opts(
                src,
                dst,
                443,
                50000,
                7000,
                9000,
                TCP_PSH | TCP_ACK,
                b"odd-length payload!",
                Some(1460),
                Some(7),
                12345,
            );
            let parsed = parse_ip_packet(&pkt).unwrap();
            assert_eq!(parsed.payload, b"odd-length payload!");
            // Recompute the TCP checksum the textbook way (materialized
            // pseudo-header): over the finished packet it must be 0.
            let ip_hlen = if src.is_ipv4() { 20 } else { 40 };
            let tcp = &pkt[ip_hlen..];
            let mut pseudo = Vec::new();
            match (src, dst) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    pseudo.extend_from_slice(&s.octets());
                    pseudo.extend_from_slice(&d.octets());
                    pseudo.extend_from_slice(&[0, 6]);
                    pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
                    assert_eq!(internet_checksum(&pkt[0..20]), 0);
                }
                (IpAddr::V6(s), IpAddr::V6(d)) => {
                    pseudo.extend_from_slice(&s.octets());
                    pseudo.extend_from_slice(&d.octets());
                    pseudo.extend_from_slice(&(tcp.len() as u32).to_be_bytes());
                    pseudo.extend_from_slice(&[0, 0, 0, 6]);
                }
                _ => unreachable!(),
            }
            pseudo.extend_from_slice(tcp);
            assert_eq!(internet_checksum(&pseudo), 0);
        }
    }

    /// Drive a loopback flow to Established and measure how many
    /// downstream payload bytes the relay emits before any client ACK.
    /// Returns (syn_ack_wscale, downstream_bytes).
    fn downstream_bytes_before_ack(client_wscale: Option<u8>) -> (Option<u8>, usize) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let protect: ProtectFn = Arc::new(|_| true);
        let syn = build_tcp_packet_opts(
            IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            50000,
            port,
            1000,
            0,
            TCP_SYN,
            &[],
            Some(1460),
            client_wscale,
            65535,
        );
        let parsed = parse_ip_packet(&syn).unwrap();
        let mut table = TcpRelayTable::default();
        let mut syn_ack_wscale: Option<u8> = None;
        let mut downstream = 0usize;
        let mut server: Option<std::net::TcpStream> = None;
        let mut written = false;
        let out = table.handle_tun_tcp(&parsed, &protect, 1000, true);
        let mut handshake_acked = false;
        let mut ack_handshake = |table: &mut TcpRelayTable, syn_ack: &ParsedPacket<'_>| {
            // Third handshake leg: the client's ACK carries the first
            // scaled window value (the SYN's own field was unscaled).
            let ack_pkt = build_tcp_packet_opts(
                IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                50000,
                port,
                1001,
                syn_ack.tcp_seq.wrapping_add(1),
                TCP_ACK,
                &[],
                None,
                None,
                65535,
            );
            let parsed_ack = parse_ip_packet(&ack_pkt).unwrap();
            let _ = table.handle_tun_tcp(&parsed_ack, &protect, 1001, true);
        };
        for (_, p) in &out {
            let pp = parse_ip_packet(p).unwrap();
            if pp.tcp_flags & TCP_SYN != 0 {
                syn_ack_wscale = pp.tcp_wscale;
                ack_handshake(&mut table, &pp);
                handshake_acked = true;
            }
        }
        for round in 0..400 {
            if server.is_none() {
                listener.set_nonblocking(true).unwrap();
                if let Ok((stream, _)) = listener.accept() {
                    server = Some(stream);
                }
            }
            if let Some(stream) = &mut server {
                if !written {
                    use std::io::Write;
                    let payload = vec![0xABu8; 512 * 1024];
                    let _ = stream.write_all(&payload);
                    written = true;
                }
            }
            let ready: HashMap<i32, (bool, bool)> = table
                .poll_entries()
                .iter()
                .map(|e| (e.fd, (true, true)))
                .collect();
            let out = table.service_ready(&ready, 1000 + round);
            let mut progressed = false;
            for (_, p) in &out.packets {
                let pp = parse_ip_packet(p).unwrap();
                if pp.tcp_flags & TCP_SYN != 0 && pp.tcp_flags & TCP_ACK != 0 {
                    syn_ack_wscale = pp.tcp_wscale;
                    if !handshake_acked {
                        ack_handshake(&mut table, &pp);
                        handshake_acked = true;
                    }
                }
                if !pp.payload.is_empty() {
                    downstream += pp.payload.len();
                    progressed = true;
                }
            }
            if written && !progressed && round > 20 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        (syn_ack_wscale, downstream)
    }

    #[test]
    fn window_scaling_lifts_downstream_cap() {
        // Without WScale the relay may have at most 65535 unacked
        // bytes in flight; with WScale 7 the same window field means
        // ~8.4 MiB, so a 512 KiB server write flows without ACKs.
        let (wscale_off, bytes_off) = downstream_bytes_before_ack(None);
        assert_eq!(wscale_off, None);
        assert!(
            bytes_off <= 65535,
            "unscaled downstream {bytes_off} exceeds 64KiB window"
        );
        assert!(bytes_off > 0, "no downstream data at all");

        let (wscale_on, bytes_on) = downstream_bytes_before_ack(Some(7));
        assert_eq!(wscale_on, Some(OUR_WSCALE));
        assert!(
            bytes_on > 65535,
            "scaled downstream {bytes_on} still capped at 64KiB"
        );
        assert_eq!(bytes_on, 512 * 1024, "full server write should flow");
    }

    #[test]
    fn advertised_window_tracks_free_buffer() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let protect: ProtectFn = Arc::new(|_| true);
        let syn = build_tcp_packet_opts(
            IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            50000,
            port,
            1000,
            0,
            TCP_SYN,
            &[],
            Some(1460),
            Some(7),
            65535,
        );
        let parsed = parse_ip_packet(&syn).unwrap();
        let mut table = TcpRelayTable::default();
        let _ = table.handle_tun_tcp(&parsed, &protect, 1000, true);
        let key: TcpFlowKey = (
            IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
            50000,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
        );
        let flow = table.flows.get_mut(&key).unwrap();
        // Empty queues: full 2 MiB buffer free → field = 2MiB >> 7.
        assert_eq!(
            flow.advertised_window_field(),
            ((MAX_UNSENT_BYTES >> OUR_WSCALE) as u16).min(65535)
        );
        // Nearly full: 1000 bytes free → field = 1000 >> 7 = 7.
        flow.unsent = vec![0u8; MAX_UNSENT_BYTES - 1000];
        assert_eq!(flow.advertised_window_field(), 7);
        // Full: zero window.
        flow.unsent = vec![0u8; MAX_UNSENT_BYTES];
        assert_eq!(flow.advertised_window_field(), 0);
        // Zero-window recovery: drain + flush_all emits a window-update ACK.
        flow.last_advertised_window = 0;
        flow.unsent.clear();
        // flush_all only touches flows with unsent bytes; give it one byte
        // and a live socket so the flush succeeds.
        flow.unsent = vec![1u8];
        let out = table.flush_all_unsent();
        assert!(
            out.iter().any(|(_, p)| {
                let pp = parse_ip_packet(p).unwrap();
                pp.tcp_flags & TCP_ACK != 0 && pp.tcp_window > 0 && pp.payload.is_empty()
            }),
            "expected a window-update ACK after drain"
        );
    }

    #[test]
    fn seq_tracker_dedupes_retransmits_and_trims_overlaps() {
        let mut t = ClientSeqTracker::new(100);
        let o1 = t.accept(100, b"hello", false);
        assert_eq!(o1.write, b"hello");
        assert_eq!(o1.ack, 105);
        assert!(!o1.duplicate);

        // Pure retransmit: no new bytes.
        let o2 = t.accept(100, b"hello", false);
        assert!(o2.write.is_empty());
        assert!(o2.duplicate);
        assert_eq!(o2.ack, 105);

        // Overlap: "llo world" at seq 102 → only " world" is new.
        let o3 = t.accept(102, b"llo world", false);
        assert_eq!(o3.write, b" world");
        assert_eq!(o3.ack, 111);
    }

    #[test]
    fn seq_tracker_reorders_gaps_and_consumes_fin_in_order() {
        let mut t = ClientSeqTracker::new(100);
        // Out-of-order segment buffered; ACK stays at 100.
        let o1 = t.accept(105, b"world", true);
        assert!(o1.write.is_empty());
        assert_eq!(o1.ack, 100);
        assert!(!o1.fin_consumed);
        // Gap filled: both segments delivered in order, FIN consumed.
        let o2 = t.accept(100, b"hello", false);
        assert_eq!(o2.write, b"helloworld");
        assert!(o2.fin_consumed);
        assert_eq!(o2.ack, 111); // 110 data bytes end + FIN
        // FIN retransmit does not double-consume.
        let o3 = t.accept(110, &[], true);
        assert!(!o3.fin_consumed);
        assert_eq!(o3.ack, 111);
    }

    #[test]
    fn egress_switch_resets_flows_with_rst() {
        // Build a flow via a real loopback connect, then reset_all must
        // drop it and emit exactly one RST for the client.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let protect: ProtectFn = Arc::new(|_| true);
        let syn = build_tcp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            50000,
            port,
            1000,
            0,
            TCP_SYN,
            &[],
        );
        let parsed = parse_ip_packet(&syn).unwrap();
        let mut table = TcpRelayTable::default();
        let _ = table.handle_tun_tcp(&parsed, &protect, 1000, true);
        assert_eq!(table.active_count(), 1);
        table.set_egress(EgressConfig::Socks5("127.0.0.1:10808".parse().unwrap()));
        let rst = table.reset_all();
        assert_eq!(table.active_count(), 0);
        assert_eq!(rst.len(), 1);
        let parsed_rst = parse_ip_packet(&rst[0].1).unwrap();
        assert!(parsed_rst.tcp_flags & TCP_RST != 0);
    }

    #[test]
    fn socks_egress_flow_waits_for_handshake_before_syn_ack() {
        // Fake SOCKS5 proxy on loopback: accept, read greeting, reply
        // method, read CONNECT, reply success. The relay must emit the
        // SYN-ACK only after the handshake completes.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            use std::io::{Read, Write};
            let mut greet = [0u8; 3];
            stream.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).unwrap();
            let mut req = [0u8; 10];
            stream.read_exact(&mut req).unwrap();
            assert_eq!(req[0], 0x05);
            assert_eq!(req[1], 0x01); // CONNECT
            assert_eq!(&req[4..8], &[93, 184, 216, 34]);
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38])
                .unwrap();
            // Hold the connection briefly so the relay can finish.
            std::thread::sleep(std::time::Duration::from_millis(200));
        });

        let protect: ProtectFn = Arc::new(|_| true);
        let syn = build_tcp_packet(
            IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            50000,
            443,
            1000,
            0,
            TCP_SYN,
            &[],
        );
        let parsed = parse_ip_packet(&syn).unwrap();
        let mut table = TcpRelayTable::default();
        table.set_egress(EgressConfig::Socks5(
            format!("127.0.0.1:{proxy_port}").parse().unwrap(),
        ));
        let out = table.handle_tun_tcp(&parsed, &protect, 1000, true);
        // No SYN-ACK yet: handshake still running.
        assert!(out.is_empty(), "SYN-ACK must wait for SOCKS handshake");

        // Drive the socket until the SYN-ACK appears.
        let mut syn_ack_seen = false;
        for _ in 0..200 {
            let ready: HashMap<i32, (bool, bool)> = table
                .poll_entries()
                .iter()
                .map(|e| (e.fd, (true, true)))
                .collect();
            let out = table.service_ready(&ready, 1100);
            for (_, pkt) in &out.packets {
                let p = parse_ip_packet(pkt).unwrap();
                if p.tcp_flags & TCP_SYN != 0 && p.tcp_flags & TCP_ACK != 0 {
                    syn_ack_seen = true;
                }
            }
            if syn_ack_seen {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(syn_ack_seen, "SYN-ACK after SOCKS handshake");
        server.join().unwrap();
    }

    #[test]
    fn seq_tracker_handles_wraparound() {
        let mut t = ClientSeqTracker::new(u32::MAX - 2);
        let o1 = t.accept(u32::MAX - 2, b"abcd", false);
        assert_eq!(o1.write, b"abcd");
        assert_eq!(o1.ack, 1);
        let o2 = t.accept(u32::MAX - 2, b"abcd", false);
        assert!(o2.duplicate);
        assert_eq!(o2.ack, 1);
    }
}
