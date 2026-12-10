//! Pure IPv4/IPv6 + TCP/UDP packet parser, DNS message parser (questions and
//! A/AAAA/CNAME answers, compression-aware), and checksum packet builders.
//! Never inspects or persists encrypted TLS/HTTP payloads or message contents;
//! DNS parsing is metadata-only (hostnames + answer IPs for attribution).

use crate::{NetError, Protocol};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket<'a> {
    pub ip_version: u8,
    pub protocol: Protocol,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub tcp_seq: u32,
    pub tcp_ack: u32,
    pub tcp_window: u16,
    pub tcp_mss: Option<u16>,
    /// TCP Window Scale shift from the SYN options (RFC 7323), clamped
    /// to the RFC maximum of 14. `None` when the option is absent
    /// (scaling disabled for the flow).
    pub tcp_wscale: Option<u8>,
    /// True when the packet is an IP fragment (transport payload incomplete).
    /// Fragments are not relayed userspace; the engine drops and counts them.
    pub is_fragment: bool,
    pub payload: &'a [u8],
    pub dns_qname: Option<String>,
}

pub fn parse_ip_packet(raw: &[u8]) -> Result<ParsedPacket<'_>, NetError> {
    if raw.is_empty() {
        return Err(NetError::InvalidPacket("empty packet".into()));
    }
    let version = raw[0] >> 4;
    match version {
        4 => parse_ipv4(raw),
        6 => parse_ipv6(raw),
        other => Err(NetError::InvalidPacket(format!("unsupported IP version {other}"))),
    }
}

fn parse_ipv4(raw: &[u8]) -> Result<ParsedPacket<'_>, NetError> {
    if raw.len() < 20 {
        return Err(NetError::InvalidPacket("truncated IPv4 header".into()));
    }
    let ihl = ((raw[0] & 0x0F) as usize) * 4;
    if ihl < 20 || raw.len() < ihl {
        return Err(NetError::InvalidPacket("invalid IPv4 IHL".into()));
    }
    let total_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    let end = total_len.min(raw.len());
    if end < ihl {
        return Err(NetError::InvalidPacket("IPv4 total_len < IHL".into()));
    }
    let frag_field = u16::from_be_bytes([raw[6], raw[7]]);
    let more_fragments = frag_field & 0x2000 != 0;
    let frag_offset = frag_field & 0x1FFF;
    let is_fragment = more_fragments || frag_offset != 0;
    let proto_num = raw[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]));
    if is_fragment {
        // Transport header may be split across fragments; userspace relay
        // cannot safely forward these. Surface as Other + fragment flag.
        return Ok(ParsedPacket {
            ip_version: 4,
            protocol: Protocol::Other,
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            tcp_flags: 0,
            tcp_seq: 0,
            tcp_ack: 0,
            tcp_window: 0,
            tcp_mss: None,
            tcp_wscale: None,
            is_fragment: true,
            payload: &raw[ihl..end],
            dns_qname: None,
        });
    }
    parse_transport(4, proto_num, src_ip, dst_ip, &raw[ihl..end], false)
}

fn parse_ipv6(raw: &[u8]) -> Result<ParsedPacket<'_>, NetError> {
    if raw.len() < 40 {
        return Err(NetError::InvalidPacket("truncated IPv6 header".into()));
    }
    let payload_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    let mut next_hdr = raw[6];
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&raw[8..24]);
    d.copy_from_slice(&raw[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(s));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(d));
    // payload_len == 0 means jumbogram (length in Hop-by-Hop option); use buffer end.
    let end = if payload_len == 0 {
        raw.len()
    } else {
        (40 + payload_len).min(raw.len())
    };

    // Walk extension headers to the transport header.
    let mut off = 40usize;
    for _ in 0..8 {
        match next_hdr {
            // Hop-by-Hop (0), Routing (43), Destination Options (60):
            // next-header byte + hdr-ext-len in 8-byte units (incl. first 8).
            0 | 43 | 60 => {
                if off + 2 > end {
                    return Err(NetError::InvalidPacket("truncated IPv6 ext header".into()));
                }
                let nh = raw[off];
                let ext_len = ((raw[off + 1] as usize) + 1) * 8;
                if off + ext_len > end {
                    return Err(NetError::InvalidPacket("IPv6 ext header overruns packet".into()));
                }
                next_hdr = nh;
                off += ext_len;
            }
            // Fragment (44): fixed 8 bytes; offset in high 13 bits of bytes 2..4.
            44 => {
                if off + 8 > end {
                    return Err(NetError::InvalidPacket("truncated IPv6 fragment header".into()));
                }
                let nh = raw[off];
                let off_flags = u16::from_be_bytes([raw[off + 2], raw[off + 3]]);
                let frag_offset = off_flags >> 3;
                let more = off_flags & 0x1 != 0;
                if frag_offset != 0 || more {
                    return Ok(ParsedPacket {
                        ip_version: 6,
                        protocol: Protocol::Other,
                        src_ip,
                        dst_ip,
                        src_port: 0,
                        dst_port: 0,
                        tcp_flags: 0,
                        tcp_seq: 0,
                        tcp_ack: 0,
                        tcp_window: 0,
                        tcp_mss: None,
            tcp_wscale: None,
                        is_fragment: true,
                        payload: &raw[off + 8..end],
                        dns_qname: None,
                    });
                }
                next_hdr = nh;
                off += 8;
            }
            // Authentication Header (51): length = (payload_len + 2) * 4.
            51 => {
                if off + 2 > end {
                    return Err(NetError::InvalidPacket("truncated IPv6 AH header".into()));
                }
                let nh = raw[off];
                let ext_len = ((raw[off + 1] as usize) + 2) * 4;
                if off + ext_len > end {
                    return Err(NetError::InvalidPacket("IPv6 AH header overruns packet".into()));
                }
                next_hdr = nh;
                off += ext_len;
            }
            // ESP (50): payload encrypted; no transport parsing possible.
            50 => {
                return Ok(ParsedPacket {
                    ip_version: 6,
                    protocol: Protocol::Other,
                    src_ip,
                    dst_ip,
                    src_port: 0,
                    dst_port: 0,
                    tcp_flags: 0,
                    tcp_seq: 0,
                    tcp_ack: 0,
                    tcp_window: 0,
                    tcp_mss: None,
            tcp_wscale: None,
                    is_fragment: false,
                    payload: &raw[off..end],
                    dns_qname: None,
                });
            }
            _ => break,
        }
    }
    if off > end {
        return Err(NetError::InvalidPacket("IPv6 ext walk overruns packet".into()));
    }
    parse_transport(6, next_hdr, src_ip, dst_ip, &raw[off..end], false)
}

fn parse_transport<'a>(
    ip_version: u8,
    proto_num: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    l4: &'a [u8],
    is_fragment: bool,
) -> Result<ParsedPacket<'a>, NetError> {
    match proto_num {
        6 => {
            if l4.len() < 20 {
                return Err(NetError::InvalidPacket("truncated TCP header".into()));
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let tcp_seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let tcp_ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let data_off = ((l4[12] >> 4) as usize) * 4;
            if data_off < 20 || l4.len() < data_off {
                return Err(NetError::InvalidPacket("invalid TCP data offset".into()));
            }
            let tcp_flags = l4[13];
            let tcp_window = u16::from_be_bytes([l4[14], l4[15]]);
            let (tcp_mss, tcp_wscale) = parse_tcp_options(&l4[20..data_off]);
            let payload = &l4[data_off..];
            // DNS-over-TCP queries carry a 2-byte length prefix; expose QNAME.
            let dns_qname = if dst_port == 53 {
                dns_over_tcp_qname(payload)
            } else {
                None
            };
            Ok(ParsedPacket {
                ip_version,
                protocol: Protocol::Tcp,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags,
                tcp_seq,
                tcp_ack,
                tcp_window,
                tcp_mss,
                tcp_wscale,
                is_fragment,
                payload,
                dns_qname,
            })
        }
        17 => {
            if l4.len() < 8 {
                return Err(NetError::InvalidPacket("truncated UDP header".into()));
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let payload = &l4[8..];
            let dns_qname = if dst_port == 53 || src_port == 53 {
                extract_dns_qname(payload)
            } else {
                None
            };
            Ok(ParsedPacket {
                ip_version,
                protocol: Protocol::Udp,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                tcp_flags: 0,
                tcp_seq: 0,
                tcp_ack: 0,
                tcp_window: 0,
                tcp_mss: None,
            tcp_wscale: None,
                is_fragment,
                payload,
                dns_qname,
            })
        }
        1 | 58 => Ok(ParsedPacket {
            ip_version,
            protocol: Protocol::Icmp,
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            tcp_flags: 0,
            tcp_seq: 0,
            tcp_ack: 0,
            tcp_window: 0,
            tcp_mss: None,
            tcp_wscale: None,
            is_fragment,
            payload: l4,
            dns_qname: None,
        }),
        _ => Ok(ParsedPacket {
            ip_version,
            protocol: Protocol::Other,
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            tcp_flags: 0,
            tcp_seq: 0,
            tcp_ack: 0,
            tcp_window: 0,
            tcp_mss: None,
            tcp_wscale: None,
            is_fragment,
            payload: l4,
            dns_qname: None,
        }),
    }
}

/// Parse the MSS option (kind 2) from a TCP options block.
pub fn parse_tcp_mss_option(options: &[u8]) -> Option<u16> {
    parse_tcp_options(options).0
}

/// Parse MSS (kind 2) and Window Scale (kind 3) from a TCP options
/// block in one walk. The WScale shift is clamped to the RFC 7323
/// maximum of 14.
pub fn parse_tcp_options(options: &[u8]) -> (Option<u16>, Option<u8>) {
    let mut mss: Option<u16> = None;
    let mut wscale: Option<u8> = None;
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            0 => break,  // End of options
            1 => i += 1, // NOP
            kind => {
                if i + 1 >= options.len() {
                    break;
                }
                let len = options[i + 1] as usize;
                if len < 2 || i + len > options.len() {
                    break;
                }
                if kind == 2 && len == 4 && mss.is_none() {
                    mss = Some(u16::from_be_bytes([options[i + 2], options[i + 3]]));
                }
                if kind == 3 && len == 3 && wscale.is_none() {
                    wscale = Some(options[i + 2].min(14));
                }
                i += len;
            }
        }
    }
    (mss, wscale)
}

// ---------------------------------------------------------------------------
// DNS parsing (metadata only)
// ---------------------------------------------------------------------------

/// Read a possibly-compressed DNS name at `offset`.
/// Returns (lowercased name, offset just past the name at its original site).
fn read_dns_name(dns: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut next: Option<usize> = None;
    let mut jumps = 0u32;
    let mut total_len = 0usize;
    loop {
        if pos >= dns.len() {
            return None;
        }
        let len = dns[pos] as usize;
        if len == 0 {
            if next.is_none() {
                next = Some(pos + 1);
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= dns.len() {
                return None;
            }
            let ptr = ((len & 0x3F) << 8) | dns[pos + 1] as usize;
            if next.is_none() {
                next = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 16 || ptr >= dns.len() {
                return None;
            }
            pos = ptr;
            continue;
        }
        if len & 0xC0 != 0 || len > 63 {
            return None;
        }
        let start = pos + 1;
        let end = start + len;
        if end > dns.len() {
            return None;
        }
        total_len += len + 1;
        if total_len > 255 || labels.len() >= 32 {
            return None;
        }
        labels.push(std::str::from_utf8(&dns[start..end]).ok()?.to_ascii_lowercase());
        pos = end;
    }
    if labels.is_empty() {
        return None;
    }
    Some((labels.join("."), next?))
}

/// Extracts visible DNS QNAME from a cleartext DNS message (metadata only).
pub fn extract_dns_qname(dns: &[u8]) -> Option<String> {
    if dns.len() < 13 {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qdcount == 0 {
        return None;
    }
    read_dns_name(dns, 12).map(|(name, _)| name)
}

/// QNAME from a DNS-over-TCP payload (2-byte length prefix + DNS message).
pub fn dns_over_tcp_qname(payload: &[u8]) -> Option<String> {
    if payload.len() < 3 {
        return None;
    }
    let msg_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if msg_len == 0 || payload.len() < 2 + msg_len.min(payload.len() - 2) {
        // Allow a first segment that at least contains the question.
        if payload.len() < 15 {
            return None;
        }
    }
    extract_dns_qname(&payload[2..])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub ip: IpAddr,
    pub ttl_secs: u32,
    /// Hostname this IP is attributed to: the query name when the answer is
    /// reachable from it through the CNAME chain, else the record owner.
    pub host: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub qname: Option<String>,
    pub is_response: bool,
    pub answers: Vec<DnsAnswer>,
}

/// Parse a DNS message's question + answer sections. Handles name
/// compression and CNAME chains. Malformed input yields `None`/empty
/// answers, never a panic. Authority/additional sections are ignored.
pub fn parse_dns_message(dns: &[u8]) -> Option<DnsMessage> {
    if dns.len() < 12 {
        return None;
    }
    let is_response = dns[2] & 0x80 != 0;
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]) as usize;
    let ancount = u16::from_be_bytes([dns[6], dns[7]]) as usize;

    let mut pos = 12usize;
    let mut qname: Option<String> = None;
    for _ in 0..qdcount {
        let (name, next) = read_dns_name(dns, pos)?;
        if qname.is_none() {
            qname = Some(name);
        }
        pos = next.checked_add(4)?; // QTYPE + QCLASS
        if pos > dns.len() {
            return None;
        }
    }

    let mut cnames: HashMap<String, String> = HashMap::new();
    let mut raw_answers: Vec<(String, IpAddr, u32)> = Vec::new();
    for _ in 0..ancount {
        let Some((owner, next)) = read_dns_name(dns, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > dns.len() {
            break;
        }
        let rtype = u16::from_be_bytes([dns[pos], dns[pos + 1]]);
        let ttl = u32::from_be_bytes([dns[pos + 4], dns[pos + 5], dns[pos + 6], dns[pos + 7]]);
        let rdlen = u16::from_be_bytes([dns[pos + 8], dns[pos + 9]]) as usize;
        let rdata_start = pos + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > dns.len() {
            break;
        }
        match rtype {
            1 if rdlen == 4 => {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    dns[rdata_start],
                    dns[rdata_start + 1],
                    dns[rdata_start + 2],
                    dns[rdata_start + 3],
                ));
                raw_answers.push((owner, ip, ttl));
            }
            28 if rdlen == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&dns[rdata_start..rdata_end]);
                raw_answers.push((owner, IpAddr::V6(Ipv6Addr::from(b)), ttl));
            }
            5 => {
                if let Some((target, _)) = read_dns_name(dns, rdata_start) {
                    cnames.insert(owner, target);
                }
            }
            _ => {}
        }
        pos = rdata_end;
    }

    let answers = raw_answers
        .into_iter()
        .map(|(owner, ip, ttl)| {
            let host = resolve_answer_host(qname.as_deref(), &cnames, &owner);
            DnsAnswer {
                ip,
                ttl_secs: ttl,
                host,
            }
        })
        .collect();

    Some(DnsMessage {
        qname,
        is_response,
        answers,
    })
}

/// If `owner` is reachable from `qname` via the CNAME chain, attribute the
/// answer to `qname` (the name the app actually asked for); else to `owner`.
fn resolve_answer_host(qname: Option<&str>, cnames: &HashMap<String, String>, owner: &str) -> String {
    if let Some(q) = qname {
        if q == owner {
            return q.to_string();
        }
        let mut cur = q;
        for _ in 0..16 {
            match cnames.get(cur) {
                Some(next) => {
                    if next == owner {
                        return q.to_string();
                    }
                    cur = next;
                }
                None => break,
            }
        }
    }
    owner.to_string()
}

// ---------------------------------------------------------------------------
// Packet builders
// ---------------------------------------------------------------------------

/// Builds a valid IPv4 + UDP response packet to write back into the TUN interface.
/// Single allocation; the UDP checksum is computed over a stack
/// pseudo-header + the in-place segment (no pseudo-header copy).
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip.octets());
    pseudo[4..8].copy_from_slice(&dst_ip.octets());
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    let udp_csum = internet_checksum2(&pseudo, &pkt[20..]);
    pkt[26..28].copy_from_slice(&(if udp_csum == 0 { 0xFFFF } else { udp_csum }).to_be_bytes());
    pkt
}

/// Builds a valid IPv6 + UDP response packet to write back into the TUN interface.
pub fn build_ipv6_udp_packet(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut pkt = vec![0u8; 40 + udp_len as usize];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = 17; // UDP
    pkt[7] = 64; // Hop limit
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());

    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
    pkt[48..].copy_from_slice(payload);

    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src_ip.octets());
    pseudo[16..32].copy_from_slice(&dst_ip.octets());
    pseudo[32..36].copy_from_slice(&(udp_len as u32).to_be_bytes());
    pseudo[39] = 17;
    let udp_csum = internet_checksum2(&pseudo, &pkt[40..]);
    pkt[46..48].copy_from_slice(&(if udp_csum == 0 { 0xFFFF } else { udp_csum }).to_be_bytes());
    pkt
}

fn checksum_sum(data: &[u8], mut sum: u32, odd_carry: bool) -> (u32, bool) {
    // Accumulate 16-bit big-endian words; `odd_carry` means the previous
    // slice ended on an odd byte whose value is already in `sum` shifted
    // as the high byte — the next byte completes that word.
    let mut i = 0;
    if odd_carry && !data.is_empty() {
        sum += data[0] as u32;
        i = 1;
    }
    let rest = &data[i..];
    let mut chunks = rest.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    let mut carry = false;
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
        carry = true;
    }
    (sum, carry)
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    let (sum, _) = checksum_sum(data, 0, false);
    finish_checksum(sum)
}

/// Internet checksum over two concatenated slices without copying
/// (pseudo-header + segment). Identical result to checksumming the
/// concatenation.
pub fn internet_checksum2(a: &[u8], b: &[u8]) -> u16 {
    let (sum, carry) = checksum_sum(a, 0, false);
    let (sum, _) = checksum_sum(b, sum, carry);
    finish_checksum(sum)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dns_query(name_labels: &[&str]) -> Vec<u8> {
        let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for l in name_labels {
            dns.push(l.len() as u8);
            dns.extend_from_slice(l.as_bytes());
        }
        dns.extend_from_slice(&[0, 0, 1, 0, 1]);
        dns
    }

    #[test]
    fn roundtrips_ipv4_and_ipv6_udp_and_extracts_dns_qname() {
        let dns = dns_query(&["example", "com"]);

        let pkt4 = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 120, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            51234,
            53,
            &dns,
        );
        let parsed4 = parse_ip_packet(&pkt4).unwrap();
        assert_eq!(parsed4.protocol, Protocol::Udp);
        assert_eq!(parsed4.dst_port, 53);
        assert_eq!(parsed4.dns_qname.as_deref(), Some("example.com"));

        let pkt6 = build_ipv6_udp_packet(
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
            40000,
            53,
            &dns,
        );
        let parsed6 = parse_ip_packet(&pkt6).unwrap();
        assert_eq!(parsed6.ip_version, 6);
        assert_eq!(parsed6.dns_qname.as_deref(), Some("example.com"));
    }

    /// DNS response with compression pointers + a CNAME chain:
    /// www.example.com --CNAME--> example.com --A--> 93.184.216.34,
    /// plus an AAAA for example.com. Answer owners use 0xC00C pointers.
    #[test]
    fn parses_dns_answers_with_compression_and_cname_chain() {
        let mut dns = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0, 0, 0, 0];
        // Question at offset 12: www.example.com A IN
        dns.extend_from_slice(&[3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        // Answer 1: owner = ptr to 12 (www.example.com), CNAME -> example.com (ptr to offset 16)
        dns.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0x0E, 0x10, 0, 2, 0xC0, 0x10]);
        // Answer 2: owner = ptr to 16 (example.com), A 93.184.216.34, TTL 300
        dns.extend_from_slice(&[0xC0, 0x10, 0, 1, 0, 1, 0, 0, 0x01, 0x2C, 0, 4, 93, 184, 216, 34]);
        // Answer 3: owner = ptr to 16, AAAA 2606:2800:220:1:248:1893:25c8:1946, TTL 300
        dns.extend_from_slice(&[0xC0, 0x10, 0, 28, 0, 1, 0, 0, 0x01, 0x2C, 0, 16]);
        dns.extend_from_slice(&[0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46]);

        let msg = parse_dns_message(&dns).expect("valid dns response");
        assert!(msg.is_response);
        assert_eq!(msg.qname.as_deref(), Some("www.example.com"));
        assert_eq!(msg.answers.len(), 2);
        // Both IPs attributed to the queried name through the CNAME chain.
        assert_eq!(msg.answers[0].ip, "93.184.216.34".parse::<IpAddr>().unwrap());
        assert_eq!(msg.answers[0].ttl_secs, 300);
        assert_eq!(msg.answers[0].host, "www.example.com");
        assert_eq!(msg.answers[1].host, "www.example.com");
        assert!(matches!(msg.answers[1].ip, IpAddr::V6(_)));
    }

    #[test]
    fn dns_parser_survives_garbage_and_pointer_loops() {
        assert!(parse_dns_message(&[]).is_none());
        assert!(parse_dns_message(&[0xFF; 40]).is_none() || parse_dns_message(&[0xFF; 40]).unwrap().answers.is_empty());
        // Self-referential compression pointer in the question.
        let mut dns = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        dns.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        assert!(extract_dns_qname(&dns).is_none());
        assert!(parse_dns_message(&dns).is_none());
        // Truncated answer record.
        let mut dns2 = dns_query(&["example", "com"]);
        dns2[2] = 0x81;
        dns2[7] = 1; // ancount = 1 but no answer bytes follow
        let msg = parse_dns_message(&dns2).unwrap();
        assert!(msg.answers.is_empty());
    }

    #[test]
    fn ipv6_extension_header_walk_and_fragment_guard() {
        // IPv6 + Hop-by-Hop (next=UDP) + UDP DNS query.
        let dns = dns_query(&["example", "com"]);
        let udp_len = (8 + dns.len()) as u16;
        let hbh = [17u8, 0, 1, 4, 0, 0, 0, 0]; // next=17, ext-len 0 => 8 bytes (pad option)
        let payload_len = (hbh.len() + udp_len as usize) as u16;
        let mut pkt = vec![0u8; 40 + payload_len as usize];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
        pkt[6] = 0; // Hop-by-Hop
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets());
        pkt[40..48].copy_from_slice(&hbh);
        pkt[48..50].copy_from_slice(&40000u16.to_be_bytes());
        pkt[50..52].copy_from_slice(&53u16.to_be_bytes());
        pkt[52..54].copy_from_slice(&udp_len.to_be_bytes());
        pkt[56..].copy_from_slice(&dns);
        let parsed = parse_ip_packet(&pkt).unwrap();
        assert_eq!(parsed.protocol, Protocol::Udp);
        assert_eq!(parsed.dns_qname.as_deref(), Some("example.com"));

        // IPv6 fragment (offset != 0) → Other + is_fragment.
        let mut frag = vec![0u8; 48 + 16];
        frag[0] = 0x60;
        frag[4..6].copy_from_slice(&24u16.to_be_bytes());
        frag[6] = 44; // Fragment header
        frag[7] = 64;
        frag[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        frag[24..40].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        frag[40] = 17; // next = UDP
        frag[42..44].copy_from_slice(&((185u16 << 3) | 1).to_be_bytes()); // offset 185, M=1
        let parsed = parse_ip_packet(&frag).unwrap();
        assert_eq!(parsed.protocol, Protocol::Other);
        assert!(parsed.is_fragment);

        // IPv4 fragment (MF set) → Other + is_fragment.
        let mut v4frag = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 120, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            51234,
            53,
            &dns,
        );
        v4frag[6] |= 0x20; // MF flag
        let parsed = parse_ip_packet(&v4frag).unwrap();
        assert_eq!(parsed.protocol, Protocol::Other);
        assert!(parsed.is_fragment);
    }

    #[test]
    fn tcp_mss_option_parsing() {
        // MSS 1460, NOP, WindowScale 7, SACK-permitted, padding.
        let opts = [2u8, 4, 0x05, 0xB4, 1, 3, 3, 7, 4, 2, 0, 0];
        assert_eq!(parse_tcp_mss_option(&opts), Some(1460));
        assert_eq!(parse_tcp_mss_option(&[1, 1, 0, 0]), None);
        assert_eq!(parse_tcp_mss_option(&[]), None);
        assert_eq!(parse_tcp_mss_option(&[2, 4, 0x05]), None); // truncated
    }

    #[test]
    fn tcp_wscale_option_parsing() {
        // MSS 1460 + WindowScale 7.
        let opts = [2u8, 4, 0x05, 0xB4, 3, 3, 7, 0];
        assert_eq!(parse_tcp_options(&opts), (Some(1460), Some(7)));
        // WScale before MSS; shift clamped to RFC max 14.
        let opts2 = [3u8, 3, 200, 1, 2, 4, 0x05, 0xB4];
        assert_eq!(parse_tcp_options(&opts2), (Some(1460), Some(14)));
        // No WScale → scaling disabled.
        assert_eq!(parse_tcp_options(&[2, 4, 0x05, 0xB4]), (Some(1460), None));
        // Truncated WScale ignored, MSS still found before it.
        assert_eq!(parse_tcp_options(&[2, 4, 0x05, 0xB4, 3, 3]), (Some(1460), None));
        // First MSS wins (legacy behavior).
        assert_eq!(
            parse_tcp_options(&[2, 4, 0x05, 0xB4, 2, 4, 0x02, 0x18]).0,
            Some(1460)
        );
    }

    #[test]
    fn checksum2_matches_concatenation() {
        let cases: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (vec![], vec![]),
            (vec![1], vec![]),
            (vec![], vec![1, 2, 3]),
            (vec![1, 2, 3], vec![4, 5]),
            (vec![0xFF; 13], vec![0x01; 27]),
            ((0..255u8).collect(), (0..100u8).collect()),
        ];
        for (a, b) in cases {
            let mut joined = a.clone();
            joined.extend_from_slice(&b);
            assert_eq!(internet_checksum2(&a, &b), internet_checksum(&joined));
        }
    }

    #[test]
    fn built_udp_packets_have_valid_checksums() {
        // A correct checksum makes the whole-header checksum compute to 0.
        let p4 = build_ipv4_udp_packet(
            Ipv4Addr::new(93, 184, 216, 34),
            Ipv4Addr::new(10, 120, 0, 1),
            53,
            51234,
            b"hello-dns-response-payload!",
        );
        assert_eq!(internet_checksum(&p4[0..20]), 0);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&[93, 184, 216, 34]);
        pseudo.extend_from_slice(&[10, 120, 0, 1]);
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&((p4.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&p4[20..]);
        assert_eq!(internet_checksum(&pseudo), 0);

        let p6 = build_ipv6_udp_packet(
            Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
            Ipv6Addr::LOCALHOST,
            53,
            40000,
            b"odd-length-payload",
        );
        let mut pseudo6 = Vec::new();
        pseudo6.extend_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets());
        pseudo6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        pseudo6.extend_from_slice(&((p6.len() - 40) as u32).to_be_bytes());
        pseudo6.extend_from_slice(&[0, 0, 0, 17]);
        pseudo6.extend_from_slice(&p6[40..]);
        assert_eq!(internet_checksum(&pseudo6), 0);
    }
}
