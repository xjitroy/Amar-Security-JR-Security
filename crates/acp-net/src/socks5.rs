//! Minimal SOCKS5 client (RFC 1928, no-auth) used for tunnel egress.
//!
//! The unified pipeline inspects flows in acp-net first; when a VPN
//! tunnel is active, relay sockets connect through a local SOCKS5 proxy
//! (127.0.0.1) served by the tunnel's userspace netstack, so inspected
//! traffic egresses inside the encrypted tunnel. Direct egress skips
//! this module entirely.
//!
//! The handshake is a pure state machine: the caller owns the socket,
//! writes `outgoing()` bytes when the socket is writable, and feeds
//! received bytes via `feed()`. Unit tests drive it without sockets.

use std::net::{IpAddr, SocketAddr};

pub const SOCKS_VERSION: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const REPLY_SUCCESS: u8 = 0x00;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksPhase {
    /// Greeting bytes queued, waiting to send / for method reply.
    Greeting,
    /// Request bytes queued, waiting to send / for reply header.
    Request,
    /// Reading the bound-address part of the reply.
    ReplyAddress,
    /// Handshake complete (CONNECT: stream ready; UDP: relay addr known).
    Done,
    /// Handshake failed; caller must close the socket.
    Failed,
}

/// Encode a SOCKS5 address (ATYP + addr + port) for an IP target.
pub fn encode_addr(ip: IpAddr, port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    match ip {
        IpAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

/// Byte length of an encoded address starting at `buf[0]` (ATYP), or
/// None when more bytes are needed / the ATYP is unsupported.
fn addr_len(buf: &[u8]) -> Option<usize> {
    match *buf.first()? {
        ATYP_IPV4 => Some(1 + 4 + 2),
        ATYP_IPV6 => Some(1 + 16 + 2),
        ATYP_DOMAIN => {
            let len = *buf.get(1)? as usize;
            Some(1 + 1 + len + 2)
        }
        _ => None,
    }
}

/// Decode an encoded address at the start of `buf`.
/// Returns (addr, consumed). Domain addresses decode to None (the
/// engine always targets IPs; a domain BND.ADDR is not expected).
fn decode_addr(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    let total = addr_len(buf)?;
    if buf.len() < total {
        return None;
    }
    let port = u16::from_be_bytes([buf[total - 2], buf[total - 1]]);
    let ip = match buf[0] {
        ATYP_IPV4 => IpAddr::from([buf[1], buf[2], buf[3], buf[4]]),
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            IpAddr::from(octets)
        }
        _ => return None,
    };
    Some((SocketAddr::new(ip, port), total))
}

/// SOCKS5 client handshake for CONNECT or UDP ASSOCIATE.
pub struct Socks5Handshake {
    phase: SocksPhase,
    /// Bytes waiting to be written to the socket.
    outgoing: Vec<u8>,
    /// Bytes received but not yet consumed by the parser.
    incoming: Vec<u8>,
    /// Request to send after the greeting succeeds.
    request: Vec<u8>,
    /// BND.ADDR from a successful reply (UDP relay address for
    /// UDP ASSOCIATE; informational for CONNECT).
    pub bound_addr: Option<SocketAddr>,
}

impl Socks5Handshake {
    pub fn connect(target: SocketAddr) -> Self {
        let mut request = vec![SOCKS_VERSION, CMD_CONNECT, 0x00];
        request.extend_from_slice(&encode_addr(target.ip(), target.port()));
        Self::new(request)
    }

    pub fn udp_associate() -> Self {
        // DST.ADDR 0.0.0.0:0 — the proxy picks the relay endpoint.
        let mut request = vec![SOCKS_VERSION, CMD_UDP_ASSOCIATE, 0x00];
        request.extend_from_slice(&encode_addr(IpAddr::from([0, 0, 0, 0]), 0));
        Self::new(request)
    }

    fn new(request: Vec<u8>) -> Self {
        Self {
            phase: SocksPhase::Greeting,
            outgoing: vec![SOCKS_VERSION, 0x01, METHOD_NO_AUTH],
            incoming: Vec::new(),
            request,
            bound_addr: None,
        }
    }

    pub fn phase(&self) -> SocksPhase {
        self.phase
    }

    pub fn is_done(&self) -> bool {
        self.phase == SocksPhase::Done
    }

    pub fn is_failed(&self) -> bool {
        self.phase == SocksPhase::Failed
    }

    /// Bytes to write to the socket now (empty when nothing is queued).
    pub fn outgoing(&self) -> &[u8] {
        &self.outgoing
    }

    /// Mark `n` outgoing bytes as written.
    pub fn wrote(&mut self, n: usize) {
        let n = n.min(self.outgoing.len());
        self.outgoing.drain(..n);
    }

    pub fn wants_write(&self) -> bool {
        !self.outgoing.is_empty()
    }

    /// Feed received bytes. Returns bytes consumed beyond the handshake
    /// (stream data that arrived in the same read as the final reply —
    /// only meaningful for CONNECT; the caller must treat them as the
    /// first payload bytes).
    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        if self.phase == SocksPhase::Done || self.phase == SocksPhase::Failed {
            return data.to_vec();
        }
        self.incoming.extend_from_slice(data);
        loop {
            match self.phase {
                SocksPhase::Greeting => {
                    if self.incoming.len() < 2 {
                        return Vec::new();
                    }
                    let version = self.incoming[0];
                    let method = self.incoming[1];
                    self.incoming.drain(..2);
                    if version != SOCKS_VERSION || method != METHOD_NO_AUTH {
                        self.phase = SocksPhase::Failed;
                        return Vec::new();
                    }
                    self.outgoing.extend_from_slice(&self.request);
                    self.phase = SocksPhase::Request;
                }
                SocksPhase::Request => {
                    if self.incoming.len() < 4 {
                        return Vec::new();
                    }
                    let version = self.incoming[0];
                    let reply = self.incoming[1];
                    let atyp = self.incoming[3];
                    if version != SOCKS_VERSION || reply != REPLY_SUCCESS {
                        self.phase = SocksPhase::Failed;
                        return Vec::new();
                    }
                    if atyp != ATYP_IPV4 && atyp != ATYP_IPV6 && atyp != ATYP_DOMAIN {
                        self.phase = SocksPhase::Failed;
                        return Vec::new();
                    }
                    self.phase = SocksPhase::ReplyAddress;
                }
                SocksPhase::ReplyAddress => {
                    // incoming[0..4] = VER REP RSV ATYP; address starts at 3.
                    let Some(total_addr) = addr_len(&self.incoming[3..]) else {
                        // ATYP_DOMAIN length byte not here yet, or bad ATYP.
                        if self.incoming.len() > 3 && self.incoming[3] == ATYP_DOMAIN {
                            return Vec::new();
                        }
                        self.phase = SocksPhase::Failed;
                        return Vec::new();
                    };
                    let reply_total = 3 + total_addr;
                    if self.incoming.len() < reply_total {
                        return Vec::new();
                    }
                    self.bound_addr = decode_addr(&self.incoming[3..reply_total]).map(|(a, _)| a);
                    self.incoming.drain(..reply_total);
                    self.phase = SocksPhase::Done;
                    return std::mem::take(&mut self.incoming);
                }
                SocksPhase::Done | SocksPhase::Failed => {
                    return std::mem::take(&mut self.incoming);
                }
            }
        }
    }
}

/// Wrap a UDP payload in a SOCKS5 UDP datagram header (RFC 1928 §7).
pub fn wrap_udp_datagram(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + 19 + payload.len());
    wrap_udp_datagram_into(&mut out, target, payload);
    out
}

/// Allocation-free wrap into a reused scratch buffer (v2.1.3 Worker F).
pub fn wrap_udp_datagram_into(out: &mut Vec<u8>, target: SocketAddr, payload: &[u8]) {
    out.clear();
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV + FRAG (no fragmentation)
    match target.ip() {
        IpAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    out.extend_from_slice(payload);
}

/// Unwrap a SOCKS5 UDP datagram: returns (source addr, payload).
/// Fragmented datagrams (FRAG != 0) are rejected — the local proxy
/// never fragments.
pub fn unwrap_udp_datagram(data: &[u8]) -> Option<(SocketAddr, &[u8])> {
    if data.len() < 4 {
        return None;
    }
    if data[0] != 0x00 || data[1] != 0x00 || data[2] != 0x00 {
        return None;
    }
    let (addr, consumed) = decode_addr(&data[3..])?;
    Some((addr, &data[3 + consumed..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port)
    }

    #[test]
    fn connect_handshake_happy_path() {
        let mut hs = Socks5Handshake::connect(v4(93, 184, 216, 34, 443));
        assert_eq!(hs.outgoing(), &[0x05, 0x01, 0x00]);
        hs.wrote(3);
        // Method reply.
        let extra = hs.feed(&[0x05, 0x00]);
        assert!(extra.is_empty());
        assert_eq!(
            hs.outgoing(),
            &[0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB]
        );
        hs.wrote(hs.outgoing().len());
        // Success reply with BND.ADDR 127.0.0.1:1080.
        let extra = hs.feed(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38]);
        assert!(extra.is_empty());
        assert!(hs.is_done());
        assert_eq!(hs.bound_addr, Some(v4(127, 0, 0, 1, 1080)));
    }

    #[test]
    fn connect_handshake_byte_by_byte_and_coalesced_payload() {
        let mut hs = Socks5Handshake::connect(v4(1, 2, 3, 4, 80));
        hs.wrote(3);
        // Greeting reply split across reads.
        assert!(hs.feed(&[0x05]).is_empty());
        assert!(!hs.is_done());
        assert!(hs.feed(&[0x00]).is_empty());
        hs.wrote(hs.outgoing().len());
        // Reply + first payload bytes in one read: payload returned.
        let reply: &[u8] = &[0x05, 0x00, 0x00, 0x01, 10, 0, 0, 2, 0x00, 0x50];
        let mut chunk = reply.to_vec();
        chunk.extend_from_slice(b"HTTP/1.1");
        let extra = hs.feed(&chunk);
        assert!(hs.is_done());
        assert_eq!(extra, b"HTTP/1.1");
    }

    #[test]
    fn handshake_failures() {
        // No acceptable methods.
        let mut hs = Socks5Handshake::connect(v4(1, 2, 3, 4, 80));
        hs.wrote(3);
        hs.feed(&[0x05, 0xFF]);
        assert!(hs.is_failed());

        // CONNECT refused (REP=0x05).
        let mut hs = Socks5Handshake::connect(v4(1, 2, 3, 4, 80));
        hs.wrote(3);
        hs.feed(&[0x05, 0x00]);
        hs.wrote(hs.outgoing().len());
        hs.feed(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        assert!(hs.is_failed());

        // Wrong version.
        let mut hs = Socks5Handshake::connect(v4(1, 2, 3, 4, 80));
        hs.wrote(3);
        hs.feed(&[0x04, 0x00]);
        assert!(hs.is_failed());
    }

    #[test]
    fn udp_associate_gives_relay_addr() {
        let mut hs = Socks5Handshake::udp_associate();
        hs.wrote(3);
        hs.feed(&[0x05, 0x00]);
        assert_eq!(
            hs.outgoing(),
            &[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        );
        hs.wrote(hs.outgoing().len());
        hs.feed(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90]);
        assert!(hs.is_done());
        assert_eq!(hs.bound_addr, Some(v4(127, 0, 0, 1, 8080)));
    }

    #[test]
    fn ipv6_connect_and_datagram_roundtrip() {
        let target: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
        let mut hs = Socks5Handshake::connect(target);
        hs.wrote(3);
        hs.feed(&[0x05, 0x00]);
        let req = hs.outgoing().to_vec();
        assert_eq!(req[3], ATYP_IPV6);
        assert_eq!(req.len(), 3 + 1 + 16 + 2);

        let wrapped = wrap_udp_datagram(target, b"dns-query");
        let (src, payload) = unwrap_udp_datagram(&wrapped).unwrap();
        assert_eq!(src, target);
        assert_eq!(payload, b"dns-query");

        // Fragmented datagrams are rejected.
        let mut frag = wrapped.clone();
        frag[2] = 0x01;
        assert!(unwrap_udp_datagram(&frag).is_none());
        // Truncated datagrams are rejected.
        assert!(unwrap_udp_datagram(&wrapped[..5]).is_none());
    }

    #[test]
    fn domain_bound_addr_is_skipped_cleanly() {
        // Proxy replies with ATYP_DOMAIN BND.ADDR ("x" + port): the
        // handshake completes with bound_addr None (CONNECT does not
        // need it).
        let mut hs = Socks5Handshake::connect(v4(1, 2, 3, 4, 443));
        hs.wrote(3);
        hs.feed(&[0x05, 0x00]);
        hs.wrote(hs.outgoing().len());
        let extra = hs.feed(&[0x05, 0x00, 0x00, 0x03, 0x01, b'x', 0x01, 0xBB]);
        assert!(extra.is_empty());
        assert!(hs.is_done());
        assert_eq!(hs.bound_addr, None);
    }
}
