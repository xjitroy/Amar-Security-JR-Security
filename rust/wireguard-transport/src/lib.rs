//! Single-owner WireGuard packet transport foundation.
//! No Android TUN, sockets, DNS, or provider credentials are opened by this crate.
//! A caller must maintain a single TUN, protected UDP socket and distinct probe path.
#![forbid(unsafe_code)]

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::IpAddr;

const MTU: usize = 1500;
const DATAGRAM: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase { Waiting, Handshake, Probe, Verified, Stopped }

#[derive(Debug, Eq, PartialEq)]
pub enum Output {
    Drop,
    Idle,
    Encrypted(Vec<u8>),
    ProbeReply(Vec<u8>),
    ApplicationReply(Vec<u8>),
}

/// The generation is attached to each socket readiness event and result. A
/// caller must discard queued results and close old sockets on generation change.
/// No raw-IP fallback or automatic country change exists.
pub struct Session {
    country: [u8; 2],
    generation: u64,
    phase: Phase,
    tunnel: Option<Tunn>,
    scratch: [u8; DATAGRAM],
}

impl Session {
    pub fn new(country: [u8; 2]) -> Option<Self> {
        if !country.iter().all(u8::is_ascii_uppercase) { return None; }
        Some(Self { country, generation: 0, phase: Phase::Waiting,
            tunnel: None, scratch: [0; DATAGRAM] })
    }
    pub fn generation(&self) -> u64 { self.generation }
    pub fn phase(&self) -> Phase { self.phase }
    pub fn switch_peer(&mut self, country: [u8; 2], secret: [u8; 32], peer: [u8; 32],
        preshared: Option<[u8; 32]>, index: u32) -> Option<u64> {
        if self.phase == Phase::Stopped || country != self.country || index > 0x00ff_ffff
            || secret == [0; 32] || peer == [0; 32] { return None; }
        self.tunnel = None;
        self.scratch.fill(0);
        self.phase = Phase::Waiting;
        self.generation = self.generation.checked_add(1)?;
        self.tunnel = Some(Tunn::new(StaticSecret::from(secret), PublicKey::from(peer),
            preshared, Some(25), index, None));
        self.phase = Phase::Handshake;
        Some(self.generation)
    }
    pub fn pause(&mut self) {
        if self.phase == Phase::Stopped { return; }
        self.tunnel = None;
        self.scratch.fill(0);
        self.phase = Phase::Waiting;
    }
    pub fn stop(&mut self) {
        self.pause();
        self.phase = Phase::Stopped;
    }
    /// Country must be obtained by the caller over an authenticated, isolated
    /// probe connection. This method does not itself perform geolocation.
    pub fn confirm_country(&mut self, generation: u64, country: [u8; 2]) -> bool {
        if generation != self.generation || self.phase != Phase::Probe { return false; }
        if country != self.country { self.pause(); return false; }
        self.phase = Phase::Verified;
        true
    }
    pub fn begin_handshake(&mut self, generation: u64) -> Output {
        if generation != self.generation || self.phase != Phase::Handshake { return Output::Drop; }
        let Some(tun) = self.tunnel.as_mut() else { return Output::Drop };
        let out = Self::convert(tun.encapsulate(&[], &mut self.scratch), self.phase);
        self.scratch.fill(0);
        out
    }
    pub fn send_application(&mut self, generation: u64, packet: &[u8]) -> Output {
        if self.phase != Phase::Verified { return Output::Drop; }
        self.send_ip(generation, packet)
    }
    /// For a dedicated internal probe only. Do not feed app packets here.
    pub fn send_probe(&mut self, generation: u64, packet: &[u8]) -> Output {
        if self.phase != Phase::Probe { return Output::Drop; }
        self.send_ip(generation, packet)
    }
    fn send_ip(&mut self, generation: u64, packet: &[u8]) -> Output {
        if generation != self.generation || !valid_ip(packet) { return Output::Drop; }
        let Some(tun) = self.tunnel.as_mut() else { return Output::Drop };
        let out = Self::convert(tun.encapsulate(packet, &mut self.scratch), self.phase);
        self.scratch.fill(0);
        out
    }
    pub fn receive(&mut self, generation: u64, source: IpAddr, datagram: &[u8]) -> Output {
        if generation != self.generation || datagram.is_empty() || datagram.len() > DATAGRAM { return Output::Drop; }
        let Some(tun) = self.tunnel.as_mut() else { return Output::Drop };
        let out = Self::convert(tun.decapsulate(Some(source), datagram, &mut self.scratch), self.phase);
        if self.phase == Phase::Handshake && tun.stats().0.is_some() { self.phase = Phase::Probe; }
        self.scratch.fill(0);
        out
    }
    pub fn drain(&mut self, generation: u64) -> Output {
        if generation != self.generation { return Output::Drop; }
        let Some(tun) = self.tunnel.as_mut() else { return Output::Drop };
        let out = Self::convert(tun.decapsulate(None, &[], &mut self.scratch), self.phase);
        self.scratch.fill(0);
        out
    }
    pub fn tick(&mut self, generation: u64) -> Output {
        if generation != self.generation { return Output::Drop; }
        let Some(tun) = self.tunnel.as_mut() else { return Output::Drop; };
        // No application writes after an expired handshake; require fresh probe.
        if self.phase == Phase::Verified && tun.stats().0.is_none_or(|age| age.as_secs() > 180) {
            self.pause();
            return Output::Drop;
        }
        let out = Self::convert(tun.update_timers(&mut self.scratch), self.phase);
        self.scratch.fill(0);
        out
    }
    fn convert(result: TunnResult<'_>, phase: Phase) -> Output {
        match result {
            TunnResult::Done => Output::Idle,
            TunnResult::Err(_) => Output::Drop,
            TunnResult::WriteToNetwork(p) if !p.is_empty() && p.len() <= DATAGRAM => Output::Encrypted(p.to_vec()),
            TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) if valid_ip(p) => {
                match phase {
                    Phase::Probe => Output::ProbeReply(p.to_vec()),
                    Phase::Verified => Output::ApplicationReply(p.to_vec()),
                    _ => Output::Drop
                }
            }
            _ => Output::Drop,
        }
    }
}

fn valid_ip(p: &[u8]) -> bool {
    if !(20..=MTU).contains(&p.len()) { return false; }
    match p[0] >> 4 {
        4 => {
            let h = usize::from(p[0] & 15) * 4;
            h >= 20 && h <= p.len() && usize::from(u16::from_be_bytes([p[2], p[3]])) == p.len()
        }
        6 if p.len() >= 40 => usize::from(u16::from_be_bytes([p[4], p[5]])) + 40 == p.len(),
        _ => false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet() -> Vec<u8> {
        let mut p = vec![0; 28];
        p[0] = 0x45; p[3] = 28; p[8] = 64; p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 2]);
        p[16..20].copy_from_slice(&[10, 0, 0, 1]);
        p[20..22].copy_from_slice(&12345u16.to_be_bytes());
        p[22..24].copy_from_slice(&53u16.to_be_bytes());
        p[25] = 8;
        p
    }
    fn wire(out: Output) -> Vec<u8> {
        match out { Output::Encrypted(p) => p, _ => panic!("expected encrypted datagram") }
    }
    fn ready(s: &mut Session, index: u32) -> (u64, Tunn) {
        // Deterministic synthetic test keys only, never usable provider credentials.
        let client = [17; 32]; let server = [29; 32];
        let server_public = PublicKey::from(&StaticSecret::from(server));
        let client_public = PublicKey::from(&StaticSecret::from(client));
        let g = s.switch_peer(*b"CA", client, server_public.to_bytes(), None, index).unwrap();
        let mut peer = Tunn::new(StaticSecret::from(server), client_public, None, None, index+1, None);
        let init = wire(s.begin_handshake(g));
        let mut scratch = [0u8; DATAGRAM];
        let response = match peer.decapsulate(None, &init, &mut scratch) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("no handshake response"),
        };
        let _ = s.receive(g, "192.0.2.1".parse().unwrap(), &response);
        assert_eq!(s.phase(), Phase::Probe);
        (g, peer)
    }
    #[test]
    fn country_gate_and_real_crypto() {
        let mut s = Session::new(*b"CA").unwrap();
        assert_eq!(s.send_application(0, &packet()), Output::Drop);
        let (g, mut peer) = ready(&mut s, 7);
        assert_eq!(s.send_application(g, &packet()), Output::Drop);
        let p = packet();
        assert!(s.confirm_country(g, *b"CA"));
        let encrypted = wire(s.send_application(g, &p));
        assert_ne!(encrypted, p);
        let mut scratch = [0; DATAGRAM];
        match peer.decapsulate(None, &encrypted, &mut scratch) {
            TunnResult::WriteToTunnelV4(raw, _) => assert_eq!(raw, p.as_slice()),
            _ => panic!("authenticated data not recovered"),
        }
    }
    #[test]
    fn switch_rejects_old_generation_wrong_country_and_stopped() {
        let mut s = Session::new(*b"CA").unwrap();
        let (old, _) = ready(&mut s, 7);
        assert!(s.confirm_country(old, *b"CA"));
        assert!(s.switch_peer(*b"US", [1;32], [2;32], None, 9).is_none());
        let (new, _) = ready(&mut s, 9);
        assert_ne!(old,new);
        assert_eq!(s.send_application(old, &packet()), Output::Drop);
        assert!(!s.confirm_country(old, *b"CA"));
        assert!(!s.confirm_country(new, *b"US"));
        assert_eq!(s.phase(), Phase::Waiting);
        assert_eq!(s.send_application(new, &packet()), Output::Drop);
        s.stop();
        assert!(s.switch_peer(*b"CA",[1;32],[2;32],None,12).is_none());
    }
}
