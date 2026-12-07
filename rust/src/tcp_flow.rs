//! Bounded selected-host TCP admission. Not a TCP state machine or packet forwarder.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use crate::tcp_wire::local_tcp;

pub const MAX_FLOWS: usize = 16;
pub const MAX_HOSTS: usize = 8;
pub const IDLE_MS: u64 = 120_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowKey {
    pub remote: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Existing(FlowKey),
    New(FlowKey),
    Rejected,
}
#[derive(Clone, Copy)]
struct Entry {
    key: FlowKey,
    touched: u64,
}
pub struct FlowTable {
    hosts: Vec<IpAddr>,
    entries: [Option<Entry>; MAX_FLOWS],
    last_now: u64,
}
impl FlowTable {
    pub fn new(hosts: &[IpAddr], now: u64) -> Option<Self> {
        if hosts.is_empty() || hosts.len() > MAX_HOSTS ||
            hosts.iter().enumerate().any(|(i, a)| a.is_unspecified() || a.is_multicast() || hosts[..i].contains(a)) {
            return None;
        }
        Some(Self { hosts: hosts.to_vec(), entries: [None; MAX_FLOWS], last_now: now })
    }
    /// Caller must close the matching upstream socket for every expired key.
    pub fn expire(&mut self, now: u64) -> Option<Vec<FlowKey>> {
        if now < self.last_now { return None; }
        self.last_now = now;
        let mut expired = Vec::new();
        for slot in &mut self.entries {
            if slot.is_some_and(|e| now.saturating_sub(e.touched) >= IDLE_MS) {
                expired.push(slot.take().unwrap().key);
            }
        }
        Some(expired)
    }
    /// No implicit eviction: caller must handle expiry and close sockets first.
    /// Validates structure and authorized destination; checksum and TCP state
    /// must still be verified by the actual TCP engine before upstream I/O.
    pub fn admit(&mut self, packet: &[u8], now: u64) -> Admission {
        if now < self.last_now { return Admission::Rejected; }
        self.last_now = now;
        let Some(h) = local_tcp(packet) else { return Admission::Rejected; };
        let remote = if packet[0] >> 4 == 4 {
            IpAddr::V4(Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]))
        } else {
            let addr: [u8; 16] = packet[24..40].try_into().unwrap();
            IpAddr::V6(Ipv6Addr::from(addr))
        };
        if !self.hosts.contains(&remote) { return Admission::Rejected; }
        let key = FlowKey { remote, local_port: h.source_port, remote_port: h.destination_port };
        if let Some(e) = self.entries.iter().flatten().find(|e| e.key == key) {
            return if now.saturating_sub(e.touched) < IDLE_MS { Admission::Existing(key) } else { Admission::Rejected };
        }
        // Only plain initial SYN can reserve a slot; no SYN data or FIN/RST/ACK.
        if h.flags & 0x3f != 0x02 || h.payload_length != 0 { return Admission::Rejected; }
        let Some(slot) = self.entries.iter_mut().find(|e| e.is_none()) else { return Admission::Rejected; };
        *slot = Some(Entry { key, touched: now });
        Admission::New(key)
    }
    /// Refresh only after the TCP engine confirms actual progress.
    pub fn progress(&mut self, key: FlowKey, now: u64) -> bool {
        if now < self.last_now { return false; }
        self.last_now = now;
        if let Some(e) = self.entries.iter_mut().flatten().find(|e| e.key == key) {
            if now.saturating_sub(e.touched) >= IDLE_MS { return false; }
            e.touched = now;
            return true;
        }
        false
    }
    pub fn remove(&mut self, key: FlowKey) -> bool {
        if let Some(slot) = self.entries.iter_mut().find(|e| e.is_some_and(|e| e.key == key)) {
            *slot = None;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(port: u16, flags: u8) -> Vec<u8> {
        let mut p = vec![0; 40];
        p[0] = 0x45; p[3] = 40; p[9] = 6;
        p[12..16].copy_from_slice(&[198,18,0,1]);
        p[16..20].copy_from_slice(&[192,0,2,1]);
        p[20..22].copy_from_slice(&port.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 0x50; p[33] = flags; p
    }
    fn table() -> FlowTable { FlowTable::new(&["192.0.2.1".parse().unwrap()], 0).unwrap() }
    #[test]
    fn caps_and_no_implicit_eviction() {
        let mut t = table();
        for n in 1..=16 { assert!(matches!(t.admit(&packet(n,2),0), Admission::New(_))); }
        assert_eq!(t.admit(&packet(17,2),0), Admission::Rejected);
        assert!(matches!(t.admit(&packet(1,2),0), Admission::Existing(_)));
        assert_eq!(t.admit(&packet(1,2),IDLE_MS), Admission::Rejected);
        assert_eq!(t.expire(IDLE_MS).unwrap().len(),16);
        assert!(matches!(t.admit(&packet(17,2),IDLE_MS),Admission::New(_)));
    }
    #[test]
    fn unauthorized_and_non_syn() {
        let mut t = table();
        let mut p = packet(1,2); p[19] = 2;
        assert_eq!(t.admit(&p,0),Admission::Rejected);
        assert_eq!(t.admit(&packet(1,16),0),Admission::Rejected);
        assert_eq!(t.admit(&packet(1,3),0),Admission::Rejected);
        assert!(FlowTable::new(&[],0).is_none());
    }
    #[test]
    fn ipv6_progress_expiry_and_clock() {
        let remote: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut t = FlowTable::new(&[IpAddr::V6(remote)],10).unwrap();
        let mut p = vec![0;60]; p[0]=0x60; p[5]=20; p[6]=6;
        p[8..24].copy_from_slice(&crate::udp_forward::LOCAL_V6);
        p[24..40].copy_from_slice(&remote.octets());
        p[40..].copy_from_slice(&packet(1,2)[20..]);
        assert_eq!(t.admit(&p,9),Admission::Rejected);
        let Admission::New(key)=t.admit(&p,10) else { panic!("IPv6 admission failed") };
        assert!(t.progress(key,100));
        assert!(t.expire(99).is_none());
        assert!(t.expire(IDLE_MS+99).unwrap().is_empty());
        assert_eq!(t.expire(IDLE_MS+100).unwrap(),vec![key]);
        assert!(!t.remove(key));
    }
}
