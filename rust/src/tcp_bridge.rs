//! Metadata-only bridge for one explicitly scoped TCP worker.
//! Admission is structural, not a checksum or TCP state-machine verdict.
use crate::tcp_flow::{Admission, FlowKey, FlowTable, MAX_HOSTS};
use std::net::IpAddr;

pub struct Session {
    hosts: Vec<IpAddr>,
    table: FlowTable,
}
impl Session {
    pub fn new(raw: &str, now: u64) -> Option<Self> {
        if raw.len() > 384 { return None; }
        let hosts: Vec<IpAddr> = raw.split(',').map(|s| {
            crate::endpoint::host_route(s)?;
            s.parse().ok()
        }).collect::<Option<_>>()?;
        if hosts.len() > MAX_HOSTS { return None; }
        let table = FlowTable::new(&hosts, now)?;
        Some(Self { hosts, table })
    }
    fn encode(&self, key: FlowKey) -> [i32; 3] {
        let index = self.hosts.iter().position(|a| *a == key.remote).expect("admitted host");
        [index as i32, i32::from(key.local_port), i32::from(key.remote_port)]
    }
    fn decode(&self, host: i32, local: i32, remote: i32) -> Option<FlowKey> {
        let address = *self.hosts.get(usize::try_from(host).ok()?)?;
        let local_port = u16::try_from(local).ok()?;
        let remote_port = u16::try_from(remote).ok()?;
        if local_port == 0 || remote_port == 0 { return None; }
        Some(FlowKey { remote: address, local_port, remote_port })
    }
    // [status, host index, local port, remote port]; 0 rejected, 1 existing, 2 new.
    pub fn admit(&mut self, packet: &[u8], now: u64) -> [i32; 4] {
        let (status,key) = match self.table.admit(packet, now) {
            Admission::Rejected => return [0,0,0,0],
            Admission::Existing(key) => (1,key),
            Admission::New(key) => (2,key),
        };
        let [h,l,r] = self.encode(key);
        [status,h,l,r]
    }
    pub fn expire(&mut self, now: u64) -> Option<Vec<i32>> {
        let keys = self.table.expire(now)?;
        Some(keys.into_iter().flat_map(|key| self.encode(key)).collect())
    }
    pub fn update(&mut self, host: i32, local: i32, remote: i32, now: u64, remove: bool) -> bool {
        let Some(key) = self.decode(host,local,remote) else { return false; };
        if remove { self.table.remove(key) } else { self.table.progress(key,now) }
    }
}

/// Generation-tagged single session registry. Stale handles cannot act on a newer session.
#[derive(Default)]
pub struct Registry {
    generation: i64,
    active: Option<Session>,
}
impl Registry {
    pub fn open(&mut self, raw: &str, now: u64) -> Option<i64> {
        if self.active.is_some() { return None; }
        let session = Session::new(raw,now)?;
        self.generation = self.generation.checked_add(1)?;
        self.active = Some(session);
        Some(self.generation)
    }
    pub fn get(&mut self, token: i64) -> Option<&mut Session> {
        if token <= 0 || token != self.generation { return None; }
        self.active.as_mut()
    }
    pub fn close(&mut self, token: i64) -> bool {
        if self.get(token).is_none() { return false; }
        self.active = None;
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_and_generation() {
        let mut r = Registry::default();
        for bad in ["", "example.org", "::ffff:192.0.2.1", "127.0.0.1", "192.0.2.1,192.0.2.1"] {
            assert!(r.open(bad,0).is_none());
        }
        let a = r.open("192.0.2.1,2001:db8::2",0).unwrap();
        assert!(r.open("192.0.2.1",0).is_none());
        assert!(r.close(a));
        let b = r.open("192.0.2.1",0).unwrap();
        assert_ne!(a,b);
        assert!(!r.close(a));
        assert!(r.get(a).is_none());
        assert!(r.get(b).is_some());
    }
    #[test]
    fn host_mapping_and_expiry() {
        let mut s = Session::new("192.0.2.1,2001:db8::2",0).unwrap();
        let mut p = [0u8;60]; p[0]=0x60; p[5]=20; p[6]=6;
        p[8..24].copy_from_slice(&crate::udp_forward::LOCAL_V6);
        p[24..40].copy_from_slice(&"2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        p[40..42].copy_from_slice(&123u16.to_be_bytes());
        p[42..44].copy_from_slice(&443u16.to_be_bytes());
        p[52]=0x50; p[53]=2;
        assert_eq!(s.admit(&p,1),[2,1,123,443]);
        assert_eq!(s.admit(&p,2),[1,1,123,443]);
        assert!(!s.update(0,123,443,2,false));
        assert!(!s.update(1,-1,443,2,false));
        assert!(s.update(1,123,443,3,false));
        assert_eq!(s.expire(crate::tcp_flow::IDLE_MS+3).unwrap(),vec![1,123,443]);
    }
}
