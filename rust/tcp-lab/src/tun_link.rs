//! Bounded IP packet adapter for the host-only candidate TCP stack.
//! No OS descriptor access or real device traffic.
use std::collections::VecDeque;
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
pub const MTU: usize = 1500;
pub const PACKET_CAP: usize = 32;

#[derive(Default)]
pub struct TunLink {
    incoming: VecDeque<Vec<u8>>,
    outgoing: VecDeque<Vec<u8>>,
}
impl TunLink {
    pub fn ingress(&mut self, packet: &[u8]) -> bool {
        if !(20..=MTU).contains(&packet.len()) || self.incoming.len() >= PACKET_CAP {
            return false;
        }
        self.incoming.push_back(packet.to_vec());
        true
    }
    // Borrow without consuming until the descriptor write is confirmed.
    pub fn egress(&self) -> Option<&[u8]> {
        self.outgoing.front().map(Vec::as_slice)
    }
    pub fn acknowledge_egress(&mut self) -> bool {
        if let Some(mut packet) = self.outgoing.pop_front() {
            packet.fill(0);
            true
        } else { false }
    }
}
impl Drop for TunLink {
    fn drop(&mut self) {
        for p in self.incoming.iter_mut().chain(self.outgoing.iter_mut()) { p.fill(0); }
    }
}
pub struct Rx(Vec<u8>);
impl RxToken for Rx {
    fn consume<R,F:FnOnce(&[u8])->R>(mut self, f:F)->R {
        let result=f(&self.0);
        self.0.fill(0);
        result
    }
}
pub struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for Tx<'_> {
    fn consume<R,F:FnOnce(&mut [u8])->R>(self,len:usize,f:F)->R {
        assert!(len <= MTU && self.0.len() < PACKET_CAP);
        let mut packet=vec![0;len];
        let result=f(&mut packet);
        self.0.push_back(packet);
        result
    }
}
impl Device for TunLink {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self)->DeviceCapabilities {
        let mut caps=DeviceCapabilities::default();
        caps.medium=Medium::Ip;
        caps.max_transmission_unit=MTU;
        caps
    }
    fn receive(&mut self,_:Instant)->Option<(Rx,Tx<'_>)> {
        if self.outgoing.len() >= PACKET_CAP { return None; }
        Some((Rx(self.incoming.pop_front()?),Tx(&mut self.outgoing)))
    }
    fn transmit(&mut self,_:Instant)->Option<Tx<'_>> {
        (self.outgoing.len() < PACKET_CAP).then_some(Tx(&mut self.outgoing))
    }
}

#[test]
fn packet_bounds_and_acknowledged_egress() {
    let mut link=TunLink::default();
    assert!(!link.ingress(&[0;19]));
    assert!(!link.ingress(&[0;MTU+1]));
    for _ in 0..PACKET_CAP { assert!(link.ingress(&[0;20])); }
    assert!(!link.ingress(&[0;20]));
    let now=Instant::from_millis(0);
    for i in 0..PACKET_CAP {
        link.transmit(now).unwrap().consume(20, |b| b[0]=i as u8);
    }
    assert!(link.transmit(now).is_none());
    assert!(link.receive(now).is_none());
    assert_eq!(link.egress().unwrap()[0],0);
    assert_eq!(link.egress().unwrap()[0],0);
    assert!(link.acknowledge_egress());
    assert_eq!(link.egress().unwrap()[0],1);
    let (rx,_)=link.receive(now).unwrap();
    assert_eq!(rx.consume(|p|p.len()),20);
    assert!(link.ingress(&[0;20]));
}
