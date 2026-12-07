//! Header-only endpoint metadata for outgoing TUN samples.
//! Not a forwarding engine, checksum verifier, or proof of successful delivery.
use std::net::{Ipv4Addr, Ipv6Addr};

pub fn endpoint(packet: &[u8]) -> Option<String> {
    let version = *packet.first()? >> 4;
    let (offset, protocol, destination) = match version {
        4 if packet.len() >= 20 => {
            let offset = usize::from(packet[0] & 15) * 4;
            if offset < 20 || offset > packet.len()
                || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
                || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                return None;
            }
            (offset, packet[9], Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]).to_string())
        }
        6 if packet.len() >= 40 => {
            let length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if length == 0 || length + 40 != packet.len() { return None; }
            let address: [u8; 16] = packet[24..40].try_into().ok()?;
            (40, packet[6], Ipv6Addr::from(address).to_string())
        }
        _ => return None,
    };
    let transport = packet.get(offset..)?;
    let kind = match protocol {
        6 if transport.len() >= 20 => {
            let header = usize::from(transport[12] >> 4) * 4;
            if !(20..=transport.len()).contains(&header) { return None; }
            "TCP"
        }
        17 if transport.len() >= 8 => {
            if usize::from(u16::from_be_bytes([transport[4], transport[5]])) != transport.len() { return None; }
            "UDP"
        }
        _ => return None,
    };
    let source_port = u16::from_be_bytes([transport[0], transport[1]]);
    let port = u16::from_be_bytes([transport[2], transport[3]]);
    if source_port == 0 || port == 0 { return None; }
    Some(format!("{destination}|{kind}|{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tcp_and_truncated() {
        let mut p = vec![0; 40];
        p[0] = 0x45; p[3] = 40; p[9] = 6;
        p[16..20].copy_from_slice(&[192, 0, 2, 1]);
        p[20..22].copy_from_slice(&12345u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 0x50;
        assert_eq!(endpoint(&p).as_deref(), Some("192.0.2.1|TCP|443"));
        for n in 0..p.len() { assert!(endpoint(&p[..n]).is_none()); }
        p[6] = 0x20; assert!(endpoint(&p).is_none());
    }
    #[test]
    fn udp_v6_and_extensions() {
        let mut p = vec![0; 48];
        p[0] = 0x60; p[5] = 8; p[6] = 17;
        p[24] = 0x20; p[25] = 1; p[26] = 0x0d; p[27] = 0xb8; p[39] = 1;
        p[40..42].copy_from_slice(&12345u16.to_be_bytes());
        p[42..44].copy_from_slice(&53u16.to_be_bytes());
        p[45] = 8;
        assert_eq!(endpoint(&p).as_deref(), Some("2001:db8::1|UDP|53"));
        p[45] = 7; assert!(endpoint(&p).is_none());
        p[45] = 8; p[6] = 44; assert!(endpoint(&p).is_none());
    }
}
