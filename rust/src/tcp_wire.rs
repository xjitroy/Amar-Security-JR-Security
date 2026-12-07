//! Structural TCP packet classification for the local TUN. This is not
//! TCP termination, checksum verification, stream reassembly or forwarding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    pub source_port: u16,
    pub destination_port: u16,
    pub header_length: usize,
    pub payload_length: usize,
    pub flags: u8,
}

/// Accept only the source addresses assigned by the current local VPN, no
/// fragments, IPv4 options or IPv6 extension headers in this narrow adapter.
pub fn local_tcp(packet: &[u8]) -> Option<TcpHeader> {
    if !(40..=1500).contains(&packet.len()) {
        return None;
    }
    let header = match packet[0] >> 4 {
        4 if packet[0] == 0x45 && packet[9] == 6 => {
            if usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
                || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
                || packet[12..16] != [198, 18, 0, 1]
            {
                return None;
            }
            20
        }
        6 if packet.len() >= 60 && packet[6] == 6 => {
            if usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40 != packet.len()
                || packet[8..24] != crate::udp_forward::LOCAL_V6
            {
                return None;
            }
            40
        }
        _ => return None,
    };
    let tcp = &packet[header..];
    let len = usize::from(tcp[12] >> 4) * 4;
    if !(20..=tcp.len()).contains(&len) {
        return None;
    }
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if source_port == 0 || destination_port == 0 {
        return None;
    }
    // Check only the option framing, not unsupported option semantics.
    let mut offset = 20;
    while offset < len {
        match tcp[offset] {
            0 => break,
            1 => offset += 1,
            _ => {
                let size = usize::from(*tcp.get(offset + 1).filter(|_| offset + 1 < len)?);
                if size < 2 || size > len - offset {
                    return None;
                }
                offset += size;
            }
        }
    }
    Some(TcpHeader {
        source_port,
        destination_port,
        header_length: len,
        payload_length: tcp.len() - len,
        flags: tcp[13],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4() -> Vec<u8> {
        let mut p = vec![0; 44];
        p[0] = 0x45;
        p[3] = 44;
        p[9] = 6;
        p[12..16].copy_from_slice(&[198, 18, 0, 1]);
        p[20..22].copy_from_slice(&12345u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[32] = 0x60;
        p[33] = 2;
        p[40..44].copy_from_slice(&[2, 4, 5, 180]);
        p
    }

    #[test]
    fn syn_with_mss_option() {
        let p = ipv4();
        let h = local_tcp(&p).unwrap();
        assert_eq!(h.destination_port, 443);
        assert_eq!(h.flags, 2);
        assert_eq!(h.header_length, 24);
        assert_eq!(h.payload_length, 0);
        for n in 0..p.len() {
            assert!(local_tcp(&p[..n]).is_none());
        }
    }

    #[test]
    fn invalid_headers_and_options() {
        let mut p = ipv4();
        p[41] = 5;
        assert!(local_tcp(&p).is_none());
        p[41] = 4;
        p[32] = 0xf0;
        assert!(local_tcp(&p).is_none());
        p[32] = 0x60;
        p[6] = 0x20;
        assert!(local_tcp(&p).is_none());
        p[6] = 0;
        p[12] = 1;
        assert!(local_tcp(&p).is_none());
    }

    #[test]
    fn ipv6_payload_and_extension_rejection() {
        let old = ipv4();
        let mut p = vec![0; 40];
        p[0] = 0x60;
        p[5] = 27;
        p[6] = 6;
        p[8..24].copy_from_slice(&crate::udp_forward::LOCAL_V6);
        p.extend_from_slice(&old[20..]);
        p.extend_from_slice(b"abc");
        assert_eq!(local_tcp(&p).unwrap().payload_length, 3);
        p[6] = 44;
        assert!(local_tcp(&p).is_none());
    }
}
