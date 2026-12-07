use std::net::{Ipv4Addr,Ipv6Addr};
/// A dropped packet's destination is not evidence of a successful connection.
/// No payload, source address, ports or DNS names are returned.
pub fn destination(header:&[u8],packet_len:usize)->Option<String>{
    let version=*header.first()? >> 4;
    match version {
        4=>{
            if header.len()<20{return None;}
            let ihl=(header[0]&15) as usize*4;
            let total=u16::from_be_bytes([header[2],header[3]]) as usize;
            if ihl<20||total<ihl||total!=packet_len{return None;}
            Some(Ipv4Addr::new(header[16],header[17],header[18],header[19]).to_string())
        }
        6=>{
            if header.len()<40{return None;}
            let payload=u16::from_be_bytes([header[4],header[5]]) as usize;
            if payload==0||payload+40!=packet_len{return None;}
            let address:[u8;16]=header[24..40].try_into().ok()?;
            Some(Ipv6Addr::from(address).to_string())
        }
        _=>None
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn ipv4(){let mut h=[0u8;20];h[0]=0x45;h[3]=20;h[16..20].copy_from_slice(&[192,0,2,1]);assert_eq!(destination(&h,20).as_deref(),Some("192.0.2.1"));}
    #[test]fn ipv6(){let mut h=[0u8;40];h[0]=0x60;h[5]=8;h[24]=0x20;h[25]=1;h[26]=0x0d;h[27]=0xb8;h[39]=1;assert_eq!(destination(&h,48).as_deref(),Some("2001:db8::1"));}
    #[test]fn reject_truncation(){let mut h=[0u8;20];h[0]=0x45;h[3]=40;assert!(destination(&h,20).is_none());assert!(destination(&h[..10],40).is_none());}
    #[test]fn reject_unknown(){assert!(destination(&[0],1).is_none());assert!(destination(&[],0).is_none());}
}

/// Numeric, single-destination host route only. Reject unspecified, multicast,
/// loopback and IPv4-mapped IPv6 addresses; no DNS resolution or CIDR input.
pub fn host_route(raw:&str)->Option<String>{
    if raw.is_empty()||raw.len()>45||raw.trim()!=raw{return None;}
    let ip:std::net::IpAddr=raw.parse().ok()?;
    match ip{
        std::net::IpAddr::V4(v) if !v.is_unspecified()&&!v.is_loopback()&&!v.is_multicast()&&!v.is_broadcast()=>Some(format!("{v}/32")),
        std::net::IpAddr::V6(v) if !v.is_unspecified()&&!v.is_loopback()&&!v.is_multicast()&&v.to_ipv4_mapped().is_none()=>Some(format!("{v}/128")),
        _=>None
    }
}
#[cfg(test)]mod route_tests{
    use super::*;
    #[test]fn numeric(){assert_eq!(host_route("192.0.2.1").as_deref(),Some("192.0.2.1/32"));assert_eq!(host_route("2001:db8::1").as_deref(),Some("2001:db8::1/128"));}
    #[test]fn rejects(){for s in ["example.org","192.0.2.1/24","0.0.0.0","::","::1","127.0.0.1","224.0.0.1","::ffff:192.0.2.1"," 192.0.2.1"]{assert!(host_route(s).is_none());}}
}
