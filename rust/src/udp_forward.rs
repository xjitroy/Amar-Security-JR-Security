//! Narrow IPv4 UDP forwarding primitives. No TCP, fragments, IP options or IPv6.
#[derive(Debug,PartialEq,Eq)]
pub struct Request<'a>{pub source:[u8;4],pub destination:[u8;4],pub source_port:u16,pub destination_port:u16,pub payload:&'a [u8]}
pub fn request(packet:&[u8])->Option<Request<'_>>{
    if !(28..=1500).contains(&packet.len())||packet[0]!=0x45||packet[9]!=17{return None;}
    let u=|i|u16::from_be_bytes([packet[i],packet[i+1]]);
    if u(2) as usize!=packet.len()||u(6)&0x3fff!=0||u(24) as usize!=packet.len()-20||u(20)==0||u(22)==0{return None;}
    Some(Request{source:packet[12..16].try_into().ok()?,destination:packet[16..20].try_into().ok()?,source_port:u(20),destination_port:u(22),payload:&packet[28..]})
}
fn checksum(bytes:&[u8])->u16{
    let mut sum=0u32;
    for pair in bytes.chunks(2){sum+=u16::from_be_bytes([pair[0],pair.get(1).copied().unwrap_or(0)]) as u32;}
    while sum>>16!=0{sum=(sum&0xffff)+(sum>>16);}
    !(sum as u16)
}
pub fn reply(source:[u8;4],destination:[u8;4],sport:u16,dport:u16,payload:&[u8])->Option<Vec<u8>>{
    if payload.len()>1472||sport==0||dport==0{return None;}
    let n=(28+payload.len()) as u16;
    let udp=(8+payload.len()) as u16;
    let mut p=vec![0;usize::from(n)];
    p[0]=0x45;p[2..4].copy_from_slice(&n.to_be_bytes());p[6]=0x40;p[8]=64;p[9]=17;
    p[12..16].copy_from_slice(&source);p[16..20].copy_from_slice(&destination);
    p[20..22].copy_from_slice(&sport.to_be_bytes());p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&udp.to_be_bytes());p[28..].copy_from_slice(payload);
    let ip=checksum(&p[..20]);p[10..12].copy_from_slice(&ip.to_be_bytes());
    let mut pseudo=Vec::with_capacity(12+usize::from(udp));
    pseudo.extend_from_slice(&source);pseudo.extend_from_slice(&destination);pseudo.extend_from_slice(&[0,17]);
    pseudo.extend_from_slice(&udp.to_be_bytes());pseudo.extend_from_slice(&p[20..]);
    let c=checksum(&pseudo);p[26..28].copy_from_slice(&(if c==0{0xffff}else{c}).to_be_bytes());
    Some(p)
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn roundtrip(){
        let p=reply([198,18,0,1],[192,0,2,1],12345,53,b"abc").unwrap();
        let r=request(&p).unwrap();assert_eq!(r.payload,b"abc");assert_eq!(r.source_port,12345);assert_eq!(r.destination,[192,0,2,1]);
        assert_eq!(checksum(&p[..20]),0);
        let mut pseudo=p[12..20].to_vec();pseudo.extend_from_slice(&[0,17,0,11]);pseudo.extend_from_slice(&p[20..]);assert_eq!(checksum(&pseudo),0);
    }
    #[test]fn malformed(){
        let mut p=reply([1,2,3,4],[5,6,7,8],123,456,b"x").unwrap();p[6]=0x20;assert!(request(&p).is_none());
        p[6]=0;p[24]=1;assert!(request(&p).is_none());
        assert!(request(&[0;20]).is_none());assert!(reply([0;4],[0;4],0,1,&[]).is_none());
    }
    #[test]fn size(){assert!(reply([1;4],[2;4],1,2,&[0;1472]).is_some());assert!(reply([1;4],[2;4],1,2,&[0;1473]).is_none());}
}
