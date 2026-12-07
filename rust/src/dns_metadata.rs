//! Conservative DNS question metadata subset (RFC 1035).
//! No answer, payload storage, compression traversal, TCP or encrypted DNS.
fn u16_at(b:&[u8],i:usize)->Option<usize>{
    Some(u16::from_be_bytes(b.get(i..i+2)?.try_into().ok()?) as usize)
}
pub fn domain(raw:&str)->Option<String>{
    if raw.is_empty()||raw.len()>253{return None;}
    for label in raw.split('.') {
        if label.is_empty()||label.len()>63||label.starts_with('-')||label.ends_with('-')||
            !label.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'){return None;}
    }
    Some(raw.to_ascii_lowercase())
}
pub fn question(packet:&[u8])->Option<String>{
    if packet.len()>4096{return None;}
    let version=*packet.first()? >> 4;
    let udp=match version{
        4=>{
            let ihl=(packet[0]&15) as usize*4;
            if ihl<20||packet.len()<ihl+8||u16_at(packet,2)?!=packet.len()||
                u16_at(packet,6)?&0x3fff!=0||packet[9]!=17{return None;}
            ihl
        }
        6=>{
            if packet.len()<48||u16_at(packet,4)?+40!=packet.len()||packet[6]!=17{return None;}
            40
        }
        _=>return None,
    };
    if u16_at(packet,udp+2)?!=53||u16_at(packet,udp+4)?!=packet.len()-udp{return None;}
    let dns=packet.get(udp+8..)?;
    if dns.len()<17||u16_at(dns,2)?&0xf800!=0||u16_at(dns,4)?!=1||
        u16_at(dns,6)?!=0||u16_at(dns,8)?!=0{return None;}
    let mut pos=12;
    let mut name=String::new();
    loop{
        let len=*dns.get(pos)? as usize;pos+=1;
        if len==0{break;}
        if len>63{return None;} // includes all compression and reserved encodings
        let label=std::str::from_utf8(dns.get(pos..pos+len)?).ok()?;
        if label.contains('.')||domain(label).is_none(){return None;}
        if !name.is_empty(){name.push('.');}
        name.push_str(label);
        if name.len()>253{return None;}
        pos+=len;
    }
    let qtype=u16_at(dns,pos)?;
    if qtype==0||u16_at(dns,pos+2)?!=1{return None;}
    domain(&name)
}
#[cfg(test)]mod tests{
    use super::*;
    fn packet()->Vec<u8>{
        let mut p=vec![0;28];
        p[0]=0x45;p[9]=17;p[23]=53;
        p.extend_from_slice(&[0,1,1,0,0,1,0,0,0,0,0,0,7]);
        p.extend_from_slice(b"Example");
        p.push(3);p.extend_from_slice(b"ORG");p.extend_from_slice(&[0,0,1,0,1]);
        let n=p.len() as u16;p[2..4].copy_from_slice(&n.to_be_bytes());
        p[24..26].copy_from_slice(&(n-20).to_be_bytes());p
    }
    #[test]fn query(){assert_eq!(question(&packet()).as_deref(),Some("example.org"));}
    #[test]fn truncated(){let p=packet();for i in 0..p.len(){assert!(question(&p[..i]).is_none());}}
    #[test]fn embedded_dot(){let mut p=packet();p[42]=b'.';assert!(question(&p).is_none());}
    #[test]fn fragment(){let mut p=packet();p[6]=0x20;assert!(question(&p).is_none());}
    #[test]fn pointer(){let mut p=packet();p[40]=0xc0;assert!(question(&p).is_none());}
    #[test]fn reply(){let mut p=packet();p[30]=0x81;assert!(question(&p).is_none());}
    #[test]fn ipv6(){let old=packet();let mut p=vec![0;40];p[0]=0x60;p[6]=17;p.extend_from_slice(&old[20..]);let n=(p.len()-40) as u16;p[4..6].copy_from_slice(&n.to_be_bytes());assert_eq!(question(&p).as_deref(),Some("example.org"));}
    #[test]fn names(){for x in ["a..b","-a.org","a-.org","a/b","", "a.org."]{assert!(domain(x).is_none());}}
}
