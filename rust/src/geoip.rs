use std::net::IpAddr;
#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord)]
pub struct Prefix{family:u8,network:u128,bits:u32}
fn parts(ip:IpAddr)->Option<(u8,u128,u32)>{
    match ip{
        IpAddr::V4(v)=>Some((4,u32::from(v) as u128,32)),
        IpAddr::V6(v) if v.to_ipv4_mapped().is_none()=>Some((6,u128::from(v),128)),
        _=>None,
    }
}
fn mask(width:u32,bits:u32)->u128{
    ((u128::MAX>>(128-width))>>(width-bits))<<(width-bits)
}
impl Prefix{
    pub fn parse(s:&str)->Option<Self>{
        let (ip,bits)=s.split_once('/')?;
        let (family,network,width)=parts(ip.parse().ok()?)?;
        let bits:u32=bits.parse().ok()?;
        if bits==0||bits>width||network&mask(width,bits)!=network{return None;}
        Some(Self{family,network,bits})
    }
    pub fn contains(self,ip:IpAddr)->bool{
        parts(ip).is_some_and(|(family,value,width)|family==self.family&&value&mask(width,self.bits)==self.network)
    }
    pub fn bits(self)->u32{self.bits}
}
pub fn country_code(s:&str)->bool{s.len()==2&&s.bytes().all(|b|b.is_ascii_uppercase())}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn v4(){let p=Prefix::parse("192.0.2.0/24").unwrap();assert!(p.contains("192.0.2.255".parse().unwrap()));assert!(!p.contains("192.0.3.0".parse().unwrap()));}
    #[test]fn v6(){let p=Prefix::parse("2001:db8::/32").unwrap();assert!(p.contains("2001:db8:ff::1".parse().unwrap()));assert!(!p.contains("2001:db9::1".parse().unwrap()));}
    #[test]fn reject(){for s in ["192.0.2.1/24","192.0.2.0/33","0.0.0.0/0","::/0","::ffff:192.0.2.1/128","bad"]{assert!(Prefix::parse(s).is_none());}}
    #[test]fn exact(){let p=Prefix::parse("2001:db8::1/128").unwrap();assert!(p.contains("2001:db8::1".parse().unwrap()));}
}
