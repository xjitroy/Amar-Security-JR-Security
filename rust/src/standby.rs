//! The reported numeric bucket is not its system assignment reason.
pub fn reported(raw:&str)->Option<i32>{
    match raw.trim(){"10"=>Some(10),"20"=>Some(20),"30"=>Some(30),"40"=>Some(40),"45"=>Some(45),_=>None}
}
pub fn transition(before:i32,after:i32)->Option<&'static str>{
    match(before,after){
        (30|40,45)=>Some("restricted"),
        (45,30)=>Some("frequent"),
        (45,40)=>Some("rare"),
        _=>None,
    }
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn known(){assert_eq!(reported("45\n"),Some(45));assert_eq!(reported("10"),Some(10));}
    #[test]fn rejects_unknown(){for s in ["5","50","0","45\n30","restricted","package: 45"]{assert!(reported(s).is_none());}}
    #[test]fn transitions(){assert_eq!(transition(30,45),Some("restricted"));assert_eq!(transition(45,40),Some("rare"));}
    #[test]fn protect_active(){assert!(transition(10,45).is_none());assert!(transition(20,45).is_none());assert!(transition(45,10).is_none());}
}
