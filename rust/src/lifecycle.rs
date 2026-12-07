/// Explicit package enabled-state transitions. Do not translate unknown,
/// disabled-until-used, or administrator-controlled states into a restore.
pub fn command(before:i32,after:i32)->Option<&'static str>{
    match (before,after){
        (0|1,3)=>Some("disable-user"),
        (3,0)=>Some("default-state"),
        (3,1)=>Some("enable"),
        _=>None,
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn freezes_default(){assert_eq!(command(0,3),Some("disable-user"));}
    #[test]fn restores_exact_default(){assert_eq!(command(3,0),Some("default-state"));}
    #[test]fn restores_explicit_enabled(){assert_eq!(command(3,1),Some("enable"));}
    #[test]fn rejects_unknown(){for a in [-1,2,4,5]{assert!(command(a,3).is_none());assert!(command(3,a).is_none());}}
    #[test]fn rejects_noop(){assert!(command(3,3).is_none());assert!(command(0,1).is_none());}
}
