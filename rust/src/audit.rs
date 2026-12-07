//! Static indicators, not malware detection or a risk score.
pub fn indicators(debuggable: bool, target_sdk: i32, requested_permissions: &str) -> Vec<&'static str> {
    let mut result=Vec::new();
    if debuggable { result.push("Debuggable application"); }
    if target_sdk > 0 && target_sdk < 30 { result.push("Targets an older Android API (below 30)"); }
    if requested_permissions.lines().any(|p| matches!(p, "android.permission.CAMERA"|"android.permission.RECORD_AUDIO"|"android.permission.READ_CONTACTS"|"android.permission.ACCESS_FINE_LOCATION"|"android.permission.READ_SMS"|"android.permission.READ_CALL_LOG")) { result.push("Declares sensitive permissions; review grants and purpose"); }
    result
}
#[cfg(test)] mod tests { use super::*; #[test] fn no_invented_findings(){assert!(indicators(false,35,"").is_empty());} #[test] fn exact_permission(){assert_eq!(indicators(false,35,"android.permission.CAMERA").len(),1);assert!(indicators(false,35,"fake.android.permission.CAMERA").is_empty());} }

/// Combinations of actually observed grants and active roles are review
/// indicators, not proof of spyware or of data access.
pub fn privacy_review(grants:&str,accessibility:bool,admin:bool,listener:bool)->Vec<&'static str>{
    if grants.len()>65536{return Vec::new();}
    let has=|name:&str|grants.lines().any(|p|p==name);
    let sensitive=has("android.permission.RECORD_AUDIO")||has("android.permission.CAMERA")||
        has("android.permission.ACCESS_FINE_LOCATION")||has("android.permission.READ_SMS")||
        has("android.permission.READ_CONTACTS")||has("android.permission.READ_CALL_LOG");
    let mut out=Vec::new();
    if accessibility&&listener{out.push("Enabled accessibility and notification listener together: review the app's purpose.");}
    if accessibility&&sensitive{out.push("Enabled accessibility plus sensitive runtime grants: review necessity.");}
    if admin&&sensitive{out.push("Active device admin plus sensitive runtime grants: review necessity.");}
    if has("android.permission.ACCESS_BACKGROUND_LOCATION")&&has("android.permission.ACCESS_FINE_LOCATION"){
        out.push("Precise and background location grants reported: review necessity.");
    }
    out
}
#[cfg(test)]mod privacy_tests{
    use super::*;
    #[test]fn roles(){assert_eq!(privacy_review("",true,false,true).len(),1);}
    #[test]fn grants(){assert_eq!(privacy_review("android.permission.CAMERA",true,true,false).len(),2);}
    #[test]fn no_proof_from_declaration(){assert!(privacy_review("fake.android.permission.CAMERA",true,false,false).is_empty());}
    #[test]fn none(){assert!(privacy_review("",false,false,false).is_empty());}
}
