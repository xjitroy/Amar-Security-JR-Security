//! Static indicators, not malware detection or a risk score.
pub fn indicators(debuggable: bool, target_sdk: i32, requested_permissions: &str) -> Vec<&'static str> {
    let mut result=Vec::new();
    if debuggable { result.push("Debuggable application"); }
    if target_sdk > 0 && target_sdk < 30 { result.push("Targets an older Android API (below 30)"); }
    if requested_permissions.lines().any(|p| matches!(p, "android.permission.CAMERA"|"android.permission.RECORD_AUDIO"|"android.permission.READ_CONTACTS"|"android.permission.ACCESS_FINE_LOCATION"|"android.permission.READ_SMS"|"android.permission.READ_CALL_LOG")) { result.push("Declares sensitive permissions; review grants and purpose"); }
    result
}
#[cfg(test)] mod tests { use super::*; #[test] fn no_invented_findings(){assert!(indicators(false,35,"").is_empty());} #[test] fn exact_permission(){assert_eq!(indicators(false,35,"android.permission.CAMERA").len(),1);assert!(indicators(false,35,"fake.android.permission.CAMERA").is_empty());} }
