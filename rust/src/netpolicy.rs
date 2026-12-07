use std::collections::BTreeSet;
fn membership(raw:&str,prefix:&str,uid:u32)->Option<bool>{
    if raw.len()>65536{return None;}
    let value=raw.trim().strip_prefix(prefix)?.trim();
    if value=="none"{return Some(false);}
    if value.is_empty(){return None;}
    let mut seen=BTreeSet::new();
    for item in value.split_ascii_whitespace(){
        let n=item.parse::<u32>().ok()?;
        if n>i32::MAX as u32||!seen.insert(n){return None;}
    }
    Some(seen.contains(&uid))
}
pub fn describe(global:&str,allow:&str,deny:&str,uid:i32)->Option<String>{
    if !(10000..=99999).contains(&uid){return None;}
    let enabled=match global.trim(){
        "Restrict background status: enabled"=>true,
        "Restrict background status: disabled"=>false,
        _=>return None
    };
    let a=membership(allow,"Restrict background whitelisted UIDs:",uid as u32)?;
    let d=membership(deny,"Restrict background blacklisted UIDs:",uid as u32)?;
    let membership=match(a,d){(true,true)=>"Both lists reported; ambiguous",(true,false)=>"Allowlist reported",(false,true)=>"Denylist reported",_=>"Neither list reported"};
    Some(format!("Global Data Saver: {} · UID: {membership}",if enabled{"On"}else{"Off"}))
}
#[cfg(test)]
mod tests{
    use super::*;
    const GLOBAL:&str="Restrict background status: enabled";
    const ALLOW:&str="Restrict background whitelisted UIDs: 10001 10002 ";
    const DENY:&str="Restrict background blacklisted UIDs: none";
    #[test]fn reads_member(){assert_eq!(describe(GLOBAL,ALLOW,DENY,10001).as_deref(),Some("Global Data Saver: On · UID: Allowlist reported"));}
    #[test]fn exact_uid(){assert!(describe(GLOBAL,ALLOW,DENY,10003).unwrap().ends_with("Neither list reported"));}
    #[test]fn rejects_invalid(){assert!(describe(GLOBAL,"bad",DENY,10001).is_none());assert!(describe(GLOBAL,ALLOW,DENY,100001).is_none());}
    #[test]fn ambiguity(){assert!(describe(GLOBAL,ALLOW,"Restrict background blacklisted UIDs: 10001",10001).unwrap().contains("ambiguous"));}
}
