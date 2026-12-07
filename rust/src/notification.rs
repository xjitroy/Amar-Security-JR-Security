use std::collections::BTreeSet;
#[cfg(test)]
const PERMISSION:&str="android.permission.POST_NOTIFICATIONS: granted=";
/// Parse only the requested package's User 0 runtime-permission entry.
/// No assumption about unsupported OEM dump formats. Unknown/fixed flags are read-only.
pub fn writable_state(raw:&str,package:&str)->Option<String>{
    permission_state(raw,package,"android.permission.POST_NOTIFICATIONS")
}
pub fn permission_state(raw:&str,package:&str,permission:&str)->Option<String>{
    if !matches!(permission,"android.permission.POST_NOTIFICATIONS"|"android.permission.CAMERA"|"android.permission.RECORD_AUDIO"){return None;}
    let prefix=format!("{permission}: granted=");
    if raw.len()>1_048_576||package.is_empty()||package.len()>255{return None;}
    let header=format!("Package [{package}] (");
    let mut package_indent=None;
    let mut user_indent=None;
    let mut runtime_indent=None;
    let mut matched_package=false;
    let mut matched_user=false;
    let mut result=None;
    for line in raw.lines(){
        let t=line.trim();
        if t.is_empty(){continue;}
        let indent=line.len()-line.trim_start().len();
        if t.starts_with("Package ["){
            package_indent=None;user_indent=None;runtime_indent=None;
            if t.starts_with(&header)&&t.ends_with("):"){
                if matched_package{return None;}
                matched_package=true;package_indent=Some(indent);
            }
            continue;
        }
        let Some(pindent)=package_indent else{continue;};
        if indent<=pindent {package_indent=None;user_indent=None;runtime_indent=None;continue;}
        if t.starts_with("User "){
            user_indent=None;runtime_indent=None;
            if t.starts_with("User 0:"){
                if matched_user{return None;}
                matched_user=true;user_indent=Some(indent);
            }
            continue;
        }
        let Some(uindent)=user_indent else{continue;};
        if indent<=uindent{user_indent=None;runtime_indent=None;continue;}
        if t=="runtime permissions:"{runtime_indent=Some(indent);continue;}
        let Some(rindent)=runtime_indent else{continue;};
        if indent<=rindent{runtime_indent=None;continue;}
        let Some(rest)=t.strip_prefix(&prefix)else{continue;};
        if result.is_some(){return None;}
        let (grant,flags)=rest.split_once(", flags=[")?;
        let state=match grant{"true"=>"on","false"=>"off",_=>return None};
        let flags=flags.strip_suffix(']')?.trim();
        let mut set=BTreeSet::new();
        if !flags.is_empty(){
            for flag in flags.split('|').map(str::trim){
                if !matches!(flag,"USER_SET"|"USER_SENSITIVE_WHEN_GRANTED"|"USER_SENSITIVE_WHEN_DENIED")||!set.insert(flag){return None;}
            }
        }
        result=Some(format!("{state}|{}",set.into_iter().collect::<Vec<_>>().join(",")));
    }
    result
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fixture(grant:&str,flags:&str)->String{
        format!("Packages:\n  Package [com.example.app] (abc):\n    User 0: installed=true\n      runtime permissions:\n        {PERMISSION}{grant}, flags=[ {flags} ]\n    User 10: installed=true\n      runtime permissions:\n        {PERMISSION}false, flags=[ USER_FIXED ]\n")
    }
    #[test] fn canonical(){assert_eq!(writable_state(&fixture("true","USER_SET|USER_SENSITIVE_WHEN_DENIED"),"com.example.app").as_deref(),Some("on|USER_SENSITIVE_WHEN_DENIED,USER_SET"));}
    #[test] fn empty_flags(){assert_eq!(writable_state(&fixture("false",""),"com.example.app").as_deref(),Some("off|"));}
    #[test] fn fixed_unknown_rejected(){for flag in ["USER_FIXED","POLICY_FIXED","SYSTEM_FIXED","GRANTED_BY_DEFAULT","OTHER"]{assert!(writable_state(&fixture("true",flag),"com.example.app").is_none());}}
    #[test] fn other_package_rejected(){assert!(writable_state(&fixture("true","USER_SET"),"com.example.other").is_none());}
    #[test] fn no_user_zero(){assert!(writable_state(&fixture("true","USER_SET").replace("User 0:","User 11:"),"com.example.app").is_none());}
    #[test] fn duplicate_state_rejected(){let x=fixture("true","USER_SET");assert!(writable_state(&format!("{x}{x}"),"com.example.app").is_none());}
}

#[cfg(test)]mod runtime_tests{
    use super::*;
    #[test]fn exact_permission(){
        let s="Packages:\n  Package [com.example.app] (abc):\n    User 0: installed=true\n      runtime permissions:\n        android.permission.CAMERA: granted=true, flags=[ USER_SET ]\n        android.permission.RECORD_AUDIO: granted=false, flags=[ USER_SET ]\n";
        assert_eq!(permission_state(s,"com.example.app","android.permission.CAMERA").as_deref(),Some("on|USER_SET"));
        assert_eq!(permission_state(s,"com.example.app","android.permission.RECORD_AUDIO").as_deref(),Some("off|USER_SET"));
        assert!(permission_state(s,"com.example.app","android.permission.READ_SMS").is_none());
        assert!(permission_state(&s.replace("USER_SET","ONE_TIME"),"com.example.app","android.permission.CAMERA").is_none());
    }
}
