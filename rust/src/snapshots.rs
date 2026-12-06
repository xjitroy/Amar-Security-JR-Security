use std::collections::{BTreeMap, BTreeSet};
use serde::{Deserialize, Serialize};

const MAX_BYTES: usize = 8 * 1024 * 1024;
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct App {
    package: String,
    uid: i32,
    signature: Option<String>,
    enabled: bool,
    system: bool,
    version: String,
    updated: i64,
    declared: BTreeSet<String>,
    granted: BTreeSet<String>,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot { schema: u32, captured: i64, apps: Vec<App> }
fn load(raw: &str) -> Option<Snapshot> {
    if raw.len() > MAX_BYTES { return None; }
    let s: Snapshot = serde_json::from_str(raw).ok()?;
    if s.schema != 1 || s.captured <= 0 || s.apps.is_empty() || s.apps.len() > 8192 { return None; }
    let mut names = BTreeSet::new();
    for a in &s.apps {
        if a.package.is_empty() || a.package.len()>255 || a.uid<0 || a.updated<0 ||
            !a.package.bytes().all(|b| b.is_ascii_alphanumeric() || b==b'.' || b==b'_') ||
            !names.insert(&a.package) || !a.granted.is_subset(&a.declared) ||
            a.declared.len()>4096 || a.signature.as_ref().is_some_and(|v|v.is_empty() || v.len()>4096) { return None; }
    }
    Some(s)
}
pub fn validate(raw: &str) -> bool { load(raw).is_some() }
#[derive(Serialize)]
struct Change { package: String, fields: Vec<&'static str> }
#[derive(Serialize)]
struct Difference { added: usize, missing: usize, changed: usize, changes: Vec<Change>, truncated: bool }
pub fn diff(before: &str, after: &str) -> Option<String> {
    let before=load(before)?;
    let after=load(after)?;
    let old:BTreeMap<_,_>=before.apps.iter().map(|a|(&a.package,a)).collect();
    let new:BTreeMap<_,_>=after.apps.iter().map(|a|(&a.package,a)).collect();
    let mut result=Difference{added:0,missing:0,changed:0,changes:Vec::new(),truncated:false};
    let keys:BTreeSet<_>=old.keys().chain(new.keys()).copied().collect();
    for k in keys {
        let mut fields=Vec::new();
        match (old.get(k),new.get(k)) {
            (None,Some(_))=>{result.added+=1;fields.push("Newly visible");}
            (Some(_),None)=>{result.missing+=1;fields.push("No longer visible");}
            (Some(a),Some(b))=>{
                if a.uid!=b.uid {fields.push("UID");}
                if a.signature!=b.signature {fields.push("Signing evidence");}
                if a.enabled!=b.enabled {fields.push("Enabled");}
                if a.system!=b.system {fields.push("System flag");}
                if a.version!=b.version || a.updated!=b.updated {fields.push("Version/update");}
                if a.declared!=b.declared {fields.push("Declared permissions");}
                if a.granted!=b.granted {fields.push("Granted permissions");}
                if !fields.is_empty() { result.changed+=1; }
            }
            _=>return None
        }
        if !fields.is_empty() {
            if result.changes.len()<2000 { result.changes.push(Change{package:k.clone(),fields}); }
            else {result.truncated=true;}
        }
    }
    serde_json::to_string(&result).ok()
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(enabled: bool)->String {
        serde_json::json!({"schema":1,"captured":1,"apps":[{"package":"com.example.app","uid":10001,"signature":null,"enabled":enabled,"system":false,"version":"1","updated":1,"declared":["p"],"granted":[]}]}).to_string()
    }
    #[test] fn unchanged(){let v=fixture(true); let d=diff(&v,&v).unwrap();assert!(d.contains("\"changed\":0"));}
    #[test] fn detects_change(){let d=diff(&fixture(true),&fixture(false)).unwrap();assert!(d.contains("\"changed\":1"));assert!(d.contains("Enabled"));}
    #[test] fn rejects_invalid(){assert!(!validate("{}"));assert!(diff("{}",&fixture(true)).is_none());}
    #[test] fn rejects_duplicate(){let mut v:serde_json::Value=serde_json::from_str(&fixture(true)).unwrap();let a=v["apps"][0].clone();v["apps"].as_array_mut().unwrap().push(a);assert!(!validate(&v.to_string()));}
}
