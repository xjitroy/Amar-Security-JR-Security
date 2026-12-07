use serde::{Deserialize,Serialize};
use std::collections::BTreeSet;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List{schema:u32,source:String,license:String,version:String,expires_ms:i64,entries:Vec<Entry>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry{kind:String,value:String,label:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence{signer:String,components:Vec<String>,#[serde(default)]ips:Vec<String>,#[serde(default)]domains:Vec<String>}
#[derive(Serialize)]
struct Report{source:String,license:String,version:String,matches:Vec<Finding>,country_results:Vec<CountryResult>}
#[derive(Serialize)]
struct Finding{kind:String,label:String}
#[derive(Serialize)]
struct CountryResult{ip:String,country_code:String,prefix_length:u32}
fn text(s:&str,max:usize)->bool{!s.trim().is_empty()&&s.len()<=max&&!s.chars().any(char::is_control)}
fn sha(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())}
fn component(s:&str)->bool{s.len()<=512&&s.contains('.')&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'_'|b'$'))}
pub fn review(raw:&str,evidence:&str,now:i64)->Option<String>{
    if raw.len()>524288||evidence.len()>524288||now<=0{return None;}
    let list:List=serde_json::from_str(raw).ok()?;
    let ev:Evidence=serde_json::from_str(evidence).ok()?;
    if list.schema!=1||!text(&list.source,512)||!text(&list.license,128)||!text(&list.version,128)||
        list.expires_ms<=now||list.entries.is_empty()||list.entries.len()>2000||
        !sha(&ev.signer)||ev.components.len()>2000||ev.components.iter().any(|s|!component(s))||ev.ips.len()>128||ev.ips.iter().any(|s|crate::endpoint::host_route(s).is_none())||ev.domains.len()>64||ev.domains.iter().any(|s|crate::dns_metadata::domain(s).is_none()){return None;}
    let components:BTreeSet<&str>=ev.components.iter().map(String::as_str).collect();
    let ips:BTreeSet<std::net::IpAddr>=ev.ips.iter().filter_map(|s|s.parse().ok()).collect();
    let domains:BTreeSet<String>=ev.domains.iter().filter_map(|s|crate::dns_metadata::domain(s)).collect();
    let mut seen=BTreeSet::new();
    let mut matches=Vec::new();
    let mut ranges=std::collections::BTreeMap::new();
    for e in list.entries{
        if !text(&e.label,128){return None;}
        if e.kind=="geoip_cidr"{
            let prefix=crate::geoip::Prefix::parse(&e.value)?;
            if !crate::geoip::country_code(&e.label)||ranges.insert(prefix,e.label).is_some(){return None;}
            continue;
        }
        let found=match e.kind.as_str(){
            "signer_sha256" if sha(&e.value)=>e.value.eq_ignore_ascii_case(&ev.signer),
            "component_exact" if component(&e.value)=>components.contains(e.value.as_str()),
            "ip_exact" if crate::endpoint::host_route(&e.value).is_some()=>ips.contains(&e.value.parse::<std::net::IpAddr>().ok()?),
            "domain_exact"=>domains.contains(&crate::dns_metadata::domain(&e.value)?),
            _=>return None
        };
        let key=if e.kind=="ip_exact"{e.value.parse::<std::net::IpAddr>().ok()?.to_string()}else if matches!(e.kind.as_str(),"signer_sha256"|"domain_exact"){e.value.to_ascii_lowercase()}else{e.value.clone()};
        if !seen.insert((e.kind.clone(),key)){return None;}
        if found{matches.push(Finding{kind:e.kind,label:e.label});}
    }
    let mut country_results=Vec::new();
    for ip in ips{
        if let Some((prefix,code))=ranges.iter().filter(|(prefix,_)|prefix.contains(ip)).max_by_key(|(prefix,_)|prefix.bits()){
            country_results.push(CountryResult{ip:ip.to_string(),country_code:code.clone(),prefix_length:prefix.bits()});
        }
    }
    serde_json::to_string(&Report{source:list.source,license:list.license,version:list.version,matches,country_results}).ok()
}
#[cfg(test)]mod tests{
    use super::*;
    const LIST:&str=r#"{"schema":1,"source":"fixture","license":"test","version":"1","expires_ms":2000,"entries":[{"kind":"component_exact","value":"com.example.Tracker","label":"fixture SDK"}]}"#;
    const EV:&str=r#"{"signer":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","components":["com.example.Tracker"]}"#;
    #[test]fn exact_match(){let v:serde_json::Value=serde_json::from_str(&review(LIST,EV,1000).unwrap()).unwrap();assert_eq!(v["matches"].as_array().unwrap().len(),1);}
    #[test]fn expired(){assert!(review(LIST,EV,2000).is_none());}
    #[test]fn prefix_not_match(){let v:serde_json::Value=serde_json::from_str(&review(LIST,&EV.replace("Tracker","Tracker2"),1000).unwrap()).unwrap();assert!(v["matches"].as_array().unwrap().is_empty());}
    #[test]fn unknown_kind(){assert!(review(&LIST.replace("component_exact","unknown"),EV,1000).is_none());}
}

#[cfg(test)]mod ip_tests{
    use super::*;
    #[test]fn exact_observed_ip(){
        let list=r#"{"schema":1,"source":"fixture","license":"test","version":"1","expires_ms":2000,"entries":[{"kind":"ip_exact","value":"2001:db8::1","label":"fixture IP"}]}"#;
        let ev=r#"{"signer":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","components":[],"ips":["2001:0db8:0:0:0:0:0:1"]}"#;
        let value:serde_json::Value=serde_json::from_str(&review(list,ev,1000).unwrap()).unwrap();
        assert_eq!(value["matches"].as_array().unwrap().len(),1);
    }
}

#[cfg(test)]mod domain_tests{
    use super::*;
    #[test]fn exact_only(){
        let list=r#"{"schema":1,"source":"fixture","license":"test","version":"1","expires_ms":2000,"entries":[{"kind":"domain_exact","value":"Example.org","label":"fixture domain"}]}"#;
        let ev=r#"{"signer":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","components":[],"domains":["example.org"]}"#;
        let v:serde_json::Value=serde_json::from_str(&review(list,ev,1000).unwrap()).unwrap();
        assert_eq!(v["matches"].as_array().unwrap().len(),1);
        let v:serde_json::Value=serde_json::from_str(&review(list,&ev.replace("example.org","sub.example.org"),1000).unwrap()).unwrap();
        assert!(v["matches"].as_array().unwrap().is_empty());
    }
}

#[cfg(test)]mod geo_tests{
    use super::*;
    #[test]fn longest_prefix(){
        let list=r#"{"schema":1,"source":"fixture","license":"test","version":"1","expires_ms":2000,"entries":[{"kind":"geoip_cidr","value":"192.0.2.0/24","label":"US"},{"kind":"geoip_cidr","value":"192.0.2.0/25","label":"GB"}]}"#;
        let ev=r#"{"signer":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","components":[],"ips":["192.0.2.1","192.0.3.1"]}"#;
        let v:serde_json::Value=serde_json::from_str(&review(list,ev,1000).unwrap()).unwrap();
        let results=v["country_results"].as_array().unwrap();
        assert_eq!(results.len(),1);assert_eq!(results[0]["country_code"],"GB");assert_eq!(results[0]["prefix_length"],25);
    }
}
