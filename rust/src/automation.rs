use serde::{Deserialize,Serialize};
use crate::power_history::Sample;

#[derive(Debug,Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule{enabled:bool,trigger:String,threshold:i32,cooldown_minutes:i64,last_trigger_ms:Option<i64>}
#[derive(Debug,Serialize,PartialEq,Eq)]
struct Outcome{status:&'static str,suggestion:Option<&'static str>}
fn decide(rule:&Rule,s:&Sample)->Option<Outcome>{
    if !crate::power_history::valid(s)||!(5..=40).contains(&rule.threshold)||
        ![30,60,120,240].contains(&rule.cooldown_minutes)||
        !matches!(rule.trigger.as_str(),"low_battery"|"thermal"|"night_screen_off"|"charging")||
        rule.last_trigger_ms.is_some_and(|v|v<=0){return None;}
    if !rule.enabled{return Some(Outcome{status:"disabled",suggestion:None});}
    let suggestion=match rule.trigger.as_str(){
        "low_battery" if s.level<=rule.threshold&&!s.plugged=>Some("Review Battery Saver and eligible unused apps."),
        "thermal" if s.thermal.is_some_and(|v|v>=3)||s.temperature_tenths.is_some_and(|v|v>=450)=>Some("Review thermal conditions and reduce workload."),
        "night_screen_off" if s.interactive==Some(false)&&!s.plugged&&(s.hour>=23||s.hour<6)=>Some("Review overnight power profile."),
        "charging" if s.charging=>Some("Review charging trend; avoid unnecessary restrictive changes."),
        _=>None,
    };
    let Some(suggestion)=suggestion else{return Some(Outcome{status:"not_matched",suggestion:None});};
    if let Some(last)=rule.last_trigger_ms{
        let elapsed=s.wall_ms.checked_sub(last)?;
        if elapsed<0{return Some(Outcome{status:"clock_changed",suggestion:None});}
        if elapsed<rule.cooldown_minutes*60_000{return Some(Outcome{status:"cooldown",suggestion:None});}
    }
    Some(Outcome{status:"suggestion_ready",suggestion:Some(suggestion)})
}
pub fn evaluate(rule:&str,sample:&str)->Option<String>{
    if rule.len()>2048||sample.len()>4096{return None;}
    let r:Rule=serde_json::from_str(rule).ok()?;
    let s:Sample=serde_json::from_str(sample).ok()?;
    serde_json::to_string(&decide(&r,&s)?).ok()
}
#[cfg(test)]
mod tests{
    use super::*;
    fn sample()->Sample{Sample{wall_ms:10_000_000,elapsed_ms:4_000_000,boot:Some(5),level:10,charging:false,plugged:false,interactive:Some(false),thermal:Some(0),temperature_tenths:Some(300),charge_uah:None,hour:1,power_save:Some(false)}}
    fn rule()->Rule{Rule{enabled:true,trigger:"low_battery".into(),threshold:15,cooldown_minutes:60,last_trigger_ms:None}}
    #[test] fn threshold(){assert_eq!(decide(&rule(),&sample()).unwrap().status,"suggestion_ready");let mut s=sample();s.level=40;assert_eq!(decide(&rule(),&s).unwrap().status,"not_matched");}
    #[test] fn cooldown(){let mut r=rule();r.last_trigger_ms=Some(sample().wall_ms-1000);assert_eq!(decide(&r,&sample()).unwrap().status,"cooldown");}
    #[test] fn clock(){let mut r=rule();r.last_trigger_ms=Some(sample().wall_ms+1000);assert_eq!(decide(&r,&sample()).unwrap().status,"clock_changed");}
    #[test] fn disabled(){let mut r=rule();r.enabled=false;assert_eq!(decide(&r,&sample()).unwrap().status,"disabled");}
    #[test] fn invalid_rule(){let mut r=rule();r.cooldown_minutes=0;assert!(decide(&r,&sample()).is_none());}
}
