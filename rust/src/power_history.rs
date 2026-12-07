use serde::{Deserialize, Serialize};

const HOUR_MS:i64=3_600_000;
#[derive(Clone,Debug,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub wall_ms:i64,
    pub elapsed_ms:i64,
    pub boot:Option<i32>,
    pub level:i32,
    pub charging:bool,
    pub plugged:bool,
    pub interactive:Option<bool>,
    pub thermal:Option<i32>,
    pub temperature_tenths:Option<i32>,
    pub charge_uah:Option<i64>,
    pub hour:i32,
    pub power_save:Option<bool>,
}
#[derive(Debug,Serialize)]
struct Analysis {
    advice:Vec<&'static str>,
    trend:Option<Trend>,
}
#[derive(Debug,Serialize)]
struct Trend {
    minutes:f64,
    percentage_points_per_hour:f64,
    charge_mah_per_hour:Option<f64>,
    mode:&'static str,
    endpoints:&'static str,
    conditional_hours_to_empty:Option<f64>,
}
pub(crate) fn valid(s:&Sample)->bool{
    s.wall_ms>0 && s.elapsed_ms>=0 && (0..=100).contains(&s.level) &&
    (0..24).contains(&s.hour) && (!s.charging || s.plugged) &&
    s.boot.is_none_or(|v|v>=0) && s.thermal.is_none_or(|v|(0..=6).contains(&v)) &&
    s.temperature_tenths.is_none_or(|v|(-500..=1500).contains(&v)) &&
    s.charge_uah.is_none_or(|v|(0..=100_000_000).contains(&v))
}
fn trend(a:&Sample,b:&Sample)->Option<Trend>{
    if !valid(a)||!valid(b)||a.boot.is_none()||a.boot!=b.boot||a.plugged!=b.plugged||
        a.charging!=b.charging{return None;}
    let duration=b.elapsed_ms.checked_sub(a.elapsed_ms)?;
    let wall=b.wall_ms.checked_sub(a.wall_ms)?;
    if !(60_000..=24*HOUR_MS).contains(&duration)||wall.abs_diff(duration)>120_000{return None;}
    let delta=b.level-a.level;
    if (!b.plugged && delta>0)||(b.charging&&delta<0){return None;}
    let hours=duration as f64/HOUR_MS as f64;
    let mah=match(a.charge_uah,b.charge_uah){
        (Some(x),Some(y)) if (b.plugged||y<=x)&&(!b.charging||y>=x)=>Some((y-x) as f64/1000.0/hours),
        _=>None,
    };
    let endpoints=match(a.interactive,b.interactive){
        (Some(false),Some(false))=>"Screen off at both samples",
        (Some(true),Some(true))=>"Screen on at both samples",
        (Some(_),Some(_))=>"Different screen states",
        _=>"Screen state unavailable",
    };
    let conditional_hours_to_empty=if !b.plugged && delta<=-2 && duration>=HOUR_MS && b.level>0 {
        let estimate=b.level as f64*hours/(-delta) as f64;
        (estimate<=72.0).then_some(estimate)
    }else{None};
    Some(Trend{conditional_hours_to_empty,minutes:duration as f64/60_000.0,percentage_points_per_hour:delta as f64/hours,
        charge_mah_per_hour:mah,mode:if b.charging{"Charging"}else if b.plugged{"Plugged, not charging"}else{"Unplugged"},endpoints})
}
fn analyze(s:&Sample,prior:Option<&Sample>)->Option<Analysis>{
    if !valid(s){return None;}
    let mut advice=Vec::new();
    if s.thermal.is_some_and(|t|t>=3)||s.temperature_tenths.is_some_and(|t|t>=450){
        advice.push("Thermal warning: reduce workload; review device cooling.");
    }
    if s.level<=15&&!s.plugged{
        advice.push("Low battery: review Maximum profile and Android Battery Saver.");
    }
    if s.charging{
        advice.push("Charging: postpone restrictive changes; review charging trend.");
    }else if s.interactive==Some(false)&&(s.hour>=23||s.hour<6){
        advice.push("Night-time screen-off sample: review overnight power profile.");
    }else if s.interactive==Some(false){
        advice.push("Screen-off sample: review unused-app background activity.");
    }
    if s.power_save==Some(true){advice.push("Android Battery Saver is already enabled.");}
    let trend=prior.and_then(|p|trend(p,s));
    if trend.as_ref().is_some_and(|t|t.minutes>=30.0&&t.mode=="Unplugged"&&t.percentage_points_per_hour< -10.0){
        advice.push("High observed interval drain: inspect recent usage; cause is unknown.");
    }
    if advice.is_empty(){advice.push("No configured advisory condition detected in this sample.");}
    Some(Analysis{advice,trend})
}
pub fn analyze_json(current:&str,previous:Option<&str>)->Option<String>{
    if current.len()>4096||previous.is_some_and(|p|p.len()>4096){return None;}
    let s:Sample=serde_json::from_str(current).ok()?;
    let prior=previous.and_then(|p|serde_json::from_str::<Sample>(p).ok());
    serde_json::to_string(&analyze(&s,prior.as_ref())?).ok()
}

#[cfg(test)]
mod tests{
    use super::*;
    fn sample()->Sample{Sample{wall_ms:10_000_000,elapsed_ms:4_000_000,boot:Some(5),level:50,charging:false,plugged:false,interactive:Some(false),thermal:Some(0),temperature_tenths:Some(300),charge_uah:Some(2_000_000),hour:1,power_save:Some(false)}}
    #[test] fn low_power(){let mut s=sample();s.level=10;assert!(analyze(&s,None).unwrap().advice.iter().any(|x|x.starts_with("Low battery")));}
    #[test] fn night(){assert!(analyze(&sample(),None).unwrap().advice.iter().any(|x|x.starts_with("Night-time")));}
    #[test] fn heat(){let mut s=sample();s.thermal=Some(4);assert!(analyze(&s,None).unwrap().advice.iter().any(|x|x.starts_with("Thermal warning")));}
    #[test] fn actual_trend(){let a=sample();let mut b=a.clone();b.wall_ms+=HOUR_MS;b.elapsed_ms+=HOUR_MS;b.level-=2;b.charge_uah=Some(1_900_000);let t=trend(&a,&b).unwrap();assert_eq!(t.percentage_points_per_hour,-2.0);assert_eq!(t.charge_mah_per_hour,Some(-100.0));}
    #[test] fn reboot_or_plug_change(){let a=sample();let mut b=a.clone();b.wall_ms+=HOUR_MS;b.elapsed_ms+=HOUR_MS;b.boot=Some(6);assert!(trend(&a,&b).is_none());b.boot=a.boot;b.plugged=true;assert!(trend(&a,&b).is_none());}
    #[test] fn invalid(){let mut s=sample();s.level=101;assert!(analyze(&s,None).is_none());}
    #[test] fn conditional_estimate(){let a=sample();let mut b=a.clone();b.wall_ms+=HOUR_MS;b.elapsed_ms+=HOUR_MS;b.level=45;assert_eq!(trend(&a,&b).unwrap().conditional_hours_to_empty,Some(9.0));b.level=49;assert_eq!(trend(&a,&b).unwrap().conditional_hours_to_empty,None);}
    #[test] fn missing_boot(){let mut a=sample();a.boot=None;let mut b=a.clone();b.wall_ms+=HOUR_MS;b.elapsed_ms+=HOUR_MS;assert!(trend(&a,&b).is_none());}
    #[test] fn inconsistent_clock(){let a=sample();let mut b=a.clone();b.wall_ms+=2*HOUR_MS;b.elapsed_ms+=HOUR_MS;assert!(trend(&a,&b).is_none());}
}
