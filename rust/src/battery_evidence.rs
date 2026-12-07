use serde::Serialize;
#[derive(Debug,Default,Serialize)]
struct Report {
    estimated_mah:Option<f64>,
    wake_lock_rows:usize,
    job_rows:usize,
    reported_job_runs:Option<u64>,
    apk_wakeup_rows:usize,
    observation_start_ms:i64,
}
pub fn parse(raw:&str,uid:i32,updated:i64)->Option<String>{
    if raw.len()>1_048_576||!(10000..=99999).contains(&uid)||updated<=0{return None;}
    let mut report=Report::default();
    let mut start=None;
    for line in raw.lines(){
        let mut fields=line.split(',');
        let Some(version)=fields.next()else{continue};
        let Some(row_uid)=fields.next().and_then(|v|v.parse::<i32>().ok())else{continue};
        if version!="9"||fields.next()!=Some("l"){continue;}
        let Some(kind)=fields.next()else{continue};
        if row_uid==0&&kind=="bt"{
            let clock=fields.nth(5)?.parse::<i64>().ok()?;
            if start.replace(clock).is_some(){return None;}
            continue;
        }
        if row_uid!=uid{continue;}
        match kind{
            "pwi" if fields.next()==Some("uid")=>{
                let mah=fields.next()?.parse::<f64>().ok()?;
                if !mah.is_finite()||!(0.0..=100_000.0).contains(&mah)||report.estimated_mah.replace(mah).is_some(){return None;}
            }
            "wl"=>report.wake_lock_rows+=1,
            "jb"=>{
                report.job_rows+=1;
                // Legacy simple unquoted name,time,count only. Newer formats
                // still contribute a row count but not a fabricated run total.
                let rest:Vec<_>=fields.collect();
                if rest.len()==3&&!rest[0].contains('"')&&rest[1].parse::<u64>().is_ok(){
                    if let Ok(count)=rest[2].parse::<u64>(){
                        if report.job_rows==1{report.reported_job_runs=Some(count);}
                        else{report.reported_job_runs=report.reported_job_runs.and_then(|n|n.checked_add(count));}
                    }else{report.reported_job_runs=None;}
                }else{report.reported_job_runs=None;}
            }
            "apk"=>report.apk_wakeup_rows+=1,
            _=>{}
        }
    }
    report.observation_start_ms=start?;
    if report.observation_start_ms<updated{return None;}
    if report.estimated_mah.is_none()&&report.wake_lock_rows==0&&report.job_rows==0&&report.apk_wakeup_rows==0{return None;}
    serde_json::to_string(&report).ok()
}
#[cfg(test)]mod tests{
    use super::*;
    const FIX:&str="9,0,l,bt,0,100,100,100,100,1700000000000,0,0\n9,10001,l,pwi,uid,3.5\n9,10001,l,wl,lock,1,f,1\n9,10001,l,jb,job,500,2\n9,10002,l,pwi,uid,9\n9,10001,l,apk,2,example,service,100,1,1";
    #[test]fn reads(){let v:serde_json::Value=serde_json::from_str(&parse(FIX,10001,1690000000000).unwrap()).unwrap();assert_eq!(v["estimated_mah"],3.5);assert_eq!(v["reported_job_runs"],2);assert_eq!(v["wake_lock_rows"],1);}
    #[test]fn old_uid_period(){assert!(parse(FIX,10001,1700000000001).is_none());}
    #[test]fn missing(){assert!(parse(FIX,10003,1690000000000).is_none());}
    #[test]fn duplicate(){assert!(parse(&format!("{FIX}\n9,10001,l,pwi,uid,4"),10001,1690000000000).is_none());}
}
