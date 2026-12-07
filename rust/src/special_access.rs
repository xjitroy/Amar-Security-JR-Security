/// Only fixed operation names. Unknown formats and duplicate state are unavailable.
pub fn describe(raw:&str,op:&str)->Option<String>{
    if raw.len()>8192||!matches!(op,"CAMERA"|"RECORD_AUDIO"|"PICTURE_IN_PICTURE"){return None;}
    let pkg_prefix=format!("{op}: ");
    let uid_prefix=format!("Uid mode: {op}: ");
    let mut package=None;
    let mut uid=None;
    let mut default=None;
    let mut empty=false;
    for line in raw.lines().map(str::trim).filter(|l|!l.is_empty()){
        if line=="No operations."{if empty{return None;}empty=true;continue;}
        let (target,value)=if let Some(v)=line.strip_prefix(&pkg_prefix){(&mut package,v)}
            else if let Some(v)=line.strip_prefix(&uid_prefix){(&mut uid,v)}
            else{(&mut default,line.strip_prefix("Default mode: ")?)};
        if target.is_some(){return None;}
        let mode=value.split(';').next()?.trim();
        *target=Some(match mode{
            "allow"=>"allow","ignore"=>"ignore","deny"|"errored"=>"deny","default"=>"default","foreground"=>"foreground",_=>return None
        });
    }
    if empty&&(package.is_some()||uid.is_some())||!empty&&default.is_some()||
        package.is_none()&&uid.is_none()&&default.is_none(){return None;}
    Some(format!("Package: {} · UID: {} · Default: {}",package.unwrap_or("not reported"),uid.unwrap_or("not reported"),default.unwrap_or("not reported")))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn camera(){assert_eq!(describe("CAMERA: foreground; time=+4s ago","CAMERA").as_deref(),Some("Package: foreground · UID: not reported · Default: not reported"));}
    #[test]fn unknown_operation(){assert!(describe("FOO: allow","FOO").is_none());}
    #[test]fn invalid(){assert!(describe("CAMERA: maybe","CAMERA").is_none());assert!(describe("CAMERA: allow\nCAMERA: ignore","CAMERA").is_none());}
    #[test]fn default_only(){assert!(describe("No operations.\nDefault mode: allow","PICTURE_IN_PICTURE").is_some());}
}
