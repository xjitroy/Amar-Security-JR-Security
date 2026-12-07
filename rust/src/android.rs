use jni::{JNIEnv, objects::{JObject,JString}, sys::{jboolean,jint,jstring}};
#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_audit(mut env: JNIEnv, _obj: JObject, debug: jboolean, sdk: jint, permissions: JString) -> jstring {
    let permissions: String = match env.get_string(&permissions) { Ok(v) => v.into(), Err(_) => return std::ptr::null_mut() };
    let result=crate::audit::indicators(debug != 0,sdk,&permissions).join("\n");
    env.new_string(result).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}
#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_suggestion(mut env: JNIEnv, _obj: JObject, package: JString) -> jstring {
    let package: String=match env.get_string(&package) { Ok(v)=>v.into(), Err(_)=>return std::ptr::null_mut() };
    let d=crate::policy::suggestion(&package,false);
    let bg=match d.background { Some(crate::policy::Background::Allow)=>"Always Allow",Some(crate::policy::Background::Restricted)=>"Restricted",Some(crate::policy::Background::Smart)=>"Smart Control",None=>"Keep unchanged" };
    let nt=match d.notification {Some(true)=>"On",Some(false)=>"Off",None=>"Keep unchanged"};
    env.new_string(format!("Background: {bg} · Notifications: {nt}")).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_classify(
    env: JNIEnv, _obj: JObject, system: jboolean, protected: jboolean,
    core_uid: jboolean, current_user: jboolean, single_uid: jboolean,
    signing_known: jboolean, roles_complete: jboolean,
) -> jstring {
    use crate::classification::{Evidence, classify, label};
    let result = classify(Evidence {
        system: system != 0, protected_role: protected != 0, core_uid: core_uid != 0,
        current_user: current_user != 0, single_uid_package: single_uid != 0,
        signing_known: signing_known != 0, role_probe_complete: roles_complete != 0,
        reviewed_nonessential: false,
    });
    env.new_string(label(result)).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_readAppOps(mut env: JNIEnv, _obj: JObject, raw: JString) -> jstring {
    let value: String = match env.get_string(&raw) { Ok(v)=>v.into(), Err(_)=>return std::ptr::null_mut() };
    crate::appops::describe(&value).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_profileAdvice(
    mut env: JNIEnv, _obj: JObject, profile: JString, package: JString,
    protected: jboolean, system: jboolean, use_ms: jni::sys::jlong
) -> jstring {
    let profile: String=match env.get_string(&profile){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let package: String=match env.get_string(&package){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let Some(profile)=crate::profiles::Profile::parse(&profile) else {return std::ptr::null_mut()};
    let d=crate::profiles::advise(profile,&package,crate::profiles::Evidence{
        protected:protected!=0,system:system!=0,reviewed_system:false,foreground_ms:u64::try_from(use_ms).ok()
    });
    let text=format!("{} · Notifications: keep unchanged",crate::profiles::describe(d));
    env.new_string(text).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_snapshotValid(mut env: JNIEnv, _obj: JObject, raw:JString)->jboolean {
    let raw:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return 0};
    u8::from(crate::snapshots::validate(&raw))
}
#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_snapshotDiff(mut env: JNIEnv, _obj: JObject, old:JString, new:JString)->jstring {
    let old:String=match env.get_string(&old){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let new:String=match env.get_string(&new){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::snapshots::diff(&old,&new).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_firewallCheck(
    _env: JNIEnv, _obj: JObject, system: jboolean, protected: jboolean,
    complete: jboolean, current: jboolean, single: jboolean, identity: jboolean
)->jboolean {
    u8::from(crate::firewall::eligible(crate::firewall::Evidence {
        system:system!=0,protected_role:protected!=0,roles_complete:complete!=0,
        current_user:current!=0,single_uid:single!=0,identity_matches:identity!=0
    }))
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_reversibleBackgroundMode(mut env: JNIEnv, _obj: JObject, raw: JString)->jstring {
    let value:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::appops::reversible_mode(&value).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_networkTotals(
    env: JNIEnv, _obj: JObject, raw: jni::objects::JLongArray
)->jni::sys::jlongArray {
    let Ok(length)=env.get_array_length(&raw) else{return std::ptr::null_mut()};
    if !(2..=40000).contains(&length) || length%2!=0{return std::ptr::null_mut();}
    let mut values=vec![0i64;length as usize];
    if env.get_long_array_region(&raw,0,&mut values).is_err(){return std::ptr::null_mut();}
    let Some((rx,tx))=crate::network::totals(&values) else{return std::ptr::null_mut()};
    let Ok(result)=env.new_long_array(2) else{return std::ptr::null_mut()};
    if env.set_long_array_region(&result,0,&[rx,tx]).is_err(){return std::ptr::null_mut();}
    result.into_raw()
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_powerAnalysis(mut env:JNIEnv,_obj:JObject,current:JString,previous:JString)->jstring{
    let current:String=match env.get_string(&current){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let previous:Option<String>=if previous.is_null(){None}else{match env.get_string(&previous){Ok(v)=>Some(v.into()),Err(_)=>return std::ptr::null_mut()}};
    crate::power_history::analyze_json(&current,previous.as_deref()).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_profileTarget(
    mut env:JNIEnv,_obj:JObject,profile:JString,package:JString,
    protected:jboolean,system:jboolean,use_ms:jni::sys::jlong
)->jstring{
    let profile:String=match env.get_string(&profile){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let package:String=match env.get_string(&package){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let Some(profile)=crate::profiles::Profile::parse(&profile)else{return std::ptr::null_mut()};
    let d=crate::profiles::advise(profile,&package,crate::profiles::Evidence{
        protected:protected!=0,system:system!=0,reviewed_system:false,foreground_ms:u64::try_from(use_ms).ok()
    });
    crate::profiles::aosp_target(d).and_then(|v|env.new_string(v).ok()).map(|v|v.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_notificationState(
    mut env:JNIEnv,_obj:JObject,raw:JString,package:JString
)->jstring{
    let raw:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let package:String=match env.get_string(&package){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::notification::writable_state(&raw,&package).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_automationDecision(mut env:JNIEnv,_obj:JObject,rule:JString,sample:JString)->jstring{
    let rule:String=match env.get_string(&rule){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let sample:String=match env.get_string(&sample){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::automation::evaluate(&rule,&sample).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_lifecycleCommand(env:JNIEnv,_obj:JObject,before:jint,after:jint)->jstring{
    crate::lifecycle::command(before,after).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_networkPolicy(mut env:JNIEnv,_obj:JObject,global:JString,allow:JString,deny:JString,uid:jint)->jstring{
    let global:String=match env.get_string(&global){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let allow:String=match env.get_string(&allow){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let deny:String=match env.get_string(&deny){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::netpolicy::describe(&global,&allow,&deny,uid).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_specialAccess(mut env:JNIEnv,_obj:JObject,raw:JString,op:JString)->jstring{
    let raw:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let op:String=match env.get_string(&op){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::special_access::describe(&raw,&op).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_packetDestination(env:JNIEnv,_obj:JObject,raw:jni::objects::JByteArray,length:jint)->jstring{
    let Ok(size)=env.get_array_length(&raw) else{return std::ptr::null_mut()};
    if length<20||length>size||length>65575{return std::ptr::null_mut();}
    let n=length.min(40) as usize;
    let mut head=[0i8;40];
    if env.get_byte_array_region(&raw,0,&mut head[..n]).is_err(){return std::ptr::null_mut();}
    let bytes:Vec<u8>=head[..n].iter().map(|x|*x as u8).collect();
    crate::endpoint::destination(&bytes,length as usize).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_batteryEvidence(mut env:JNIEnv,_obj:JObject,raw:JString,uid:jint,updated:jni::sys::jlong)->jstring{
    let raw:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::battery_evidence::parse(&raw,uid,updated).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_uploadReview(env:JNIEnv,_obj:JObject,previous:jni::sys::jlong,recent:jni::sys::jlong)->jstring{
    crate::network::upload_review(previous,recent).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_privacyReview(mut env:JNIEnv,_obj:JObject,raw:JString,accessibility:jboolean,admin:jboolean,listener:jboolean)->jstring{
    let grants:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let result=crate::audit::privacy_review(&grants,accessibility!=0,admin!=0,listener!=0).join("\n");
    env.new_string(result).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_indicatorReview(mut env:JNIEnv,_obj:JObject,raw:JString,evidence:JString,now:jni::sys::jlong)->jstring{
    let raw:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let evidence:String=match env.get_string(&evidence){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::indicators::review(&raw,&evidence,now).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_hostRoute(mut env:JNIEnv,_obj:JObject,raw:JString)->jstring{
    let raw:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::endpoint::host_route(&raw).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_dnsQuestion(env:JNIEnv,_obj:JObject,raw:jni::objects::JByteArray,length:jint)->jstring{
    let Ok(size)=env.get_array_length(&raw) else{return std::ptr::null_mut()};
    if !(28..=4096).contains(&length)||length>size{return std::ptr::null_mut();}
    let mut data=vec![0i8;length as usize];
    if env.get_byte_array_region(&raw,0,&mut data).is_err(){return std::ptr::null_mut();}
    let mut bytes:Vec<u8>=data.iter().map(|v|*v as u8).collect();
    let result=crate::dns_metadata::question(&bytes);
    bytes.fill(0);data.fill(0);
    result.and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_standbyBucket(mut env:JNIEnv,_obj:JObject,raw:JString)->jint{
    let raw:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return -1};
    crate::standby::reported(&raw).unwrap_or(-1)
}
#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_standbyTransition(env:JNIEnv,_obj:JObject,before:jint,after:jint)->jstring{
    crate::standby::transition(before,after).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_sensorPermissionState(mut env:JNIEnv,_obj:JObject,raw:JString,pkg:JString,permission:JString)->jstring{
    let raw:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let pkg:String=match env.get_string(&pkg){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    let permission:String=match env.get_string(&permission){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::notification::permission_state(&raw,&pkg,&permission).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_udpRequest(env:JNIEnv,_obj:JObject,raw:jni::objects::JByteArray,length:jint)->jint{
    if !(28..=1500).contains(&length){return 0;}
    let Ok(size)=env.get_array_length(&raw)else{return 0;};
    if length>size{return 0;}
    let mut b=[0i8;1500];
    let n=length as usize;
    if env.get_byte_array_region(&raw,0,&mut b[..n]).is_err(){return 0;}
    let mut data=b.map(|x|x as u8);
    let packet=&data[..n];
    let port=if crate::tcp_wire::local_tcp(packet).is_some(){-1}else if packet[0]>>4==6{
        crate::udp_forward::request6(packet).filter(|r|r.source==crate::udp_forward::LOCAL_V6).map_or(0,|r|r.destination_port as jint)
    }else{
        crate::udp_forward::request(packet).filter(|r|r.source==[198,18,0,1]).map_or(0,|r|r.destination_port as jint)
    };
    b.fill(0);data.fill(0);port
}
#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_udpReply(env:JNIEnv,_obj:JObject,remote:jni::objects::JByteArray,source_port:jint,dest_port:jint,raw:jni::objects::JByteArray,length:jint)->jni::sys::jbyteArray{
    if !(0..=1472).contains(&length)||!(1..=65535).contains(&source_port)||!(1..=65535).contains(&dest_port){return std::ptr::null_mut();}
    let Ok(size)=env.get_array_length(&raw)else{return std::ptr::null_mut();};
    if length>size{return std::ptr::null_mut();}
    let Ok(remote_size)=env.get_array_length(&remote)else{return std::ptr::null_mut();};
    if remote_size!=4&&remote_size!=16{return std::ptr::null_mut();}
    let mut addr=[0i8;16];
    if env.get_byte_array_region(&remote,0,&mut addr[..remote_size as usize]).is_err(){return std::ptr::null_mut();}
    let addr=addr.map(|x|x as u8);
    let mut b=vec![0i8;length as usize];
    if env.get_byte_array_region(&raw,0,&mut b).is_err(){return std::ptr::null_mut();}
    let mut data:Vec<u8>=b.iter().map(|x|*x as u8).collect();
    let result=if remote_size==4{
        crate::udp_forward::reply([addr[0],addr[1],addr[2],addr[3]],[198,18,0,1],source_port as u16,dest_port as u16,&data)
    }else{
        crate::udp_forward::reply6(addr,crate::udp_forward::LOCAL_V6,source_port as u16,dest_port as u16,&data)
    };
    b.fill(0);data.fill(0);
    result.and_then(|mut p|{let result=env.byte_array_from_slice(&p).ok();p.fill(0);result}).map(|v|v.into_raw()).unwrap_or(std::ptr::null_mut())
}


#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_systemTrialState(mut env:JNIEnv,_obj:JObject,raw:JString)->jstring{
    let raw:String=match env.get_string(&raw){Ok(v)=>v.into(),Err(_)=>return std::ptr::null_mut()};
    crate::appops::system_trial_state(&raw).and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}


 // One metadata-only TCP admission registry. No native pointer crosses JNI.
 static TCP_ADMISSION: std::sync::LazyLock<std::sync::Mutex<crate::tcp_bridge::Registry>> =
     std::sync::LazyLock::new(|| std::sync::Mutex::new(crate::tcp_bridge::Registry::default()));

 #[no_mangle]
 pub extern "system" fn Java_in_amar_security_NativeCore_tcpAdmissionOpen(
     mut env: JNIEnv, _obj: JObject, hosts: JString, now: jni::sys::jlong
 ) -> jni::sys::jlong {
     let Ok(now)=u64::try_from(now) else {return 0;};
     let raw:String=match env.get_string(&hosts){Ok(s)=>s.into(),Err(_)=>return 0};
     TCP_ADMISSION.lock().ok().and_then(|mut r|r.open(&raw,now)).unwrap_or(0)
 }
 fn tcp_ints(env:&JNIEnv, values:&[i32])->jni::sys::jintArray{
     let Ok(a)=env.new_int_array(values.len() as i32)else{return std::ptr::null_mut();};
     if env.set_int_array_region(&a,0,values).is_err(){return std::ptr::null_mut();}
     a.into_raw()
 }
 #[no_mangle]
 pub extern "system" fn Java_in_amar_security_NativeCore_tcpAdmissionPacket(
     env:JNIEnv,_obj:JObject,token:jni::sys::jlong,raw:jni::objects::JByteArray,length:jint,now:jni::sys::jlong
 )->jni::sys::jintArray{
     let Ok(now)=u64::try_from(now)else{return std::ptr::null_mut();};
     let Ok(size)=env.get_array_length(&raw)else{return std::ptr::null_mut();};
     if !(40..=1500).contains(&length)||length>size{return std::ptr::null_mut();}
     let n=length as usize;
     let mut signed=[0i8;1500];
     let mut bytes=[0u8;1500];
     if env.get_byte_array_region(&raw,0,&mut signed[..n]).is_err(){signed.fill(0);return std::ptr::null_mut();}
     for (dst,src) in bytes[..n].iter_mut().zip(&signed[..n]){*dst=*src as u8;}
     let result=TCP_ADMISSION.lock().ok().and_then(|mut r|r.get(token).map(|s|s.admit(&bytes[..n],now)));
     signed.fill(0);bytes.fill(0);
     result.map(|v|tcp_ints(&env,&v)).unwrap_or(std::ptr::null_mut())
 }
 #[no_mangle]
 pub extern "system" fn Java_in_amar_security_NativeCore_tcpAdmissionExpire(
     env:JNIEnv,_obj:JObject,token:jni::sys::jlong,now:jni::sys::jlong
 )->jni::sys::jintArray{
     let Ok(now)=u64::try_from(now)else{return std::ptr::null_mut();};
     let result=TCP_ADMISSION.lock().ok().and_then(|mut r|r.get(token)?.expire(now));
     result.map(|v|tcp_ints(&env,&v)).unwrap_or(std::ptr::null_mut())
 }
 #[no_mangle]
 pub extern "system" fn Java_in_amar_security_NativeCore_tcpAdmissionUpdate(
     _env:JNIEnv,_obj:JObject,token:jni::sys::jlong,host:jint,local:jint,remote:jint,now:jni::sys::jlong,remove:jboolean
 )->jboolean{
     let Ok(now)=u64::try_from(now)else{return 0;};
     TCP_ADMISSION.lock().ok().and_then(|mut r|r.get(token).map(|s|s.update(host,local,remote,now,remove!=0))).unwrap_or(false) as jboolean
 }
 #[no_mangle]
 pub extern "system" fn Java_in_amar_security_NativeCore_tcpAdmissionClose(
     _env:JNIEnv,_obj:JObject,token:jni::sys::jlong
 )->jboolean{
     TCP_ADMISSION.lock().ok().map(|mut r|r.close(token)).unwrap_or(false) as jboolean
 }

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_behaviorFlags(_env:JNIEnv,_obj:JObject,service:jni::sys::jlong,bytes:jni::sys::jlong,posts:jni::sys::jlong,window:jni::sys::jlong)->jint{
    crate::behavior::flags(service,bytes,posts,window)
}
#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_batteryRate(_env:JNIEnv,_obj:JObject,mah:jni::sys::jdouble,window:jni::sys::jlong)->jni::sys::jdouble{
    crate::behavior::battery_rate(mah,window).unwrap_or(-1.0)
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_freeSpaceBudget(
    _env: JNIEnv, _obj: JObject, total: jni::sys::jlong, available: jni::sys::jlong
) -> jni::sys::jlong {
    crate::free_space::budget(total,available)
}
#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_freeSpaceChunk(
    _env: JNIEnv, _obj: JObject, total: jni::sys::jlong, available: jni::sys::jlong, remaining: jni::sys::jlong
) -> jint {
    crate::free_space::chunk(total,available,remaining)
}

#[no_mangle]
pub extern "system" fn Java_in_amar_security_NativeCore_packetFlow(
    env: JNIEnv, _obj: JObject, raw: jni::objects::JByteArray, length: jint
) -> jstring {
    let Ok(size) = env.get_array_length(&raw) else { return std::ptr::null_mut() };
    if !(28..=65575).contains(&length) || length > size { return std::ptr::null_mut(); }
    let mut bytes = vec![0i8; length as usize];
    if env.get_byte_array_region(&raw,0,&mut bytes).is_err() { return std::ptr::null_mut(); }
    let mut packet: Vec<u8> = bytes.iter().map(|&b| b as u8).collect();
    let result = crate::flow_metadata::endpoint(&packet);
    bytes.fill(0);
    packet.fill(0);
    result.and_then(|s|env.new_string(s).ok()).map(|s|s.into_raw()).unwrap_or(std::ptr::null_mut())
}
