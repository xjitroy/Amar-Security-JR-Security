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
