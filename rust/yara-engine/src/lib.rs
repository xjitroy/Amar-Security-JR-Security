//! Restricted offline DEX pattern scan. The supplied APK descriptor is read only.
use std::{io::{Read,Seek,SeekFrom},sync::OnceLock,time::{Duration,Instant}};
const RULES:&str=include_str!("../rules/novispy.yara");
const MAX_APK:u64=512*1024*1024;
const MAX_DEX:u64=32*1024*1024;
const MAX_TOTAL:u64=64*1024*1024;
const MAX_ENTRIES:usize=8192;
static COMPILED:OnceLock<Option<yara_x::Rules>>=OnceLock::new();
fn compiled()->Option<&'static yara_x::Rules>{
    COMPILED.get_or_init(||{
        let mut c=yara_x::Compiler::new();
        c.add_source(RULES).ok()?;
        Some(c.build())
    }).as_ref()
}
fn dex_name(name:&str)->bool{
    if name=="classes.dex"{return true;}
    let Some(n)=name.strip_prefix("classes").and_then(|n|n.strip_suffix(".dex"))else{return false;};
    n.len()<=4&&!n.starts_with('0')&&n.parse::<u16>().is_ok_and(|v|v>=2)
}
/// Accept only ordinary APK ZIP layouts with bounded central directory; ZIP64 and
/// multi-disk archives are deliberately unavailable, not clean.
fn bounded_directory<R:Read+Seek>(r:&mut R)->Option<()>{
    let size=r.seek(SeekFrom::End(0)).ok()?;
    if !(22..=MAX_APK).contains(&size){return None;}
    let tail=size.min(65557) as usize;
    r.seek(SeekFrom::End(-(tail as i64))).ok()?;
    let mut buf=vec![0;tail];
    r.read_exact(&mut buf).ok()?;
    let n=(0..=tail-22).rev().find(|&i|buf[i..i+4]==[0x50,0x4b,0x05,0x06]&&
        i+22+u16::from_le_bytes([buf[i+20],buf[i+21]]) as usize==tail)?;
    let e=&buf[n..n+22];
    let u16at=|p:usize|u16::from_le_bytes([e[p],e[p+1]]);
    let u32at=|p:usize|u32::from_le_bytes(e[p..p+4].try_into().unwrap()) as u64;
    let entries=u16at(10) as usize;
    let dir_size=u32at(12);let dir_offset=u32at(16);
    if u16at(4)!=0||u16at(6)!=0||u16at(8)!=u16at(10)||entries==0||entries>MAX_ENTRIES||
        dir_size>4*1024*1024||dir_offset+dir_size!=size-tail as u64+n as u64{return None;}
    r.seek(SeekFrom::Start(0)).ok()?;
    Some(())
}
fn scan_dex(scanner:&mut yara_x::Scanner<'_>,bytes:&[u8])->Option<bool>{
    if bytes.len()<8||!bytes.starts_with(b"dex\n"){return None;}
    scanner.scan(bytes).ok().map(|r|r.matching_rules().len()>0)
}
/// 1 match, 0 admitted DEX files checked without match, 2 no root DEX, -1 incomplete.
pub fn scan_apk<R:Read+Seek>(mut input:R)->i32{
    let start=Instant::now();
    if bounded_directory(&mut input).is_none(){return -1;}
    let Some(rules)=compiled()else{return -1;};
    let Ok(mut archive)=zip::ZipArchive::new(input)else{return -1;};
    if archive.len()>MAX_ENTRIES{return -1;}
    let mut scanner=yara_x::Scanner::new(rules);
    scanner.set_timeout(Duration::from_secs(2));
    scanner.max_matches_per_pattern(32);
    let mut total=0u64;let mut checked=0;
    let mut names=std::collections::HashSet::new();
    for i in 0..archive.len(){
        if start.elapsed()>Duration::from_secs(8){return -1;}
        let Ok(mut entry)=archive.by_index(i)else{return -1;};
        let Ok(name)=entry.name()else{return -1;};
        if !dex_name(name.as_ref()){continue;}
        if !names.insert(name.into_owned())||entry.is_dir()||checked>=16{return -1;}
        let len=entry.size();
        if !(8..=MAX_DEX).contains(&len)||total+len>MAX_TOTAL{return -1;}
        total+=len;
        let mut bytes=Vec::with_capacity(len as usize);
        if (&mut entry).take(len+1).read_to_end(&mut bytes).is_err()||bytes.len() as u64!=len{return -1;}
        match scan_dex(&mut scanner,&bytes){Some(true)=>return 1,Some(false)=>checked+=1,None=>return -1}
    }
    if checked>0{0}else{2}
}
#[cfg(target_os="android")]
#[no_mangle]
pub extern "system" fn Java_in_amar_security_YaraNative_scanFd(_env:jni::JNIEnv,_obj:jni::objects::JObject,fd:jni::sys::jint)->jni::sys::jint{
    use std::os::fd::FromRawFd;
    if fd<0{return -1;}
    // Duplicate the caller-owned read-only descriptor. Java closes the original.
    let copy=unsafe{libc::dup(fd)};
    if copy<0{return -1;}
    let file=unsafe{std::fs::File::from_raw_fd(copy)};
    std::panic::catch_unwind(||scan_apk(file)).unwrap_or(-1)
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::io::{Cursor,Write};
    fn apk(name:&str,data:&[u8])->Cursor<Vec<u8>>{
        let mut z=zip::ZipWriter::new(Cursor::new(Vec::new()));
        z.start_file(name,zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored)).unwrap();
        z.write_all(data).unwrap();
        z.finish().unwrap()
    }
    #[test]fn upstream_rule_compiles_and_real_zip_is_reviewed(){
        assert!(compiled().is_some());
        assert_eq!(scan_apk(apk("classes.dex",b"dex\n035\0ordinary synthetic fixture")),0);
        // Artificial marker-only bytes, not executable malware.
        assert_eq!(scan_apk(apk("classes.dex",b"dex\n035\0kataklinger vibercajzna")),1);
        assert_eq!(scan_apk(apk("assets/other",b"dex\n035\0ordinary")), 2);
        assert_eq!(scan_apk(Cursor::new(b"not an apk")), -1);
        assert_eq!(scan_apk(apk("classes.dex",b"invalid DEX")), -1);
        let mut bad=apk("classes.dex",b"dex\n035\0ordinary").into_inner();
        bad.truncate(bad.len()-10);
        assert_eq!(scan_apk(Cursor::new(bad)), -1);
    }
    #[test]fn dex_names(){assert!(dex_name("classes2.dex"));assert!(!dex_name("assets/classes.dex"));assert!(!dex_name("classes01.dex"));}
}
