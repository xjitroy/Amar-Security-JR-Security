//! Single-owner WireGuard packet transport foundation.
//! No Android TUN, sockets, DNS, or provider credentials are opened by this crate.
//! A caller must maintain a single TUN, protected UDP socket and distinct probe path.
#![deny(unsafe_code)]

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::IpAddr;

const MTU: usize = 1500;
const DATAGRAM: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase { Waiting, Handshake, Probe, Verified, Stopped }

#[derive(Debug, Eq, PartialEq)]
pub enum Output {
    Drop,
    Idle,
    Encrypted(Vec<u8>),
    ProbeReply(Vec<u8>),
    ApplicationReply(Vec<u8>),
}

/// The generation is attached to each socket readiness event and result. A
/// caller must discard queued results and close old sockets on generation change.
/// No raw-IP fallback or automatic country change exists.
pub struct Session {
    country: [u8; 2],
    generation: u64,
    phase: Phase,
    tunnel: Option<Tunn>,
    scratch: [u8; DATAGRAM],
}

impl Session {
    pub fn new(country: [u8; 2]) -> Option<Self> {
        if !country.iter().all(u8::is_ascii_uppercase) { return None; }
        Some(Self { country, generation: 0, phase: Phase::Waiting,
            tunnel: None, scratch: [0; DATAGRAM] })
    }
    pub fn generation(&self) -> u64 { self.generation }
    pub fn phase(&self) -> Phase { self.phase }
    pub fn switch_peer(&mut self, country: [u8; 2], secret: [u8; 32], peer: [u8; 32],
        preshared: Option<[u8; 32]>, index: u32) -> Option<u64> {
        if self.phase == Phase::Stopped || country != self.country || index > 0x00ff_ffff
            || secret == [0; 32] || peer == [0; 32] { return None; }
        self.tunnel = None;
        self.scratch.fill(0);
        self.phase = Phase::Waiting;
        self.generation = self.generation.checked_add(1)?;
        self.tunnel = Some(Tunn::new(StaticSecret::from(secret), PublicKey::from(peer),
            preshared, Some(25), index, None));
        self.phase = Phase::Handshake;
        Some(self.generation)
    }
    pub fn pause(&mut self) {
        if self.phase == Phase::Stopped { return; }
        self.tunnel = None;
        self.scratch.fill(0);
        self.phase = Phase::Waiting;
    }
    pub fn stop(&mut self) {
        self.pause();
        self.phase = Phase::Stopped;
    }
    /// Country must be obtained by the caller over an authenticated, isolated
    /// probe connection. This method does not itself perform geolocation.
    pub fn confirm_country(&mut self, generation: u64, country: [u8; 2]) -> bool {
        if generation != self.generation || self.phase != Phase::Probe { return false; }
        if country != self.country { self.pause(); return false; }
        self.phase = Phase::Verified;
        true
    }
    /// Temporarily close the application gate while verifying the same peer.
    pub fn reverify(&mut self, generation:u64)->bool {
        if generation != self.generation || self.phase != Phase::Verified {return false}
        if self.tunnel.as_ref().and_then(|t|t.stats().0).is_none_or(|age|age.as_secs()>180){
            self.pause();return false
        }
        self.phase=Phase::Probe;
        true
    }
    pub fn begin_handshake(&mut self, generation: u64) -> Output {
        if generation != self.generation || self.phase != Phase::Handshake { return Output::Drop; }
        let Some(tun) = self.tunnel.as_mut() else { return Output::Drop };
        let out = Self::convert(tun.encapsulate(&[], &mut self.scratch), self.phase);
        self.scratch.fill(0);
        out
    }
    pub fn send_application(&mut self, generation: u64, packet: &[u8]) -> Output {
        if self.phase != Phase::Verified || generation != self.generation { return Output::Drop; }
        if self.tunnel.as_ref().and_then(|t|t.stats().0).is_none_or(|age|age.as_secs()>180) {
            self.pause();
            return Output::Drop;
        }
        self.send_ip(generation, packet)
    }
    /// For a dedicated internal probe only. Do not feed app packets here.
    pub fn send_probe(&mut self, generation: u64, packet: &[u8]) -> Output {
        if self.phase != Phase::Probe { return Output::Drop; }
        self.send_ip(generation, packet)
    }
    fn send_ip(&mut self, generation: u64, packet: &[u8]) -> Output {
        if generation != self.generation || !valid_ip(packet) { return Output::Drop; }
        let Some(tun) = self.tunnel.as_mut() else { return Output::Drop };
        let out = Self::convert(tun.encapsulate(packet, &mut self.scratch), self.phase);
        self.scratch.fill(0);
        out
    }
    pub fn receive(&mut self, generation: u64, source: IpAddr, datagram: &[u8]) -> Output {
        if generation != self.generation || datagram.is_empty() || datagram.len() > DATAGRAM { return Output::Drop; }
        let Some(tun) = self.tunnel.as_mut() else { return Output::Drop };
        let out = Self::convert(tun.decapsulate(Some(source), datagram, &mut self.scratch), self.phase);
        if self.phase == Phase::Handshake && tun.stats().0.is_some() { self.phase = Phase::Probe; }
        self.scratch.fill(0);
        out
    }
    pub fn drain(&mut self, generation: u64) -> Output {
        if generation != self.generation { return Output::Drop; }
        let Some(tun) = self.tunnel.as_mut() else { return Output::Drop };
        let out = Self::convert(tun.decapsulate(None, &[], &mut self.scratch), self.phase);
        self.scratch.fill(0);
        out
    }
    pub fn tick(&mut self, generation: u64) -> Output {
        if generation != self.generation { return Output::Drop; }
        let Some(tun) = self.tunnel.as_mut() else { return Output::Drop; };
        // No application writes after an expired handshake; require fresh probe.
        if self.phase == Phase::Verified && tun.stats().0.is_none_or(|age| age.as_secs() > 180) {
            self.pause();
            return Output::Drop;
        }
        let out = Self::convert(tun.update_timers(&mut self.scratch), self.phase);
        self.scratch.fill(0);
        out
    }
    fn convert(result: TunnResult<'_>, phase: Phase) -> Output {
        match result {
            TunnResult::Done => Output::Idle,
            TunnResult::Err(_) => Output::Drop,
            TunnResult::WriteToNetwork(p) if !p.is_empty() && p.len() <= DATAGRAM => Output::Encrypted(p.to_vec()),
            TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) if valid_ip(p) => {
                match phase {
                    Phase::Probe => Output::ProbeReply(p.to_vec()),
                    Phase::Verified => Output::ApplicationReply(p.to_vec()),
                    _ => Output::Drop
                }
            }
            _ => Output::Drop,
        }
    }
}

fn valid_ip(p: &[u8]) -> bool {
    if !(20..=MTU).contains(&p.len()) { return false; }
    match p[0] >> 4 {
        4 => {
            let h = usize::from(p[0] & 15) * 4;
            h >= 20 && h <= p.len() && usize::from(u16::from_be_bytes([p[2], p[3]])) == p.len()
        }
        6 if p.len() >= 40 => usize::from(u16::from_be_bytes([p[4], p[5]])) + 40 == p.len(),
        _ => false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet() -> Vec<u8> {
        let mut p = vec![0; 28];
        p[0] = 0x45; p[3] = 28; p[8] = 64; p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 2]);
        p[16..20].copy_from_slice(&[10, 0, 0, 1]);
        p[20..22].copy_from_slice(&12345u16.to_be_bytes());
        p[22..24].copy_from_slice(&53u16.to_be_bytes());
        p[25] = 8;
        p
    }
    fn wire(out: Output) -> Vec<u8> {
        match out { Output::Encrypted(p) => p, _ => panic!("expected encrypted datagram") }
    }
    fn ready(s: &mut Session, index: u32) -> (u64, Tunn) {
        // Deterministic synthetic test keys only, never usable provider credentials.
        let client = [17; 32]; let server = [29; 32];
        let server_public = PublicKey::from(&StaticSecret::from(server));
        let client_public = PublicKey::from(&StaticSecret::from(client));
        let g = s.switch_peer(*b"CA", client, server_public.to_bytes(), None, index).unwrap();
        let mut peer = Tunn::new(StaticSecret::from(server), client_public, None, None, index+1, None);
        let init = wire(s.begin_handshake(g));
        let mut scratch = [0u8; DATAGRAM];
        let response = match peer.decapsulate(None, &init, &mut scratch) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => panic!("no handshake response"),
        };
        let _ = s.receive(g, "192.0.2.1".parse().unwrap(), &response);
        assert_eq!(s.phase(), Phase::Probe);
        (g, peer)
    }
    #[test]
    fn country_gate_and_real_crypto() {
        let mut s = Session::new(*b"CA").unwrap();
        assert_eq!(s.send_application(0, &packet()), Output::Drop);
        let (g, mut peer) = ready(&mut s, 7);
        assert_eq!(s.send_application(g, &packet()), Output::Drop);
        let p = packet();
        assert!(s.confirm_country(g, *b"CA"));
        let encrypted = wire(s.send_application(g, &p));
        assert_ne!(encrypted, p);
        let mut scratch = [0; DATAGRAM];
        match peer.decapsulate(None, &encrypted, &mut scratch) {
            TunnResult::WriteToTunnelV4(raw, _) => assert_eq!(raw, p.as_slice()),
            _ => panic!("authenticated data not recovered"),
        }
    }
    #[test]
    fn periodic_verification_closes_application_gate() {
        let mut s=Session::new(*b"CA").unwrap();
        let (g,_)=ready(&mut s,7);
        assert!(s.confirm_country(g,*b"CA"));
        assert!(!s.reverify(g+1));
        assert!(s.reverify(g));
        assert_eq!(s.phase(),Phase::Probe);
        assert_eq!(s.send_application(g,&packet()),Output::Drop);
        assert!(s.confirm_country(g,*b"CA"));
        assert_eq!(s.phase(),Phase::Verified);
    }
    #[test]
    fn switch_rejects_old_generation_wrong_country_and_stopped() {
        let mut s = Session::new(*b"CA").unwrap();
        let (old, _) = ready(&mut s, 7);
        assert!(s.confirm_country(old, *b"CA"));
        assert!(s.switch_peer(*b"US", [1;32], [2;32], None, 9).is_none());
        let (new, _) = ready(&mut s, 9);
        assert_ne!(old,new);
        assert_eq!(s.send_application(old, &packet()), Output::Drop);
        assert!(!s.confirm_country(old, *b"CA"));
        assert!(!s.confirm_country(new, *b"US"));
        assert_eq!(s.phase(), Phase::Waiting);
        assert_eq!(s.send_application(new, &packet()), Output::Drop);
        s.stop();
        assert!(s.switch_peer(*b"CA",[1;32],[2;32],None,12).is_none());
    }
}

#[cfg(target_os="android")]
#[allow(unsafe_code)] // JNI symbol exports only; no raw pointer dereferences.
mod android {
    use super::*;
    use std::cell::RefCell;
    use jni::{JNIEnv,objects::{JObject,JString,JByteArray},sys::{jboolean,jint,jlong,jbyteArray}};
    // All calls belong to the single Android transport worker. No pointer
    // handles cross JNI; dropping the worker also drops its thread-local keys.
    thread_local! { static SESSION: RefCell<Option<Session>> = const { RefCell::new(None) }; }
    fn country(env:&mut JNIEnv,raw:&JString)->Option<[u8;2]> {
        let s:String=env.get_string(raw).ok()?.into();
        let b:[u8;2]=s.as_bytes().try_into().ok()?;
        b.iter().all(u8::is_ascii_uppercase).then_some(b)
    }
    fn bytes<const N:usize>(env:&JNIEnv,raw:&JByteArray)->Option<[u8;N]> {
        if env.get_array_length(raw).ok()? != N as i32{return None}
        let mut v=env.convert_byte_array(raw).ok()?;
        let result=v.as_slice().try_into().ok();
        v.fill(0);
        result
    }
    #[no_mangle]
    pub extern "system" fn Java_in_amar_security_GuardedWireNative_open(mut env:JNIEnv,_:JObject,raw:JString)->jboolean {
        let Some(c)=country(&mut env,&raw) else{return 0};
        SESSION.with(|s|{let mut s=s.borrow_mut();if s.is_some(){return 0}*s=Session::new(c);u8::from(s.is_some())})
    }
    #[no_mangle]
    pub extern "system" fn Java_in_amar_security_GuardedWireNative_switchPeer(mut env:JNIEnv,_:JObject,raw:JString,private:JByteArray,public:JByteArray,psk:JByteArray,index:jint)->jlong {
        let Some(c)=country(&mut env,&raw) else{return -1};
        let Some(mut secret)=bytes::<32>(&env,&private) else{return -1};
        let result=(||{
            let peer=bytes::<32>(&env,&public)?;
            let n=env.get_array_length(&psk).ok()?;
            let p=if n==0{None}else{Some(bytes::<32>(&env,&psk)?)};
            let idx=u32::try_from(index).ok()?;
            SESSION.with(|s|s.borrow_mut().as_mut()?.switch_peer(c,secret,peer,p,idx))
        })();
        secret.fill(0);
        result.and_then(|n|i64::try_from(n).ok()).unwrap_or(-1)
    }
    #[no_mangle]
    pub extern "system" fn Java_in_amar_security_GuardedWireNative_phase(_env:JNIEnv,_:JObject)->jint {
        SESSION.with(|s|match s.borrow().as_ref().map(Session::phase){
            Some(Phase::Waiting)=>0,Some(Phase::Handshake)=>1,Some(Phase::Probe)=>2,Some(Phase::Verified)=>3,_=>4
        })
    }
    #[no_mangle]
    pub extern "system" fn Java_in_amar_security_GuardedWireNative_confirm(mut env:JNIEnv,_:JObject,g:jlong,raw:JString)->jboolean{
        let Some(c)=country(&mut env,&raw) else{return 0};
        let Ok(g)=u64::try_from(g) else{return 0};
        SESSION.with(|s|u8::from(s.borrow_mut().as_mut().is_some_and(|s|s.confirm_country(g,c))))
    }
    #[no_mangle]
    pub extern "system" fn Java_in_amar_security_GuardedWireNative_reverify(_env:JNIEnv,_:JObject,g:jlong)->jboolean{
        let Ok(g)=u64::try_from(g) else{return 0};
        SESSION.with(|s|u8::from(s.borrow_mut().as_mut().is_some_and(|s|s.reverify(g))))
    }
    #[no_mangle]
    pub extern "system" fn Java_in_amar_security_GuardedWireNative_pause(_env:JNIEnv,_:JObject){
        SESSION.with(|s|if let Some(s)=s.borrow_mut().as_mut(){s.pause()});
    }
    #[no_mangle]
    pub extern "system" fn Java_in_amar_security_GuardedWireNative_close(_env:JNIEnv,_:JObject){
        SESSION.with(|s|{if let Some(mut v)=s.borrow_mut().take(){v.stop();}});
    }
    // Output first byte: 0 drop, 1 idle, 2 ciphertext, 3 isolated probe
    // reply, 4 verified application reply. No plaintext upstream fallback.
    #[no_mangle]
    pub extern "system" fn Java_in_amar_security_GuardedWireNative_operate(mut env:JNIEnv,_:JObject,op:jint,g:jlong,data:JByteArray,length:jint,source:JString)->jbyteArray{
        let Ok(g)=u64::try_from(g) else{return std::ptr::null_mut()};
        let Ok(n)=usize::try_from(length) else{return std::ptr::null_mut()};
        if n>DATAGRAM||env.get_array_length(&data).ok().is_none_or(|len|length>len){return std::ptr::null_mut()}
        let mut signed=vec![0i8;n];
        if env.get_byte_array_region(&data,0,&mut signed).is_err(){return std::ptr::null_mut()}
        let mut packet:Vec<u8>=signed.iter().map(|v|*v as u8).collect();
        signed.fill(0);
        let addr=if op==3{env.get_string(&source).ok().and_then(|s|{let v:String=s.into();v.parse::<IpAddr>().ok()})}else{None};
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||SESSION.with(|slot|{
            let mut slot=slot.borrow_mut();
            let Some(s)=slot.as_mut() else{return Output::Drop};
            match op{0=>s.begin_handshake(g),1=>s.send_application(g,&packet),2=>s.send_probe(g,&packet),
                3=>addr.map_or(Output::Drop,|a|s.receive(g,a,&packet)),4=>s.drain(g),5=>s.tick(g),_=>Output::Drop}
        })));
        packet.fill(0);
        let mut result=match result{Ok(v)=>v,Err(_)=>{SESSION.with(|s|{s.borrow_mut().take();});return std::ptr::null_mut()}};
        let (tag,body)=match &mut result{Output::Drop=>(0,None),Output::Idle=>(1,None),Output::Encrypted(v)=>(2,Some(v)),Output::ProbeReply(v)=>(3,Some(v)),Output::ApplicationReply(v)=>(4,Some(v))};
        let mut out=vec![tag];
        if let Some(v)=body{out.extend_from_slice(v);v.fill(0)}
        let r=env.byte_array_from_slice(&out).map(|v|v.into_raw()).unwrap_or(std::ptr::null_mut());
        out.fill(0);r
    }
}
