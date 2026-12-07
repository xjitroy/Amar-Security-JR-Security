//! Local IP forwarding candidate: direct protected sockets, never a remote VPN.
//! No packet logging, TLS interception or unrestricted socket creation.
#![deny(unsafe_op_in_unsafe_fn)]
use std::{collections::{HashMap,HashSet}, io, net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr}, os::fd::{AsRawFd, FromRawFd, OwnedFd}, rc::Rc, time::{Duration, Instant}};
use futures::{SinkExt, StreamExt};
use tokio::{io::unix::AsyncFd, net::{TcpSocket, UdpSocket}, sync::{mpsc, Semaphore}, task::JoinSet};

const MTU:usize=1500;
const LIMIT:usize=96;
const UDP_LIMIT:usize=96;
const TCP_LIMIT:usize=64;
const SYN_BUDGET:usize=4096;
type Key=(SocketAddr,SocketAddr);
#[derive(Clone,Copy,Debug)]
struct Flow { proto:u8, key:Key, syn:bool }

fn flow(p:&[u8])->Option<Flow>{
    if p.len()>MTU{return None}
    let (offset,proto,src,dst)=match *p.first()? >>4{
        4 if p.len()>=20=>{
            let h=usize::from(p[0]&15)*4;
            if h<20||h>p.len()||usize::from(u16::from_be_bytes([p[2],p[3]]))!=p.len()||u16::from_be_bytes([p[6],p[7]])&0x3fff!=0{return None}
            (h,p[9],IpAddr::V4(Ipv4Addr::new(p[12],p[13],p[14],p[15])),IpAddr::V4(Ipv4Addr::new(p[16],p[17],p[18],p[19])))
        },
        6 if p.len()>=40=>{
            if usize::from(u16::from_be_bytes([p[4],p[5]]))+40!=p.len(){return None}
            let a:[u8;16]=p[8..24].try_into().ok()?;
            let b:[u8;16]=p[24..40].try_into().ok()?;
            (40,p[6],IpAddr::V6(Ipv6Addr::from(a)),IpAddr::V6(Ipv6Addr::from(b)))
        },
        _=>return None
    };
    let q=p.get(offset..)?;
    let syn=match proto{
        6 if q.len()>=20=>{
            let h=usize::from(q[12]>>4)*4;
            if h<20||h>q.len(){return None}
            q[13]&0x12==0x02
        },
        17 if q.len()>=8&&usize::from(u16::from_be_bytes([q[4],q[5]]))==q.len()=>false,
        _=>return None
    };
    let sp=u16::from_be_bytes([q[0],q[1]]);
    let dp=u16::from_be_bytes([q[2],q[3]]);
    if sp==0||dp==0||dst.is_unspecified()||dst.is_multicast(){return None}
    Some(Flow{proto,key:(SocketAddr::new(src,sp),SocketAddr::new(dst,dp)),syn})
}

#[derive(Default)]
struct BlockRules { ips:HashSet<IpAddr>, domains:HashSet<String> }
impl BlockRules {
    fn parse(raw:&str)->Option<Self>{
        if raw.len()>32768{return None}
        let mut result=Self::default();
        for line in raw.lines(){
            if let Some(ip)=line.strip_prefix("ip:"){
                let ip:IpAddr=ip.parse().ok()?;
                if ip.is_unspecified()||ip.is_multicast()||ip.is_loopback(){return None}
                result.ips.insert(ip);
            }else if let Some(domain)=line.strip_prefix("domain:"){
                if domain.len()>253||!domain.contains('.')||!domain.split('.').all(|l|!l.is_empty()&&l.len()<=63&&!l.starts_with('-')&&!l.ends_with('-')&&l.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')){return None}
                result.domains.insert(domain.to_owned());
            }else{return None}
            if result.ips.len()>64||result.domains.len()>64{return None}
        }
        Some(result)
    }
    fn blocks(&self,ip:IpAddr,domain:Option<&str>)->bool{
        self.ips.contains(&ip)||domain.is_some_and(|d|self.domains.contains(d.trim_end_matches('.')))
    }
}
trait Callbacks {
    fn running(&self)->bool;
    fn protect(&self,fd:i32)->bool;
    fn observe(&self,f:Flow,bytes:usize,domain:Option<&str>);
    fn unsupported(&self);
    fn threat_block(&self,_f:Flow,_domain:Option<&str>)->bool{false}
}
async fn read_tun(fd:&AsyncFd<OwnedFd>,buf:&mut [u8])->io::Result<usize>{
    loop {
        let mut ready=fd.readable().await?;
        match ready.try_io(|inner|{
            // SAFETY: owned descriptor and valid writable slice for the syscall.
            let n=unsafe{libc::read(inner.get_ref().as_raw_fd(),buf.as_mut_ptr().cast(),buf.len())};
            if n<0{Err(io::Error::last_os_error())}else{Ok(n as usize)}
        }){Ok(v)=>return v,Err(_)=>continue}
    }
}
async fn write_tun(fd:&AsyncFd<OwnedFd>,buf:&[u8])->io::Result<()>{
    loop {
        let mut ready=fd.writable().await?;
        match ready.try_io(|inner|{
            // SAFETY: owned descriptor and valid read-only slice for the syscall.
            let n=unsafe{libc::write(inner.get_ref().as_raw_fd(),buf.as_ptr().cast(),buf.len())};
            if n<0{Err(io::Error::last_os_error())}else if n as usize!=buf.len(){Err(io::Error::other("short TUN packet"))}else{Ok(())}
        }){Ok(v)=>return v,Err(_)=>continue}
    }
}
fn stopped()->io::Error{io::Error::other("session stopped")}
fn protected_tcp(c:&dyn Callbacks,addr:SocketAddr)->io::Result<TcpSocket>{
    let s=if addr.is_ipv4(){TcpSocket::new_v4()?}else{TcpSocket::new_v6()?};
    if !c.running()||!c.protect(s.as_raw_fd()){return Err(stopped())}
    Ok(s)
}
async fn protected_udp(c:&dyn Callbacks,addr:SocketAddr)->io::Result<UdpSocket>{
    let bind=if addr.is_ipv4(){"0.0.0.0:0"}else{"[::]:0"};
    let s=UdpSocket::bind(bind).await?;
    if !c.running()||!c.protect(s.as_raw_fd()){return Err(stopped())}
    s.connect(addr).await?;
    Ok(s)
}
async fn run(fd:OwnedFd,cb:Rc<dyn Callbacks>,rules:BlockRules)->io::Result<()>{
    let fd=AsyncFd::new(fd)?;
    // Keep the service-owned TUN while recycling the bounded userspace stack.
    // A drained TCP epoch may still have residual stack sockets, so discard the
    // entire epoch rather than letting lifetime admission permanently stop TCP.
    while cb.running(){
        if !run_epoch(&fd,cb.clone(),&rules).await?{break}
    }
    Ok(())
}
async fn run_epoch(fd:&AsyncFd<OwnedFd>,cb:Rc<dyn Callbacks>,rules:&BlockRules)->io::Result<bool>{
    let (stack,runner,udp,tcp)=netstack_smoltcp::StackBuilder::default()
        .stack_buffer_size(LIMIT).tcp_buffer_size(LIMIT).udp_buffer_size(LIMIT)
        .tcp_recv_buffer_size(32768).tcp_send_buffer_size(32768)
        .enable_tcp(true).enable_udp(true).enable_icmp(false).mtu(MTU).build()?;
    let (mut sink,mut stream)=stack.split();
    let (mut udp_read,mut udp_write)=udp.ok_or_else(stopped)?.split();
    let mut tcp=tcp.ok_or_else(stopped)?;
    let runner=runner.ok_or_else(stopped)?;
    let mut jobs=JoinSet::new();
    jobs.spawn_local(async move { let _=runner.await; });
    let mut tcp_jobs=JoinSet::new();
    let mut udp_jobs=JoinSet::new();
    let tcp_slots=std::sync::Arc::new(Semaphore::new(TCP_LIMIT));
    let (replies_tx,mut replies_rx)=mpsc::channel::<(Vec<u8>,SocketAddr,SocketAddr)>(LIMIT);
    let (done_tx,mut done_rx)=mpsc::channel::<Key>(TCP_LIMIT);
    let mut active_tcp:HashMap<Key,Instant>=HashMap::new();
    let mut syns=0usize;
    let mut verdicts:HashMap<(u8,Key),(Instant,bool)>=HashMap::new();
    let mut udp_flows:HashMap<Key,mpsc::Sender<Vec<u8>>>=HashMap::new();
    let mut seen:HashMap<(u8,Key),Instant>=HashMap::new();
    let mut tick=tokio::time::interval(Duration::from_millis(250));
    let mut packet=[0u8;MTU+1];
    let mut last_gc=Instant::now();
    loop{
        tokio::select!{
            _=tick.tick()=>{
                if !cb.running(){break}
                if syns>=SYN_BUDGET&&active_tcp.is_empty(){
                    // Drop any old stack/UDP tasks, then accept new connections
                    // on a new epoch without removing the Android TUN route.
                    return Ok(true)
                }
                if last_gc.elapsed()>=Duration::from_secs(5){
                    udp_flows.retain(|_,s|!s.is_closed());
                    verdicts.retain(|_,(at,_)|at.elapsed()<Duration::from_secs(5));
                    seen.retain(|_,t|t.elapsed()<Duration::from_secs(60));
                    last_gc=Instant::now();
                }
            }
            r=read_tun(fd,&mut packet)=>{
                let n=r?;
                if n==0{break}
                if let Some(f)=flow(&packet[..n]){
                    let k=(f.proto,f.key);
                    let domain=if f.proto==17&&f.key.1.port()==53{amar_security::dns_metadata::question(&packet[..n])}else{None};
                    // First observation immediately; later packet samples at most once per second per tuple.
                    if seen.get(&k).is_none_or(|t|t.elapsed()>=Duration::from_secs(1))||domain.is_some(){
                        if seen.len()<1024||seen.contains_key(&k){seen.insert(k,Instant::now());cb.observe(f,n,domain.as_deref());}
                    }
                    if rules.blocks(f.key.1.ip(),domain.as_deref()){packet[..n].fill(0);continue}
                    // Plain DNS questions need a per-question verdict. Other
                    // packets cache a bounded per-tuple decision for 5 seconds.
                    let blocked=if domain.is_some(){cb.threat_block(f,domain.as_deref())}
                    else if let Some((_,blocked))=verdicts.get(&k).filter(|(t,_)|t.elapsed()<Duration::from_secs(5)){*blocked}
                    else{
                        let blocked=cb.threat_block(f,None);
                        if verdicts.len()<2048||verdicts.contains_key(&k){verdicts.insert(k,(Instant::now(),blocked));}
                        blocked
                    };
                    if blocked{packet[..n].fill(0);continue}
                    if f.proto==6&&f.syn{
                        // Upstream stack creates a new socket on every SYN. Suppress duplicate SYN
                        // until the existing relay finishes and bound lifetime admissions.
                        if active_tcp.contains_key(&f.key)||active_tcp.len()>=TCP_LIMIT||syns>=SYN_BUDGET{packet[..n].fill(0);continue}
                        active_tcp.insert(f.key,Instant::now());syns+=1;
                    }
                    if let Err(e)=tokio::time::timeout(Duration::from_secs(2),sink.send(packet[..n].to_vec())).await.map_err(|_|io::Error::other("stack ingress timeout"))?{packet[..n].fill(0);return Err(e)}
                }else{cb.unsupported()}
                packet[..n].fill(0);
            }
            item=stream.next()=>{
                let Some(item)=item else {return Err(stopped())};
                let mut p=item?;
                if (20..=MTU).contains(&p.len()){tokio::time::timeout(Duration::from_secs(2),write_tun(fd,&p)).await.map_err(|_|io::Error::other("TUN egress timeout"))??;}
                p.fill(0);
            }
            item=tcp.next()=>{
                let Some((mut inside,src,dst))=item else {return Err(stopped())};
                let key=(src,dst);
                let Ok(permit)=tcp_slots.clone().try_acquire_owned() else{active_tcp.remove(&key);continue};
                let c=cb.clone();let done=done_tx.clone();
                tcp_jobs.spawn_local(async move {
                    let _permit=permit;
                    if let Ok(s)=protected_tcp(c.as_ref(),dst){
                        if let Ok(Ok(mut upstream))=tokio::time::timeout(Duration::from_secs(15),s.connect(dst)).await{
                            let _=tokio::io::copy_bidirectional(&mut inside,&mut upstream).await;
                        }
                    }
                    drop(inside);
                    let _=done.send(key).await;
                });
            }
            Some(key)=done_rx.recv()=>{active_tcp.remove(&key);}
            item=udp_read.next()=>{
                let Some((data,src,dst))=item else{return Err(stopped())};
                let key=(src,dst);
                if data.len()>(if dst.is_ipv4(){MTU-28}else{MTU-48}){continue}
                if udp_flows.get(&key).is_some_and(|s|s.is_closed()){udp_flows.remove(&key);}
                if !udp_flows.contains_key(&key){
                    if udp_flows.len()>=UDP_LIMIT{continue}
                    let (tx,mut rx)=mpsc::channel::<Vec<u8>>(8);
                    udp_flows.insert(key,tx);
                    let c=cb.clone();let reply=replies_tx.clone();
                    udp_jobs.spawn_local(async move{
                        let Ok(socket)=protected_udp(c.as_ref(),dst).await else{return};
                        let mut buf=[0u8;MTU];
                        loop{
                            let activity=tokio::time::timeout(Duration::from_secs(45),async{
                                tokio::select!{
                                    data=rx.recv()=>{let Some(mut data)=data else{return false};let ok=socket.send(&data).await.is_ok();data.fill(0);ok}
                                    n=socket.recv(&mut buf)=>{match n{Ok(n) if n<=(if dst.is_ipv4(){MTU-28}else{MTU-48})=>{let ok=reply.send((buf[..n].to_vec(),dst,src)).await.is_ok();buf[..n].fill(0);ok},Ok(n)=>{buf[..n].fill(0);true},Err(_)=>false}}
                                }
                            }).await;
                            if !matches!(activity,Ok(true)){break}
                        }
                        buf.fill(0);
                    });
                }
                if let Some(tx)=udp_flows.get(&key){let _=tx.try_send(data);}
            }
            Some(r)=replies_rx.recv()=>{tokio::time::timeout(Duration::from_secs(2),udp_write.send(r)).await.map_err(|_|io::Error::other("UDP egress timeout"))??;}
            _=jobs.join_next(),if !jobs.is_empty()=>{return Err(stopped())}
            _=tcp_jobs.join_next(),if !tcp_jobs.is_empty()=>{}
            _=udp_jobs.join_next(),if !udp_jobs.is_empty()=>{}
        }
    }
    Ok(false)
}
#[cfg(target_os="android")]
mod android {
    use super::*;
    use jni::{JNIEnv,JavaVM,objects::{GlobalRef,JObject,JValue,JString},sys::jint};
    struct Bridge{vm:JavaVM,service:GlobalRef}
    impl Callbacks for Bridge {
        fn running(&self)->bool{
            self.vm.attach_current_thread().ok().and_then(|mut e|e.call_method(self.service.as_obj(),"nativeRunning","()Z",&[]).ok()?.z().ok()).unwrap_or(false)
        }
        fn protect(&self,fd:i32)->bool{
            self.vm.attach_current_thread().ok().and_then(|mut e|e.call_method(self.service.as_obj(),"nativeProtect","(I)Z",&[JValue::Int(fd)]).ok()?.z().ok()).unwrap_or(false)
        }
        fn observe(&self,f:Flow,bytes:usize,domain:Option<&str>){
            if let Ok(mut env)=self.vm.attach_current_thread(){
                let _:jni::errors::Result<()> =env.with_local_frame(8,|e|{
                    let src=JObject::from(e.new_string(f.key.0.ip().to_string())?);
                    let dst=JObject::from(e.new_string(f.key.1.ip().to_string())?);
                    let dom=JObject::from(e.new_string(domain.unwrap_or(""))?);
                    e.call_method(self.service.as_obj(),"nativeObservation","(ILjava/lang/String;ILjava/lang/String;IILjava/lang/String;)V",&[
                        JValue::Int(i32::from(f.proto)),JValue::Object(&src),JValue::Int(i32::from(f.key.0.port())),JValue::Object(&dst),JValue::Int(i32::from(f.key.1.port())),JValue::Int(bytes as i32),JValue::Object(&dom)
                    ])?;Ok(())
                });
                if env.exception_check().unwrap_or(false){let _=env.exception_clear();}
            }
        }
        fn threat_block(&self,f:Flow,domain:Option<&str>)->bool{
            let Ok(mut env)=self.vm.attach_current_thread() else{return false};
            let result:jni::errors::Result<bool>=env.with_local_frame(4,|e|{
                let ip=JObject::from(e.new_string(f.key.1.ip().to_string())?);
                let dom=JObject::from(e.new_string(domain.unwrap_or(""))?);
                e.call_method(self.service.as_obj(),"nativeThreatBlock","(Ljava/lang/String;Ljava/lang/String;)Z",&[JValue::Object(&ip),JValue::Object(&dom)])?.z()
            });
            if env.exception_check().unwrap_or(false){let _=env.exception_clear();}
            result.unwrap_or(false)
        }
        fn unsupported(&self){
            if let Ok(mut e)=self.vm.attach_current_thread(){
                let _=e.call_method(self.service.as_obj(),"nativeUnsupported","()V",&[]);
                if e.exception_check().unwrap_or(false){let _=e.exception_clear();}
            }
        }
    }
    #[no_mangle]
    pub extern "system" fn Java_in_amar_security_LocalMonitorNative_run(
        mut env:JNIEnv,_obj:JObject,fd:jint,service:JObject,rules:JString
    )->jint{
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
            let Ok(raw)=env.get_string(&rules) else{return -1};
            let raw:String=raw.into();
            let Some(rules)=BlockRules::parse(&raw) else{return -1};
            let Ok(vm)=env.get_java_vm() else{return -1};
            let Ok(service)=env.new_global_ref(service) else{return -1};
            // SAFETY: duplicate the service-owned FD, keeping its original owner unchanged.
            let duplicate=unsafe{libc::fcntl(fd,libc::F_DUPFD_CLOEXEC,0)};
            if duplicate<0{return -1}
            // SAFETY: successful fcntl returns a new exclusively owned descriptor.
            let owned=unsafe{OwnedFd::from_raw_fd(duplicate)};
            let Ok(rt)=tokio::runtime::Builder::new_current_thread().enable_all().build() else{return -1};
            let local=tokio::task::LocalSet::new();
            let bridge=Rc::new(Bridge{vm,service});
            match local.block_on(&rt,run(owned,bridge,rules)){Ok(())=>0,Err(_)=>-1}
        })).unwrap_or(-1)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]fn explicit_block_rules(){
        let r=BlockRules::parse("ip:192.0.2.1\ndomain:example.test").unwrap();
        assert!(r.blocks("192.0.2.1".parse().unwrap(),None));
        assert!(r.blocks("192.0.2.2".parse().unwrap(),Some("example.test")));
        assert!(!r.blocks("192.0.2.2".parse().unwrap(),Some("sub.example.test")));
        assert!(BlockRules::parse("ip:bad").is_none());
        assert!(BlockRules::parse("domain:*.example.test").is_none());
        assert!(BlockRules::parse("").unwrap().ips.is_empty());
    }
    #[test]fn packet_tuple_and_malformed(){
        let mut p=vec![0;28];p[0]=0x45;p[3]=28;p[9]=17;
        p[12..16].copy_from_slice(&[10,0,0,2]);p[16..20].copy_from_slice(&[192,0,2,1]);
        p[20..22].copy_from_slice(&12345u16.to_be_bytes());p[22..24].copy_from_slice(&53u16.to_be_bytes());p[25]=8;
        let f=flow(&p).unwrap();assert_eq!(f.key.1.port(),53);
        for i in 0..p.len(){assert!(flow(&p[..i]).is_none())}
        p[6]=0x20;assert!(flow(&p).is_none());
    }

    // Actual bidirectional UDP relay over a synthetic datagram TUN and loopback
    // socket, no public network, Android permissions or user traffic.
    #[test]
    fn synthetic_tun_udp_loopback(){
        use std::cell::Cell;
        use std::os::unix::net::UnixDatagram;
        struct TestCallbacks{running:Cell<bool>,protected:Cell<usize>,observed:Cell<usize>}
        impl Callbacks for TestCallbacks{
            fn running(&self)->bool{self.running.get()}
            fn protect(&self,_:i32)->bool{self.protected.set(self.protected.get()+1);true}
            fn observe(&self,_:Flow,_:usize,_:Option<&str>){self.observed.set(self.observed.get()+1)}
            fn unsupported(&self){}
        }
        let rt=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let local=tokio::task::LocalSet::new();
        local.block_on(&rt,async{
            let (inside,outside)=UnixDatagram::pair().unwrap();
            inside.set_nonblocking(true).unwrap();outside.set_nonblocking(true).unwrap();
            let inside:OwnedFd=inside.into();
            let outside:OwnedFd=outside.into();
            let endpoint=AsyncFd::new(outside).unwrap();
            let echo=UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port=echo.local_addr().unwrap().port();
            let e=tokio::task::spawn_local(async move{
                let mut buf=[0u8;64];
                let (n,src)=echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..n],src).await.unwrap();
            });
            let cb=Rc::new(TestCallbacks{running:Cell::new(true),protected:Cell::new(0),observed:Cell::new(0)});
            let c=cb.clone();
            let job=tokio::task::spawn_local(async move{run(inside,c,BlockRules::default()).await});
            let mut packet=vec![0u8;32];
            packet[0]=0x45;packet[3]=32;packet[8]=64;packet[9]=17;
            packet[12..16].copy_from_slice(&[10,0,0,2]);
            packet[16..20].copy_from_slice(&[127,0,0,1]);
            packet[20..22].copy_from_slice(&12345u16.to_be_bytes());
            packet[22..24].copy_from_slice(&port.to_be_bytes());
            packet[25]=12;packet[28..32].copy_from_slice(b"test");
            // IPv4 header checksum; zero UDP checksum is allowed on IPv4.
            let sum=packet[..20].chunks_exact(2).map(|p|u32::from(u16::from_be_bytes([p[0],p[1]]))).sum::<u32>();
            let folded=(sum&65535)+(sum>>16);
            let checksum=!(((folded&65535)+(folded>>16)) as u16);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            write_tun(&endpoint,&packet).await.unwrap();
            let mut response=[0u8;1501];
            let n=tokio::time::timeout(Duration::from_secs(5),read_tun(&endpoint,&mut response)).await.unwrap().unwrap();
            assert_eq!(&response[28..n],b"test");
            assert_eq!(&response[12..16],&[127,0,0,1]);
            assert_eq!(u16::from_be_bytes([response[22],response[23]]),12345);
            assert_eq!(cb.protected.get(),1);
            assert_eq!(cb.observed.get(),1);
            cb.running.set(false);
            tokio::time::timeout(Duration::from_secs(2),job).await.unwrap().unwrap().unwrap();
            e.await.unwrap();
        });
    }
}
