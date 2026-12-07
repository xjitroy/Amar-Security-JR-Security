//! Bounded nonblocking TCP byte relay. No sockets are opened here.
//! The caller owns authorization, validated TCP state, readiness and cleanup.
use std::io::{self, ErrorKind};

pub const RELAY_BUFFER: usize = 4096;
pub trait Endpoint {
    /// A zero read means orderly EOF; WouldBlock means no data yet.
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize>;
    /// Partial writes allowed; WouldBlock means no space yet.
    fn write(&mut self, src: &[u8]) -> io::Result<usize>;
    /// Close only the write direction, after all pending bytes are accepted.
    fn shutdown_write(&mut self) -> io::Result<()>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step { Progress, Idle, Complete, Aborted }

struct Direction {
    data: Box<[u8; RELAY_BUFFER]>,
    start: usize,
    end: usize,
    eof: bool,
    shutdown: bool,
}
impl Direction {
    fn new() -> Self {
        Self { data: Box::new([0; RELAY_BUFFER]), start: 0, end: 0, eof: false, shutdown: false }
    }
    fn clear(&mut self) {
        self.data.fill(0);
        self.start = 0;
        self.end = 0;
    }
    fn pump(&mut self, from: &mut impl Endpoint, to: &mut impl Endpoint) -> io::Result<bool> {
        let mut progress = false;
        if self.start == self.end && !self.eof {
            self.start = 0;
            self.end = 0;
            match from.read(self.data.as_mut()) {
                Ok(0) => { self.eof = true; progress = true; }
                Ok(n) if n <= RELAY_BUFFER => { self.end = n; progress = true; }
                Ok(_) => return Err(ErrorKind::InvalidData.into()),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => (),
                Err(e) => return Err(e),
            }
        }
        if self.start < self.end {
            match to.write(&self.data[self.start..self.end]) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) if n <= self.end - self.start => {
                    self.data[self.start..self.start+n].fill(0);
                    self.start += n;
                    progress = true;
                }
                Ok(_) => return Err(ErrorKind::InvalidData.into()),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => (),
                Err(e) => return Err(e),
            }
        }
        if self.eof && self.start == self.end && !self.shutdown {
            match to.shutdown_write() {
                Ok(()) => { self.shutdown = true; progress = true; }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => (),
                Err(e) => return Err(e),
            }
        }
        Ok(progress)
    }
}
impl Drop for Direction {
    fn drop(&mut self) { self.clear(); }
}

/// Two 4 KiB buffers per flow. At most one read and one write per direction
/// per step. Idle means the caller should wait for readiness, not spin.
pub struct Relay {
    forward: Direction,
    reverse: Direction,
    aborted: bool,
}
impl Default for Relay {
    fn default() -> Self { Self::new() }
}
impl Relay {
    pub fn new() -> Self {
        Self { forward: Direction::new(), reverse: Direction::new(), aborted: false }
    }
    pub fn abort(&mut self) {
        self.aborted = true;
        self.forward.clear();
        self.reverse.clear();
    }
    /// Caller must close both endpoints after Aborted or Err. Complete means
    /// both write halves shut down; TCP engine must still flush FIN/ACK.
    pub fn step(&mut self, local: &mut impl Endpoint, upstream: &mut impl Endpoint,
                eligible: bool) -> io::Result<Step> {
        if !eligible || self.aborted {
            self.abort();
            return Ok(Step::Aborted);
        }
        let result = (|| {
            let a = self.forward.pump(local, upstream)?;
            let b = self.reverse.pump(upstream, local)?;
            Ok(if self.forward.shutdown && self.reverse.shutdown { Step::Complete }
                else if a || b { Step::Progress } else { Step::Idle })
        })();
        if result.is_err() { self.abort(); }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    #[derive(Default)]
    struct Mock { incoming: VecDeque<u8>, output: Vec<u8>, eof: bool, blocked: bool, fin: bool }
    impl Endpoint for Mock {
        fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
            if self.incoming.is_empty() {
                return if self.eof { Ok(0) } else { Err(ErrorKind::WouldBlock.into()) };
            }
            let n = dst.len().min(self.incoming.len()).min(997);
            for byte in &mut dst[..n] { *byte = self.incoming.pop_front().unwrap(); }
            Ok(n)
        }
        fn write(&mut self, src: &[u8]) -> io::Result<usize> {
            if self.blocked { return Err(ErrorKind::WouldBlock.into()); }
            assert!(!self.fin);
            let n = src.len().min(31);
            self.output.extend_from_slice(&src[..n]);
            Ok(n)
        }
        fn shutdown_write(&mut self) -> io::Result<()> { self.fin = true; Ok(()) }
    }
    #[test]
    fn partial_writes_and_half_closes() {
        let a: Vec<u8> = (0..9000).map(|i| (i%251) as u8).collect();
        let b: Vec<u8> = (0..5000).map(|i| (i%239) as u8).collect();
        let mut local = Mock { incoming: a.clone().into(), eof: true, ..Mock::default() };
        let mut remote = Mock { incoming: b.clone().into(), eof: true, blocked: true, ..Mock::default() };
        let mut relay = Relay::new();
        for _ in 0..20 { relay.step(&mut local,&mut remote,true).unwrap(); }
        assert_eq!(local.incoming.len(), a.len()-997);
        assert!(!remote.fin);
        remote.blocked = false;
        for _ in 0..1000 {
            if relay.step(&mut local,&mut remote,true).unwrap() == Step::Complete { break; }
        }
        assert_eq!(remote.output, a);
        assert_eq!(local.output, b);
        assert!(local.fin && remote.fin);
    }
    #[test]
    fn idle_and_revocation_never_resume() {
        let mut a = Mock::default();
        let mut b = Mock::default();
        let mut r = Relay::new();
        assert_eq!(r.step(&mut a,&mut b,true).unwrap(),Step::Idle);
        a.incoming.push_back(9);
        b.blocked = true;
        assert_eq!(r.step(&mut a,&mut b,true).unwrap(),Step::Progress);
        assert_eq!(r.step(&mut a,&mut b,false).unwrap(),Step::Aborted);
        b.blocked = false;
        assert_eq!(r.step(&mut a,&mut b,true).unwrap(),Step::Aborted);
        assert!(b.output.is_empty());
    }
}
