//! Host-only isolated TCP qualification. No Android linking, sockets to the
//! internet, privileged operations, or user packet capture.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tun_link;

#[cfg(test)]
mod tests {
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::phy::Medium;
    use smoltcp::socket::tcp;
    use smoltcp::time::Instant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};


    // Synthetic in-memory link with deterministic packet loss and bounded MTU.
    #[derive(Default)]
    struct LossLink {
        queue: std::collections::VecDeque<Vec<u8>>,
        inject: bool,
        dropped: [bool; 3],
        reorder: bool,
        held: [Option<(u32, Vec<u8>)>; 2],
        reordered: [bool; 2],
    }

    struct LabRx(Vec<u8>);
    impl smoltcp::phy::RxToken for LabRx {
        fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
            f(&self.0)
        }
    }

    struct LabTx<'a>(&'a mut LossLink);
    impl smoltcp::phy::TxToken for LabTx<'_> {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            assert!(len <= 1500);
            let mut packet = vec![0; len];
            let result = f(&mut packet);
            let link = self.0;
            if link.inject {
                if let Some(index) = loss_class(&packet) {
                    if !link.dropped[index] {
                        link.dropped[index] = true;
                        return result;
                    }
                }
            }
            if link.reorder {
                if let Some((direction, seq)) = data_segment(&packet) {
                    if !link.reordered[direction] {
                        match link.held[direction].take() {
                            None => {
                                link.held[direction] = Some((seq, packet));
                                return result;
                            }
                            Some((old_seq, old)) if old_seq != seq => {
                                assert!(link.queue.len() <= 62);
                                link.queue.push_back(packet);
                                link.queue.push_back(old);
                                link.reordered[direction] = true;
                                return result;
                            }
                            Some(old) => {
                                // A retransmission of the held segment is not reordering.
                                link.held[direction] = Some(old);
                                return result;
                            }
                        }
                    }
                }
            }
            assert!(link.queue.len() < 64, "synthetic link queue exceeded bound");
            link.queue.push_back(packet);
            result
        }
    }

    fn loss_class(packet: &[u8]) -> Option<usize> {
        let offset = match packet.first()? >> 4 {
            4 if packet.get(9) == Some(&6) => usize::from(packet[0] & 15) * 4,
            6 if packet.get(6) == Some(&6) => 40,
            _ => return None,
        };
        let tcp = packet.get(offset..)?;
        if tcp.len() < 20 {
            return None;
        }
        if tcp[13] & 0x12 == 0x02 {
            return Some(0);
        }
        let header_len = usize::from(tcp[12] >> 4) * 4;
        if header_len < 20 || tcp.len() <= header_len {
            return None;
        }
        match u16::from_be_bytes([tcp[0], tcp[1]]) {
            54321 => Some(1),
            4321 => Some(2),
            _ => None,
        }
    }

    fn data_segment(packet: &[u8]) -> Option<(usize, u32)> {
        let direction = match loss_class(packet)? {
            1 => 0,
            2 => 1,
            _ => return None,
        };
        let offset = if packet[0] >> 4 == 4 { usize::from(packet[0] & 15) * 4 } else { 40 };
        let seq = u32::from_be_bytes(packet.get(offset + 4..offset + 8)?.try_into().ok()?);
        Some((direction, seq))
    }

    impl smoltcp::phy::Device for LossLink {
        type RxToken<'a> = LabRx;
        type TxToken<'a> = LabTx<'a>;
        fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
            let mut caps = smoltcp::phy::DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = 1500;
            caps
        }
        fn receive(&mut self, _: Instant) -> Option<(LabRx, LabTx<'_>)> {
            let packet = self.queue.pop_front()?;
            Some((LabRx(packet), LabTx(self)))
        }
        fn transmit(&mut self, _: Instant) -> Option<LabTx<'_>> {
            Some(LabTx(self))
        }
    }

    // Synthetic bytes only. Exercise the mature TCP state machine rather than
    // building an ad-hoc handshake in the Android VPN worker.
    fn exchange(address: IpAddress, prefix: u8, half_close: bool, loss: bool, reorder: bool, pause_reader: bool) {
        const SIZE: usize = 8192;
        let buffer = if reorder { 4096 } else { 1024 };
        assert!(!(loss && reorder), "keep individual fault cases attributable");
        let mut device = LossLink { inject: loss, reorder, ..LossLink::default() };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x4153_5443; // Deterministic test only.
        let mut iface = Interface::new(config, &mut device, Instant::from_millis(0));
        iface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::new(address, prefix)).unwrap();
        });
        let socket = || {
            tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; buffer]),
                tcp::SocketBuffer::new(vec![0; buffer]),
            )
        };
        let mut sockets = SocketSet::new(Vec::new());
        let server = sockets.add(socket());
        let client = sockets.add(socket());
        sockets.get_mut::<tcp::Socket>(server).listen(4321).unwrap();
        sockets.get_mut::<tcp::Socket>(client)
            .connect(iface.context(), (address, 4321), 54321).unwrap();
        let input: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();
        let response: Vec<u8> = (0..SIZE).map(|i| (i % 239) as u8).collect();
        let mut sent = 0;
        let mut returned = 0;
        let mut received = Vec::with_capacity(SIZE);
        let mut echoed = Vec::with_capacity(SIZE);
        let mut buf = [0; 333];
        let mut client_closed = false;
        let mut server_closed = false;
        let mut last_poll = 0;
        let mut saw_backpressure = false;
        // Simulated monotonic time, fixed upper bound, no actual sleeping.
        for millis in (0..30_000).step_by(5) {
            last_poll = millis;
            let _ = iface.poll(Instant::from_millis(millis), &mut device, &mut sockets);
            {
                let s = sockets.get_mut::<tcp::Socket>(client);
                if sent < SIZE && s.can_send() {
                    sent += s.send_slice(&input[sent..]).unwrap();
                }
                if half_close && sent == SIZE && !client_closed {
                    s.close();
                    client_closed = true;
                }
                if s.can_recv() {
                    let n = s.recv_slice(&mut buf).unwrap();
                    echoed.extend_from_slice(&buf[..n]);
                    assert!(echoed.len() <= SIZE);
                }
            }
            {
                let s = sockets.get_mut::<tcp::Socket>(server);
                if pause_reader && millis < 500 && s.recv_queue() == buffer {
                    saw_backpressure = true;
                }
                if (!pause_reader || millis >= 500) && s.can_recv() {
                    let n = s.recv_slice(&mut buf).unwrap();
                    received.extend_from_slice(&buf[..n]);
                    assert!(received.len() <= SIZE);
                }
                if received.len() == SIZE && returned < SIZE && s.can_send()
                    && (!half_close || s.state() == tcp::State::CloseWait) {
                    returned += s.send_slice(&response[returned..]).unwrap();
                }
                if half_close && returned == SIZE && !server_closed {
                    s.close();
                    server_closed = true;
                }
            }
            if received.len() == SIZE && echoed.len() == SIZE {
                break;
            }
        }
        assert_eq!(sent, SIZE, "client send incomplete");
        assert_eq!(returned, SIZE, "server send incomplete");
        assert_eq!(received, input, "client-to-server bytes changed");
        assert_eq!(echoed, response, "server-to-client bytes changed");
        assert_eq!(device.dropped, [loss; 3], "all requested fault classes must occur");
        assert_eq!(device.reordered, [reorder; 2], "both requested reorder events must occur");
        assert!(device.held.iter().all(Option::is_none));
        if pause_reader { assert!(saw_backpressure, "receiver buffer was never full"); }

        if half_close {
            assert!(client_closed && server_closed);
        } else {
            sockets.get_mut::<tcp::Socket>(client).close();
            sockets.get_mut::<tcp::Socket>(server).close();
        }
        for millis in ((last_poll + 5)..(last_poll + 120_000)).step_by(5) {
            let _ = iface.poll(Instant::from_millis(millis), &mut device, &mut sockets);
            if !sockets.get::<tcp::Socket>(client).is_active()
                && !sockets.get::<tcp::Socket>(server).is_active() {
                return;
            }
        }
        panic!("TCP close did not complete within the lab time budget");
    }

    #[test]
    fn ipv4_bidirectional_bounded_buffers() {
        exchange(IpAddress::v4(127, 0, 0, 1), 8, false, false, false, false);
    }

    #[test]
    fn ipv4_half_close_keeps_reverse_stream_open() {
        exchange(IpAddress::v4(127, 0, 0, 1), 8, true, false, false, false);
    }

    #[test]
    fn ipv6_half_close_keeps_reverse_stream_open() {
        exchange(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 128, true, false, false, false);
    }

    #[test]
    fn ipv4_recovers_lost_syn_and_data_in_both_directions() {
        exchange(IpAddress::v4(127, 0, 0, 1), 8, true, true, false, false);
    }

    #[test]
    fn ipv6_recovers_lost_syn_and_data_in_both_directions() {
        exchange(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 128, true, true, false, false);
    }

    #[test]
    fn ipv4_reordered_segments_reassemble_exactly() {
        exchange(IpAddress::v4(127, 0, 0, 1), 8, true, false, true, false);
    }

    #[test]
    fn ipv6_reordered_segments_reassemble_exactly() {
        exchange(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 128, true, false, true, false);
    }

    #[test]
    fn ipv4_full_receiver_buffer_recovers() {
        exchange(IpAddress::v4(127, 0, 0, 1), 8, true, false, false, true);
    }

    #[test]
    fn ipv6_full_receiver_buffer_recovers() {
        exchange(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 128, true, false, false, true);
    }

    #[test]
    fn ipv6_bidirectional_bounded_buffers() {
        exchange(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 128, false, false, false, false);
    }

    // Exercise the reusable Rust relay against a real smoltcp TCP socket.
    // The upstream endpoint is synthetic: no external network or Android I/O.
    struct StackEndpoint<'a, 'b>(&'a mut tcp::Socket<'b>);
    impl amar_security::tcp_relay::Endpoint for StackEndpoint<'_, '_> {
        fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
            use std::io::ErrorKind;
            if self.0.state() == tcp::State::Closed {
                return Err(ErrorKind::ConnectionReset.into());
            }
            match self.0.recv_slice(dst) {
                Ok(0) => Err(ErrorKind::WouldBlock.into()),
                Ok(n) => Ok(n),
                Err(tcp::RecvError::Finished) => Ok(0),
                Err(_) => Err(ErrorKind::ConnectionReset.into()),
            }
        }
        fn write(&mut self, src: &[u8]) -> std::io::Result<usize> {
            use std::io::ErrorKind;
            if !self.0.may_send() { return Err(ErrorKind::BrokenPipe.into()); }
            if !self.0.can_send() { return Err(ErrorKind::WouldBlock.into()); }
            self.0.send_slice(src).map_err(|_| ErrorKind::BrokenPipe.into())
        }
        fn shutdown_write(&mut self) -> std::io::Result<()> {
            self.0.close();
            Ok(())
        }
    }

    struct SyntheticUpstream {
        received: Vec<u8>,
        response: Vec<u8>,
        offset: usize,
        fin: bool,
    }
    impl amar_security::tcp_relay::Endpoint for SyntheticUpstream {
        fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
            if !self.fin { return Err(std::io::ErrorKind::WouldBlock.into()); }
            let n = dst.len().min(self.response.len()-self.offset).min(173);
            dst[..n].copy_from_slice(&self.response[self.offset..self.offset+n]);
            self.offset += n;
            Ok(n)
        }
        fn write(&mut self, src: &[u8]) -> std::io::Result<usize> {
            assert!(!self.fin);
            let n = src.len().min(79);
            self.received.extend_from_slice(&src[..n]);
            Ok(n)
        }
        fn shutdown_write(&mut self) -> std::io::Result<()> { self.fin = true; Ok(()) }
    }

    fn relay_exchange(address: IpAddress, prefix: u8) {
        use amar_security::tcp_relay::{Relay, Step};
        let mut device = crate::tun_link::TunLink::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 1729;
        let mut iface = Interface::new(config, &mut device, Instant::from_millis(0));
        iface.update_ip_addrs(|a| { a.push(IpCidr::new(address,prefix)).unwrap(); });
        let socket = || tcp::Socket::new(tcp::SocketBuffer::new(vec![0;1024]),
            tcp::SocketBuffer::new(vec![0;1024]));
        let mut sockets = SocketSet::new(Vec::new());
        let server = sockets.add(socket());
        let client = sockets.add(socket());
        sockets.get_mut::<tcp::Socket>(server).listen(4321).unwrap();
        sockets.get_mut::<tcp::Socket>(client).connect(iface.context(),(address,4321),54321).unwrap();
        let input: Vec<u8> = (0..8192).map(|i| (i%251) as u8).collect();
        let response: Vec<u8> = (0..8192).map(|i| (i%239) as u8).collect();
        let mut upstream = SyntheticUpstream { received: Vec::new(),response: response.clone(),offset:0,fin:false };
        let mut relay = Relay::new();
        let mut sent = 0;
        let mut received = Vec::new();
        let mut closed = false;
        let mut completed = false;
        let mut tmp = [0;333];
        for millis in (0..120_000).step_by(5) {
            // Host-only loop: emulate descriptor delivery, retain pending egress
            // until its copy is accepted by ingress.
            while let Some(packet) = device.egress().map(<[u8]>::to_vec) {
                if !device.ingress(&packet) { break; }
                assert!(device.acknowledge_egress());
            }
            let _ = iface.poll(Instant::from_millis(millis),&mut device,&mut sockets);
            {
                let c = sockets.get_mut::<tcp::Socket>(client);
                if c.can_send() && sent < input.len() { sent += c.send_slice(&input[sent..]).unwrap(); }
                if sent == input.len() && !closed { c.close(); closed = true; }
                if c.can_recv() { let n = c.recv_slice(&mut tmp).unwrap(); received.extend_from_slice(&tmp[..n]); }
            }
            if !completed {
                let server = sockets.get_mut::<tcp::Socket>(server);
                // Never relay before handshake completion. Continue after half-close.
                if matches!(server.state(), tcp::State::Established | tcp::State::CloseWait | tcp::State::FinWait1 | tcp::State::FinWait2) {
                    completed = relay.step(&mut StackEndpoint(server),&mut upstream,true).unwrap() == Step::Complete;
                }
            }
            if completed && received.len() == response.len() { break; }
        }
        assert!(completed && upstream.fin && closed);
        assert_eq!(upstream.received,input);
        assert_eq!(received,response);
    }

    #[test]
    fn ipv4_stack_to_upstream_relay() { relay_exchange(IpAddress::v4(127,0,0,1),8); }
    #[test]
    fn ipv6_stack_to_upstream_relay() { relay_exchange(IpAddress::v6(0,0,0,0,0,0,0,1),128); }
}
