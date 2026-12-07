//! Host-only isolated TCP qualification. No Android linking, sockets to the
//! internet, privileged operations, or user packet capture.
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    use smoltcp::iface::{Config, Interface, SocketSet};
    use smoltcp::phy::{Loopback, Medium};
    use smoltcp::socket::tcp;
    use smoltcp::time::Instant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

    // Synthetic bytes only. Exercise the mature TCP state machine rather than
    // building an ad-hoc handshake in the Android VPN worker.
    fn exchange(address: IpAddress, prefix: u8, half_close: bool) {
        const SIZE: usize = 8192;
        const BUFFER: usize = 1024;
        let mut device = Loopback::new(Medium::Ip);
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 0x4153_5443; // Deterministic test only.
        let mut iface = Interface::new(config, &mut device, Instant::from_millis(0));
        iface.update_ip_addrs(|addresses| {
            addresses.push(IpCidr::new(address, prefix)).unwrap();
        });
        let socket = || {
            tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; BUFFER]),
                tcp::SocketBuffer::new(vec![0; BUFFER]),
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
                if s.can_recv() {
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
        exchange(IpAddress::v4(127, 0, 0, 1), 8, false);
    }

    #[test]
    fn ipv4_half_close_keeps_reverse_stream_open() {
        exchange(IpAddress::v4(127, 0, 0, 1), 8, true);
    }

    #[test]
    fn ipv6_half_close_keeps_reverse_stream_open() {
        exchange(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 128, true);
    }

    #[test]
    fn ipv6_bidirectional_bounded_buffers() {
        exchange(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 128, false);
    }
}
