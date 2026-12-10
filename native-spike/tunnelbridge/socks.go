// Minimal SOCKS5 server (RFC 1928, no-auth) fronting a wireguard-go
// netstack. The Rust inspection engine (acp-net) connects here so
// inspected flows egress inside the active tunnel (WireGuard or
// OpenVPN). Listens on 127.0.0.1 only.

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

type socksServer struct {
	ns       *netstack.Net
	listener net.Listener
	port     int

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed atomic.Bool
	wg     sync.WaitGroup

	bytesUp   atomic.Int64
	bytesDown atomic.Int64
}

func startSocksServer(ns *netstack.Net) (*socksServer, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	s := &socksServer{
		ns:       ns,
		listener: listener,
		port:     port,
		conns:    make(map[net.Conn]struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *socksServer) close() {
	if s.closed.Swap(true) {
		return
	}
	s.listener.Close()
	s.mu.Lock()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *socksServer) track(c net.Conn) {
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
}

func (s *socksServer) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *socksServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.track(conn)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.untrack(conn)
			defer conn.Close()
			s.handle(conn)
		}()
	}
}

func (s *socksServer) handle(conn net.Conn) {
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	if header[0] != 0x05 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
		}
	}
	if !hasNoAuth {
		conn.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[0] != 0x05 {
		return
	}
	cmd := req[1]
	atyp := req[3]
	addr, port, err := readSocksAddr(conn, atyp)
	var domErr *domainAddr
	if err != nil && !errors.As(err, &domErr) {
		writeSocksReply(conn, 0x01, netip.AddrPort{})
		return
	}
	conn.SetDeadline(time.Time{})

	switch cmd {
	case 0x01: // CONNECT
		s.handleConnect(conn, addr, port, err)
	case 0x03: // UDP ASSOCIATE
		s.handleUDPAssociate(conn)
	default:
		writeSocksReply(conn, 0x07, netip.AddrPort{})
	}
}

func readSocksAddr(conn net.Conn, atyp byte) (netip.Addr, uint16, error) {
	switch atyp {
	case 0x01:
		buf := make([]byte, 4+2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return netip.Addr{}, 0, err
		}
		return netip.AddrFrom4([4]byte(buf[0:4])), binary.BigEndian.Uint16(buf[4:6]), nil
	case 0x04:
		buf := make([]byte, 16+2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return netip.Addr{}, 0, err
		}
		return netip.AddrFrom16([16]byte(buf[0:16])), binary.BigEndian.Uint16(buf[16:18]), nil
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return netip.Addr{}, 0, err
		}
		buf := make([]byte, int(lenBuf[0])+2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return netip.Addr{}, 0, err
		}
		// Domain targets resolve through the tunnel DNS (netstack).
		return netip.Addr{}, binary.BigEndian.Uint16(buf[len(buf)-2:]), &domainAddr{name: string(buf[:len(buf)-2])}
	default:
		return netip.Addr{}, 0, errors.New("unsupported atyp")
	}
}

type domainAddr struct{ name string }

func (d *domainAddr) Error() string { return "domain:" + d.name }

func (s *socksServer) resolve(addr netip.Addr, port uint16, err error) (netip.AddrPort, error) {
	if err != nil {
		var dom *domainAddr
		if errors.As(err, &dom) {
			addrs, lerr := s.ns.LookupHost(dom.name)
			if lerr != nil || len(addrs) == 0 {
				return netip.AddrPort{}, fmt.Errorf("lookup %s: %v", dom.name, lerr)
			}
			ip, perr := netip.ParseAddr(addrs[0])
			if perr != nil {
				return netip.AddrPort{}, perr
			}
			return netip.AddrPortFrom(ip, port), nil
		}
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr, port), nil
}

func writeSocksReply(conn net.Conn, rep byte, bound netip.AddrPort) {
	reply := []byte{0x05, rep, 0x00}
	if bound.IsValid() && bound.Addr().Is4() {
		reply = append(reply, 0x01)
		b := bound.Addr().As4()
		reply = append(reply, b[:]...)
	} else if bound.IsValid() {
		reply = append(reply, 0x04)
		b := bound.Addr().As16()
		reply = append(reply, b[:]...)
	} else {
		reply = append(reply, 0x01, 0, 0, 0, 0)
	}
	port := uint16(0)
	if bound.IsValid() {
		port = bound.Port()
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	reply = append(reply, p[:]...)
	conn.Write(reply)
}

func (s *socksServer) handleConnect(client net.Conn, addr netip.Addr, port uint16, addrErr error) {
	target, err := s.resolve(addr, port, addrErr)
	if err != nil {
		writeSocksReply(client, 0x04, netip.AddrPort{})
		return
	}
	remote, err := s.ns.DialTCPAddrPort(target)
	if err != nil {
		writeSocksReply(client, 0x05, netip.AddrPort{})
		return
	}
	defer remote.Close()
	writeSocksReply(client, 0x00, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0))

	done := make(chan struct{}, 2)
	go func() {
		n, _ := io.Copy(remote, client)
		s.bytesUp.Add(n)
		remote.CloseWrite()
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(client, remote)
		s.bytesDown.Add(n)
		if tc, ok := client.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	// Give the other direction a brief chance to flush, then close.
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

// UDP ASSOCIATE: one relay socket per association; each distinct
// target gets its own netstack UDP conn so replies demux cleanly.
func (s *socksServer) handleUDPAssociate(control net.Conn) {
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		writeSocksReply(control, 0x01, netip.AddrPort{})
		return
	}
	defer relay.Close()
	bound := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}),
		uint16(relay.LocalAddr().(*net.UDPAddr).Port))
	writeSocksReply(control, 0x00, bound)

	// Association ends when the control connection closes.
	ctrlDone := make(chan struct{})
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := control.Read(buf); err != nil {
				close(ctrlDone)
				relay.Close()
				return
			}
		}
	}()

	type targetConn struct {
		conn     *gonet.UDPConn
		lastSeen time.Time
	}
	targets := make(map[netip.AddrPort]*targetConn)
	var mu sync.Mutex
	var clientAddr *net.UDPAddr

	buf := make([]byte, 65535)
	for {
		relay.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, from, err := relay.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctrlDone:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				// Prune idle target conns.
				mu.Lock()
				for k, tc := range targets {
					if time.Since(tc.lastSeen) > 60*time.Second {
						tc.conn.Close()
						delete(targets, k)
					}
				}
				mu.Unlock()
				continue
			}
			return
		}
		if n < 4 || buf[2] != 0x00 {
			continue // fragmented or malformed: drop
		}
		clientAddr = from
		target, payload, ok := parseUDPDatagram(buf[:n])
		if !ok {
			continue
		}
		s.bytesUp.Add(int64(len(payload)))
		mu.Lock()
		tc, exists := targets[target]
		if !exists {
			dialed, derr := s.ns.DialUDPAddrPort(netip.AddrPort{}, target)
			if derr != nil {
				mu.Unlock()
				continue
			}
			tc = &targetConn{conn: dialed, lastSeen: time.Now()}
			targets[target] = tc
			go func(tgt netip.AddrPort, c *gonet.UDPConn) {
				rbuf := make([]byte, 65535)
				for {
					c.SetReadDeadline(time.Now().Add(90 * time.Second))
					rn, rerr := c.Read(rbuf)
					if rerr != nil {
						return
					}
					s.bytesDown.Add(int64(rn))
					mu.Lock()
					ca := clientAddr
					mu.Unlock()
					if ca == nil {
						continue
					}
					wrapped := wrapUDPDatagram(tgt, rbuf[:rn])
					relay.WriteToUDP(wrapped, ca)
				}
			}(target, dialed)
		}
		tc.lastSeen = time.Now()
		mu.Unlock()
		tc.conn.Write(payload)
	}
}

func parseUDPDatagram(data []byte) (netip.AddrPort, []byte, bool) {
	if len(data) < 4 {
		return netip.AddrPort{}, nil, false
	}
	atyp := data[3]
	rest := data[4:]
	switch atyp {
	case 0x01:
		if len(rest) < 6 {
			return netip.AddrPort{}, nil, false
		}
		ip := netip.AddrFrom4([4]byte(rest[0:4]))
		port := binary.BigEndian.Uint16(rest[4:6])
		return netip.AddrPortFrom(ip, port), rest[6:], true
	case 0x04:
		if len(rest) < 18 {
			return netip.AddrPort{}, nil, false
		}
		ip := netip.AddrFrom16([16]byte(rest[0:16]))
		port := binary.BigEndian.Uint16(rest[16:18])
		return netip.AddrPortFrom(ip, port), rest[18:], true
	default:
		return netip.AddrPort{}, nil, false
	}
}

func wrapUDPDatagram(target netip.AddrPort, payload []byte) []byte {
	out := []byte{0x00, 0x00, 0x00}
	if target.Addr().Is4() {
		out = append(out, 0x01)
		b := target.Addr().As4()
		out = append(out, b[:]...)
	} else {
		out = append(out, 0x04)
		b := target.Addr().As16()
		out = append(out, b[:]...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], target.Port())
	out = append(out, p[:]...)
	out = append(out, payload...)
	return out
}
