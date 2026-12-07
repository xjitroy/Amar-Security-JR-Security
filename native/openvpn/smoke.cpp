#include "transport.hpp"
#include <iostream>

using namespace amar::ovpn;
struct RejectAll final : Callbacks {
    int sockets = 0, relays = 0, closes = 0;
    bool protect(int, const std::string&, bool) override { ++sockets; return false; }
    bool new_tun() override { return false; }
    bool address(const std::string&, int, bool) override { return false; }
    bool mtu(int) override { return false; }
    int establish_packet_relay() override { ++relays; return -1; }
    void link_state(bool) override {}
    void close_gate() override { ++closes; }
};
int main() {
    const std::string bad = "client\ndev tun\nproto udp\nremote 127.0.0.1 1194\n";
    if (evaluate(bad).valid) return 1;
    // A real upstream parser must reject the malformed configuration, even
    // with a superficially acceptable server-role directive.
    const std::string malformed = "client\ndev tun\nremote-cert-tls server\nremote\n";
    if (evaluate(malformed).valid) return 2;
    RejectAll cb;
    Session s(cb);
    if (s.run(bad, "", "") != Result::invalid || cb.sockets || cb.relays || !cb.closes) return 3;
    if (s.run(bad, "", "") != Result::busy) return 4;
    std::cout << "OpenVPN core linked; profile rejection and one-shot session checks passed\n";
    return 0;
}
