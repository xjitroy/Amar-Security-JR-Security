#pragma once
#include <string>
#include <memory>
#include <mutex>
#include <atomic>

namespace amar::ovpn {
// Only a packet relay descriptor controlled by the caller is transferred to
// OpenVPN. Never transfer an unrestricted Android TUN directly to this API.
struct Callbacks {
    virtual ~Callbacks() = default;
    virtual bool protect(int socket, const std::string& remote, bool ipv6) = 0;
    virtual bool new_tun() = 0;
    virtual bool address(const std::string&, int prefix, bool ipv6) = 0;
    virtual bool mtu(int value) = 0;
    virtual int establish_packet_relay() = 0;
    virtual void link_state(bool connected) = 0;
    virtual void close_gate() = 0;
};
enum class Result : int { closed = 0, invalid = 1, credentials_required = 2, failed = 3, busy = 4 };
struct Evaluation { bool valid = false; bool credentials = false; };
Evaluation evaluate(const std::string& profile);
class Session {
public:
    explicit Session(Callbacks& callbacks);
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;
    Result run(const std::string& profile, const std::string& user, const std::string& password);
    void stop();
private:
    class Client;
    Callbacks& callbacks_;
    std::mutex mutex_;
    std::shared_ptr<Client> client_;
    std::atomic<bool> used_{false};
    std::atomic<bool> stopping_{false};
};
}
