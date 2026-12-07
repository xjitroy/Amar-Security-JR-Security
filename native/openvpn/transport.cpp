#include "transport.hpp"
#include <client/ovpncli.hpp>
#include <algorithm>
#include <cctype>
#include <sstream>

namespace amar::ovpn {
namespace api = openvpn::ClientAPI;

// Defence in depth: reject profiles that do not explicitly use server role
// verification. The Kotlin directory preflight provides the complete narrow
// directive/endpoint allowlist; callers must pass its validated candidates.
static bool server_role(const std::string& profile) {
    if (profile.empty() || profile.size() > 65536 || profile.find('\0') != std::string::npos)
        return false;
    std::istringstream stream(profile);
    std::string line;
    bool inline_block = false;
    bool found = false;
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto at = line.find_first_not_of(" \t");
        if (at == std::string::npos) continue;
        line.erase(0, at);
        if (line.front() == '<') {
            inline_block = line.size() > 1 && line[1] != '/';
            continue;
        }
        if (!inline_block) {
            std::istringstream tokens(line);
            std::string directive, value, extra;
            if (tokens >> directive >> value && directive == "remote-cert-tls" &&
                value == "server" && !(tokens >> extra)) found = true;
        }
    }
    return found;
}
static api::Config configuration(const std::string& profile) {
    api::Config cfg;
    cfg.content = profile;
    cfg.guiVersion = "AmarSecurity OpenVPN qualification";
    cfg.allowUnusedAddrFamilies = "no";
    cfg.compressionMode = "no";
    cfg.tlsVersionMinOverride = "tls_1_2";
    cfg.tlsCertProfileOverride = "preferred";
    cfg.enableLegacyAlgorithms = false;
    cfg.allowLocalLanAccess = false;
    cfg.tunPersist = false;
    cfg.connTimeout = 20;
    cfg.retryOnAuthFailed = false;
    return cfg;
}
Evaluation evaluate(const std::string& profile) {
    if (!server_role(profile)) return {};
    try {
        api::OpenVPNClientHelper helper;
        auto cfg = configuration(profile);
        auto e = helper.eval_config(cfg);
        std::fill(cfg.content.begin(), cfg.content.end(), '\0');
        return {!e.error && !e.externalPki && !e.privateKeyPasswordRequired &&
                e.staticChallenge.empty(), !e.autologin};
    } catch (...) { return {}; }
}
class Session::Client final : public api::OpenVPNClient {
    Callbacks& cb_;
public:
    explicit Client(Callbacks& cb) : cb_(cb) {}
    bool socket_protect(openvpn_io::detail::socket_type fd, std::string remote, bool ipv6) override {
        return cb_.protect(static_cast<int>(fd), remote, ipv6);
    }
    bool tun_builder_new() override { cb_.close_gate(); return cb_.new_tun(); }
    bool tun_builder_set_layer(int layer) override { return layer == 3; }
    bool tun_builder_set_remote_address(const std::string&, bool) override { return true; }
    bool tun_builder_add_address(const std::string& ip, int prefix,
                                 const std::string&, bool ipv6, bool) override {
        if (prefix < 0 || prefix > (ipv6 ? 128 : 32)) return false;
        return cb_.address(ip, prefix, ipv6);
    }
    // The enclosing Android service must enforce full routes. Server-pushed
    // routes and DNS never directly alter Android's Builder.
    bool tun_builder_reroute_gw(bool, bool, unsigned int) override { return true; }
    bool tun_builder_add_route(const std::string&, int, int, bool) override { return true; }
    bool tun_builder_exclude_route(const std::string&, int, int, bool) override { return false; }
    bool tun_builder_set_dns_options(const openvpn::DnsOptions&) override { return true; }
    bool tun_builder_set_mtu(int mtu) override { return mtu >= 576 && mtu <= 1500 && cb_.mtu(mtu); }
    bool tun_builder_set_session_name(const std::string&) override { return true; }
    bool tun_builder_set_allow_family(int, bool) override { return true; }
    int tun_builder_establish() override { return cb_.establish_packet_relay(); }
    void tun_builder_teardown(bool) override { cb_.close_gate(); }
    bool pause_on_connection_timeout() override { return false; }
    void event(const api::Event& e) override {
        if (e.name == "CONNECTED" && !e.error && !e.fatal) {
            // TLS established is NOT exit-country or application gate approval.
            cb_.link_state(true);
        } else if (e.error || e.fatal || e.name == "DISCONNECTED" ||
                   e.name == "RECONNECTING" || e.name == "CONNECTING") {
            cb_.close_gate(); cb_.link_state(false);
        }
    }
    void acc_event(const api::AppCustomControlMessageEvent&) override {}
    void log(const api::LogInfo&) override {} // no provider credentials or endpoints in logs
    void external_pki_cert_request(api::ExternalPKICertRequest& r) override { r.error = true; }
    void external_pki_sign_request(api::ExternalPKISignRequest& r) override { r.error = true; }
};
Session::Session(Callbacks& callbacks) : callbacks_(callbacks) {}
Session::~Session() { stop(); }
Result Session::run(const std::string& profile, const std::string& user, const std::string& password) {
    if (used_.exchange(true)) return Result::busy;
    callbacks_.close_gate();
    auto clear = [this] {
        callbacks_.close_gate();
        callbacks_.link_state(false);
        std::lock_guard<std::mutex> lock(mutex_);
        client_.reset();
    };
    if (!server_role(profile)) return Result::invalid;
    try {
        auto c = std::make_shared<Client>(callbacks_);
        auto cfg = configuration(profile);
        auto e = c->eval_config(cfg);
        std::fill(cfg.content.begin(), cfg.content.end(), '\0');
        if (e.error || e.externalPki || e.privateKeyPasswordRequired || !e.staticChallenge.empty())
            return Result::invalid;
        if (!e.autologin) {
            if (user.empty() || password.empty() || user.size() > 256 || password.size() > 256)
                return Result::credentials_required;
            api::ProvideCreds credentials;
            credentials.username = user; credentials.password = password;
            auto status = c->provide_creds(credentials);
            std::fill(credentials.password.begin(), credentials.password.end(), '\0');
            if (status.error) return Result::failed;
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (stopping_.load()) return Result::closed;
            client_ = c;
        }
        auto result = c->connect();
        clear();
        return result.error ? Result::failed : Result::closed;
    } catch (...) { clear(); return Result::failed; }
}
void Session::stop() {
    stopping_.store(true);
    callbacks_.close_gate();
    std::shared_ptr<Client> c;
    { std::lock_guard<std::mutex> lock(mutex_); c = client_; }
    if (c) { try { c->stop(); } catch (...) {} }
}
}
