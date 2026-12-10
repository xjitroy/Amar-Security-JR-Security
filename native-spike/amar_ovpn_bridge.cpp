// Amar Security — OpenVPN3 JNI bridge (VPN Mode, v2.1).
//
// Embeds the OpenVPN3 core ClientAPI (AGPL-3.0-only WITH
// openvpn3-openssl-exception; see LICENSES.md) behind a small JNI
// surface used by com.appcontrol.pro.v2.vpnmode.OpenVpnNative:
//
//   nativeStart(config, username, password, callback) -> JSON status
//       Blocks until the session ends. All TunBuilder callbacks,
//       socket protection, events and logs are forwarded to the Kotlin
//       callback object (VpnModeService), which owns the Android
//       VpnService.Builder and the TUN fd.
//   nativeStop()  -> request disconnect (callable from any thread)
//   nativeStats() -> JSON {bytes_in, bytes_out, packets_in, packets_out}
//   nativeVersion() -> core version string
//
// The Kotlin callback must implement (exact names/signatures):
//   fun ovpnProtectSocket(fd: Int): Boolean
//   fun ovpnEvent(name: String, info: String, error: Boolean, fatal: Boolean)
//   fun ovpnLog(text: String)
//   fun ovpnTunNew(): Boolean
//   fun ovpnTunSetRemoteAddress(address: String, ipv6: Boolean): Boolean
//   fun ovpnTunAddAddress(address: String, prefix: Int, gateway: String, ipv6: Boolean): Boolean
//   fun ovpnTunRerouteGw(ipv4: Boolean, ipv6: Boolean): Boolean
//   fun ovpnTunAddRoute(address: String, prefix: Int, ipv6: Boolean): Boolean
//   fun ovpnTunExcludeRoute(address: String, prefix: Int, ipv6: Boolean): Boolean
//   fun ovpnTunAddDnsServer(address: String): Boolean
//   fun ovpnTunSetMtu(mtu: Int): Boolean
//   fun ovpnTunSetSessionName(name: String): Boolean
//   fun ovpnTunSetAllowFamily(af: Int, allow: Boolean): Boolean
//   fun ovpnTunEstablish(): Int
//   fun ovpnTunTeardown(disconnect: Boolean)

#include <jni.h>
#include <android/log.h>

#include <atomic>
#include <mutex>
#include <string>
#include <vector>

#include "client/ovpncli.hpp"

#define LOG_TAG "AmarOvpn"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

using namespace openvpn;

namespace {

JavaVM *g_vm = nullptr;
std::mutex g_client_mutex;
class AmarOvpnClient;
AmarOvpnClient *g_client = nullptr;

// Attach the current thread to the JVM when needed; detach on scope exit
// only when we attached it.
struct JniEnv {
    JNIEnv *env = nullptr;
    bool attached = false;

    JniEnv() {
        if (g_vm == nullptr) return;
        jint rc = g_vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6);
        if (rc == JNI_EDETACHED) {
            if (g_vm->AttachCurrentThread(&env, nullptr) == JNI_OK) {
                attached = true;
            } else {
                env = nullptr;
            }
        } else if (rc != JNI_OK) {
            env = nullptr;
        }
    }

    ~JniEnv() {
        if (attached && g_vm != nullptr) {
            g_vm->DetachCurrentThread();
        }
    }

    JNIEnv *operator->() const { return env; }
    explicit operator bool() const { return env != nullptr; }
};

std::string jstringToStd(JNIEnv *env, jstring value) {
    if (value == nullptr) return std::string();
    const char *chars = env->GetStringUTFChars(value, nullptr);
    if (chars == nullptr) return std::string();
    std::string out(chars);
    env->ReleaseStringUTFChars(value, chars);
    return out;
}

class AmarOvpnClient : public ClientAPI::OpenVPNClient {
  public:
    explicit AmarOvpnClient(jobject callbackGlobal) : callback_(callbackGlobal) {}

    ~AmarOvpnClient() override {
        JniEnv jni;
        if (jni && callback_ != nullptr) {
            jni->DeleteGlobalRef(callback_);
            callback_ = nullptr;
        }
    }

    // -- ClientAPI::OpenVPNClient -------------------------------------------

    bool socket_protect(openvpn_io::detail::socket_type socket, std::string /*remote*/,
                        bool /*ipv6*/) override {
        return callBool("ovpnProtectSocket", "(I)Z", static_cast<jint>(socket));
    }

    void event(const ClientAPI::Event &e) override {
        JniEnv jni;
        if (!jni) return;
        jmethodID mid = method(jni.env, "ovpnEvent", "(Ljava/lang/String;Ljava/lang/String;ZZ)V");
        if (mid == nullptr) return;
        jstring name = jni->NewStringUTF(e.name.c_str());
        jstring info = jni->NewStringUTF(e.info.c_str());
        jni->CallVoidMethod(callback_, mid, name, info,
                            e.error ? JNI_TRUE : JNI_FALSE,
                            e.fatal ? JNI_TRUE : JNI_FALSE);
        jni->DeleteLocalRef(name);
        jni->DeleteLocalRef(info);
        clearException(jni.env);
    }

    void log(const ClientAPI::LogInfo &info) override {
        JniEnv jni;
        if (!jni) return;
        jmethodID mid = method(jni.env, "ovpnLog", "(Ljava/lang/String;)V");
        if (mid == nullptr) return;
        jstring text = jni->NewStringUTF(info.text.c_str());
        jni->CallVoidMethod(callback_, mid, text);
        jni->DeleteLocalRef(text);
        clearException(jni.env);
    }

    void acc_event(const ClientAPI::AppCustomControlMessageEvent &) override {}

    bool pause_on_connection_timeout() override { return false; }

    void external_pki_cert_request(ClientAPI::ExternalPKICertRequest &req) override {
        req.error = true;
        req.errorText = "External PKI not supported";
    }

    void external_pki_sign_request(ClientAPI::ExternalPKISignRequest &req) override {
        req.error = true;
        req.errorText = "External PKI not supported";
    }

    // -- TunBuilderBase ------------------------------------------------------

    bool tun_builder_new() override {
        return callBool("ovpnTunNew", "()Z");
    }

    bool tun_builder_set_layer(int layer) override {
        return layer == 3; // TUN only
    }

    bool tun_builder_set_remote_address(const std::string &address, bool ipv6) override {
        return callBoolStrBool("ovpnTunSetRemoteAddress", address, ipv6);
    }

    bool tun_builder_add_address(const std::string &address, int prefix_length,
                                 const std::string &gateway, bool ipv6, bool /*net30*/) override {
        JniEnv jni;
        if (!jni) return false;
        jmethodID mid = method(jni.env, "ovpnTunAddAddress",
                               "(Ljava/lang/String;ILjava/lang/String;Z)Z");
        if (mid == nullptr) return false;
        jstring addr = jni->NewStringUTF(address.c_str());
        jstring gw = jni->NewStringUTF(gateway.c_str());
        jboolean result = jni->CallBooleanMethod(
            callback_, mid, addr, static_cast<jint>(prefix_length), gw,
            ipv6 ? JNI_TRUE : JNI_FALSE);
        jni->DeleteLocalRef(addr);
        jni->DeleteLocalRef(gw);
        clearException(jni.env);
        return result == JNI_TRUE;
    }

    bool tun_builder_set_route_metric_default(int /*metric*/) override { return true; }

    bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned int /*flags*/) override {
        JniEnv jni;
        if (!jni) return false;
        jmethodID mid = method(jni.env, "ovpnTunRerouteGw", "(ZZ)Z");
        if (mid == nullptr) return false;
        jboolean result = jni->CallBooleanMethod(callback_, mid,
                                                 ipv4 ? JNI_TRUE : JNI_FALSE,
                                                 ipv6 ? JNI_TRUE : JNI_FALSE);
        clearException(jni.env);
        return result == JNI_TRUE;
    }

    bool tun_builder_add_route(const std::string &address, int prefix_length,
                               int /*metric*/, bool ipv6) override {
        return callBoolRoute("ovpnTunAddRoute", address, prefix_length, ipv6);
    }

    bool tun_builder_exclude_route(const std::string &address, int prefix_length,
                                   int /*metric*/, bool ipv6) override {
        return callBoolRoute("ovpnTunExcludeRoute", address, prefix_length, ipv6);
    }

    bool tun_builder_set_dns_options(const DnsOptions &dns) override {
        bool ok = true;
        for (const auto &[priority, server] : dns.servers) {
            (void)priority;
            for (const auto &address : server.addresses) {
                if (!address.address.empty()) {
                    ok = callBoolStr("ovpnTunAddDnsServer", address.address) && ok;
                }
            }
        }
        return ok;
    }

    bool tun_builder_set_mtu(int mtu) override {
        return callBool("ovpnTunSetMtu", "(I)Z", static_cast<jint>(mtu));
    }

    bool tun_builder_set_session_name(const std::string &name) override {
        return callBoolStr("ovpnTunSetSessionName", name);
    }

    bool tun_builder_add_proxy_bypass(const std::string &) override { return true; }
    bool tun_builder_set_proxy_auto_config_url(const std::string &) override { return true; }
    bool tun_builder_set_proxy_http(const std::string &, int) override { return true; }
    bool tun_builder_set_proxy_https(const std::string &, int) override { return true; }
    bool tun_builder_add_wins_server(const std::string &) override { return true; }

    bool tun_builder_set_allow_family(int af, bool allow) override {
        JniEnv jni;
        if (!jni) return false;
        jmethodID mid = method(jni.env, "ovpnTunSetAllowFamily", "(IZ)Z");
        if (mid == nullptr) return false;
        jboolean result = jni->CallBooleanMethod(callback_, mid, static_cast<jint>(af),
                                                 allow ? JNI_TRUE : JNI_FALSE);
        clearException(jni.env);
        return result == JNI_TRUE;
    }

    bool tun_builder_set_allow_local_dns(bool /*allow*/) override { return true; }

    int tun_builder_establish() override {
        JniEnv jni;
        if (!jni) return -1;
        jmethodID mid = method(jni.env, "ovpnTunEstablish", "()I");
        if (mid == nullptr) return -1;
        jint fd = jni->CallIntMethod(callback_, mid);
        clearException(jni.env);
        return static_cast<int>(fd);
    }

    bool tun_builder_persist() override { return false; }

    std::vector<std::string> tun_builder_get_local_networks(bool /*ipv6*/) override {
        return {};
    }

    void tun_builder_establish_lite() override {}

    void tun_builder_teardown(bool disconnect) override {
        JniEnv jni;
        if (!jni) return;
        jmethodID mid = method(jni.env, "ovpnTunTeardown", "(Z)V");
        if (mid == nullptr) return;
        jni->CallVoidMethod(callback_, mid, disconnect ? JNI_TRUE : JNI_FALSE);
        clearException(jni.env);
    }

  private:
    jobject callback_ = nullptr;

    jmethodID method(JNIEnv *env, const char *name, const char *sig) {
        jclass cls = env->GetObjectClass(callback_);
        if (cls == nullptr) return nullptr;
        jmethodID mid = env->GetMethodID(cls, name, sig);
        env->DeleteLocalRef(cls);
        if (mid == nullptr) {
            LOGE("callback method missing: %s %s", name, sig);
            clearException(env);
        }
        return mid;
    }

    static void clearException(JNIEnv *env) {
        if (env->ExceptionCheck()) {
            env->ExceptionDescribe();
            env->ExceptionClear();
        }
    }

    bool callBool(const char *name, const char *sig) {
        JniEnv jni;
        if (!jni) return false;
        jmethodID mid = method(jni.env, name, sig);
        if (mid == nullptr) return false;
        jboolean result = jni->CallBooleanMethod(callback_, mid);
        clearException(jni.env);
        return result == JNI_TRUE;
    }

    bool callBool(const char *name, const char *sig, jint arg) {
        JniEnv jni;
        if (!jni) return false;
        jmethodID mid = method(jni.env, name, sig);
        if (mid == nullptr) return false;
        jboolean result = jni->CallBooleanMethod(callback_, mid, arg);
        clearException(jni.env);
        return result == JNI_TRUE;
    }

    bool callBoolStr(const char *name, const std::string &value) {
        JniEnv jni;
        if (!jni) return false;
        jmethodID mid = method(jni.env, name, "(Ljava/lang/String;)Z");
        if (mid == nullptr) return false;
        jstring str = jni->NewStringUTF(value.c_str());
        jboolean result = jni->CallBooleanMethod(callback_, mid, str);
        jni->DeleteLocalRef(str);
        clearException(jni.env);
        return result == JNI_TRUE;
    }

    bool callBoolStrBool(const char *name, const std::string &value, bool flag) {
        JniEnv jni;
        if (!jni) return false;
        jmethodID mid = method(jni.env, name, "(Ljava/lang/String;Z)Z");
        if (mid == nullptr) return false;
        jstring str = jni->NewStringUTF(value.c_str());
        jboolean result = jni->CallBooleanMethod(callback_, mid, str,
                                                 flag ? JNI_TRUE : JNI_FALSE);
        jni->DeleteLocalRef(str);
        clearException(jni.env);
        return result == JNI_TRUE;
    }

    bool callBoolRoute(const char *name, const std::string &address, int prefix, bool ipv6) {
        JniEnv jni;
        if (!jni) return false;
        jmethodID mid = method(jni.env, name, "(Ljava/lang/String;IZ)Z");
        if (mid == nullptr) return false;
        jstring str = jni->NewStringUTF(address.c_str());
        jboolean result = jni->CallBooleanMethod(callback_, mid, str,
                                                 static_cast<jint>(prefix),
                                                 ipv6 ? JNI_TRUE : JNI_FALSE);
        jni->DeleteLocalRef(str);
        clearException(jni.env);
        return result == JNI_TRUE;
    }
};

std::string jsonEscape(const std::string &value) {
    std::string out;
    for (char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

} // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *) {
    g_vm = vm;
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_appcontrol_pro_v2_vpnmode_OpenVpnNative_nativeStart(
    JNIEnv *env, jobject /*thiz*/, jstring config, jstring username,
    jstring password, jobject callback) {
    std::string configText = jstringToStd(env, config);
    std::string user = jstringToStd(env, username);
    std::string pass = jstringToStd(env, password);
    jobject callbackGlobal = env->NewGlobalRef(callback);
    if (callbackGlobal == nullptr) {
        return env->NewStringUTF("{\"error\":true,\"message\":\"callback global ref failed\"}");
    }

    auto *client = new AmarOvpnClient(callbackGlobal);
    {
        std::lock_guard<std::mutex> lock(g_client_mutex);
        if (g_client != nullptr) {
            delete client;
            return env->NewStringUTF("{\"error\":true,\"message\":\"session already running\"}");
        }
        g_client = client;
    }

    ClientAPI::Config cfg;
    cfg.content = configText;
    cfg.guiVersion = "AmarSecurity 2.1";
    cfg.connTimeout = 0; // engine enforces its own per-attempt timeout
    cfg.tunPersist = false;
    cfg.retryOnAuthFailed = false;
    cfg.googleDnsFallback = true;
    // VPN Gate profiles are old; allow legacy TLS cert profile fallback.
    cfg.tlsCertProfileOverride = "legacy-default";

    ClientAPI::EvalConfig eval = client->eval_config(cfg);
    std::string resultJson;
    if (eval.error) {
        resultJson = "{\"error\":true,\"message\":\"" + jsonEscape(eval.message) + "\"}";
    } else {
        if (!user.empty() || eval.autologin == false) {
            ClientAPI::ProvideCreds creds;
            creds.username = user;
            creds.password = pass;
            ClientAPI::Status credStatus = client->provide_creds(creds);
            if (credStatus.error) {
                resultJson = "{\"error\":true,\"message\":\"" +
                             jsonEscape(credStatus.message) + "\"}";
            }
        }
        if (resultJson.empty()) {
            ClientAPI::Status status = client->connect();
            resultJson = std::string("{\"error\":") + (status.error ? "true" : "false") +
                         ",\"message\":\"" + jsonEscape(status.message) + "\"}";
        }
    }

    {
        std::lock_guard<std::mutex> lock(g_client_mutex);
        if (g_client == client) g_client = nullptr;
    }
    delete client;
    return env->NewStringUTF(resultJson.c_str());
}

extern "C" JNIEXPORT void JNICALL
Java_com_appcontrol_pro_v2_vpnmode_OpenVpnNative_nativeStop(JNIEnv *, jobject) {
    std::lock_guard<std::mutex> lock(g_client_mutex);
    if (g_client != nullptr) {
        g_client->stop();
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_appcontrol_pro_v2_vpnmode_OpenVpnNative_nativeStats(JNIEnv *env, jobject) {
    long long bytesIn = 0, bytesOut = 0, packetsIn = 0, packetsOut = 0;
    {
        std::lock_guard<std::mutex> lock(g_client_mutex);
        if (g_client != nullptr) {
            ClientAPI::InterfaceStats tun = g_client->tun_stats();
            bytesIn = tun.bytesIn;
            bytesOut = tun.bytesOut;
            packetsIn = tun.packetsIn;
            packetsOut = tun.packetsOut;
        }
    }
    char buf[256];
    snprintf(buf, sizeof(buf),
             "{\"bytes_in\":%lld,\"bytes_out\":%lld,\"packets_in\":%lld,\"packets_out\":%lld}",
             bytesIn, bytesOut, packetsIn, packetsOut);
    return env->NewStringUTF(buf);
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_appcontrol_pro_v2_vpnmode_OpenVpnNative_nativeVersion(JNIEnv *env, jobject) {
    std::string version = "OpenVPN3 core ";
    version += ClientAPI::OpenVPNClientHelper::platform();
    return env->NewStringUTF(version.c_str());
}
