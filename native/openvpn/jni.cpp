#include "transport.hpp"
#include <jni.h>
#include <memory>
#include <atomic>
#include <mutex>
#include <algorithm>

using namespace amar::ovpn;
namespace {
class AndroidCallbacks final : public Callbacks {
    JavaVM* vm_;
    jobject callback_;
    jclass cls_;
    template<typename T, typename F> T invoke(T fallback, F&& f) {
        JNIEnv* env = nullptr;
        bool attach = vm_->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) == JNI_EDETACHED;
        if (attach && vm_->AttachCurrentThread(&env, nullptr) != JNI_OK) return fallback;
        if (!env) return fallback;
        T result = fallback;
        if (env->PushLocalFrame(8) == JNI_OK) {
            result = f(env);
            if (env->ExceptionCheck()) { env->ExceptionClear(); result = fallback; }
            env->PopLocalFrame(nullptr);
        } else if (env->ExceptionCheck()) env->ExceptionClear();
        if (attach) vm_->DetachCurrentThread();
        return result;
    }
    bool call0(const char* method) {
        return invoke<bool>(false, [&](JNIEnv* e) {
            auto id = e->GetMethodID(cls_, method, "()Z");
            return id && e->CallBooleanMethod(callback_, id) == JNI_TRUE;
        });
    }
public:
    AndroidCallbacks(JNIEnv* env, jobject cb) : vm_(nullptr),
        callback_(env->NewGlobalRef(cb)), cls_(nullptr) {
        env->GetJavaVM(&vm_);
        auto local = env->GetObjectClass(cb);
        cls_ = static_cast<jclass>(env->NewGlobalRef(local));
        env->DeleteLocalRef(local);
    }
    bool valid() const { return vm_ && callback_ && cls_; }
    ~AndroidCallbacks() override {
        if (!vm_) return;
        invoke<bool>(false, [&](JNIEnv* e) {
            if (callback_) e->DeleteGlobalRef(callback_);
            if (cls_) e->DeleteGlobalRef(cls_);
            return true;
        });
    }
    bool protect(int socket, const std::string& remote, bool ipv6) override {
        return invoke<bool>(false, [&](JNIEnv* e) {
            auto id=e->GetMethodID(cls_,"protectSocket","(ILjava/lang/String;Z)Z");
            auto ip=e->NewStringUTF(remote.c_str());
            return id && ip && e->CallBooleanMethod(callback_,id,socket,ip,static_cast<jboolean>(ipv6))==JNI_TRUE;
        });
    }
    bool new_tun() override { return call0("beginRelay"); }
    bool address(const std::string& ip,int prefix,bool ipv6) override {
        return invoke<bool>(false,[&](JNIEnv* e){
            auto id=e->GetMethodID(cls_,"addAddress","(Ljava/lang/String;IZ)Z");
            auto value=e->NewStringUTF(ip.c_str());
            return id&&value&&e->CallBooleanMethod(callback_,id,value,prefix,static_cast<jboolean>(ipv6))==JNI_TRUE;
        });
    }
    bool mtu(int n) override {
        return invoke<bool>(false,[&](JNIEnv* e){
            auto id=e->GetMethodID(cls_,"setMtu","(I)Z");
            return id&&e->CallBooleanMethod(callback_,id,n)==JNI_TRUE;
        });
    }
    int establish_packet_relay() override {
        return invoke<int>(-1,[&](JNIEnv* e){
            auto id=e->GetMethodID(cls_,"establishRelay","()I");
            return id?e->CallIntMethod(callback_,id):-1;
        });
    }
    void link_state(bool connected) override {
        invoke<bool>(false,[&](JNIEnv* e){
            auto id=e->GetMethodID(cls_,"linkState","(Z)V");
            if(id)e->CallVoidMethod(callback_,id,static_cast<jboolean>(connected));
            return id!=nullptr;
        });
    }
    void close_gate() override {
        invoke<bool>(false,[&](JNIEnv* e){
            auto id=e->GetMethodID(cls_,"closeGate","()V");
            if(id)e->CallVoidMethod(callback_,id);
            return id!=nullptr;
        });
    }
};
struct Owner {
    AndroidCallbacks cb;
    Session session;
    Owner(JNIEnv* e,jobject callback):cb(e,callback),session(cb){}
};
std::mutex guard;
std::shared_ptr<Owner> active;
std::string bytes(JNIEnv* e,jbyteArray value,int max) {
    if(!value) return {};
    const auto n=e->GetArrayLength(value);
    if(n<=0||n>max)return {};
    std::string out(static_cast<size_t>(n),'\0');
    e->GetByteArrayRegion(value,0,n,reinterpret_cast<jbyte*>(out.data()));
    if(e->ExceptionCheck()){e->ExceptionClear();return {};}
    return out;
}
}
extern "C" JNIEXPORT jint JNICALL
Java_in_amar_security_OpenVpnNativeBridge_evaluate(JNIEnv* e,jobject,jbyteArray profile) {
    auto raw=bytes(e,profile,65536);
    auto result=evaluate(raw);
    std::fill(raw.begin(),raw.end(),'\0');
    return !result.valid?0:result.credentials?2:1;
}
extern "C" JNIEXPORT jint JNICALL
Java_in_amar_security_OpenVpnNativeBridge_run(JNIEnv* e,jobject,jbyteArray profile,jbyteArray username,jbyteArray password,jobject callback) {
    if(!callback)return static_cast<int>(Result::invalid);
    std::shared_ptr<Owner> owner;
    try {
        owner=std::make_shared<Owner>(e,callback);
        if(!owner->cb.valid())return static_cast<int>(Result::failed);
        {
            std::lock_guard<std::mutex> lock(guard);
            if(active)return static_cast<int>(Result::busy);
            active=owner;
        }
        auto raw=bytes(e,profile,65536), user=bytes(e,username,256), secret=bytes(e,password,256);
        auto result=owner->session.run(raw,user,secret);
        std::fill(raw.begin(),raw.end(),'\0');std::fill(secret.begin(),secret.end(),'\0');
        {std::lock_guard<std::mutex> lock(guard);if(active==owner)active.reset();}
        return static_cast<int>(result);
    } catch (...) {
        {std::lock_guard<std::mutex> lock(guard);if(active==owner)active.reset();}
        return static_cast<int>(Result::failed);
    }
}
extern "C" JNIEXPORT void JNICALL
Java_in_amar_security_OpenVpnNativeBridge_stop(JNIEnv*,jobject) {
    std::shared_ptr<Owner> owner;
    {std::lock_guard<std::mutex> lock(guard);owner=active;}
    if(owner)owner->session.stop();
}
