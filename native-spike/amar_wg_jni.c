// Amar Security — WireGuard JNI shim (VPN Mode, v2.1).
// Bridges com.appcontrol.pro.v2.vpnmode.WireGuardNative to the cgo
// exports of libamar_wg.so (wireguard-go, MIT).

#include <jni.h>
#include <stdlib.h>
#include <string.h>

extern int wgTurnOn(char *ifname, int tunFd, char *settings, int mtu);
extern void wgTurnOff(int handle);
extern int wgGetSocketV4(int handle);
extern int wgGetSocketV6(int handle);
extern char *wgGetConfig(int handle);
extern void wgFreeString(char *ptr);
extern char *wgVersion(void);

static char *jstring_to_c(JNIEnv *env, jstring value) {
    if (value == NULL) return NULL;
    const char *chars = (*env)->GetStringUTFChars(env, value, NULL);
    if (chars == NULL) return NULL;
    char *copy = strdup(chars);
    (*env)->ReleaseStringUTFChars(env, value, chars);
    return copy;
}

JNIEXPORT jint JNICALL
Java_com_appcontrol_pro_v2_vpnmode_WireGuardNative_nativeTurnOn(
    JNIEnv *env, jobject thiz, jstring ifname, jint tunFd, jstring settings, jint mtu) {
    (void)thiz;
    char *name = jstring_to_c(env, ifname);
    char *conf = jstring_to_c(env, settings);
    int handle = wgTurnOn(name, (int)tunFd, conf, (int)mtu);
    free(name);
    free(conf);
    return (jint)handle;
}

JNIEXPORT void JNICALL
Java_com_appcontrol_pro_v2_vpnmode_WireGuardNative_nativeTurnOff(
    JNIEnv *env, jobject thiz, jint handle) {
    (void)env;
    (void)thiz;
    wgTurnOff((int)handle);
}

JNIEXPORT jint JNICALL
Java_com_appcontrol_pro_v2_vpnmode_WireGuardNative_nativeGetSocketV4(
    JNIEnv *env, jobject thiz, jint handle) {
    (void)env;
    (void)thiz;
    return (jint)wgGetSocketV4((int)handle);
}

JNIEXPORT jint JNICALL
Java_com_appcontrol_pro_v2_vpnmode_WireGuardNative_nativeGetSocketV6(
    JNIEnv *env, jobject thiz, jint handle) {
    (void)env;
    (void)thiz;
    return (jint)wgGetSocketV6((int)handle);
}

JNIEXPORT jstring JNICALL
Java_com_appcontrol_pro_v2_vpnmode_WireGuardNative_nativeGetConfig(
    JNIEnv *env, jobject thiz, jint handle) {
    (void)thiz;
    char *conf = wgGetConfig((int)handle);
    if (conf == NULL) return NULL;
    jstring result = (*env)->NewStringUTF(env, conf);
    wgFreeString(conf);
    return result;
}

JNIEXPORT jstring JNICALL
Java_com_appcontrol_pro_v2_vpnmode_WireGuardNative_nativeVersion(
    JNIEnv *env, jobject thiz) {
    (void)thiz;
    char *version = wgVersion();
    if (version == NULL) return NULL;
    jstring result = (*env)->NewStringUTF(env, version);
    wgFreeString(version);
    return result;
}
