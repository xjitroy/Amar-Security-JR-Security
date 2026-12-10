// Amar Security — JNI shim for the Go tunnel bridge (libamar_tunnel.so).
// Exposes com.appcontrol.pro.v2.vpnmode.TunnelNative.

#include <jni.h>
#include <stdlib.h>
#include <string.h>

extern int tunnelWgStart(const char *uapi, const char *addrsCsv, const char *dnsCsv, int mtu);
extern int tunnelOvpnBridgeCreate(const char *addrsCsv, const char *dnsCsv, int mtu);
extern void tunnelStop(void);
extern int tunnelSocksPort(void);
extern int tunnelWgSocketFd4(void);
extern int tunnelWgSocketFd6(void);
extern char *tunnelWgStats(void);
extern char *tunnelSocksStats(void);
extern char *tunnelLastError(void);
extern void tunnelFreeString(char *s);
extern char *tunnelVersion(void);

static const char *getChars(JNIEnv *env, jstring s) {
    if (s == NULL) return NULL;
    return (*env)->GetStringUTFChars(env, s, NULL);
}

static void releaseChars(JNIEnv *env, jstring s, const char *chars) {
    if (s != NULL && chars != NULL) {
        (*env)->ReleaseStringUTFChars(env, s, chars);
    }
}

static jstring takeString(JNIEnv *env, char *s) {
    if (s == NULL) return (*env)->NewStringUTF(env, "");
    jstring out = (*env)->NewStringUTF(env, s);
    tunnelFreeString(s);
    return out;
}

JNIEXPORT jint JNICALL
Java_com_appcontrol_pro_v2_vpnmode_TunnelNative_nativeWgStart(
    JNIEnv *env, jobject thiz, jstring uapi, jstring addrsCsv, jstring dnsCsv, jint mtu) {
    (void)thiz;
    const char *u = getChars(env, uapi);
    const char *a = getChars(env, addrsCsv);
    const char *d = getChars(env, dnsCsv);
    int rc = tunnelWgStart(u ? u : "", a ? a : "", d ? d : "", (int)mtu);
    releaseChars(env, uapi, u);
    releaseChars(env, addrsCsv, a);
    releaseChars(env, dnsCsv, d);
    return rc;
}

JNIEXPORT jint JNICALL
Java_com_appcontrol_pro_v2_vpnmode_TunnelNative_nativeOvpnBridgeCreate(
    JNIEnv *env, jobject thiz, jstring addrsCsv, jstring dnsCsv, jint mtu) {
    (void)thiz;
    const char *a = getChars(env, addrsCsv);
    const char *d = getChars(env, dnsCsv);
    int fd = tunnelOvpnBridgeCreate(a ? a : "", d ? d : "", (int)mtu);
    releaseChars(env, addrsCsv, a);
    releaseChars(env, dnsCsv, d);
    return fd;
}

JNIEXPORT void JNICALL
Java_com_appcontrol_pro_v2_vpnmode_TunnelNative_nativeTunnelStop(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    tunnelStop();
}

JNIEXPORT jint JNICALL
Java_com_appcontrol_pro_v2_vpnmode_TunnelNative_nativeSocksPort(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return tunnelSocksPort();
}

JNIEXPORT jint JNICALL
Java_com_appcontrol_pro_v2_vpnmode_TunnelNative_nativeWgSocketFd4(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return tunnelWgSocketFd4();
}

JNIEXPORT jint JNICALL
Java_com_appcontrol_pro_v2_vpnmode_TunnelNative_nativeWgSocketFd6(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return tunnelWgSocketFd6();
}

JNIEXPORT jstring JNICALL
Java_com_appcontrol_pro_v2_vpnmode_TunnelNative_nativeWgStats(JNIEnv *env, jobject thiz) {
    (void)thiz;
    return takeString(env, tunnelWgStats());
}

JNIEXPORT jstring JNICALL
Java_com_appcontrol_pro_v2_vpnmode_TunnelNative_nativeSocksStats(JNIEnv *env, jobject thiz) {
    (void)thiz;
    return takeString(env, tunnelSocksStats());
}

JNIEXPORT jstring JNICALL
Java_com_appcontrol_pro_v2_vpnmode_TunnelNative_nativeTunnelLastError(JNIEnv *env, jobject thiz) {
    (void)thiz;
    return takeString(env, tunnelLastError());
}

JNIEXPORT jstring JNICALL
Java_com_appcontrol_pro_v2_vpnmode_TunnelNative_nativeTunnelVersion(JNIEnv *env, jobject thiz) {
    (void)thiz;
    return takeString(env, tunnelVersion());
}
