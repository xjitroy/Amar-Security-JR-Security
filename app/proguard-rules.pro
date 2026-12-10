# Keep JNI entry points invoked from native Rust library
-keep class com.appcontrol.pro.jni.NativeBridge {
    native <methods>;
}
-keepclassmembers class com.appcontrol.pro.jni.NativeBridge {
    *;
}
# Shizuku UserService instantiated via reflection
-keep class com.appcontrol.pro.privileged.PrivilegedOpsService {
    <init>(...);
    *;
}

# JNI callbacks invoked from Rust (acp-net engine) via JNI reflection
-keepclassmembers class com.appcontrol.pro.network.LocalVpnService {
    boolean protectSocket(int);
    int lookupConnectionOwnerUid(int, java.lang.String, int, java.lang.String, int);
}
