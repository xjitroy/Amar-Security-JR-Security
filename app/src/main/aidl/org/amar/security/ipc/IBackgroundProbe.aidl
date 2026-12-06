package org.amar.security.ipc;
interface IBackgroundProbe {
    String readBackground(String packageName) = 0;
    String changeBackground(String packageName, int uid, String signature, long updated, String expected, String desired) = 1;
    void destroy() = 16777114;
}
