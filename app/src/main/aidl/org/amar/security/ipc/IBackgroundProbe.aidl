package org.amar.security.ipc;
interface IBackgroundProbe {
    String readBackground(String packageName) = 0;
    String changeBackground(String packageName, int uid, String signature, long updated, String expected, String desired) = 1;
    String readNotifications(String packageName) = 2;
    String changeNotifications(String packageName, int uid, String signature, long updated, String expected, boolean enable) = 3;
    void destroy() = 16777114;
}
