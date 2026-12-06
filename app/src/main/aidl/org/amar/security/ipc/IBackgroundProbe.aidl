package org.amar.security.ipc;
interface IBackgroundProbe {
    String readBackground(String packageName) = 0;
    void destroy() = 16777114;
}
