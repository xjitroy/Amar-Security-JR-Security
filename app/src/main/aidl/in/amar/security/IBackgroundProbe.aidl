package in.amar.security;
interface IBackgroundProbe {
    String readBackground(String packageName) = 0;
    void destroy() = 16777114;
}
