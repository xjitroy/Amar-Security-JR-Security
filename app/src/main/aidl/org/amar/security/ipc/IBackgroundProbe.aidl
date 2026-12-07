package org.amar.security.ipc;
interface IBackgroundProbe {
    String readBackground(String packageName) = 0;
    String changeBackground(String packageName, int uid, String signature, long updated, String expected, String desired) = 1;
    String readNotifications(String packageName) = 2;
    String changeNotifications(String packageName, int uid, String signature, long updated, String expected, boolean enable) = 3;
    String readLifecycle(String packageName, int uid, String signature, long updated) = 4;
    String changeEnabled(String packageName, int uid, String signature, long updated, int expected, int desired) = 5;
    String forceStop(String packageName, int uid, String signature, long updated) = 6;
    String readNetworkPolicy(String packageName, int uid, String signature, long updated) = 7;
    String readSpecialAccess(String packageName, int uid, String signature, long updated, int operation) = 8;
    String readBatteryEvidence(String packageName, int uid, String signature, long updated) = 9;
    boolean cacheOnlySupported() = 10;
    String clearSelectedStorage(String packageName, int uid, String signature, long updated, boolean cacheOnly) = 11;
    int readStandby(String packageName, int uid, String signature, long updated) = 12;
    String changeStandby(String packageName, int uid, String signature, long updated, int expected, int desired) = 13;
    String readSensorGrant(String packageName, int uid, String signature, long updated, int sensor) = 14;
    String changeSensorGrant(String packageName, int uid, String signature, long updated, int sensor, String expected, boolean enable) = 15;
    String restoreRetained(String packageName, int uid, String signature, long updated, long version) = 16;
    String readSystemTrial(String packageName, int uid, String signature, long updated) = 17;
    String changeSystemTrial(String packageName, int uid, String signature, long updated, boolean restrict) = 18;
    String removeSystemTrial(String packageName, int uid, String signature, long updated, long version) = 19;
    String changePrivateDns(String expected, String desired) = 20;
    String readHibernation(String packageName, int uid, String signature, long updated) = 21;
    String changeHibernation(String packageName, int uid, String signature, long updated, boolean expected, boolean desired) = 22;
    String readSimplePolicy(String packageName, int uid, String signature, long updated, int kind) = 23;
    String changeSimplePolicy(String packageName, int uid, String signature, long updated, int kind, String expected, String desired) = 24;
    void destroy() = 16777114;
}
