package com.appcontrol.pro.privileged;

interface IPrivilegedOps {
    String executeTypedOp(String opCode, in String[] args, long timeoutMs);
    int getUid();
    void destroy();
}
