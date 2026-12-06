#ifndef BLACKBOX_NETWORKHOOK_H
#define BLACKBOX_NETWORKHOOK_H

#include <jni.h>

class NetworkHook {
public:
    static void init(JNIEnv *env);
};

#endif //BLACKBOX_NETWORKHOOK_H
