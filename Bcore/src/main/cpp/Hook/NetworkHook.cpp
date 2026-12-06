#include "NetworkHook.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <string>
#include "../Dobby/dobby.h"
#include "../Log.h"

static std::string g_session_id = "";
static std::string g_package_name = "";
static bool g_proxy_enabled = false;
static int (*orig_connect)(int sockfd, const struct sockaddr *addr, socklen_t addrlen) = nullptr;

extern "C" JNIEXPORT void JNICALL
Java_top_niunaijun_blackbox_core_NativeCore_setSessionInfo(
        JNIEnv *env, jclass clazz, jstring sessionId, jstring packageName, jboolean enable) {
    const char *sid = env->GetStringUTFChars(sessionId, nullptr);
    const char *pkg = env->GetStringUTFChars(packageName, nullptr);
    g_session_id = sid ? sid : "";
    g_package_name = pkg ? pkg : "";
    g_proxy_enabled = enable;
    if (sid) env->ReleaseStringUTFChars(sessionId, sid);
    if (pkg) env->ReleaseStringUTFChars(packageName, pkg);
}

static int fake_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    if (g_proxy_enabled && addr != nullptr && addr->sa_family == AF_INET) {
        auto *in_addr = (struct sockaddr_in *) addr;
        uint16_t port = ntohs(in_addr->sin_port);
        uint32_t ip = ntohl(in_addr->sin_addr.s_addr);

        if ((ip >> 24) != 127 && (port == 80 || port == 443)) {
            char orig_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &(in_addr->sin_addr), orig_ip, INET_ADDRSTRLEN);

            struct sockaddr_in proxy_addr{};
            proxy_addr.sin_family = AF_INET;
            proxy_addr.sin_port = htons(18888);
            inet_pton(AF_INET, "127.0.0.1", &proxy_addr.sin_addr);

            int ret = orig_connect(sockfd, (struct sockaddr *) &proxy_addr, sizeof(proxy_addr));
            if (ret == 0) {
                std::string preamble = "BBX-SESSION " + g_session_id + " " +
                                       g_package_name + " " +
                                       std::string(orig_ip) + ":" + std::to_string(port) + "\n";
                send(sockfd, preamble.c_str(), preamble.size(), 0);
            }
            return ret;
        }
    }
    return orig_connect(sockfd, addr, addrlen);
}

void NetworkHook::init(JNIEnv *env) {
    void *sym = DobbySymbolResolver(nullptr, "connect");
    if (sym != nullptr) {
        DobbyHook(sym, (void *) fake_connect, (void **) &orig_connect);
    }
}
