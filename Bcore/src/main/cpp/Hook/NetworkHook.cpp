#include "NetworkHook.h"
#include "TlsHook.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <string>
#include "../Dobby/dobby.h"
#include "../Log.h"

static const uint16_t kProxyPort = 18888;

static std::string g_token = "";
static std::string g_session_id = "";
static std::string g_package_name = "";
static volatile bool g_proxy_enabled = false;
static int (*orig_connect)(int sockfd, const struct sockaddr *addr, socklen_t addrlen) = nullptr;

static std::string jstringToStd(JNIEnv *env, jstring s) {
    if (s == nullptr) return "";
    const char *c = env->GetStringUTFChars(s, nullptr);
    std::string out = c ? c : "";
    if (c) env->ReleaseStringUTFChars(s, c);
    return out;
}

extern "C" JNIEXPORT void JNICALL
Java_top_niunaijun_blackbox_core_NativeCore_setSessionInfo(
        JNIEnv *env, jclass clazz, jstring token, jstring sessionId, jstring packageName,
        jstring rootDir, jboolean enable) {
    // 先に無効化してから値を差し替え、最後に有効化する（他スレッドからの参照対策）
    g_proxy_enabled = false;
    g_token = jstringToStd(env, token);
    g_session_id = jstringToStd(env, sessionId);
    g_package_name = jstringToStd(env, packageName);
    std::string root = jstringToStd(env, rootDir);

    // HTTPS は TLS ライブラリのフックで平文を記録する（証明書は差し替えない）
    TlsHook::configure(g_session_id, g_package_name, root, enable);
    if (enable) TlsHook::ensureInstalled();

    // 平文 HTTP (80番) だけをローカルプロキシ経由にする
    g_proxy_enabled = enable && !g_token.empty();
}

static bool sendAll(int fd, const char *buf, size_t len) {
    while (len > 0) {
        ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        buf += n;
        len -= (size_t) n;
    }
    return true;
}

// 宛先が横取り対象なら元のIPv4アドレスとポートを返す
static bool extractTarget(const struct sockaddr *addr, socklen_t addrlen,
                          struct in_addr *outIp, uint16_t *outPort) {
    if (addr == nullptr) return false;
    if (addr->sa_family == AF_INET && addrlen >= sizeof(sockaddr_in)) {
        auto *in4 = (const struct sockaddr_in *) addr;
        *outIp = in4->sin_addr;
        *outPort = ntohs(in4->sin_port);
        return true;
    }
    if (addr->sa_family == AF_INET6 && addrlen >= sizeof(sockaddr_in6)) {
        // Java のソケットは IPv4 宛でも ::ffff:a.b.c.d 形式の IPv6 で接続してくる
        auto *in6 = (const struct sockaddr_in6 *) addr;
        if (!IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) return false;
        memcpy(outIp, &in6->sin6_addr.s6_addr[12], 4);
        *outPort = ntohs(in6->sin6_port);
        return true;
    }
    return false;
}

static int fake_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    struct in_addr targetIp{};
    uint16_t port = 0;
    if (!g_proxy_enabled || !extractTarget(addr, addrlen, &targetIp, &port)) {
        return orig_connect(sockfd, addr, addrlen);
    }
    uint32_t ip = ntohl(targetIp.s_addr);
    if (port == 443) {
        // HTTPS は横取りしない。TLS フックが未設置なら、ここで設置を試みる
        // （この時点では通信ライブラリが読み込み済みのことが多い）
        if (TlsHook::isEnabled()) TlsHook::ensureInstalled();
        return orig_connect(sockfd, addr, addrlen);
    }
    if ((ip >> 24) == 127 || port != 80) {
        return orig_connect(sockfd, addr, addrlen);
    }

    // 同じアドレスファミリーのままローカルプロキシ宛に書き換える
    struct sockaddr_storage proxy{};
    socklen_t proxyLen;
    if (addr->sa_family == AF_INET) {
        auto *p = (struct sockaddr_in *) &proxy;
        p->sin_family = AF_INET;
        p->sin_port = htons(kProxyPort);
        p->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        proxyLen = sizeof(sockaddr_in);
    } else {
        auto *p = (struct sockaddr_in6 *) &proxy;
        p->sin6_family = AF_INET6;
        p->sin6_port = htons(kProxyPort);
        inet_pton(AF_INET6, "::ffff:127.0.0.1", &p->sin6_addr);
        proxyLen = sizeof(sockaddr_in6);
    }

    // ノンブロッキングソケットでも接続先情報を確実に送れるよう、一時的にブロッキングにする。
    // 宛先はループバックなので待ち時間はほぼ発生しない。
    int flags = fcntl(sockfd, F_GETFL, 0);
    bool wasNonBlocking = flags >= 0 && (flags & O_NONBLOCK);
    if (wasNonBlocking) fcntl(sockfd, F_SETFL, flags & ~O_NONBLOCK);

    int ret;
    do {
        ret = orig_connect(sockfd, (struct sockaddr *) &proxy, proxyLen);
    } while (ret != 0 && errno == EINTR);

    if (ret == 0) {
        char ipStr[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &targetIp, ipStr, sizeof(ipStr));
        std::string preamble = "BBX-SESSION " + g_token + " " + g_session_id + " " +
                               g_package_name + " " + std::string(ipStr) + ":" +
                               std::to_string(port) + "\n";
        bool sent = sendAll(sockfd, preamble.c_str(), preamble.size());
        if (wasNonBlocking) fcntl(sockfd, F_SETFL, flags);
        if (!sent) {
            errno = ECONNRESET;
            return -1;
        }
        return 0;
    }

    // プロキシが起動していない等の場合は、通信を止めずに本来の宛先へ直接つなぐ
    int savedErrno = errno;
    if (wasNonBlocking) fcntl(sockfd, F_SETFL, flags);
    if (savedErrno == ECONNREFUSED) {
        ALOGD("NetworkHook: proxy unavailable, connecting directly");
        return orig_connect(sockfd, addr, addrlen);
    }
    errno = savedErrno;
    return -1;
}

void NetworkHook::init(JNIEnv *env) {
    void *sym = DobbySymbolResolver(nullptr, "connect");
    if (sym != nullptr) {
        DobbyHook(sym, (void *) fake_connect, (void **) &orig_connect);
    }
}
