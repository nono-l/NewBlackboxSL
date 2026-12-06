#ifndef BLACKBOX_TLSHOOK_H
#define BLACKBOX_TLSHOOK_H

#include <cstddef>
#include <cstdint>
#include <string>

/**
 * TLS ライブラリ (libssl.so / BoringSSL) の SSL_write / SSL_read をフックし、
 * 暗号化前・復号後の平文 HTTP/1.1 通信を記録する。
 *
 * 証明書を差し替えない (MITM しない) ため、証明書のピン留めをしているアプリでも通信は壊れない。
 * 記録形式は SessionCacheManager (Java) の requests.jsonl / staging と同じ。
 */
class TlsHook {
public:
    static void configure(const std::string &sessionId, const std::string &packageName,
                          const std::string &rootDir, bool enabled);

    /** libssl.so が読み込まれていればフックを仕掛ける。何度呼んでもよい。 */
    static void ensureInstalled();

    static bool isEnabled();

    // 以下はフックから呼ばれる処理本体（テストからも直接呼べるよう公開）
    static void onWrite(void *ssl, const uint8_t *data, size_t len);
    static void onRead(void *ssl, const uint8_t *data, size_t len);
    static void onFree(void *ssl);

    /**
     * ALPN の候補から "h2" を取り除く（"http/1.1" も候補にある場合のみ）。
     * HTTP/2 はヘッダーが圧縮されたバイナリ形式で解析できないため、HTTP/1.1 に寄せる。
     * 書き換えた場合は true を返し、out に結果を入れる。
     */
    static bool filterAlpn(const uint8_t *in, size_t len, std::string &out);
};

#endif //BLACKBOX_TLSHOOK_H
