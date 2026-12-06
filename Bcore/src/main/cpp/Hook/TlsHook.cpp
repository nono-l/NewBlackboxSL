#include "TlsHook.h"

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <utility>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <zlib.h>

#include "../Dobby/dobby.h"
#include "../Log.h"
#include "xdl.h"

namespace {

const size_t kMaxHeadBytes = 64 * 1024;
const size_t kMaxLineBytes = 8 * 1024;

// ---------------------------------------------------------------------------
// 設定
// ---------------------------------------------------------------------------
struct Config {
    std::string sessionId;
    std::string packageName;
    std::string rootDir;
};

std::mutex gConfigMutex;
Config gConfig;
std::atomic<bool> gEnabled{false};

Config currentConfig() {
    std::lock_guard<std::mutex> lock(gConfigMutex);
    return gConfig;
}

// ---------------------------------------------------------------------------
// 小物
// ---------------------------------------------------------------------------
std::string toLower(std::string s) {
    for (auto &c : s) {
        if (c >= 'A' && c <= 'Z') c = (char) (c - 'A' + 'a');
    }
    return s;
}

std::string trim(const std::string &s) {
    size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t')) b++;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t')) e--;
    return s.substr(b, e - b);
}

std::string randomHex(size_t bytes) {
    std::string out;
    unsigned char buf[16];
    bool ok = false;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ok = read(fd, buf, bytes) == (ssize_t) bytes;
        close(fd);
    }
    if (!ok) {
        struct timeval tv{};
        gettimeofday(&tv, nullptr);
        uint64_t v = ((uint64_t) tv.tv_sec << 20) ^ (uint64_t) tv.tv_usec ^ (uint64_t) (uintptr_t) &out;
        for (size_t i = 0; i < bytes; i++) buf[i] = (unsigned char) (v >> ((i % 8) * 8));
    }
    static const char *hex = "0123456789abcdef";
    for (size_t i = 0; i < bytes; i++) {
        out.push_back(hex[buf[i] >> 4]);
        out.push_back(hex[buf[i] & 0xf]);
    }
    return out;
}

int64_t nowMillis() {
    struct timeval tv{};
    gettimeofday(&tv, nullptr);
    return (int64_t) tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

void mkdirs(const std::string &path) {
    std::string cur;
    for (size_t i = 0; i < path.size(); i++) {
        cur.push_back(path[i]);
        if ((path[i] == '/' && i > 0) || i + 1 == path.size()) {
            mkdir(cur.c_str(), 0700);
        }
    }
}

std::string jsonEscape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back((char) c);
                }
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// HTTP/1.1 解析
// ---------------------------------------------------------------------------
struct Head {
    std::string startLine;
    std::vector<std::pair<std::string, std::string>> headers;  // 名前は小文字

    const std::string *get(const char *name) const {
        for (auto &h : headers) {
            if (h.first == name) return &h.second;
        }
        return nullptr;
    }
};

Head parseHead(const std::string &raw) {
    Head head;
    size_t pos = 0;
    bool first = true;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        if (nl == std::string::npos) nl = raw.size();
        std::string line = raw.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        pos = nl + 1;
        if (first) {
            head.startLine = line;
            first = false;
            continue;
        }
        if (line.empty()) break;
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        head.headers.emplace_back(toLower(trim(line.substr(0, colon))), trim(line.substr(colon + 1)));
    }
    return head;
}

/** "\r\n\r\n" か "\n\n" でヘッダー終端を探し、本文の開始位置を返す */
size_t findHeadEnd(const std::string &buf) {
    size_t a = buf.find("\r\n\r\n");
    size_t b = buf.find("\n\n");
    if (a == std::string::npos && b == std::string::npos) return std::string::npos;
    if (a != std::string::npos && (b == std::string::npos || a + 2 <= b)) return a + 4;
    return b + 2;
}

enum class BodyMode { None, Length, Chunked, UntilClose };

/** chunked 転送のデコーダ（状態機械）。データ部分を out に渡す */
struct ChunkDecoder {
    enum class State { Size, Data, DataCrlf, Trailer, Done };
    State state = State::Size;
    std::string line;
    uint64_t remain = 0;
    bool error = false;

    void reset() {
        state = State::Size;
        line.clear();
        remain = 0;
        error = false;
    }

    template<class F>
    size_t feed(const uint8_t *p, size_t n, F out) {
        size_t i = 0;
        while (i < n && state != State::Done && !error) {
            switch (state) {
                case State::Size: {
                    char c = (char) p[i++];
                    if (c == '\n') {
                        std::string hex = trim(line.substr(0, line.find(';')));
                        line.clear();
                        if (hex.empty()) {
                            error = true;
                            break;
                        }
                        char *end = nullptr;
                        remain = strtoull(hex.c_str(), &end, 16);
                        if (end == hex.c_str() || *end != '\0') {
                            error = true;
                            break;
                        }
                        state = remain == 0 ? State::Trailer : State::Data;
                    } else if (c != '\r') {
                        line.push_back(c);
                        if (line.size() > kMaxLineBytes) error = true;
                    }
                    break;
                }
                case State::Data: {
                    size_t take = (size_t) std::min<uint64_t>(remain, n - i);
                    out(p + i, take);
                    i += take;
                    remain -= take;
                    if (remain == 0) state = State::DataCrlf;
                    break;
                }
                case State::DataCrlf: {
                    if (p[i++] == '\n') state = State::Size;
                    break;
                }
                case State::Trailer: {
                    char c = (char) p[i++];
                    if (c == '\n') {
                        if (line.empty()) state = State::Done;
                        line.clear();
                    } else if (c != '\r') {
                        line.push_back(c);
                        if (line.size() > kMaxLineBytes) error = true;
                    }
                    break;
                }
                case State::Done:
                    break;
            }
        }
        return i;
    }
};

struct PendingRequest {
    std::string method;
    std::string fullUrl;
    std::string normalizedKey;
};

/** 受信中のレスポンス 1 件分 */
struct ResponseCtx {
    PendingRequest req;
    Config cfg;  // 受信開始時点のセッション設定
    bool stage = false;
    int fd = -1;
    std::string requestId;
    std::string stagingPath;
    uint64_t bodyBytes = 0;
    bool inflating = false;
    bool inflateError = false;
    z_stream z{};

    void writeOut(const uint8_t *p, size_t n) {
        if (!stage || fd < 0 || n == 0) return;
        if (!inflating) {
            writeAll(p, n);
            bodyBytes += n;
            return;
        }
        if (inflateError) return;
        z.next_in = (Bytef *) p;
        z.avail_in = (uInt) n;
        uint8_t buf[32768];
        while (true) {
            z.next_out = buf;
            z.avail_out = sizeof(buf);
            int r = inflate(&z, Z_NO_FLUSH);
            size_t produced = sizeof(buf) - z.avail_out;
            if (produced > 0) {
                writeAll(buf, produced);
                bodyBytes += produced;
            }
            if (r == Z_STREAM_END) break;
            if (r != Z_OK && r != Z_BUF_ERROR) {
                inflateError = true;
                break;
            }
            if (z.avail_in == 0 && z.avail_out != 0) break;
            if (r == Z_BUF_ERROR && produced == 0) break;
        }
    }

    void writeAll(const uint8_t *p, size_t n) {
        while (n > 0) {
            ssize_t w = write(fd, p, n);
            if (w < 0) {
                if (errno == EINTR) continue;
                stage = false;  // 書き込めなければ保存をあきらめる（通信には影響させない）
                return;
            }
            p += w;
            n -= (size_t) w;
        }
    }

    void release() {
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
        if (inflating) {
            inflateEnd(&z);
            inflating = false;
        }
    }
};

void appendRecord(const Config &cfg, const ResponseCtx &ctx) {
    std::string dir = cfg.rootDir + "/sessions/" + cfg.sessionId;
    std::string line = "{\"requestId\":\"" + jsonEscape(ctx.requestId) +
                       "\",\"sessionId\":\"" + jsonEscape(cfg.sessionId) +
                       "\",\"packageName\":\"" + jsonEscape(cfg.packageName) +
                       "\",\"fullUrl\":\"" + jsonEscape(ctx.req.fullUrl) +
                       "\",\"normalizedKey\":\"" + jsonEscape(ctx.req.normalizedKey) +
                       "\",\"contentLength\":" + std::to_string(ctx.bodyBytes) +
                       ",\"stagingPath\":\"" + jsonEscape(ctx.stagingPath) +
                       "\",\"cacheHit\":false,\"adopted\":false,\"source\":\"tls\",\"timestamp\":" +
                       std::to_string(nowMillis()) + "}\n";
    int fd = open((dir + "/requests.jsonl").c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return;
    // O_APPEND の 1 回の write で書くので、複数プロセス・スレッドから同時に追記しても行が混ざらない
    ssize_t ignored = write(fd, line.data(), line.size());
    (void) ignored;
    close(fd);
}

/** TLS 接続 1 本分の解析状態 */
struct Conn {
    std::mutex mutex;
    bool unsupported = false;  // HTTP/2 や解析不能なデータ → この接続は以後無視

    // 送信側（リクエスト）
    std::string reqHead;
    BodyMode reqMode = BodyMode::None;
    bool reqInBody = false;
    uint64_t reqRemain = 0;
    ChunkDecoder reqChunk;
    std::deque<PendingRequest> pending;

    // 受信側（レスポンス）
    std::string respHead;
    BodyMode respMode = BodyMode::None;
    bool respInBody = false;
    uint64_t respRemain = 0;
    ChunkDecoder respChunk;
    std::unique_ptr<ResponseCtx> resp;

    ~Conn() {
        if (resp) {
            resp->release();
            if (!resp->stagingPath.empty()) unlink(resp->stagingPath.c_str());
        }
    }

    // ---- リクエスト ----
    void onRequestHead(const std::string &raw) {
        Head head = parseHead(raw);
        // "METHOD target HTTP/1.x"
        size_t s1 = head.startLine.find(' ');
        size_t s2 = head.startLine.rfind(' ');
        if (s1 == std::string::npos || s2 == s1 ||
            head.startLine.compare(s2 + 1, 7, "HTTP/1.") != 0) {
            unsupported = true;
            return;
        }
        PendingRequest req;
        req.method = head.startLine.substr(0, s1);
        std::string target = head.startLine.substr(s1 + 1, s2 - s1 - 1);
        const std::string *hostHeader = head.get("host");
        std::string host = hostHeader ? *hostHeader : "";
        std::string path = target;
        if (target.compare(0, 8, "https://") == 0 || target.compare(0, 7, "http://") == 0) {
            size_t schemeEnd = target.find("://") + 3;
            size_t pathStart = target.find('/', schemeEnd);
            host = target.substr(schemeEnd, pathStart == std::string::npos ? std::string::npos : pathStart - schemeEnd);
            path = pathStart == std::string::npos ? "/" : target.substr(pathStart);
        }
        if (!host.empty() && !path.empty() && path[0] == '/') {
            req.fullUrl = "https://" + host + path;
            // SessionCacheManager.normalizeUrlKey と同じ形式: 小文字ホスト(ポート無し) + パス + ?クエリ
            std::string hostOnly = host;
            if (!hostOnly.empty() && hostOnly[0] == '[') {
                size_t close = hostOnly.find(']');
                if (close != std::string::npos) hostOnly = hostOnly.substr(1, close - 1);
            } else {
                size_t colon = hostOnly.find(':');
                if (colon != std::string::npos) hostOnly = hostOnly.substr(0, colon);
            }
            std::string pathOnly = path;
            size_t hash = pathOnly.find('#');
            if (hash != std::string::npos) pathOnly = pathOnly.substr(0, hash);
            req.normalizedKey = toLower(hostOnly) + pathOnly;
            if (!req.normalizedKey.empty() && req.normalizedKey.back() == '?') req.normalizedKey.pop_back();
        }
        pending.push_back(req);
        if (pending.size() > 64) pending.pop_front();

        const std::string *te = head.get("transfer-encoding");
        const std::string *cl = head.get("content-length");
        reqChunk.reset();
        if (te && toLower(*te).find("chunked") != std::string::npos) {
            reqMode = BodyMode::Chunked;
        } else if (cl && strtoull(cl->c_str(), nullptr, 10) > 0) {
            reqMode = BodyMode::Length;
            reqRemain = strtoull(cl->c_str(), nullptr, 10);
        } else {
            reqMode = BodyMode::None;
        }
        reqInBody = reqMode != BodyMode::None;
    }

    void feedRequest(const uint8_t *p, size_t n) {
        while (n > 0 && !unsupported) {
            if (reqInBody) {
                size_t used;
                if (reqMode == BodyMode::Length) {
                    used = (size_t) std::min<uint64_t>(reqRemain, n);
                    reqRemain -= used;
                    if (reqRemain == 0) reqInBody = false;
                } else {
                    used = reqChunk.feed(p, n, [](const uint8_t *, size_t) {});
                    if (reqChunk.error) {
                        unsupported = true;
                        return;
                    }
                    if (reqChunk.state == ChunkDecoder::State::Done) reqInBody = false;
                }
                p += used;
                n -= used;
                continue;
            }
            size_t before = reqHead.size();
            reqHead.append((const char *) p, n);
            if (reqHead.compare(0, 3, "PRI") == 0 && reqHead.size() >= 3) {
                // HTTP/2 の接続開始 (PRI * HTTP/2.0)。バイナリ形式なので解析しない
                unsupported = true;
                return;
            }
            size_t end = findHeadEnd(reqHead);
            if (end == std::string::npos) {
                if (reqHead.size() > kMaxHeadBytes) unsupported = true;
                return;
            }
            std::string raw = reqHead.substr(0, end);
            size_t consumed = end - before;
            reqHead.clear();
            onRequestHead(raw);
            p += consumed;
            n -= consumed;
        }
    }

    // ---- レスポンス ----
    void finishResponse(bool complete) {
        if (!resp) return;
        resp->release();
        bool ok = complete && resp->stage && !resp->inflateError && resp->bodyBytes > 0;
        if (ok) {
            appendRecord(resp->cfg, *resp);
        } else if (!resp->stagingPath.empty()) {
            unlink(resp->stagingPath.c_str());
        }
        resp.reset();
        respInBody = false;
    }

    void onResponseHead(const std::string &raw) {
        Head head = parseHead(raw);
        // "HTTP/1.1 200 OK"
        if (head.startLine.compare(0, 7, "HTTP/1.") != 0 || head.startLine.size() < 12) {
            unsupported = true;
            return;
        }
        int status = atoi(head.startLine.c_str() + 9);
        if (status >= 100 && status < 200) {
            return;  // 100 Continue などの中間応答。本文なし、対応するリクエストはまだ続く
        }
        PendingRequest req;
        if (!pending.empty()) {
            req = pending.front();
            pending.pop_front();
        }

        const std::string *te = head.get("transfer-encoding");
        const std::string *cl = head.get("content-length");
        respChunk.reset();
        if (req.method == "HEAD" || status == 204 || status == 304) {
            respMode = BodyMode::None;
        } else if (te && toLower(*te).find("chunked") != std::string::npos) {
            respMode = BodyMode::Chunked;
        } else if (cl) {
            respRemain = strtoull(cl->c_str(), nullptr, 10);
            respMode = respRemain > 0 ? BodyMode::Length : BodyMode::None;
        } else {
            respMode = BodyMode::UntilClose;
        }

        std::unique_ptr<ResponseCtx> ctx(new ResponseCtx());
        ctx->req = req;
        const std::string *ce = head.get("content-encoding");
        std::string encoding = ce ? toLower(*ce) : "";
        bool encodingOk = encoding.empty() || encoding == "identity" || encoding == "gzip" ||
                          encoding == "x-gzip" || encoding == "deflate";
        Config cfg = currentConfig();
        ctx->cfg = cfg;
        ctx->stage = gEnabled.load() && respMode != BodyMode::None && req.method == "GET" &&
                     status == 200 && !req.fullUrl.empty() && encodingOk && !cfg.rootDir.empty();
        if (ctx->stage) {
            ctx->requestId = randomHex(4);
            std::string dir = cfg.rootDir + "/sessions/" + cfg.sessionId + "/staging";
            ctx->stagingPath = dir + "/" + ctx->requestId + ".tmp";
            ctx->fd = open(ctx->stagingPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            if (ctx->fd < 0) {
                mkdirs(dir);
                ctx->fd = open(ctx->stagingPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
            }
            if (ctx->fd < 0) {
                ctx->stage = false;
                ctx->stagingPath.clear();
            } else if (encoding != "" && encoding != "identity") {
                // 保存するのは展開後の中身（gzip / zlib を自動判別）
                if (inflateInit2(&ctx->z, 15 + 32) == Z_OK) {
                    ctx->inflating = true;
                } else {
                    ctx->stage = false;
                }
            }
        }
        resp = std::move(ctx);
        respInBody = respMode != BodyMode::None;
        if (!respInBody) finishResponse(true);
    }

    void feedResponse(const uint8_t *p, size_t n) {
        while (n > 0 && !unsupported) {
            if (respInBody) {
                size_t used;
                if (respMode == BodyMode::Length) {
                    used = (size_t) std::min<uint64_t>(respRemain, n);
                    resp->writeOut(p, used);
                    respRemain -= used;
                    if (respRemain == 0) finishResponse(true);
                } else if (respMode == BodyMode::Chunked) {
                    ResponseCtx *ctx = resp.get();
                    used = respChunk.feed(p, n, [ctx](const uint8_t *d, size_t len) {
                        ctx->writeOut(d, len);
                    });
                    if (respChunk.error) {
                        finishResponse(false);
                        unsupported = true;
                        return;
                    }
                    if (respChunk.state == ChunkDecoder::State::Done) finishResponse(true);
                } else {  // UntilClose: 接続が閉じるまで全部本文
                    used = n;
                    resp->writeOut(p, n);
                }
                p += used;
                n -= used;
                continue;
            }
            size_t before = respHead.size();
            respHead.append((const char *) p, n);
            size_t end = findHeadEnd(respHead);
            if (end == std::string::npos) {
                if (respHead.size() > kMaxHeadBytes) unsupported = true;
                return;
            }
            std::string raw = respHead.substr(0, end);
            size_t consumed = end - before;
            respHead.clear();
            onResponseHead(raw);
            p += consumed;
            n -= consumed;
        }
    }

    void onClose() {
        if (resp && respInBody && respMode == BodyMode::UntilClose) {
            finishResponse(true);
        } else {
            finishResponse(false);
        }
    }
};

std::mutex gConnsMutex;
std::unordered_map<void *, std::shared_ptr<Conn>> gConns;

std::shared_ptr<Conn> getConn(void *ssl, bool create) {
    std::lock_guard<std::mutex> lock(gConnsMutex);
    auto it = gConns.find(ssl);
    if (it != gConns.end()) return it->second;
    if (!create) return nullptr;
    auto conn = std::make_shared<Conn>();
    gConns[ssl] = conn;
    return conn;
}

// ---------------------------------------------------------------------------
// フック
// ---------------------------------------------------------------------------
int (*orig_SSL_write)(void *ssl, const void *buf, int num) = nullptr;
int (*orig_SSL_read)(void *ssl, void *buf, int num) = nullptr;
void (*orig_SSL_free)(void *ssl) = nullptr;
int (*orig_SSL_set_alpn_protos)(void *ssl, const uint8_t *protos, unsigned len) = nullptr;
int (*orig_SSL_CTX_set_alpn_protos)(void *ctx, const uint8_t *protos, unsigned len) = nullptr;

int fake_SSL_write(void *ssl, const void *buf, int num) {
    int ret = orig_SSL_write(ssl, buf, num);
    if (ret > 0 && gEnabled.load()) TlsHook::onWrite(ssl, (const uint8_t *) buf, (size_t) ret);
    return ret;
}

int fake_SSL_read(void *ssl, void *buf, int num) {
    int ret = orig_SSL_read(ssl, buf, num);
    if (ret > 0 && gEnabled.load()) TlsHook::onRead(ssl, (const uint8_t *) buf, (size_t) ret);
    return ret;
}

void fake_SSL_free(void *ssl) {
    TlsHook::onFree(ssl);
    orig_SSL_free(ssl);
}

int fake_SSL_set_alpn_protos(void *ssl, const uint8_t *protos, unsigned len) {
    std::string filtered;
    if (gEnabled.load() && TlsHook::filterAlpn(protos, len, filtered)) {
        return orig_SSL_set_alpn_protos(ssl, (const uint8_t *) filtered.data(), (unsigned) filtered.size());
    }
    return orig_SSL_set_alpn_protos(ssl, protos, len);
}

int fake_SSL_CTX_set_alpn_protos(void *ctx, const uint8_t *protos, unsigned len) {
    std::string filtered;
    if (gEnabled.load() && TlsHook::filterAlpn(protos, len, filtered)) {
        return orig_SSL_CTX_set_alpn_protos(ctx, (const uint8_t *) filtered.data(), (unsigned) filtered.size());
    }
    return orig_SSL_CTX_set_alpn_protos(ctx, protos, len);
}

std::mutex gInstallMutex;
std::atomic<bool> gInstalled{false};

void *findSym(void *handle, const char *name) {
    void *sym = xdl_sym(handle, name, nullptr);
    if (sym == nullptr) sym = xdl_dsym(handle, name, nullptr);
    return sym;
}

}  // namespace

// ---------------------------------------------------------------------------
// 公開 API
// ---------------------------------------------------------------------------
void TlsHook::configure(const std::string &sessionId, const std::string &packageName,
                        const std::string &rootDir, bool enabled) {
    {
        std::lock_guard<std::mutex> lock(gConfigMutex);
        gConfig.sessionId = sessionId;
        gConfig.packageName = packageName;
        gConfig.rootDir = rootDir;
    }
    if (enabled && !rootDir.empty() && !sessionId.empty()) {
        mkdirs(rootDir + "/sessions/" + sessionId + "/staging");
        gEnabled.store(true);
    } else {
        gEnabled.store(false);
    }
}

bool TlsHook::isEnabled() {
    return gEnabled.load();
}

void TlsHook::ensureInstalled() {
    if (gInstalled.load()) return;
    std::lock_guard<std::mutex> lock(gInstallMutex);
    if (gInstalled.load()) return;

    // Android 標準の BoringSSL（Conscrypt 経由で Java の HTTPS 通信が使う）
    void *handle = xdl_open("libssl.so", XDL_DEFAULT);
    if (handle == nullptr) return;  // まだ読み込まれていない → 後で再試行

    void *symWrite = findSym(handle, "SSL_write");
    void *symRead = findSym(handle, "SSL_read");
    void *symFree = findSym(handle, "SSL_free");
    void *symAlpn = findSym(handle, "SSL_set_alpn_protos");
    void *symCtxAlpn = findSym(handle, "SSL_CTX_set_alpn_protos");
    xdl_close(handle);

    if (symWrite == nullptr || symRead == nullptr || symFree == nullptr) {
        ALOGE("TlsHook: SSL symbols not found");
        gInstalled.store(true);  // 見つからない環境では再試行しない
        return;
    }
    DobbyHook(symWrite, (void *) fake_SSL_write, (void **) &orig_SSL_write);
    DobbyHook(symRead, (void *) fake_SSL_read, (void **) &orig_SSL_read);
    DobbyHook(symFree, (void *) fake_SSL_free, (void **) &orig_SSL_free);
    if (symAlpn != nullptr) {
        DobbyHook(symAlpn, (void *) fake_SSL_set_alpn_protos, (void **) &orig_SSL_set_alpn_protos);
    }
    if (symCtxAlpn != nullptr) {
        DobbyHook(symCtxAlpn, (void *) fake_SSL_CTX_set_alpn_protos, (void **) &orig_SSL_CTX_set_alpn_protos);
    }
    gInstalled.store(true);
    ALOGD("TlsHook: installed");
}

void TlsHook::onWrite(void *ssl, const uint8_t *data, size_t len) {
    auto conn = getConn(ssl, true);
    std::lock_guard<std::mutex> lock(conn->mutex);
    if (!conn->unsupported) conn->feedRequest(data, len);
}

void TlsHook::onRead(void *ssl, const uint8_t *data, size_t len) {
    auto conn = getConn(ssl, false);
    if (!conn) return;  // こちらから何も送っていない接続は対象外
    std::lock_guard<std::mutex> lock(conn->mutex);
    if (!conn->unsupported) conn->feedResponse(data, len);
}

void TlsHook::onFree(void *ssl) {
    std::shared_ptr<Conn> conn;
    {
        std::lock_guard<std::mutex> lock(gConnsMutex);
        auto it = gConns.find(ssl);
        if (it == gConns.end()) return;
        conn = it->second;
        gConns.erase(it);
    }
    std::lock_guard<std::mutex> lock(conn->mutex);
    if (!conn->unsupported) conn->onClose();
}

bool TlsHook::filterAlpn(const uint8_t *in, size_t len, std::string &out) {
    if (in == nullptr || len == 0) return false;
    std::vector<std::string> protos;
    size_t i = 0;
    while (i < len) {
        size_t l = in[i++];
        if (l == 0 || i + l > len) return false;  // 不正な形式は触らない
        protos.emplace_back((const char *) in + i, l);
        i += l;
    }
    bool hasH2 = false, hasH11 = false;
    for (auto &p : protos) {
        if (p == "h2") hasH2 = true;
        if (p == "http/1.1") hasH11 = true;
    }
    // h2 しか使えない通信（gRPC 等）は壊さないよう、http/1.1 も候補にある時だけ外す
    if (!hasH2 || !hasH11) return false;
    out.clear();
    for (auto &p : protos) {
        if (p == "h2") continue;
        out.push_back((char) p.size());
        out += p;
    }
    return true;
}
