#include "TlsHook.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <climits>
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
#include <poll.h>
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
// 自動でクローン間共有キャッシュに入れる最小サイズ
const uint64_t kAutoShareMinBytes = 1024 * 1024;

// BoringSSL の SSL_get_error の戻り値
const int kSslErrorWantRead = 2;
const int kSslErrorWantWrite = 3;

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

/** ヘッダー値として安全な文字だけにする（改行によるヘッダー注入を防ぐ） */
std::string headerSafe(const std::string &s) {
    std::string out;
    for (char c : s) {
        if (c != '\r' && c != '\n' && c != '\0') out.push_back(c);
    }
    return out;
}

bool readSmallFile(const std::string &path, std::string &out) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[4096];
    ssize_t n;
    out.clear();
    while ((n = read(fd, buf, sizeof(buf))) > 0 && out.size() < 64 * 1024) {
        out.append(buf, (size_t) n);
    }
    close(fd);
    return true;
}

bool writeFileAtomic(const std::string &path, const std::string &data) {
    std::string tmp = path + ".tmp" + randomHex(3);
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = write(fd, data.data(), data.size()) == (ssize_t) data.size();
    close(fd);
    if (!ok || rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// SHA-256（Java 側 SessionCacheManager.sha256 と同じファイル名を作るため）
// ---------------------------------------------------------------------------
class Sha256 {
public:
    Sha256() {
        static const uint32_t init[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                         0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        memcpy(h_, init, sizeof(h_));
    }

    void update(const uint8_t *p, size_t n) {
        totalBits_ += (uint64_t) n * 8;
        while (n > 0) {
            size_t take = std::min(n, (size_t) 64 - bufLen_);
            memcpy(buf_ + bufLen_, p, take);
            bufLen_ += take;
            p += take;
            n -= take;
            if (bufLen_ == 64) {
                block(buf_);
                bufLen_ = 0;
            }
        }
    }

    std::string hex() {
        uint64_t bits = totalBits_;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t zero = 0;
        while (bufLen_ != 56) update(&zero, 1);
        uint8_t len[8];
        for (int i = 0; i < 8; i++) len[i] = (uint8_t) (bits >> (56 - 8 * i));
        update(len, 8);
        static const char *hexd = "0123456789abcdef";
        std::string out;
        for (uint32_t v : h_) {
            for (int s = 28; s >= 0; s -= 4) out.push_back(hexd[(v >> s) & 0xf]);
        }
        return out;
    }

private:
    static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

    void block(const uint8_t *p) {
        static const uint32_t k[64] = {
                0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint32_t) p[i * 4] << 24) | ((uint32_t) p[i * 4 + 1] << 16) |
                   ((uint32_t) p[i * 4 + 2] << 8) | (uint32_t) p[i * 4 + 3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = h + S1 + ch + k[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d; h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
    }

    uint32_t h_[8];
    uint8_t buf_[64]{};
    size_t bufLen_ = 0;
    uint64_t totalBits_ = 0;
};

std::string sha256Hex(const std::string &s) {
    Sha256 sha;
    sha.update((const uint8_t *) s.data(), s.size());
    return sha.hex();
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

    bool has(const char *name) const { return get(name) != nullptr; }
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

/** リクエスト行から method / URL / キャッシュキーを求める。HTTP/1.x でなければ false */
bool parseRequestTarget(const Head &head, std::string &method, std::string &fullUrl, std::string &key) {
    size_t s1 = head.startLine.find(' ');
    size_t s2 = head.startLine.rfind(' ');
    if (s1 == std::string::npos || s2 == s1 || head.startLine.compare(s2 + 1, 7, "HTTP/1.") != 0) {
        return false;
    }
    method = head.startLine.substr(0, s1);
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
    fullUrl.clear();
    key.clear();
    if (host.empty() || path.empty() || path[0] != '/') return true;
    fullUrl = "https://" + host + path;
    // SessionCacheManager.normalizeUrlKey と同じ形式: 小文字ホスト(ポート無し) + パス + ?クエリ
    std::string hostOnly = host;
    if (hostOnly[0] == '[') {
        size_t close = hostOnly.find(']');
        if (close != std::string::npos) hostOnly = hostOnly.substr(1, close - 1);
    } else {
        size_t colon = hostOnly.find(':');
        if (colon != std::string::npos) hostOnly = hostOnly.substr(0, colon);
    }
    std::string pathOnly = path.substr(0, path.find('#'));
    key = toLower(hostOnly) + pathOnly;
    if (!key.empty() && key.back() == '?') key.pop_back();
    return true;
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

// ---------------------------------------------------------------------------
// 共有キャッシュ（adopted/<package>/<sha256(key)>.dat と .meta）
// ---------------------------------------------------------------------------
struct FileHandle {
    int fd = -1;
    uint64_t size = 0;

    ~FileHandle() {
        if (fd >= 0) close(fd);
    }
};

struct CachedEntry {
    std::shared_ptr<FileHandle> file;
    std::string etag;
    std::string lastModified;
    std::string contentType;
};

std::string adoptedBase(const Config &cfg, const std::string &key) {
    return cfg.rootDir + "/adopted/" + cfg.packageName + "/" + sha256Hex(key);
}

/** .meta は "名前: 値" の行。Java 側 (手動採用) も同じ形式で書く */
std::string metaValue(const std::string &meta, const char *name) {
    std::string prefix = std::string(name) + ":";
    size_t pos = 0;
    while (pos < meta.size()) {
        size_t nl = meta.find('\n', pos);
        if (nl == std::string::npos) nl = meta.size();
        std::string line = meta.substr(pos, nl - pos);
        if (line.compare(0, prefix.size(), prefix) == 0) return trim(line.substr(prefix.size()));
        pos = nl + 1;
    }
    return "";
}

/** 変更確認に使える情報 (ETag / Last-Modified) 付きでキャッシュ済みなら返す */
std::shared_ptr<CachedEntry> loadCachedEntry(const Config &cfg, const std::string &key) {
    if (cfg.rootDir.empty() || cfg.packageName.empty() || key.empty()) return nullptr;
    std::string base = adoptedBase(cfg, key);
    std::string meta;
    if (!readSmallFile(base + ".meta", meta)) return nullptr;
    auto entry = std::make_shared<CachedEntry>();
    entry->etag = headerSafe(metaValue(meta, "etag"));
    entry->lastModified = headerSafe(metaValue(meta, "last-modified"));
    entry->contentType = headerSafe(metaValue(meta, "content-type"));
    if (entry->etag.empty() && entry->lastModified.empty()) return nullptr;

    auto file = std::make_shared<FileHandle>();
    file->fd = open((base + ".dat").c_str(), O_RDONLY | O_CLOEXEC);
    if (file->fd < 0) return nullptr;
    struct stat st{};
    if (fstat(file->fd, &st) != 0 || st.st_size <= 0) return nullptr;
    file->size = (uint64_t) st.st_size;
    entry->file = file;
    return entry;
}

/** ステージングファイルを共有キャッシュへ移す（自動採用） */
bool adoptToCache(const Config &cfg, const std::string &key, const std::string &url,
                  const std::string &stagingPath, const std::string &etag,
                  const std::string &lastModified, const std::string &contentType) {
    std::string dir = cfg.rootDir + "/adopted/" + cfg.packageName;
    mkdirs(dir);
    std::string base = adoptedBase(cfg, key);
    std::string meta = "url: " + headerSafe(url) + "\n" +
                       "etag: " + headerSafe(etag) + "\n" +
                       "last-modified: " + headerSafe(lastModified) + "\n" +
                       "content-type: " + headerSafe(contentType) + "\n";
    // 中身を先に置き換え、最後にメタ情報を書く（メタがあれば中身は必ず揃っている）
    unlink((base + ".meta").c_str());
    if (rename(stagingPath.c_str(), (base + ".dat").c_str()) != 0) return false;
    return writeFileAtomic(base + ".meta", meta);
}

struct RecordInfo {
    std::string requestId;
    std::string fullUrl;
    std::string normalizedKey;
    uint64_t contentLength = 0;
    std::string stagingPath;  // 空なら null
    bool cacheHit = false;
    bool adopted = false;
    bool autoShared = false;
    std::string etag;
    std::string lastModified;
    std::string contentType;
};

void appendRecord(const Config &cfg, const RecordInfo &r) {
    std::string dir = cfg.rootDir + "/sessions/" + cfg.sessionId;
    std::string staging = r.stagingPath.empty() ? "null" : "\"" + jsonEscape(r.stagingPath) + "\"";
    std::string line = "{\"requestId\":\"" + jsonEscape(r.requestId) +
                       "\",\"sessionId\":\"" + jsonEscape(cfg.sessionId) +
                       "\",\"packageName\":\"" + jsonEscape(cfg.packageName) +
                       "\",\"fullUrl\":\"" + jsonEscape(r.fullUrl) +
                       "\",\"normalizedKey\":\"" + jsonEscape(r.normalizedKey) +
                       "\",\"contentLength\":" + std::to_string(r.contentLength) +
                       ",\"stagingPath\":" + staging +
                       ",\"cacheHit\":" + (r.cacheHit ? "true" : "false") +
                       ",\"adopted\":" + (r.adopted ? "true" : "false") +
                       ",\"autoShared\":" + (r.autoShared ? "true" : "false") +
                       ",\"etag\":\"" + jsonEscape(r.etag) +
                       "\",\"lastModified\":\"" + jsonEscape(r.lastModified) +
                       "\",\"contentType\":\"" + jsonEscape(r.contentType) +
                       "\",\"source\":\"tls\",\"timestamp\":" + std::to_string(nowMillis()) + "}\n";
    int fd = open((dir + "/requests.jsonl").c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return;
    // O_APPEND の 1 回の write で書くので、複数プロセス・スレッドから同時に追記しても行が混ざらない
    ssize_t ignored = write(fd, line.data(), line.size());
    (void) ignored;
    close(fd);
}

// ---------------------------------------------------------------------------
// 接続ごとの状態
// ---------------------------------------------------------------------------
struct PendingRequest {
    std::string method;
    std::string fullUrl;
    std::string normalizedKey;
    bool hasCredentials = false;  // Authorization / Cookie 付き → アカウント固有の可能性
    bool hasRange = false;
    std::shared_ptr<CachedEntry> cached;  // 変更確認付きで送った（304 ならここから返す）
};

/** 受信中のレスポンス 1 件分 */
struct ResponseCtx {
    PendingRequest req;
    Config cfg;  // 受信開始時点のセッション設定
    bool stage = false;
    bool shareable = false;  // 自動でクローン間共有してよい応答か
    int fd = -1;
    std::string requestId;
    std::string stagingPath;
    std::string etag, lastModified, contentType;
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

/** アプリに返すデータの待ち行列の 1 要素（バイト列 or キャッシュファイルの一部） */
struct OutSeg {
    std::string bytes;
    size_t offset = 0;
    std::shared_ptr<FileHandle> file;
    uint64_t fileOffset = 0;
    uint64_t fileRemain = 0;

    uint64_t remaining() const { return file ? fileRemain : bytes.size() - offset; }
};

/** TLS 接続 1 本分の解析状態 */
struct Conn {
    std::mutex mutex;
    bool unsupported = false;  // HTTP/2 や解析不能なデータ → この接続は以後解析しない

    // 送信側（リクエスト）
    std::string reqHead;
    BodyMode reqMode = BodyMode::None;
    bool reqInBody = false;
    uint64_t reqRemain = 0;
    ChunkDecoder reqChunk;
    std::deque<PendingRequest> pending;
    std::shared_ptr<CachedEntry> nextCached;  // 次に解析するリクエストに付けた変更確認

    // リクエスト書き換え（送信失敗時の再試行で同じバッファを渡すため保持）
    bool rewritePending = false;
    std::string rewriteOrig;
    std::string rewriteBuf;
    std::shared_ptr<CachedEntry> rewriteCached;

    // 受信側（レスポンス）
    std::string respHead;
    bool holdHead = false;  // ヘッダーをアプリに渡さず保留中（304 なら差し替えるため）
    BodyMode respMode = BodyMode::None;
    bool respInBody = false;
    uint64_t respRemain = 0;
    ChunkDecoder respChunk;
    std::unique_ptr<ResponseCtx> resp;

    // 受信データの仲介（キャッシュから返す接続だけ使う）
    bool mediated = false;
    bool collecting = false;  // feedResponse 中に出力を outQueue へ集める
    std::deque<OutSeg> outQueue;

    ~Conn() {
        if (resp) {
            resp->release();
            if (!resp->stagingPath.empty()) unlink(resp->stagingPath.c_str());
        }
    }

    // ---- 出力 ----
    void emit(const uint8_t *p, size_t n) {
        if (!collecting || n == 0) return;
        if (!outQueue.empty() && !outQueue.back().file) {
            outQueue.back().bytes.append((const char *) p, n);
        } else {
            OutSeg seg;
            seg.bytes.assign((const char *) p, n);
            outQueue.push_back(std::move(seg));
        }
    }

    void emit(const std::string &s) { emit((const uint8_t *) s.data(), s.size()); }

    uint64_t queuedBytes() const {
        uint64_t total = 0;
        for (auto &seg : outQueue) total += seg.remaining();
        return total;
    }

    /** 待ち行列からアプリのバッファへ最大 num バイト渡す */
    int drain(uint8_t *buf, int num) {
        int copied = 0;
        while (copied < num && !outQueue.empty()) {
            OutSeg &seg = outQueue.front();
            size_t want = (size_t) (num - copied);
            if (!seg.file) {
                size_t take = std::min(want, seg.bytes.size() - seg.offset);
                memcpy(buf + copied, seg.bytes.data() + seg.offset, take);
                seg.offset += take;
                copied += (int) take;
            } else {
                size_t take = (size_t) std::min<uint64_t>(want, seg.fileRemain);
                ssize_t r = pread(seg.file->fd, buf + copied, take, (off_t) seg.fileOffset);
                if (r <= 0) {
                    // 読めなければ打ち切る（アプリ側では本文が短い＝通信エラーとして扱われる）
                    seg.fileRemain = 0;
                } else {
                    seg.fileOffset += (uint64_t) r;
                    seg.fileRemain -= (uint64_t) r;
                    copied += (int) r;
                }
            }
            if (outQueue.front().remaining() == 0) outQueue.pop_front();
        }
        return copied;
    }

    // ---- リクエスト ----
    void onRequestHead(const std::string &raw) {
        Head head = parseHead(raw);
        PendingRequest req;
        if (!parseRequestTarget(head, req.method, req.fullUrl, req.normalizedKey)) {
            unsupported = true;
            return;
        }
        req.hasCredentials = head.has("authorization") || head.has("cookie") || head.has("proxy-authorization");
        req.hasRange = head.has("range");
        if (nextCached) {
            req.cached = nextCached;
            nextCached.reset();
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
            if (reqHead.size() >= 3 && reqHead.compare(0, 3, "PRI") == 0) {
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

    /**
     * 送信しようとしているデータが、共有キャッシュにある GET なら
     * 変更確認ヘッダー (If-None-Match / If-Modified-Since) を足したものを rewriteBuf に作る。
     */
    bool buildRewrite(const uint8_t *data, size_t len) {
        if (unsupported || reqInBody || !reqHead.empty()) return false;
        std::string probe((const char *) data, std::min(len, kMaxHeadBytes));
        size_t end = findHeadEnd(probe);
        if (end == std::string::npos) return false;  // ヘッダーが 1 回の書き込みに収まっていない
        Head head = parseHead(probe.substr(0, end));
        std::string method, url, key;
        if (!parseRequestTarget(head, method, url, key)) return false;
        if (method != "GET" || key.empty()) return false;
        // アプリ自身が確認・部分取得している場合は任せる
        if (head.has("range") || head.has("if-none-match") || head.has("if-modified-since") ||
            head.has("if-range") || head.has("if-match") || head.has("if-unmodified-since")) {
            return false;
        }
        auto cached = loadCachedEntry(currentConfig(), key);
        if (!cached) return false;

        bool crlf = end >= 4 && probe.compare(end - 4, 4, "\r\n\r\n") == 0;
        const char *eol = crlf ? "\r\n" : "\n";
        size_t insertAt = end - (crlf ? 2 : 1);
        std::string extra = cached->etag.empty()
                            ? "If-Modified-Since: " + cached->lastModified + eol
                            : "If-None-Match: " + cached->etag + eol;
        rewriteOrig.assign((const char *) data, len);
        rewriteBuf.assign((const char *) data, insertAt);
        rewriteBuf += extra;
        rewriteBuf.append((const char *) data + insertAt, len - insertAt);
        rewriteCached = cached;
        rewritePending = true;
        mediated = true;  // この接続の応答は以後、仲介して読む
        return true;
    }

    // ---- レスポンス ----
    void finishResponse(bool complete) {
        if (!resp) return;
        resp->release();
        ResponseCtx &ctx = *resp;
        bool ok = complete && ctx.stage && !ctx.inflateError && ctx.bodyBytes > 0;
        if (ok) {
            RecordInfo rec;
            rec.requestId = ctx.requestId;
            rec.fullUrl = ctx.req.fullUrl;
            rec.normalizedKey = ctx.req.normalizedKey;
            rec.contentLength = ctx.bodyBytes;
            rec.etag = ctx.etag;
            rec.lastModified = ctx.lastModified;
            rec.contentType = ctx.contentType;
            if (ctx.shareable && ctx.bodyBytes >= kAutoShareMinBytes &&
                adoptToCache(ctx.cfg, ctx.req.normalizedKey, ctx.req.fullUrl, ctx.stagingPath,
                             ctx.etag, ctx.lastModified, ctx.contentType)) {
                rec.adopted = true;  // 自動でクローン間共有キャッシュに入った
                rec.autoShared = true;
            } else {
                rec.stagingPath = ctx.stagingPath;
            }
            appendRecord(ctx.cfg, rec);
        } else if (!ctx.stagingPath.empty()) {
            unlink(ctx.stagingPath.c_str());
        }
        resp.reset();
        respInBody = false;
    }

    /** 304 を受けたので、サーバーの応答の代わりにキャッシュ済みの 200 応答をアプリへ渡す */
    void injectCached(const Head &notModified, const PendingRequest &req) {
        const CachedEntry &c = *req.cached;
        std::string out = "HTTP/1.1 200 OK\r\n";
        for (auto &h : notModified.headers) {
            if (h.first == "content-length" || h.first == "transfer-encoding" ||
                h.first == "content-encoding" || h.first == "content-type" ||
                h.first == "content-range") {
                continue;
            }
            out += h.first + ": " + headerSafe(h.second) + "\r\n";
        }
        if (!notModified.has("etag") && !c.etag.empty()) out += "etag: " + c.etag + "\r\n";
        if (!notModified.has("last-modified") && !c.lastModified.empty()) {
            out += "last-modified: " + c.lastModified + "\r\n";
        }
        out += "content-type: " + (c.contentType.empty() ? std::string("application/octet-stream") : c.contentType) + "\r\n";
        out += "content-length: " + std::to_string(c.file->size) + "\r\n\r\n";
        emit(out);
        OutSeg seg;
        seg.file = c.file;
        seg.fileRemain = c.file->size;
        outQueue.push_back(std::move(seg));

        Config cfg = currentConfig();
        RecordInfo rec;
        rec.requestId = randomHex(4);
        rec.fullUrl = req.fullUrl;
        rec.normalizedKey = req.normalizedKey;
        rec.contentLength = c.file->size;
        rec.cacheHit = true;
        rec.adopted = true;
        rec.etag = c.etag;
        rec.lastModified = c.lastModified;
        rec.contentType = c.contentType;
        appendRecord(cfg, rec);
    }

    void onResponseHead(const std::string &raw, bool held) {
        Head head = parseHead(raw);
        // "HTTP/1.1 200 OK"
        if (head.startLine.compare(0, 7, "HTTP/1.") != 0 || head.startLine.size() < 12) {
            if (held) emit(raw);
            unsupported = true;
            return;
        }
        int status = atoi(head.startLine.c_str() + 9);
        if (status >= 100 && status < 200) {
            if (held) emit(raw);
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

        if (held && req.cached && status == 304) {
            // 変わっていない → サーバーの 304 は捨て、保存済みの中身を返す
            injectCached(head, req);
            respInBody = false;
            return;
        }
        if (held) emit(raw);

        std::unique_ptr<ResponseCtx> ctx(new ResponseCtx());
        ctx->req = req;
        const std::string *ce = head.get("content-encoding");
        std::string encoding = ce ? toLower(*ce) : "";
        bool encodingOk = encoding.empty() || encoding == "identity" || encoding == "gzip" ||
                          encoding == "x-gzip" || encoding == "deflate";
        Config cfg = currentConfig();
        ctx->cfg = cfg;
        const std::string *etag = head.get("etag");
        const std::string *lastModified = head.get("last-modified");
        const std::string *contentType = head.get("content-type");
        ctx->etag = etag ? *etag : "";
        ctx->lastModified = lastModified ? *lastModified : "";
        ctx->contentType = contentType ? *contentType : "";
        ctx->stage = gEnabled.load() && respMode != BodyMode::None && req.method == "GET" &&
                     status == 200 && !req.hasRange && !req.fullUrl.empty() && encodingOk &&
                     !cfg.rootDir.empty();
        ctx->shareable = ctx->stage && isShareable(req, head);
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
                ctx->shareable = false;
                ctx->stagingPath.clear();
            } else if (!encoding.empty() && encoding != "identity") {
                // 保存するのは展開後の中身（gzip / zlib を自動判別）
                if (inflateInit2(&ctx->z, 15 + 32) == Z_OK) {
                    ctx->inflating = true;
                } else {
                    ctx->stage = false;
                    ctx->shareable = false;
                }
            }
        }
        resp = std::move(ctx);
        respInBody = respMode != BodyMode::None;
        if (!respInBody) finishResponse(true);
    }

    /**
     * 自動でクローン間共有してよいか（HTTP の共有キャッシュの規則 RFC 9111 に沿って保守的に判定）。
     * 認証付き・Cookie 関連・private/no-store・API らしい中身・変更確認できないものは共有しない。
     */
    static bool isShareable(const PendingRequest &req, const Head &resp) {
        if (req.hasCredentials) return false;
        if (resp.has("set-cookie")) return false;
        const std::string *cc = resp.get("cache-control");
        if (cc) {
            std::string v = toLower(*cc);
            if (v.find("private") != std::string::npos || v.find("no-store") != std::string::npos) {
                return false;
            }
        }
        const std::string *vary = resp.get("vary");
        if (vary) {
            // Accept-Encoding 以外で中身が変わる応答は共有しない
            std::string v = toLower(*vary);
            size_t pos = 0;
            while (pos <= v.size()) {
                size_t comma = v.find(',', pos);
                std::string token = trim(v.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos));
                if (!token.empty() && token != "accept-encoding") return false;
                if (comma == std::string::npos) break;
                pos = comma + 1;
            }
        }
        if (!resp.has("etag") && !resp.has("last-modified")) return false;  // 変更確認できない
        const std::string *ct = resp.get("content-type");
        std::string type = ct ? toLower(*ct) : "";
        if (type.compare(0, 5, "text/") == 0 || type.find("json") != std::string::npos ||
            type.find("html") != std::string::npos || type.find("xml") != std::string::npos ||
            type.find("javascript") != std::string::npos || type.find("protobuf") != std::string::npos ||
            type.find("grpc") != std::string::npos || type.find("form-urlencoded") != std::string::npos) {
            return false;
        }
        return true;
    }

    void feedResponse(const uint8_t *p, size_t n) {
        while (n > 0) {
            if (unsupported) {
                emit(p, n);
                return;
            }
            if (respInBody) {
                size_t used;
                if (respMode == BodyMode::Length) {
                    used = (size_t) std::min<uint64_t>(respRemain, n);
                    resp->writeOut(p, used);
                    emit(p, used);
                    respRemain -= used;
                    if (respRemain == 0) finishResponse(true);
                } else if (respMode == BodyMode::Chunked) {
                    ResponseCtx *ctx = resp.get();
                    used = respChunk.feed(p, n, [ctx](const uint8_t *d, size_t len) {
                        ctx->writeOut(d, len);
                    });
                    emit(p, used);
                    if (respChunk.error) {
                        finishResponse(false);
                        unsupported = true;
                    } else if (respChunk.state == ChunkDecoder::State::Done) {
                        finishResponse(true);
                    }
                } else {  // UntilClose: 接続が閉じるまで全部本文
                    used = n;
                    resp->writeOut(p, n);
                    emit(p, n);
                }
                p += used;
                n -= used;
                continue;
            }
            if (respHead.empty()) {
                holdHead = collecting && !pending.empty() && pending.front().cached != nullptr;
            }
            size_t before = respHead.size();
            respHead.append((const char *) p, n);
            size_t end = findHeadEnd(respHead);
            if (end == std::string::npos) {
                if (!holdHead) emit(p, n);
                if (respHead.size() > kMaxHeadBytes) {
                    if (holdHead) emit(respHead);
                    respHead.clear();
                    unsupported = true;
                }
                return;
            }
            std::string raw = respHead.substr(0, end);
            size_t consumed = end - before;
            respHead.clear();
            bool held = holdHead;
            holdHead = false;
            if (!held) emit(p, consumed);
            onResponseHead(raw, held);
            p += consumed;
            n -= consumed;
        }
    }

    void onClose() {
        if (!respHead.empty() && holdHead) {
            emit(respHead);
            respHead.clear();
        }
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
int (*orig_SSL_pending)(const void *ssl) = nullptr;
void (*orig_SSL_free)(void *ssl) = nullptr;
int (*orig_SSL_set_alpn_protos)(void *ssl, const uint8_t *protos, unsigned len) = nullptr;
int (*orig_SSL_CTX_set_alpn_protos)(void *ctx, const uint8_t *protos, unsigned len) = nullptr;
int (*fn_SSL_get_error)(const void *ssl, int ret) = nullptr;
int (*fn_SSL_get_fd)(const void *ssl) = nullptr;

/** 書き換えたリクエストを最後まで送る。部分書き込みのモードでも残りを送り切る */
int sendRewritten(void *ssl, const std::string &data) {
    size_t sent = 0;
    while (sent < data.size()) {
        int r = orig_SSL_write(ssl, data.data() + sent, (int) (data.size() - sent));
        if (r > 0) {
            sent += (size_t) r;
            continue;
        }
        if (sent == 0) return r;  // 何も送れていない → アプリにそのまま返し、再試行させる
        // 途中まで送った後の待ち → ここで待って送り切る
        int err = fn_SSL_get_error ? fn_SSL_get_error(ssl, r) : 0;
        int fd = fn_SSL_get_fd ? fn_SSL_get_fd(ssl) : -1;
        if ((err != kSslErrorWantWrite && err != kSslErrorWantRead) || fd < 0) return -1;
        struct pollfd pfd{fd, (short) (err == kSslErrorWantWrite ? POLLOUT : POLLIN), 0};
        if (poll(&pfd, 1, 30000) <= 0) return -1;
    }
    return (int) data.size();
}

int fake_SSL_write(void *ssl, const void *buf, int num) {
    if (!gEnabled.load() || num <= 0) {
        int ret = orig_SSL_write(ssl, buf, num);
        if (ret > 0 && gEnabled.load()) TlsHook::onWrite(ssl, (const uint8_t *) buf, (size_t) ret);
        return ret;
    }
    auto conn = getConn(ssl, true);
    bool rewrite = false;
    {
        std::lock_guard<std::mutex> lock(conn->mutex);
        if (conn->rewritePending && conn->rewriteOrig.size() == (size_t) num &&
            memcmp(conn->rewriteOrig.data(), buf, (size_t) num) == 0) {
            rewrite = true;  // 前回失敗した書き換え済みリクエストの再試行
        } else {
            conn->rewritePending = false;
            rewrite = conn->buildRewrite((const uint8_t *) buf, (size_t) num);
        }
    }
    if (!rewrite) {
        int ret = orig_SSL_write(ssl, buf, num);
        if (ret > 0) TlsHook::onWrite(ssl, (const uint8_t *) buf, (size_t) ret);
        return ret;
    }

    // rewriteBuf はこのスレッドだけが触るので、ロック外で送ってよい
    int ret = sendRewritten(ssl, conn->rewriteBuf);
    if (ret <= 0) {
        std::lock_guard<std::mutex> lock(conn->mutex);
        if (ret < 0 && (!fn_SSL_get_error ||
                        (fn_SSL_get_error(ssl, ret) != kSslErrorWantWrite &&
                         fn_SSL_get_error(ssl, ret) != kSslErrorWantRead))) {
            conn->rewritePending = false;
        }
        return ret;
    }
    {
        std::lock_guard<std::mutex> lock(conn->mutex);
        conn->rewritePending = false;
        conn->nextCached = conn->rewriteCached;
        conn->rewriteCached.reset();
        conn->feedRequest((const uint8_t *) buf, (size_t) num);
    }
    return num;  // アプリには「元のリクエストを全部送った」と返す
}

int fake_SSL_read(void *ssl, void *buf, int num) {
    auto conn = getConn(ssl, false);
    bool mediated = false;
    if (conn) {
        std::lock_guard<std::mutex> lock(conn->mutex);
        mediated = conn->mediated;
    }
    if (!mediated) {
        int ret = orig_SSL_read(ssl, buf, num);
        if (ret > 0 && gEnabled.load()) TlsHook::onRead(ssl, (const uint8_t *) buf, (size_t) ret);
        return ret;
    }

    // 仲介モード: サーバーのデータを一旦受け取り、必要なら差し替えてからアプリへ渡す
    if (num <= 0) return orig_SSL_read(ssl, buf, num);
    std::vector<uint8_t> tmp((size_t) num);
    while (true) {
        {
            std::lock_guard<std::mutex> lock(conn->mutex);
            if (!conn->outQueue.empty()) return conn->drain((uint8_t *) buf, num);
        }
        int ret = orig_SSL_read(ssl, tmp.data(), num);
        if (ret <= 0) {
            std::lock_guard<std::mutex> lock(conn->mutex);
            if (ret == 0 || !fn_SSL_get_error ||
                (fn_SSL_get_error(ssl, ret) != kSslErrorWantRead &&
                 fn_SSL_get_error(ssl, ret) != kSslErrorWantWrite)) {
                // 接続終了: 保留中のヘッダーがあればアプリへ渡してから終了を伝える
                conn->collecting = true;
                conn->onClose();
                conn->collecting = false;
                if (!conn->outQueue.empty()) return conn->drain((uint8_t *) buf, num);
            }
            return ret;
        }
        std::lock_guard<std::mutex> lock(conn->mutex);
        conn->collecting = true;
        conn->feedResponse(tmp.data(), (size_t) ret);
        conn->collecting = false;
        // 出力が空（304 のヘッダーを保留中など）なら、もう一度読む
    }
}

int fake_SSL_pending(const void *ssl) {
    int ret = orig_SSL_pending(ssl);
    auto conn = getConn((void *) ssl, false);
    if (!conn) return ret;
    std::lock_guard<std::mutex> lock(conn->mutex);
    if (!conn->mediated) return ret;
    // 差し替え用に待機中のデータも「読める」と伝える（SSLEngine 方式で読み残さないため）
    uint64_t total = (uint64_t) (ret > 0 ? ret : 0) + conn->queuedBytes();
    return total > (uint64_t) INT_MAX ? INT_MAX : (int) total;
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
    void *symPending = findSym(handle, "SSL_pending");
    void *symFree = findSym(handle, "SSL_free");
    void *symAlpn = findSym(handle, "SSL_set_alpn_protos");
    void *symCtxAlpn = findSym(handle, "SSL_CTX_set_alpn_protos");
    fn_SSL_get_error = (int (*)(const void *, int)) findSym(handle, "SSL_get_error");
    fn_SSL_get_fd = (int (*)(const void *)) findSym(handle, "SSL_get_fd");
    xdl_close(handle);

    if (symWrite == nullptr || symRead == nullptr || symFree == nullptr || symPending == nullptr) {
        ALOGE("TlsHook: SSL symbols not found");
        gInstalled.store(true);  // 見つからない環境では再試行しない
        return;
    }
    DobbyHook(symWrite, (void *) fake_SSL_write, (void **) &orig_SSL_write);
    DobbyHook(symRead, (void *) fake_SSL_read, (void **) &orig_SSL_read);
    DobbyHook(symPending, (void *) fake_SSL_pending, (void **) &orig_SSL_pending);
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
