package top.niunaijun.blackbox.core.proxy;

import org.json.JSONObject;
import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import top.niunaijun.blackbox.BlackBoxCore;

public class SessionCacheManager {

    public static class SessionSummary {
        public String sessionId;
        public String packageName;
        public long createdAt;
        public int totalRequests;
        public long totalDownloadedBytes;
        public int adoptedCount;
    }

    public static class RequestRecord {
        public String requestId;
        public String sessionId;
        public String packageName;
        public String fullUrl;
        public String normalizedKey;
        public long contentLength;
        public String stagingPath;
        public boolean cacheHit;
        public boolean adopted;
        public boolean autoShared;
        public String etag;
        public String lastModified;
        public String contentType;
        public long timestamp;

        public JSONObject toJson() throws Exception {
            JSONObject o = new JSONObject();
            o.put("requestId", requestId);
            o.put("sessionId", sessionId);
            o.put("packageName", packageName);
            o.put("fullUrl", fullUrl);
            o.put("normalizedKey", normalizedKey);
            o.put("contentLength", contentLength);
            o.put("stagingPath", stagingPath != null ? stagingPath : JSONObject.NULL);
            o.put("cacheHit", cacheHit);
            o.put("adopted", adopted);
            o.put("autoShared", autoShared);
            o.put("etag", etag != null ? etag : "");
            o.put("lastModified", lastModified != null ? lastModified : "");
            o.put("contentType", contentType != null ? contentType : "");
            o.put("timestamp", timestamp);
            return o;
        }

        public static RequestRecord fromJson(JSONObject o) {
            RequestRecord r = new RequestRecord();
            r.requestId = o.optString("requestId");
            r.sessionId = o.optString("sessionId");
            r.packageName = o.optString("packageName");
            r.fullUrl = o.optString("fullUrl");
            r.normalizedKey = o.optString("normalizedKey");
            r.contentLength = o.optLong("contentLength", 0L);
            r.stagingPath = o.isNull("stagingPath") ? null : o.optString("stagingPath");
            r.cacheHit = o.optBoolean("cacheHit", false);
            r.adopted = o.optBoolean("adopted", false);
            r.autoShared = o.optBoolean("autoShared", false);
            r.etag = o.optString("etag", "");
            r.lastModified = o.optString("lastModified", "");
            r.contentType = o.optString("contentType", "");
            r.timestamp = o.optLong("timestamp", 0L);
            return r;
        }
    }

    private static final String ENABLED_FLAG_FILE = "proxy_enabled";
    private static final String TOKEN_FILE = "proxy_token";
    private static final java.util.regex.Pattern SAFE_NAME =
            java.util.regex.Pattern.compile("[A-Za-z0-9._-]{1,200}");

    /**
     * 有効/無効はプロセスをまたいで共有するため、メモリではなくフラグファイルで管理する。
     * 既定はOFF（フラグファイルが無い状態）。
     */
    public static boolean isProxyEnabled() {
        return new File(getRootDir(), ENABLED_FLAG_FILE).exists();
    }

    public static void setProxyEnabled(boolean enabled) {
        File flag = new File(getRootDir(), ENABLED_FLAG_FILE);
        try {
            if (enabled) {
                if (!flag.exists()) flag.createNewFile();
            } else if (flag.exists()) {
                flag.delete();
            }
        } catch (IOException ignored) {}
    }

    /** ローカルプロキシへの接続を、このアプリ由来のものに限定するための秘密トークン */
    public static synchronized String getOrCreateAuthToken() {
        File f = new File(getRootDir(), TOKEN_FILE);
        try {
            if (f.exists()) {
                try (BufferedReader br = new BufferedReader(new FileReader(f))) {
                    String t = br.readLine();
                    if (t != null && t.trim().length() >= 32) return t.trim();
                }
            }
            byte[] rnd = new byte[24];
            new java.security.SecureRandom().nextBytes(rnd);
            StringBuilder sb = new StringBuilder();
            for (byte b : rnd) sb.append(String.format("%02x", b));
            File tmp = new File(getRootDir(), TOKEN_FILE + ".tmp");
            try (FileWriter fw = new FileWriter(tmp, false)) {
                fw.write(sb.toString());
            }
            if (!tmp.renameTo(f)) return null;
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    /** パスに使う値（セッションID・パッケージ名）の検証。".." などのパストラバーサルを防ぐ */
    public static boolean isSafeName(String name) {
        return name != null && SAFE_NAME.matcher(name).matches() && !name.contains("..");
    }

    public static File getRootDir() {
        File dir = new File(BlackBoxCore.getContext().getFilesDir(), "proxy_cache");
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    public static File getAdoptedFile(String packageName, String normalizedKey) {
        File pkgDir = new File(getRootDir(), "adopted/" + packageName);
        if (!pkgDir.exists()) pkgDir.mkdirs();
        return new File(pkgDir, sha256(normalizedKey) + ".dat");
    }

    /** 共有キャッシュのメタ情報。HTTPS をキャッシュから返すときの変更確認 (ETag 等) に使う */
    public static File getAdoptedMetaFile(String packageName, String normalizedKey) {
        File pkgDir = new File(getRootDir(), "adopted/" + packageName);
        if (!pkgDir.exists()) pkgDir.mkdirs();
        return new File(pkgDir, sha256(normalizedKey) + ".meta");
    }

    private static void writeAdoptedMeta(RequestRecord rec) {
        File meta = getAdoptedMetaFile(rec.packageName, rec.normalizedKey);
        File tmp = new File(meta.getPath() + ".tmp");
        try (FileWriter fw = new FileWriter(tmp, false)) {
            fw.write("url: " + headerSafe(rec.fullUrl) + "\n");
            fw.write("etag: " + headerSafe(rec.etag) + "\n");
            fw.write("last-modified: " + headerSafe(rec.lastModified) + "\n");
            fw.write("content-type: " + headerSafe(rec.contentType) + "\n");
        } catch (IOException e) {
            tmp.delete();
            return;
        }
        if (!tmp.renameTo(meta)) tmp.delete();
    }

    private static String headerSafe(String s) {
        return s == null ? "" : s.replace("\r", "").replace("\n", "");
    }

    public static File getSessionDir(String sessionId) {
        File dir = new File(getRootDir(), "sessions/" + sessionId);
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    public static File getStagingFile(String sessionId, String requestId) {
        File dir = new File(getSessionDir(sessionId), "staging");
        if (!dir.exists()) dir.mkdirs();
        return new File(dir, requestId + ".tmp");
    }

    public static String normalizeUrlKey(String rawUrl) {
        try {
            URI uri = new URI(rawUrl);
            String host = uri.getHost() != null ? uri.getHost().toLowerCase(Locale.US) : "";
            String path = uri.getRawPath() != null ? uri.getRawPath() : "";
            String query = uri.getRawQuery();
            // クエリが違えば別リソースとして扱う（?id=1 と ?id=2 の取り違え防止）
            return query != null && !query.isEmpty() ? host + path + "?" + query : host + path;
        } catch (Exception e) {
            return rawUrl;
        }
    }

    public static synchronized void appendRecord(RequestRecord rec) {
        try {
            File logFile = new File(getSessionDir(rec.sessionId), "requests.jsonl");
            try (FileWriter fw = new FileWriter(logFile, true)) {
                fw.write(rec.toJson().toString() + "\n");
            }
        } catch (Exception ignored) {}
    }

    public static List<SessionSummary> listSessions() {
        List<SessionSummary> result = new ArrayList<>();
        File sessionsRoot = new File(getRootDir(), "sessions");
        File[] dirs = sessionsRoot.listFiles();
        if (dirs == null) return result;

        for (File dir : dirs) {
            if (!dir.isDirectory()) continue;
            SessionSummary sum = new SessionSummary();
            sum.sessionId = dir.getName();
            sum.createdAt = dir.lastModified();
            List<RequestRecord> records = getSessionRequests(sum.sessionId);
            sum.totalRequests = records.size();
            for (RequestRecord r : records) {
                if (!r.cacheHit) sum.totalDownloadedBytes += r.contentLength;
                if (r.adopted) sum.adoptedCount++;
                if (sum.packageName == null) sum.packageName = r.packageName;
            }
            result.add(sum);
        }
        Collections.sort(result, (a, b) -> Long.compare(b.createdAt, a.createdAt));
        return result;
    }

    public static List<RequestRecord> getSessionRequests(String sessionId) {
        List<RequestRecord> list = new ArrayList<>();
        if (!isSafeName(sessionId)) return list;
        File logFile = new File(new File(getRootDir(), "sessions/" + sessionId), "requests.jsonl");
        if (!logFile.exists()) return list;
        try (BufferedReader br = new BufferedReader(new FileReader(logFile))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.trim().isEmpty()) continue;
                list.add(RequestRecord.fromJson(new JSONObject(line)));
            }
        } catch (Exception ignored) {}
        Collections.sort(list, (a, b) -> Long.compare(b.contentLength, a.contentLength));
        return list;
    }

    public static synchronized int adoptSelectedRequests(String sessionId, Set<String> selectedRequestIds) {
        List<RequestRecord> records = getSessionRequests(sessionId);
        int adopted = 0;
        for (RequestRecord rec : records) {
            if (selectedRequestIds.contains(rec.requestId) && rec.stagingPath != null) {
                File src = new File(rec.stagingPath);
                if (!src.exists()) continue;
                if (!isSafeName(rec.packageName)) continue;
                File dst = getAdoptedFile(rec.packageName, rec.normalizedKey);
                File meta = getAdoptedMetaFile(rec.packageName, rec.normalizedKey);
                // 中身を差し替える間に古いメタ情報で配信されないよう、先にメタを消す
                if (meta.exists()) meta.delete();
                if (dst.exists()) dst.delete();
                if (src.renameTo(dst)) {
                    writeAdoptedMeta(rec);
                    rec.adopted = true;
                    rec.stagingPath = null;
                    adopted++;
                }
            }
        }
        rewriteSessionLog(sessionId, records);
        return adopted;
    }

    public static synchronized long purgeUnadoptedStaging(String sessionId) {
        File stagingDir = new File(getSessionDir(sessionId), "staging");
        long freed = 0;
        File[] files = stagingDir.listFiles();
        if (files != null) {
            for (File f : files) {
                freed += f.length();
                f.delete();
            }
        }
        return freed;
    }

    private static void rewriteSessionLog(String sessionId, List<RequestRecord> records) {
        File logFile = new File(getSessionDir(sessionId), "requests.jsonl");
        try (FileWriter fw = new FileWriter(logFile, false)) {
            for (RequestRecord r : records) {
                fw.write(r.toJson().toString() + "\n");
            }
        } catch (Exception ignored) {}
    }

    public static String sha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            return String.valueOf(input.hashCode());
        }
    }
}
