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
            r.timestamp = o.optLong("timestamp", 0L);
            return r;
        }
    }

    private static volatile boolean sProxyEnabled = true;

    public static boolean isProxyEnabled() {
        return sProxyEnabled;
    }

    public static void setProxyEnabled(boolean enabled) {
        sProxyEnabled = enabled;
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
            String host = uri.getHost() != null ? uri.getHost() : "";
            String path = uri.getPath() != null ? uri.getPath() : "";
            return host + path;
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
        File logFile = new File(getSessionDir(sessionId), "requests.jsonl");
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
                File dst = getAdoptedFile(rec.packageName, rec.normalizedKey);
                if (dst.exists()) dst.delete();
                if (src.renameTo(dst)) {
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
