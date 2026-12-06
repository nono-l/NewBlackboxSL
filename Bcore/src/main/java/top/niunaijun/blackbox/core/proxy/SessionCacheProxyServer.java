package top.niunaijun.blackbox.core.proxy;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

public class SessionCacheProxyServer {

    private static final int MAX_LINE_LENGTH = 16 * 1024;
    private static final int MAX_HEADER_COUNT = 200;

    // 中継時に転送しないヘッダー（ホップ間ヘッダーと、HttpURLConnection 側で管理するもの）
    private static final Set<String> SKIP_REQUEST_HEADERS = new HashSet<>(Arrays.asList(
            "host", "connection", "proxy-connection", "keep-alive", "content-length",
            "transfer-encoding", "te", "upgrade"));
    private static final Set<String> SKIP_RESPONSE_HEADERS = new HashSet<>(Arrays.asList(
            "transfer-encoding", "connection", "keep-alive", "proxy-connection"));

    private static final SessionCacheProxyServer sInstance = new SessionCacheProxyServer();
    private final ExecutorService mExecutor = Executors.newCachedThreadPool();
    private volatile boolean mRunning = false;
    private ServerSocket mServerSocket;

    public static SessionCacheProxyServer get() {
        return sInstance;
    }

    public synchronized void start(int port) {
        if (mRunning) return;
        mRunning = true;
        mExecutor.execute(() -> {
            try {
                mServerSocket = new ServerSocket();
                mServerSocket.setReuseAddress(true);
                mServerSocket.bind(new InetSocketAddress("127.0.0.1", port));
                while (mRunning) {
                    Socket client = mServerSocket.accept();
                    mExecutor.execute(() -> handleClient(client));
                }
            } catch (Exception ignored) {
            } finally {
                mRunning = false;
            }
        });
    }

    private void handleClient(Socket client) {
        try (Socket sock = client;
             InputStream rawIn = sock.getInputStream();
             OutputStream rawOut = sock.getOutputStream()) {

            sock.setSoTimeout(60_000);
            String preamble = readLineAscii(rawIn);
            if (preamble == null || !preamble.startsWith("BBX-SESSION ")) return;
            String[] parts = preamble.split(" ");
            if (parts.length != 5) return;
            sock.setSoTimeout(0); // 以降は長時間接続（ストリーミング等）を切らない

            // このアプリ以外からの接続を拒否する
            String expectedToken = SessionCacheManager.getOrCreateAuthToken();
            if (expectedToken == null || !MessageDigest.isEqual(
                    expectedToken.getBytes(StandardCharsets.US_ASCII),
                    parts[1].getBytes(StandardCharsets.US_ASCII))) {
                return;
            }

            String sessionId = parts[2];
            String packageName = parts[3];
            if (!SessionCacheManager.isSafeName(sessionId) || !SessionCacheManager.isSafeName(packageName)) {
                return;
            }
            int lastColon = parts[4].lastIndexOf(':');
            if (lastColon <= 0) return;
            String targetIp = parts[4].substring(0, lastColon);
            int targetPort = Integer.parseInt(parts[4].substring(lastColon + 1));
            if (targetPort != 80 && targetPort != 443) return;

            if (targetPort == 443) {
                handleHttpsTunnel(sock, rawIn, rawOut, sessionId, packageName, targetIp, targetPort);
            } else {
                handleHttpStream(rawIn, rawOut, sessionId, packageName, targetIp, false);
            }
        } catch (Exception ignored) {}
    }

    private void handleHttpsTunnel(Socket rawSock, InputStream rawIn, OutputStream rawOut,
                                   String sessionId, String packageName, String targetIp, int targetPort) throws Exception {
        SSLSocketFactory ssf = LocalMitmCertManager.getSocketFactory();
        if (ssf == null) {
            try (Socket remote = new Socket(targetIp, targetPort)) {
                pipeBidirectional(rawIn, rawOut, remote.getInputStream(), remote.getOutputStream());
            }
            return;
        }
        SSLSocket sslClient = (SSLSocket) ssf.createSocket(rawSock, rawSock.getInetAddress().getHostAddress(), rawSock.getPort(), true);
        sslClient.setUseClientMode(false);
        sslClient.startHandshake();
        handleHttpStream(sslClient.getInputStream(), sslClient.getOutputStream(),
                sessionId, packageName, targetIp, true);
    }

    private void handleHttpStream(InputStream in, OutputStream out,
                                  String sessionId, String packageName,
                                  String targetIp, boolean isHttps) throws Exception {
        String requestLine = readLineAscii(in);
        if (requestLine == null || requestLine.isEmpty()) return;
        String[] reqParts = requestLine.split(" ");
        if (reqParts.length < 2) return;

        String method = reqParts[0].toUpperCase(Locale.US);
        String path = reqParts[1];
        Map<String, String> headers = new LinkedHashMap<>();
        String line;
        int headerCount = 0;
        while ((line = readLineAscii(in)) != null && !line.isEmpty()) {
            if (++headerCount > MAX_HEADER_COUNT) return;
            int idx = line.indexOf(':');
            if (idx > 0) {
                headers.put(line.substring(0, idx).trim(), line.substring(idx + 1).trim());
            }
        }

        String host = getHeader(headers, "Host");
        if (host == null || host.isEmpty()) host = targetIp;
        String scheme = isHttps ? "https" : "http";
        String fullUrl = path.startsWith("http://") || path.startsWith("https://")
                ? path : (scheme + "://" + host + path);
        String normKey = SessionCacheManager.normalizeUrlKey(fullUrl);
        String rangeHeader = getHeader(headers, "Range");

        File adoptedFile = SessionCacheManager.getAdoptedFile(packageName, normKey);
        if ("GET".equals(method) && adoptedFile.exists() && adoptedFile.length() > 0) {
            serveLocalFile(adoptedFile, rangeHeader, normKey, out);
            SessionCacheManager.RequestRecord hitRec = new SessionCacheManager.RequestRecord();
            hitRec.requestId = UUID.randomUUID().toString().substring(0, 8);
            hitRec.sessionId = sessionId;
            hitRec.packageName = packageName;
            hitRec.fullUrl = fullUrl;
            hitRec.normalizedKey = normKey;
            hitRec.contentLength = adoptedFile.length();
            hitRec.cacheHit = true;
            hitRec.adopted = true;
            hitRec.timestamp = System.currentTimeMillis();
            SessionCacheManager.appendRecord(hitRec);
            return;
        }

        HttpURLConnection conn = (HttpURLConnection) new URL(fullUrl).openConnection();
        // リダイレクトはクライアント自身に処理させる（勝手に追うと別URLの中身を返してしまう）
        conn.setInstanceFollowRedirects(false);
        conn.setUseCaches(false);
        conn.setConnectTimeout(30_000);
        conn.setReadTimeout(60_000);
        conn.setRequestMethod(method);
        for (Map.Entry<String, String> h : headers.entrySet()) {
            if (!SKIP_REQUEST_HEADERS.contains(h.getKey().toLowerCase(Locale.US))) {
                conn.setRequestProperty(h.getKey(), h.getValue());
            }
        }

        // リクエスト本文（POST/PUT 等）を転送する
        String contentLengthHeader = getHeader(headers, "Content-Length");
        String transferEncoding = getHeader(headers, "Transfer-Encoding");
        if (transferEncoding != null && transferEncoding.toLowerCase(Locale.US).contains("chunked")) {
            conn.setDoOutput(true);
            conn.setChunkedStreamingMode(0);
            try (OutputStream upstream = conn.getOutputStream()) {
                copyChunkedBody(in, upstream);
            }
        } else if (contentLengthHeader != null) {
            long bodyLen = Long.parseLong(contentLengthHeader.trim());
            if (bodyLen > 0) {
                conn.setDoOutput(true);
                conn.setFixedLengthStreamingMode(bodyLen);
                try (OutputStream upstream = conn.getOutputStream()) {
                    copyExactly(in, upstream, bodyLen);
                }
            }
        }

        int code = conn.getResponseCode();
        String msg = conn.getResponseMessage() != null ? conn.getResponseMessage() : "OK";
        StringBuilder respHeader = new StringBuilder("HTTP/1.1 ").append(code).append(" ").append(msg).append("\r\n");
        for (Map.Entry<String, List<String>> entry : conn.getHeaderFields().entrySet()) {
            if (entry.getKey() == null) continue;
            if (SKIP_RESPONSE_HEADERS.contains(entry.getKey().toLowerCase(Locale.US))) continue;
            for (String v : entry.getValue()) {
                respHeader.append(entry.getKey()).append(": ").append(v).append("\r\n");
            }
        }
        respHeader.append("Connection: close\r\n\r\n");
        out.write(respHeader.toString().getBytes(StandardCharsets.ISO_8859_1));

        // キャッシュ候補（GET の 2xx 全体応答）だけを一時ファイルに保存する
        boolean cacheable = "GET".equals(method) && code == 200;
        String reqId = UUID.randomUUID().toString().substring(0, 8);
        File stagingFile = cacheable ? SessionCacheManager.getStagingFile(sessionId, reqId) : null;
        long downloaded = 0;

        InputStream serverIn;
        try {
            serverIn = (code >= 400) ? conn.getErrorStream() : conn.getInputStream();
        } catch (IOException e) {
            serverIn = null;
        }
        if (serverIn != null) {
            try (InputStream sIn = serverIn;
                 OutputStream fOut = stagingFile != null ? new FileOutputStream(stagingFile) : null) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = sIn.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    if (fOut != null) fOut.write(buf, 0, n);
                    downloaded += n;
                }
                out.flush();
            }
        }
        conn.disconnect();

        if (cacheable && downloaded > 0) {
            SessionCacheManager.RequestRecord rec = new SessionCacheManager.RequestRecord();
            rec.requestId = reqId;
            rec.sessionId = sessionId;
            rec.packageName = packageName;
            rec.fullUrl = fullUrl;
            rec.normalizedKey = normKey;
            rec.contentLength = downloaded;
            rec.stagingPath = stagingFile.getAbsolutePath();
            rec.cacheHit = false;
            rec.adopted = false;
            rec.timestamp = System.currentTimeMillis();
            SessionCacheManager.appendRecord(rec);
        } else if (stagingFile != null) {
            stagingFile.delete();
        }
    }

    private void serveLocalFile(File file, String rangeHeader, String normKey, OutputStream out) throws Exception {
        long fileLen = file.length();
        long start = 0;
        long end = fileLen - 1;
        boolean isPartial = false;

        if (rangeHeader != null && rangeHeader.startsWith("bytes=") && !rangeHeader.contains(",")) {
            String spec = rangeHeader.substring(6).trim();
            int dash = spec.indexOf('-');
            try {
                if (dash == 0) {
                    // bytes=-500 → 末尾500バイト
                    long suffix = Long.parseLong(spec.substring(1));
                    start = Math.max(0, fileLen - suffix);
                    isPartial = true;
                } else if (dash > 0) {
                    start = Long.parseLong(spec.substring(0, dash));
                    String endStr = spec.substring(dash + 1);
                    if (!endStr.isEmpty()) end = Math.min(Long.parseLong(endStr), fileLen - 1);
                    isPartial = true;
                }
            } catch (NumberFormatException ignored) {
                isPartial = false;
                start = 0;
                end = fileLen - 1;
            }
            if (isPartial && (start >= fileLen || start > end)) {
                String resp = "HTTP/1.1 416 Range Not Satisfiable\r\n"
                        + "Content-Range: bytes */" + fileLen + "\r\n"
                        + "Content-Length: 0\r\nConnection: close\r\n\r\n";
                out.write(resp.getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
                return;
            }
        }
        long contentLen = (end - start) + 1;

        StringBuilder sb = new StringBuilder();
        if (isPartial) {
            sb.append("HTTP/1.1 206 Partial Content\r\n");
            sb.append("Content-Range: bytes ").append(start).append("-").append(end).append("/").append(fileLen).append("\r\n");
        } else {
            sb.append("HTTP/1.1 200 OK\r\n");
        }
        String pathOnly = normKey.contains("?") ? normKey.substring(0, normKey.indexOf('?')) : normKey;
        String contentType = URLConnection.guessContentTypeFromName(pathOnly);
        sb.append("Content-Type: ").append(contentType != null ? contentType : "application/octet-stream").append("\r\n");
        sb.append("Content-Length: ").append(contentLen).append("\r\n");
        sb.append("Accept-Ranges: bytes\r\n");
        sb.append("Connection: close\r\n\r\n");
        out.write(sb.toString().getBytes(StandardCharsets.ISO_8859_1));

        try (RandomAccessFile raf = new RandomAccessFile(file, "r")) {
            raf.seek(start);
            byte[] buf = new byte[65536];
            long remain = contentLen;
            while (remain > 0) {
                int read = raf.read(buf, 0, (int) Math.min(buf.length, remain));
                if (read == -1) break;
                out.write(buf, 0, read);
                remain -= read;
            }
            out.flush();
        }
    }

    private static String getHeader(Map<String, String> headers, String name) {
        for (Map.Entry<String, String> h : headers.entrySet()) {
            if (h.getKey().equalsIgnoreCase(name)) return h.getValue();
        }
        return null;
    }

    private static void copyExactly(InputStream in, OutputStream out, long len) throws IOException {
        byte[] buf = new byte[32768];
        long remain = len;
        while (remain > 0) {
            int n = in.read(buf, 0, (int) Math.min(buf.length, remain));
            if (n == -1) throw new EOFException("request body truncated");
            out.write(buf, 0, n);
            remain -= n;
        }
    }

    /** chunked 形式のリクエスト本文をデコードして転送する（送り直しは HttpURLConnection が chunked で行う） */
    private void copyChunkedBody(InputStream in, OutputStream out) throws IOException {
        while (true) {
            String sizeLine = readLineAscii(in);
            if (sizeLine == null) throw new EOFException("chunked body truncated");
            int semi = sizeLine.indexOf(';');
            String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
            long size = Long.parseLong(hex, 16);
            if (size == 0) {
                // トレーラーを読み捨てる
                String trailer;
                while ((trailer = readLineAscii(in)) != null && !trailer.isEmpty()) { }
                return;
            }
            copyExactly(in, out, size);
            readLineAscii(in); // チャンク末尾の CRLF
        }
    }

    private String readLineAscii(InputStream in) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            if (b != '\r') baos.write(b);
            if (baos.size() > MAX_LINE_LENGTH) throw new IOException("line too long");
        }
        if (b == -1 && baos.size() == 0) return null;
        return baos.toString(StandardCharsets.ISO_8859_1.name());
    }

    private void pipeBidirectional(InputStream inA, OutputStream outA, InputStream inB, OutputStream outB) {
        mExecutor.execute(() -> {
            try {
                byte[] buf = new byte[32768];
                int n;
                while ((n = inA.read(buf)) != -1) { outB.write(buf, 0, n); outB.flush(); }
            } catch (Exception ignored) {}
        });
        try {
            byte[] buf = new byte[32768];
            int n;
            while ((n = inB.read(buf)) != -1) { outA.write(buf, 0, n); outA.flush(); }
        } catch (Exception ignored) {}
    }
}
