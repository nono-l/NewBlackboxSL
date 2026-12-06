package top.niunaijun.blackbox.core.proxy;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

public class SessionCacheProxyServer {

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
                mRunning = false;
            }
        });
    }

    private void handleClient(Socket client) {
        try (Socket sock = client;
             InputStream rawIn = sock.getInputStream();
             OutputStream rawOut = sock.getOutputStream()) {

            String preamble = readLineAscii(rawIn);
            if (preamble == null || !preamble.startsWith("BBX-SESSION ")) return;
            String[] parts = preamble.split(" ");
            if (parts.length < 4) return;

            String sessionId = parts[1];
            String packageName = parts[2];
            int lastColon = parts[3].lastIndexOf(':');
            String targetIp = parts[3].substring(0, lastColon);
            int targetPort = Integer.parseInt(parts[3].substring(lastColon + 1));

            if (targetPort == 443) {
                handleHttpsTunnel(sock, rawIn, rawOut, sessionId, packageName, targetIp, targetPort);
            } else {
                handleHttpStream(rawIn, rawOut, sessionId, packageName, targetIp, targetPort, false);
            }
        } catch (Exception ignored) {}
    }

    private void handleHttpsTunnel(Socket rawSock, InputStream rawIn, OutputStream rawOut,
                                   String sessionId, String packageName, String targetIp, int targetPort) throws Exception {
        SSLServerSocketFactory ssf = LocalMitmCertManager.getServerSocketFactory();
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
                sessionId, packageName, targetIp, targetPort, true);
    }

    private void handleHttpStream(InputStream in, OutputStream out,
                                  String sessionId, String packageName,
                                  String targetIp, int targetPort, boolean isHttps) throws Exception {
        String requestLine = readLineAscii(in);
        if (requestLine == null || requestLine.isEmpty()) return;
        String[] reqParts = requestLine.split(" ");
        if (reqParts.length < 2) return;

        String method = reqParts[0];
        String path = reqParts[1];
        Map<String, String> headers = new LinkedHashMap<>();
        String line;
        while ((line = readLineAscii(in)) != null && !line.isEmpty()) {
            int idx = line.indexOf(':');
            if (idx > 0) {
                headers.put(line.substring(0, idx).trim(), line.substring(idx + 1).trim());
            }
        }

        String host = headers.getOrDefault("Host", targetIp);
        String scheme = isHttps ? "https" : "http";
        String fullUrl = path.startsWith("http") ? path : (scheme + "://" + host + path);
        String normKey = SessionCacheManager.normalizeUrlKey(fullUrl);
        String rangeHeader = headers.get("Range");

        File adoptedFile = SessionCacheManager.getAdoptedFile(packageName, normKey);
        if ("GET".equalsIgnoreCase(method) && adoptedFile.exists() && adoptedFile.length() > 0) {
            serveLocalFile(adoptedFile, rangeHeader, out);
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
        conn.setRequestMethod(method);
        for (Map.Entry<String, String> h : headers.entrySet()) {
            if (!"Host".equalsIgnoreCase(h.getKey())) {
                conn.setRequestProperty(h.getKey(), h.getValue());
            }
        }

        int code = conn.getResponseCode();
        String msg = conn.getResponseMessage() != null ? conn.getResponseMessage() : "OK";
        StringBuilder respHeader = new StringBuilder("HTTP/1.1 ").append(code).append(" ").append(msg).append("\r\n");
        for (Map.Entry<String, List<String>> entry : conn.getHeaderFields().entrySet()) {
            if (entry.getKey() == null) continue;
            if ("Transfer-Encoding".equalsIgnoreCase(entry.getKey())) continue;
            for (String v : entry.getValue()) {
                respHeader.append(entry.getKey()).append(": ").append(v).append("\r\n");
            }
        }
        respHeader.append("Connection: close\r\n\r\n");
        out.write(respHeader.toString().getBytes(StandardCharsets.ISO_8859_1));

        String reqId = UUID.randomUUID().toString().substring(0, 8);
        File stagingFile = SessionCacheManager.getStagingFile(sessionId, reqId);
        long downloaded = 0;

        InputStream serverIn = (code >= 400) ? conn.getErrorStream() : conn.getInputStream();
        if (serverIn != null) {
            try (InputStream sIn = serverIn;
                 FileOutputStream fOut = new FileOutputStream(stagingFile)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = sIn.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    fOut.write(buf, 0, n);
                    downloaded += n;
                }
                out.flush();
            }
        }

        if ("GET".equalsIgnoreCase(method) && code >= 200 && code < 300 && downloaded > 0) {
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
        } else {
            stagingFile.delete();
        }
    }

    private void serveLocalFile(File file, String rangeHeader, OutputStream out) throws Exception {
        long fileLen = file.length();
        long start = 0;
        long end = fileLen - 1;
        boolean isPartial = false;

        if (rangeHeader != null && rangeHeader.startsWith("bytes=")) {
            isPartial = true;
            String[] r = rangeHeader.substring(6).split("-");
            if (!r[0].isEmpty()) start = Long.parseLong(r[0]);
            if (r.length > 1 && !r[1].isEmpty()) end = Long.parseLong(r[1]);
        }
        long contentLen = (end - start) + 1;

        StringBuilder sb = new StringBuilder();
        if (isPartial) {
            sb.append("HTTP/1.1 206 Partial Content\r\n");
            sb.append("Content-Range: bytes ").append(start).append("-").append(end).append("/").append(fileLen).append("\r\n");
        } else {
            sb.append("HTTP/1.1 200 OK\r\n");
        }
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

    private String readLineAscii(InputStream in) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') break;
            if (b != '\r') baos.write(b);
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
