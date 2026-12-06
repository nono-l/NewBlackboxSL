package top.niunaijun.blackbox.core.proxy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.ConcurrentHashMap;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.StandardConstants;
import javax.net.ssl.X509ExtendedKeyManager;

public class LocalMitmCertManager {

    private static final String CA_ALIAS = "bbx_local_ca";
    private static final char[] STORE_PASS = "blackbox_mitm".toCharArray();
    private static final String CA_CN = "BlackBox Local Proxy CA";

    private static volatile SSLSocketFactory sSocketFactory;
    private static PrivateKey sCaPrivateKey;
    private static X509Certificate sCaCert;
    private static KeyPair sLeafKeyPair;
    private static final Map<String, X509Certificate> sLeafCertCache = new ConcurrentHashMap<>();

    /**
     * 既に接続済みのソケットをサーバー側TLSで包むためのファクトリ。
     * SSLServerSocketFactory には既存ソケットを包む API が無いため、
     * SSLSocketFactory#createSocket(Socket, ...) を使い setUseClientMode(false) で使う。
     */
    public static synchronized SSLSocketFactory getSocketFactory() {
        if (sSocketFactory != null) {
            return sSocketFactory;
        }
        try {
            initOrLoadRootCa();
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048, new SecureRandom());
            sLeafKeyPair = kpg.generateKeyPair();

            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(new KeyManager[]{new DynamicSniKeyManager()}, null, new SecureRandom());
            sSocketFactory = ctx.getSocketFactory();
            return sSocketFactory;
        } catch (Exception e) {
            return null;
        }
    }

    private static void initOrLoadRootCa() throws Exception {
        File caFile = new File(SessionCacheManager.getRootDir(), "mitm_ca.p12");
        KeyStore ks = KeyStore.getInstance("PKCS12");

        if (caFile.exists()) {
            try (FileInputStream fis = new FileInputStream(caFile)) {
                ks.load(fis, STORE_PASS);
                sCaPrivateKey = (PrivateKey) ks.getKey(CA_ALIAS, STORE_PASS);
                sCaCert = (X509Certificate) ks.getCertificate(CA_ALIAS);
                if (sCaPrivateKey != null && sCaCert != null) {
                    return;
                }
            } catch (Exception ignored) {}
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048, new SecureRandom());
        KeyPair caPair = kpg.generateKeyPair();
        sCaPrivateKey = caPair.getPrivate();
        sCaCert = buildX509Certificate(CA_CN, CA_CN, caPair.getPublic(), sCaPrivateKey, true, null);

        ks.load(null, null);
        ks.setKeyEntry(CA_ALIAS, sCaPrivateKey, STORE_PASS, new Certificate[]{sCaCert});
        try (FileOutputStream fos = new FileOutputStream(caFile)) {
            ks.store(fos, STORE_PASS);
        }
    }

    private static X509Certificate getOrCreateLeafCert(String hostname) throws Exception {
        String host = (hostname == null || hostname.isEmpty()) ? "localhost" : hostname.toLowerCase(Locale.US);
        X509Certificate cached = sLeafCertCache.get(host);
        if (cached != null) {
            return cached;
        }
        X509Certificate leaf = buildX509Certificate(host, CA_CN, sLeafKeyPair.getPublic(), sCaPrivateKey, false, host);
        sLeafCertCache.put(host, leaf);
        return leaf;
    }

    private static class DynamicSniKeyManager extends X509ExtendedKeyManager {
        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            if (socket instanceof SSLSocket) {
                SSLSession session = ((SSLSocket) socket).getHandshakeSession();
                if (session instanceof ExtendedSSLSession) {
                    List<SNIServerName> names = ((ExtendedSSLSession) session).getRequestedServerNames();
                    for (SNIServerName name : names) {
                        if (name.getType() == StandardConstants.SNI_HOST_NAME && name instanceof SNIHostName) {
                            return ((SNIHostName) name).getAsciiName();
                        }
                    }
                }
            }
            return "localhost";
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            try {
                return new X509Certificate[]{getOrCreateLeafCert(alias), sCaCert};
            } catch (Exception e) {
                return new X509Certificate[]{sCaCert};
            }
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return sLeafKeyPair != null ? sLeafKeyPair.getPrivate() : sCaPrivateKey;
        }

        @Override public String[] getClientAliases(String keyType, Principal[] issuers) { return new String[0]; }
        @Override public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) { return null; }
        @Override public String[] getServerAliases(String keyType, Principal[] issuers) { return new String[]{"localhost"}; }
        @Override public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) { return "localhost"; }
    }

    private static X509Certificate buildX509Certificate(
            String subjectCn, String issuerCn,
            java.security.PublicKey subjectPubKey, PrivateKey signerKey,
            boolean isCa, String sanDnsName) throws Exception {

        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 24L * 60 * 60 * 1000);
        Date notAfter = new Date(now + 3650L * 24 * 60 * 60 * 1000);

        byte[] serial = derInteger(new BigInteger(64, new SecureRandom()).abs().add(BigInteger.ONE).toByteArray());
        byte[] sigAlg = derSequence(concat(
                new byte[]{0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x0b},
                new byte[]{0x05, 0x00}
        ));
        byte[] issuer = derNameCn(issuerCn);
        byte[] validity = derSequence(concat(derUtcTime(notBefore), derUtcTime(notAfter)));
        byte[] subject = derNameCn(subjectCn);
        byte[] spki = subjectPubKey.getEncoded();

        ByteArrayOutputStream extList = new ByteArrayOutputStream();
        if (isCa) {
            byte[] bcVal = derOctetString(derSequence(new byte[]{0x01, 0x01, (byte) 0xff}));
            extList.write(derSequence(concat(new byte[]{0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, (byte) 0xff}, bcVal)));
        } else if (sanDnsName != null && !sanDnsName.isEmpty()) {
            byte[] dnsBytes = sanDnsName.getBytes(StandardCharsets.US_ASCII);
            byte[] dNSName = derTag((byte) 0x82, dnsBytes);
            byte[] sanVal = derOctetString(derSequence(dNSName));
            extList.write(derSequence(concat(new byte[]{0x06, 0x03, 0x55, 0x1d, 0x11}, sanVal)));
        }

        byte[] versionField = new byte[]{(byte) 0xa0, 0x03, 0x02, 0x01, 0x02};
        byte[] extensionsField = derTag((byte) 0xa3, derSequence(extList.toByteArray()));

        byte[] tbs = derSequence(concat(
                versionField, serial, sigAlg, issuer, validity, subject, spki, extensionsField
        ));

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(signerKey);
        sig.update(tbs);
        byte[] rawSig = sig.sign();

        byte[] bitStringSig = derTag((byte) 0x03, concat(new byte[]{0x00}, rawSig));
        byte[] fullCert = derSequence(concat(tbs, sigAlg, bitStringSig));

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(fullCert));
    }

    private static byte[] derNameCn(String cn) {
        byte[] cnBytes = cn.getBytes(StandardCharsets.UTF_8);
        byte[] atv = derSequence(concat(
                new byte[]{0x06, 0x03, 0x55, 0x04, 0x03},
                derTag((byte) 0x0c, cnBytes)
        ));
        return derSequence(derTag((byte) 0x31, atv));
    }

    private static byte[] derUtcTime(Date date) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US);
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return derTag((byte) 0x17, sdf.format(date).getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] derInteger(byte[] value) {
        if ((value[0] & 0x80) != 0) {
            value = concat(new byte[]{0x00}, value);
        }
        return derTag((byte) 0x02, value);
    }

    private static byte[] derOctetString(byte[] content) {
        return derTag((byte) 0x04, content);
    }

    private static byte[] derSequence(byte[] content) {
        return derTag((byte) 0x30, content);
    }

    private static byte[] derTag(byte tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int len = content.length;
        if (len < 128) {
            out.write(len);
        } else if (len <= 0xff) {
            out.write(0x81);
            out.write(len);
        } else {
            out.write(0x82);
            out.write((len >> 8) & 0xff);
            out.write(len & 0xff);
        }
        out.write(content, 0, len);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... arrays) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] a : arrays) {
            out.write(a, 0, a.length);
        }
        return out.toByteArray();
    }
}
