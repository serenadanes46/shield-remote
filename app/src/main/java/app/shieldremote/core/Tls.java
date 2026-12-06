package app.shieldremote.core;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

/** TLS connections to the TV, authenticated with this phone's certificate. */
public final class Tls {
    private Tls() {}

    public static final int PAIRING_PORT = 6467;
    public static final int REMOTE_PORT = 6466;

    /** Thrown when the TV presents a different certificate than the one seen when pairing. */
    public static final class IdentityChangedException extends CertificateException {
        IdentityChangedException() {
            super("The TV's identity changed. Pair again.");
        }
    }

    /**
     * Opens a TLS socket. The TV's certificate is self-signed, so it is trusted the first time
     * (while pairing, {@code expectedFingerprint} is null) and pinned after that.
     */
    public static SSLSocket connect(Identity id, String host, int port, String expectedFingerprint, int timeoutMs)
            throws IOException {
        try {
            char[] pw = "remote".toCharArray();
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            ks.setKeyEntry("me", id.privateKey, pw, new Certificate[] {id.certificate});
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, pw);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf.getKeyManagers(), new TrustManager[] {new PinningTrustManager(expectedFingerprint)},
                    new SecureRandom());

            Socket raw = new Socket();
            raw.connect(new InetSocketAddress(host, port), timeoutMs);
            raw.setTcpNoDelay(true);
            SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, true);
            s.setSoTimeout(timeoutMs);
            s.startHandshake();
            return s;
        } catch (GeneralSecurityException e) {
            throw new IOException(e.getMessage(), e);
        }
    }

    /** True if {@code t} (or a cause) says the TV's certificate no longer matches the pinned one. */
    public static boolean isIdentityChanged(Throwable t) {
        for (int i = 0; t != null && i < 10; i++, t = t.getCause()) {
            if (t instanceof IdentityChangedException) return true;
        }
        return false;
    }

    public static X509Certificate peerCertificate(SSLSocket s) throws IOException {
        Certificate[] chain = s.getSession().getPeerCertificates();
        if (chain.length == 0 || !(chain[0] instanceof X509Certificate)) throw new IOException("TV sent no certificate");
        return (X509Certificate) chain[0];
    }

    public static String fingerprint(X509Certificate cert) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final class PinningTrustManager extends X509ExtendedTrustManager {
        private final String expected;

        PinningTrustManager(String expected) {
            this.expected = expected;
        }

        private void check(X509Certificate[] chain) throws CertificateException {
            if (chain == null || chain.length == 0) throw new CertificateException("No certificate");
            if (expected != null && !expected.equals(fingerprint(chain[0]))) throw new IdentityChangedException();
        }

        @Override public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException { check(chain); }
        @Override public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException { check(chain); }
        @Override public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException { check(chain); }
        @Override public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException { throw new CertificateException("Client mode only"); }
        @Override public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException { throw new CertificateException("Client mode only"); }
        @Override public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException { throw new CertificateException("Client mode only"); }
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }
}
