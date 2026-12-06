package app.shieldremote.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/**
 * This phone's identity towards the TV: an RSA key and a self-signed certificate.
 * The TV remembers the certificate when you pair, so it must be kept and reused.
 */
public final class Identity {
    public final PrivateKey privateKey;
    public final X509Certificate certificate;

    private Identity(PrivateKey key, X509Certificate cert) {
        this.privateKey = key;
        this.certificate = cert;
    }

    /** Loads the identity stored in {@code dir}, creating one the first time. */
    public static synchronized Identity loadOrCreate(File dir, String commonName)
            throws IOException, GeneralSecurityException {
        File keyFile = new File(dir, "remote_key.pk8");
        File certFile = new File(dir, "remote_cert.der");
        if (keyFile.exists() && certFile.exists()) {
            PrivateKey key = KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(keyFile.toPath())));
            return new Identity(key, parseCert(Files.readAllBytes(certFile.toPath())));
        }
        Identity id = generate(commonName);
        write(keyFile, id.privateKey.getEncoded());
        write(certFile, id.certificate.getEncoded());
        return id;
    }

    public static Identity generate(String commonName) throws GeneralSecurityException, IOException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048, new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        byte[] der = selfSignedCert(kp, commonName);
        return new Identity(kp.getPrivate(), parseCert(der));
    }

    private static void write(File f, byte[] data) throws IOException {
        File tmp = new File(f.getPath() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(data);
        }
        if (!tmp.renameTo(f)) throw new IOException("Could not save " + f);
    }

    static X509Certificate parseCert(byte[] der) throws GeneralSecurityException {
        try (InputStream in = new ByteArrayInputStream(der)) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        } catch (IOException e) {
            throw new GeneralSecurityException(e);
        }
    }

    // ---- Minimal DER encoding of an X.509 v3 self-signed certificate ----

    private static final byte[] OID_SHA256_RSA = {0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x0B};
    private static final byte[] OID_CN = {0x55, 0x04, 0x03};

    private static byte[] selfSignedCert(KeyPair kp, String cn) throws GeneralSecurityException, IOException {
        byte[] algId = seq(tlv(0x06, OID_SHA256_RSA), new byte[] {0x05, 0x00});
        byte[] name = seq(tlv(0x31, seq(tlv(0x06, OID_CN), tlv(0x0C, cn.getBytes(StandardCharsets.UTF_8)))));
        long now = System.currentTimeMillis();
        byte[] validity = seq(
                tlv(0x17, time("yyMMddHHmmss'Z'", now - 24L * 3600 * 1000)),
                tlv(0x18, time("yyyyMMddHHmmss'Z'", now + 30L * 365 * 24 * 3600 * 1000)));
        byte[] serial = tlv(0x02, new BigInteger(63, new SecureRandom()).add(BigInteger.ONE).toByteArray());
        byte[] version = tlv(0xA0, tlv(0x02, new byte[] {2}));
        byte[] tbs = seq(version, serial, algId, name, validity, name, kp.getPublic().getEncoded());

        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(kp.getPrivate());
        s.update(tbs);
        byte[] sig = s.sign();
        byte[] bitString = new byte[sig.length + 1];
        System.arraycopy(sig, 0, bitString, 1, sig.length);
        return seq(tbs, algId, tlv(0x03, bitString));
    }

    private static byte[] time(String pattern, long millis) {
        SimpleDateFormat f = new SimpleDateFormat(pattern, Locale.US);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return f.format(new Date(millis)).getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] seq(byte[]... parts) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (byte[] p : parts) b.write(p, 0, p.length);
        return tlv(0x30, b.toByteArray());
    }

    private static byte[] tlv(int tag, byte[] value) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(tag);
        int len = value.length;
        if (len < 0x80) {
            b.write(len);
        } else if (len < 0x100) {
            b.write(0x81);
            b.write(len);
        } else if (len < 0x10000) {
            b.write(0x82);
            b.write(len >> 8);
            b.write(len);
        } else {
            b.write(0x83);
            b.write(len >> 16);
            b.write(len >> 8);
            b.write(len);
        }
        b.write(value, 0, len);
        return b.toByteArray();
    }
}
