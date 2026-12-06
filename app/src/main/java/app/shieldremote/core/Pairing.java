package app.shieldremote.core;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Locale;

import javax.net.ssl.SSLSocket;

/**
 * Pairing ("polo") protocol on port 6467. {@link #start()} makes the TV show a 6-character code;
 * {@link #finish(String)} sends the secret derived from that code.
 */
public final class Pairing implements Closeable {
    /** Wrong code, or the TV refused. */
    public static final class PairingException extends Exception {
        public PairingException(String message) {
            super(message);
        }
    }

    private static final int STATUS_OK = 200;
    private static final int F_PAIRING_REQUEST = 10, F_PAIRING_REQUEST_ACK = 11, F_OPTIONS = 20,
            F_CONFIGURATION = 30, F_CONFIGURATION_ACK = 31, F_SECRET = 40, F_SECRET_ACK = 41;
    private static final int ENCODING_HEX = 3, ROLE_INPUT = 1, CODE_LENGTH = 6;

    private final Identity identity;
    private final String host;
    private final String clientName;
    private SSLSocket socket;
    private InputStream in;
    private OutputStream out;
    private String serverFingerprint;

    public Pairing(Identity identity, String host, String clientName) {
        this.identity = identity;
        this.host = host;
        this.clientName = clientName;
    }

    /** Connects and runs the handshake up to the point where the TV displays the code. */
    public void start() throws IOException, PairingException {
        socket = Tls.connect(identity, host, Tls.PAIRING_PORT, null, 10_000);
        in = socket.getInputStream();
        out = socket.getOutputStream();
        serverFingerprint = Tls.fingerprint(Tls.peerCertificate(socket));

        send(F_PAIRING_REQUEST, new Proto.Writer().string(1, "atvremote").string(2, clientName));
        expect(F_PAIRING_REQUEST_ACK);
        send(F_OPTIONS, new Proto.Writer().msg(1, encoding()).varint(3, ROLE_INPUT));
        expect(F_OPTIONS);
        send(F_CONFIGURATION, new Proto.Writer().msg(1, encoding()).varint(2, ROLE_INPUT));
        expect(F_CONFIGURATION_ACK);
        // No read timeout while the person types the code.
        socket.setSoTimeout(0);
    }

    /** Sends the secret for the code shown on the TV. */
    public void finish(String code) throws IOException, PairingException {
        if (socket == null) throw new IllegalStateException("start() first");
        byte[] secret = secret(identity, Tls.peerCertificate(socket).getPublicKey(), code);
        socket.setSoTimeout(10_000);
        send(F_SECRET, new Proto.Writer().bytes(1, secret));
        expect(F_SECRET_ACK);
    }

    /** SHA-256 of the client's and TV's RSA keys and the last 4 hex digits; must start with the first 2. */
    static byte[] secret(Identity identity, PublicKey serverKey, String code) throws PairingException {
        code = code == null ? "" : code.trim().toUpperCase(Locale.US);
        if (!code.matches("[0-9A-F]{" + CODE_LENGTH + "}")) {
            throw new PairingException("The code has 6 characters (0-9 and A-F).");
        }
        if (!(serverKey instanceof RSAPublicKey)) throw new PairingException("Unsupported TV key type");
        RSAPublicKey c = (RSAPublicKey) identity.certificate.getPublicKey();
        RSAPublicKey s = (RSAPublicKey) serverKey;
        try {
            MessageDigest h = MessageDigest.getInstance("SHA-256");
            h.update(unsigned(c.getModulus()));
            h.update(unsigned(c.getPublicExponent()));
            h.update(unsigned(s.getModulus()));
            h.update(unsigned(s.getPublicExponent()));
            h.update(hex(code.substring(2)));
            byte[] hash = h.digest();
            if ((hash[0] & 0xFF) != Integer.parseInt(code.substring(0, 2), 16)) {
                throw new PairingException("That code doesn't match. Check the code on the TV.");
            }
            return hash;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Minimal big-endian bytes, like Python's int.to_bytes((n.bit_length()+7)//8). */
    static byte[] unsigned(BigInteger v) {
        byte[] b = v.toByteArray();
        if (b.length > 1 && b[0] == 0) {
            byte[] t = new byte[b.length - 1];
            System.arraycopy(b, 1, t, 0, t.length);
            return t;
        }
        return b;
    }

    private static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    /** SHA-256 of the TV's certificate, to pin it for the remote connection. */
    public String serverFingerprint() {
        return serverFingerprint;
    }

    private static Proto.Writer encoding() {
        return new Proto.Writer().varint(1, ENCODING_HEX).varint(2, CODE_LENGTH);
    }

    private void send(int field, Proto.Writer inner) throws IOException {
        byte[] msg = new Proto.Writer().varint(1, 2).varint(2, STATUS_OK).msg(field, inner).toByteArray();
        Proto.writeDelimited(out, msg);
    }

    private void expect(int field) throws IOException, PairingException {
        Proto.Msg m = Proto.Msg.parse(Proto.readDelimited(in));
        long status = m.getLong(2, 0);
        if (status != STATUS_OK) {
            throw new PairingException(status == 402
                    ? "The TV rejected the code. Try again."
                    : "The TV refused pairing (status " + status + ").");
        }
        if (!m.has(field)) throw new PairingException("Unexpected reply from the TV.");
    }

    @Override
    public void close() {
        try {
            if (socket != null) socket.close();
        } catch (IOException ignored) {
        }
    }
}
