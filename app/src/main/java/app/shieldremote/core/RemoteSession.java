package app.shieldremote.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.SocketTimeoutException;

import javax.net.ssl.SSLSocket;

/**
 * The remote-control channel on port 6466. Answers the TV's configure/ping messages on a
 * background thread and sends key presses, app links and text.
 */
public final class RemoteSession {
    public interface Listener {
        /** The TV accepted the connection and is ready for commands. */
        void onReady(boolean tvIsOn);

        void onPowerChanged(boolean tvIsOn);

        void onVolume(int level, int max, boolean muted);

        void onCurrentApp(String packageName);

        /** Connection ended; {@code error} is null when closed on purpose. */
        void onDisconnected(Exception error);
    }

    public static final int DIRECTION_START_LONG = 1, DIRECTION_END_LONG = 2, DIRECTION_SHORT = 3;

    // Features: PING | KEY | IME | POWER | VOLUME | APP_LINK
    static final int FEATURES = 1 | 2 | 4 | 32 | 64 | 512;

    // RemoteMessage field numbers (remotemessage.proto)
    static final int F_CONFIGURE = 1, F_SET_ACTIVE = 2, F_ERROR = 3, F_PING_REQUEST = 8, F_PING_RESPONSE = 9,
            F_KEY_INJECT = 10, F_IME_KEY_INJECT = 20, F_IME_BATCH_EDIT = 21, F_IME_SHOW_REQUEST = 22,
            F_START = 40, F_SET_VOLUME = 50, F_APP_LINK = 90;

    private final Identity identity;
    private final String host;
    private final String fingerprint;
    private final Listener listener;
    private final Object writeLock = new Object();

    private volatile SSLSocket socket;
    private volatile OutputStream out;
    private volatile boolean closing;
    private volatile boolean ready;
    private int activeFeatures = FEATURES;
    private volatile int imeCounter, imeFieldCounter;
    private boolean hasImeCounter, hasImeFieldCounter;

    public RemoteSession(Identity identity, String host, String fingerprint, Listener listener) {
        this.identity = identity;
        this.host = host;
        this.fingerprint = fingerprint;
        this.listener = listener;
    }

    /** Connects and starts the reader thread. Call from a background thread. */
    public void connect() throws IOException {
        SSLSocket s = Tls.connect(identity, host, Tls.REMOTE_PORT, fingerprint, 8_000);
        // The TV pings every 5 seconds; no traffic for 16 seconds means the link is dead.
        s.setSoTimeout(16_000);
        socket = s;
        out = s.getOutputStream();
        Thread t = new Thread(() -> readLoop(s), "tv-remote-reader");
        t.setDaemon(true);
        t.start();
    }

    public boolean isConnected() {
        SSLSocket s = socket;
        return s != null && !s.isClosed() && !closing;
    }

    public boolean isReady() {
        return ready && isConnected();
    }

    public void close() {
        closing = true;
        SSLSocket s = socket;
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }

    // ---- Commands (blocking network writes: call off the UI thread) ----

    public void sendKey(int keyCode, int direction) throws IOException {
        send(new Proto.Writer().msg(F_KEY_INJECT,
                new Proto.Writer().int32(1, keyCode).int32(2, direction)));
    }

    public void sendKey(int keyCode) throws IOException {
        sendKey(keyCode, DIRECTION_SHORT);
    }

    public void launchApp(String appLink) throws IOException {
        send(new Proto.Writer().msg(F_APP_LINK, new Proto.Writer().string(1, appLink)));
    }

    /** Types text into the focused field on the TV. */
    public void sendText(String text) throws IOException {
        if (text == null || text.isEmpty()) return;
        int len = text.length();
        Proto.Writer imeObject = new Proto.Writer().int32(1, len).int32(2, len).string(3, text);
        Proto.Writer editInfo = new Proto.Writer().int32(1, 1).msg(2, imeObject);
        send(new Proto.Writer().msg(F_IME_BATCH_EDIT, new Proto.Writer()
                .int32(1, imeCounter).int32(2, imeFieldCounter).msg(3, editInfo)));
    }

    private void send(Proto.Writer msg) throws IOException {
        OutputStream o = out;
        if (o == null || !isConnected()) throw new IOException("Not connected");
        synchronized (writeLock) {
            Proto.writeDelimited(o, msg.toByteArray());
        }
    }

    // ---- Incoming messages ----

    private void readLoop(SSLSocket s) {
        Exception error = null;
        try {
            InputStream in = s.getInputStream();
            while (!closing) handle(Proto.Msg.parse(Proto.readDelimited(in)));
        } catch (SocketTimeoutException e) {
            error = new IOException("The TV stopped responding.");
        } catch (Exception e) {
            error = e;
        } finally {
            ready = false;
            try {
                s.close();
            } catch (IOException ignored) {
            }
            listener.onDisconnected(closing ? null : error);
        }
    }

    void handle(Proto.Msg m) throws IOException {
        if (m.has(F_CONFIGURE)) {
            Proto.Msg cfg = m.getMsg(F_CONFIGURE);
            activeFeatures = FEATURES & cfg.getInt(1);
            Proto.Writer deviceInfo = new Proto.Writer()
                    .int32(3, 1).string(4, "1").string(5, "atvremote").string(6, "1.0.0");
            send(new Proto.Writer().msg(F_CONFIGURE,
                    new Proto.Writer().int32(1, activeFeatures).msg(2, deviceInfo)));
        } else if (m.has(F_SET_ACTIVE)) {
            send(new Proto.Writer().msg(F_SET_ACTIVE, new Proto.Writer().int32(1, activeFeatures)));
        } else if (m.has(F_PING_REQUEST)) {
            int val = m.getMsg(F_PING_REQUEST).getInt(1);
            send(new Proto.Writer().msg(F_PING_RESPONSE, new Proto.Writer().int32(1, val)));
        } else if (m.has(F_START)) {
            boolean on = m.getMsg(F_START).getLong(1, 0) != 0;
            if (!ready) {
                ready = true;
                listener.onReady(on);
            } else {
                listener.onPowerChanged(on);
            }
        } else if (m.has(F_SET_VOLUME)) {
            Proto.Msg v = m.getMsg(F_SET_VOLUME);
            listener.onVolume(v.getInt(7), v.getInt(6), v.getLong(8, 0) != 0);
        } else if (m.has(F_IME_KEY_INJECT)) {
            Proto.Msg inject = m.getMsg(F_IME_KEY_INJECT);
            Proto.Msg app = inject.getMsg(1);
            imeCounter = app.getInt(1);
            imeFieldCounter = inject.getMsg(2).getInt(1);
            hasImeCounter = imeCounter != 0;
            hasImeFieldCounter = imeFieldCounter != 0;
            String pkg = app.getString(12);
            if (!pkg.isEmpty()) listener.onCurrentApp(pkg);
        } else if (m.has(F_IME_SHOW_REQUEST)) {
            Proto.Msg req = m.getMsg(F_IME_SHOW_REQUEST);
            if (req.has(2)) {
                imeFieldCounter = req.getMsg(2).getInt(1);
                hasImeFieldCounter = true;
            }
        } else if (m.has(F_IME_BATCH_EDIT)) {
            Proto.Msg e = m.getMsg(F_IME_BATCH_EDIT);
            if (!hasImeCounter) imeCounter = e.getInt(1);
            if (!hasImeFieldCounter) imeFieldCounter = e.getInt(2);
        }
        // F_ERROR and anything else: ignored.
    }
}
