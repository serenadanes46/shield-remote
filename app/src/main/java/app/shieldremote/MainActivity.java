package app.shieldremote;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputFilter;
import android.text.InputType;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.net.InetAddress;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import app.shieldremote.core.Identity;
import app.shieldremote.core.Pairing;
import app.shieldremote.core.RemoteSession;
import app.shieldremote.core.Tls;

public class MainActivity extends Activity implements RemoteSession.Listener {
    private static final int BG = 0xFF0F1115, CARD = 0xFF1C2029, CARD_PRESSED = 0xFF2C3340,
            ACCENT = 0xFF76B900, TEXT = 0xFFE8EAED, MUTED = 0xFF8C939E, WARN = 0xFFE5A50A, ERROR = 0xFFE5534B;
    private static final String SERVICE_TYPE = "_androidtvremote2._tcp";

    // Android key codes (same numbers as android.view.KeyEvent)
    private static final int K_HOME = 3, K_BACK = 4, K_UP = 19, K_DOWN = 20, K_LEFT = 21, K_RIGHT = 22,
            K_CENTER = 23, K_VOL_UP = 24, K_VOL_DOWN = 25, K_POWER = 26, K_ENTER = 66, K_DEL = 67, K_MENU = 82,
            K_PLAY_PAUSE = 85, K_REWIND = 89, K_FAST_FORWARD = 90, K_MUTE = 164, K_SETTINGS = 176;

    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;
    private volatile Identity identity;
    private volatile RemoteSession session;
    private boolean connecting;
    private boolean started;
    private int retryDelayMs = 2000;
    private Runnable pendingAction;
    private long pendingAt;

    private TextView status;
    private View statusDot;
    private TextView volumeText;
    private NsdManager nsd;
    private NsdManager.DiscoveryListener discovery;
    private Pairing pairing;

    // ------------------------------------------------------------------ lifecycle

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        prefs = getSharedPreferences("shield", MODE_PRIVATE);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        if (isPaired()) showRemote();
        else showSetup();
    }

    @Override
    protected void onStart() {
        super.onStart();
        started = true;
        if (isPaired() && status != null) connect();
    }

    @Override
    protected void onStop() {
        super.onStop();
        started = false;
        ui.removeCallbacksAndMessages(null);
        pendingAction = null;
        disconnect();
        stopDiscovery();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        closePairing();
        io.shutdownNow();
    }

    private boolean isPaired() {
        return prefs.contains("host") && prefs.contains("fingerprint");
    }

    // ------------------------------------------------------------------ setup / discovery

    private void showSetup() {
        disconnect();
        status = null;
        LinearLayout root = column();
        root.addView(title("Find your Shield"));
        root.addView(body("Your phone and the Shield must be on the same Wi-Fi network. Tap your Shield to pair."));

        TextView searching = body("Searching…");
        searching.setTextColor(MUTED);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        root.addView(list, matchWrap(0, 16, 0, 0));
        root.addView(searching, matchWrap(0, 8, 0, 0));

        root.addView(label("Or enter its IP address"), matchWrap(0, 32, 0, 8));
        LinearLayout row = row();
        EditText ip = input("192.168.1.50");
        ip.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        ip.setText(prefs.getString("host", ""));
        row.addView(ip, new LinearLayout.LayoutParams(0, dp(52), 1));
        Button go = pill("Pair", true, () -> {
            String host = ip.getText().toString().trim();
            if (!host.isEmpty()) showPairing(host, host);
        });
        LinearLayout.LayoutParams gp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(52));
        gp.leftMargin = dp(8);
        row.addView(go, gp);
        root.addView(row);
        root.addView(hint("On the Shield: Settings → Device Preferences → About → Status shows the IP address."));

        if (isPaired()) {
            root.addView(pill("Back to remote", false, this::showRemote), matchWrap(0, 32, 0, 0));
        }
        setScreen(root);
        startDiscovery(list, searching);
    }

    private void startDiscovery(LinearLayout list, TextView searching) {
        stopDiscovery();
        nsd = (NsdManager) getSystemService(Context.NSD_SERVICE);
        Set<String> seen = new HashSet<>();
        discovery = new NsdManager.DiscoveryListener() {
            @Override public void onServiceFound(NsdServiceInfo info) {
                ui.post(() -> {
                    if (!seen.add(info.getServiceName())) return;
                    searching.setText("Still looking for others…");
                    list.addView(deviceCard(info), matchWrap(0, 0, 0, 10));
                });
            }
            @Override public void onServiceLost(NsdServiceInfo info) {}
            @Override public void onDiscoveryStarted(String type) {}
            @Override public void onDiscoveryStopped(String type) {}
            @Override public void onStartDiscoveryFailed(String type, int code) {
                ui.post(() -> searching.setText("Couldn't search the network. Enter the IP address below."));
            }
            @Override public void onStopDiscoveryFailed(String type, int code) {}
        };
        try {
            nsd.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discovery);
        } catch (RuntimeException e) {
            discovery = null;
            searching.setText("Couldn't search the network. Enter the IP address below.");
        }
        ui.postDelayed(() -> {
            if (list.getChildCount() == 0) searching.setText("No Shield found yet. Check it's on and on the same Wi-Fi.");
        }, 8000);
    }

    private void stopDiscovery() {
        if (nsd != null && discovery != null) {
            try {
                nsd.stopServiceDiscovery(discovery);
            } catch (RuntimeException ignored) {
            }
        }
        discovery = null;
    }

    private View deviceCard(NsdServiceInfo info) {
        LinearLayout card = column();
        card.setPadding(dp(18), dp(16), dp(18), dp(16));
        card.setBackground(pressable(CARD, dp(14)));
        TextView name = new TextView(this);
        name.setText("📺  " + info.getServiceName());
        name.setTextColor(TEXT);
        name.setTextSize(17);
        card.addView(name);
        TextView sub = hint("Tap to pair");
        card.addView(sub);
        card.setOnClickListener(v -> {
            sub.setText("Looking up address…");
            nsd.resolveService(info, new NsdManager.ResolveListener() {
                @Override public void onResolveFailed(NsdServiceInfo s, int code) {
                    ui.post(() -> sub.setText("Couldn't reach it (" + code + "). Tap to try again."));
                }
                @Override public void onServiceResolved(NsdServiceInfo s) {
                    InetAddress a = s.getHost();
                    ui.post(() -> showPairing(info.getServiceName(), a.getHostAddress()));
                }
            });
        });
        return card;
    }

    // ------------------------------------------------------------------ pairing

    private void showPairing(String name, String host) {
        stopDiscovery();
        closePairing();
        LinearLayout root = column();
        root.addView(title("Pair with " + name));
        TextView msg = body("Connecting…");
        root.addView(msg);

        EditText code = input("e.g. 3F9A1C");
        code.setFilters(new InputFilter[] {new InputFilter.AllCaps(), new InputFilter.LengthFilter(6)});
        code.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS);
        code.setTextSize(26);
        code.setGravity(Gravity.CENTER);
        code.setLetterSpacing(0.3f);
        code.setVisibility(View.GONE);
        root.addView(code, matchHeight(64, 24));

        Button pair = pill("Pair", true, null);
        pair.setVisibility(View.GONE);
        root.addView(pair, matchHeight(52, 16));
        root.addView(pill("Cancel", false, () -> {
            closePairing();
            showSetup();
        }), matchHeight(52, 12));
        setScreen(root);

        Runnable submit = () -> {
            String c = code.getText().toString().trim();
            if (c.length() != 6) {
                msg.setText("The code has 6 characters.");
                return;
            }
            pair.setEnabled(false);
            msg.setText("Pairing…");
            Pairing p = pairing;
            io.execute(() -> {
                try {
                    p.finish(c);
                    String fp = p.serverFingerprint();
                    closePairing();
                    prefs.edit().putString("host", host).putString("name", name).putString("fingerprint", fp).apply();
                    ui.post(() -> {
                        hideKeyboard(code);
                        showRemote();
                    });
                } catch (Pairing.PairingException e) {
                    boolean rejectedByTv = e.getMessage() != null && e.getMessage().contains("rejected");
                    ui.post(() -> {
                        msg.setText(e.getMessage());
                        pair.setEnabled(true);
                        code.selectAll();
                        if (rejectedByTv) showPairing(name, host);
                    });
                } catch (Exception e) {
                    ui.post(() -> {
                        msg.setText("Pairing failed: " + describe(e));
                        pair.setEnabled(true);
                    });
                }
            });
        };
        pair.setOnClickListener(v -> submit.run());
        code.setOnEditorActionListener((v, actionId, ev) -> {
            submit.run();
            return true;
        });

        io.execute(() -> {
            try {
                Identity id = identity();
                Pairing p = new Pairing(id, host, "Shield Remote (" + Build.MODEL + ")");
                pairing = p;
                p.start();
                ui.post(() -> {
                    msg.setText("Enter the code shown on your TV.");
                    code.setVisibility(View.VISIBLE);
                    pair.setVisibility(View.VISIBLE);
                    code.requestFocus();
                    showKeyboard(code);
                });
            } catch (Exception e) {
                closePairing();
                ui.post(() -> msg.setText("Couldn't start pairing: " + describe(e)
                        + "\n\nCheck the Shield is on and on the same Wi-Fi."));
            }
        });
    }

    private void closePairing() {
        Pairing p = pairing;
        pairing = null;
        if (p != null) p.close();
    }

    private Identity identity() throws Exception {
        if (identity == null) identity = Identity.loadOrCreate(getFilesDir(), "atvremote");
        return identity;
    }

    // ------------------------------------------------------------------ remote screen

    private void showRemote() {
        stopDiscovery();
        LinearLayout root = column();
        root.setPadding(dp(20), dp(16), dp(20), dp(24));

        // Header: device name, connection status, devices button
        LinearLayout header = row();
        LinearLayout titles = column();
        titles.setPadding(0, 0, 0, 0);
        TextView name = new TextView(this);
        name.setText(prefs.getString("name", "Shield"));
        name.setTextColor(TEXT);
        name.setTextSize(20);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        titles.addView(name);
        LinearLayout statusRow = row();
        statusDot = new View(this);
        statusDot.setBackground(round(MUTED, dp(4)));
        statusRow.addView(statusDot, new LinearLayout.LayoutParams(dp(8), dp(8)));
        status = hint("Connecting…");
        status.setPadding(dp(6), 0, 0, 0);
        statusRow.addView(status);
        statusRow.setOnClickListener(v -> connect());
        titles.addView(statusRow);
        header.addView(titles, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        header.addView(iconButton("⏻", 0xFF3A1F22, ERROR, () -> key(K_POWER)), square(48));
        header.addView(new View(this), new LinearLayout.LayoutParams(dp(8), 1));
        header.addView(iconButton("⇄", CARD, TEXT, this::showSetup), square(48));
        root.addView(header, matchWrap(0, 0, 0, 20));

        // D-pad
        int size = Math.min(dp(290), getResources().getDisplayMetrics().widthPixels - dp(40));
        FrameLayout pad = new FrameLayout(this);
        pad.setBackground(round(CARD, size / 2));
        int arm = size / 3;
        pad.addView(arrow("▲", K_UP), padParams(arm, Gravity.TOP | Gravity.CENTER_HORIZONTAL));
        pad.addView(arrow("▼", K_DOWN), padParams(arm, Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL));
        pad.addView(arrow("◀", K_LEFT), padParams(arm, Gravity.LEFT | Gravity.CENTER_VERTICAL));
        pad.addView(arrow("▶", K_RIGHT), padParams(arm, Gravity.RIGHT | Gravity.CENTER_VERTICAL));
        Button ok = iconButton("OK", ACCENT, Color.BLACK, () -> key(K_CENTER));
        ok.setTextSize(20);
        ok.setTypeface(Typeface.DEFAULT_BOLD);
        ok.setBackground(pressableRound(ACCENT, 0xFF5E9400, (int) (arm * 0.95) / 2));
        pad.addView(ok, padParams((int) (arm * 0.95), Gravity.CENTER));
        LinearLayout.LayoutParams padLp = new LinearLayout.LayoutParams(size, size);
        padLp.gravity = Gravity.CENTER_HORIZONTAL;
        root.addView(pad, padLp);

        // Back / Home / Menu
        root.addView(buttonRow(
                labeled("↩", "Back", () -> key(K_BACK)),
                labeled("⌂", "Home", () -> key(K_HOME)),
                labeled("☰", "Menu", () -> key(K_MENU))), matchWrap(0, 20, 0, 0));

        // Volume
        LinearLayout vol = buttonRow(
                repeating("−", K_VOL_DOWN),
                labeled("🔇", "Mute", () -> key(K_MUTE)),
                repeating("+", K_VOL_UP));
        root.addView(vol, matchWrap(0, 12, 0, 0));
        volumeText = hint("Volume");
        volumeText.setGravity(Gravity.CENTER);
        root.addView(volumeText, matchWrap(0, 4, 0, 0));

        // Media
        root.addView(buttonRow(
                labeled("⏪", "Rewind", () -> key(K_REWIND)),
                labeled("⏯", "Play/Pause", () -> key(K_PLAY_PAUSE)),
                labeled("⏩", "Forward", () -> key(K_FAST_FORWARD))), matchWrap(0, 12, 0, 0));

        // Apps
        root.addView(label("Apps"), matchWrap(0, 24, 0, 8));
        root.addView(buttonRow(
                app("Netflix", 0xFFE50914, "https://www.netflix.com/title"),
                app("YouTube", 0xFFFF0033, "https://www.youtube.com"),
                app("Prime", 0xFF1A98FF, "https://app.primevideo.com")));
        root.addView(buttonRow(
                app("Disney+", 0xFF113CCF, "https://www.disneyplus.com"),
                labeled("⚙", "Settings", () -> key(K_SETTINGS)),
                labeled("◎", "Search", () -> key(84))), matchWrap(0, 8, 0, 0));

        // Keyboard
        root.addView(label("Type on TV"), matchWrap(0, 24, 0, 8));
        LinearLayout typeRow = row();
        EditText text = input("Select a search box on TV, then type");
        text.setImeOptions(EditorInfo.IME_ACTION_SEND);
        text.setSingleLine(true);
        typeRow.addView(text, new LinearLayout.LayoutParams(0, dp(52), 1));
        Runnable sendText = () -> {
            String t = text.getText().toString();
            if (t.isEmpty()) return;
            run(s -> s.sendText(t));
            text.setText("");
        };
        LinearLayout.LayoutParams sendLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(52));
        sendLp.leftMargin = dp(8);
        typeRow.addView(pill("Send", true, sendText), sendLp);
        text.setOnEditorActionListener((v, actionId, ev) -> {
            sendText.run();
            return true;
        });
        root.addView(typeRow);
        root.addView(buttonRow(
                labeled("⌫", "Delete", () -> key(K_DEL)),
                labeled("⏎", "Enter", () -> key(K_ENTER))), matchWrap(0, 8, 0, 0));
        root.addView(hint("Tip: your phone's volume buttons control the TV volume while this app is open."),
                matchWrap(0, 20, 0, 0));

        setScreen(root);
        connect();
    }

    // ------------------------------------------------------------------ connection

    private void connect() {
        if (!isPaired() || connecting || (session != null && session.isConnected())) return;
        connecting = true;
        setStatus("Connecting…", WARN);
        String host = prefs.getString("host", "");
        String fp = prefs.getString("fingerprint", null);
        io.execute(() -> {
            try {
                RemoteSession s = new RemoteSession(identity(), host, fp, this);
                s.connect();
                session = s;
                ui.post(() -> connecting = false);
            } catch (Exception e) {
                ui.post(() -> {
                    connecting = false;
                    pendingAction = null;
                    if (Tls.isIdentityChanged(e)) {
                        setStatus("Shield needs pairing again. Tap ⇄", ERROR);
                    } else {
                        setStatus("Can't reach the Shield. Tap to retry", ERROR);
                        scheduleRetry();
                    }
                });
            }
        });
    }

    private void scheduleRetry() {
        if (!started) return;
        ui.postDelayed(this::connect, retryDelayMs);
        retryDelayMs = Math.min(retryDelayMs * 2, 30_000);
    }

    private void disconnect() {
        RemoteSession s = session;
        session = null;
        if (s != null) io.execute(s::close);
        connecting = false;
    }

    @Override
    public void onReady(boolean tvIsOn) {
        ui.post(() -> {
            retryDelayMs = 2000;
            setStatus(tvIsOn ? "Connected" : "Connected · Shield is asleep", ACCENT);
            Runnable p = pendingAction;
            pendingAction = null;
            // Only replay a button press made in the last few seconds, never a stale one.
            if (p != null && System.currentTimeMillis() - pendingAt < 6000) p.run();
        });
    }

    @Override
    public void onPowerChanged(boolean tvIsOn) {
        ui.post(() -> setStatus(tvIsOn ? "Connected" : "Connected · Shield is asleep", ACCENT));
    }

    @Override
    public void onVolume(int level, int max, boolean muted) {
        ui.post(() -> {
            if (volumeText != null) {
                volumeText.setText(muted ? "Volume: muted" : String.format(Locale.US, "Volume: %d / %d", level, max));
            }
        });
    }

    @Override
    public void onCurrentApp(String packageName) {}

    @Override
    public void onDisconnected(Exception error) {
        ui.post(() -> {
            session = null;
            if (error == null || !started) return;
            setStatus("Connection lost. Reconnecting…", WARN);
            scheduleRetry();
        });
    }

    private void setStatus(String text, int color) {
        if (status == null) return;
        status.setText(text);
        statusDot.setBackground(round(color, dp(4)));
    }

    private interface Command {
        void run(RemoteSession s) throws Exception;
    }

    /** Runs a command now if connected; otherwise connects and runs it once ready. */
    private void run(Command c) {
        RemoteSession s = session;
        if (s != null && s.isReady()) {
            io.execute(() -> {
                try {
                    c.run(s);
                } catch (Exception e) {
                    // The reader thread reports the disconnect.
                }
            });
        } else {
            pendingAction = () -> run(c);
            pendingAt = System.currentTimeMillis();
            connect();
        }
    }

    private void key(int code) {
        run(s -> s.sendKey(code));
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        if (status != null && session != null && session.isReady()
                && (keyCode == KeyEvent.KEYCODE_VOLUME_UP || keyCode == KeyEvent.KEYCODE_VOLUME_DOWN)) {
            key(keyCode == KeyEvent.KEYCODE_VOLUME_UP ? K_VOL_UP : K_VOL_DOWN);
            return true;
        }
        return super.onKeyDown(keyCode, event);
    }

    @Override
    public boolean onKeyUp(int keyCode, KeyEvent event) {
        if (status != null && session != null && session.isReady()
                && (keyCode == KeyEvent.KEYCODE_VOLUME_UP || keyCode == KeyEvent.KEYCODE_VOLUME_DOWN)) {
            return true;
        }
        return super.onKeyUp(keyCode, event);
    }

    // ------------------------------------------------------------------ UI helpers

    private void setScreen(LinearLayout content) {
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(BG);
        sv.setFillViewport(true);
        if (content.getPaddingTop() == 0) content.setPadding(dp(20), dp(28), dp(20), dp(24));
        sv.addView(content);
        setContentView(sv);
    }

    private int dp(float v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private LinearLayout row() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    private TextView title(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextColor(TEXT);
        t.setTextSize(26);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, 0, 0, dp(8));
        return t;
    }

    private TextView body(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextColor(TEXT);
        t.setTextSize(16);
        t.setLineSpacing(0, 1.2f);
        return t;
    }

    private TextView label(String s) {
        TextView t = new TextView(this);
        t.setText(s.toUpperCase(Locale.US));
        t.setTextColor(MUTED);
        t.setTextSize(12);
        t.setLetterSpacing(0.1f);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private TextView hint(String s) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextColor(MUTED);
        t.setTextSize(13);
        t.setPadding(0, dp(4), 0, 0);
        return t;
    }

    private EditText input(String hint) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setHintTextColor(0xFF5C636E);
        e.setTextColor(TEXT);
        e.setTextSize(16);
        e.setSingleLine(true);
        e.setPadding(dp(16), 0, dp(16), 0);
        e.setBackground(round(CARD, dp(12)));
        return e;
    }

    private GradientDrawable round(int color, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(radius);
        return d;
    }

    private RippleDrawable pressable(int color, int radius) {
        return new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), round(color, radius), null);
    }

    private RippleDrawable pressableRound(int color, int pressed, int radius) {
        return new RippleDrawable(ColorStateList.valueOf(pressed), round(color, radius), null);
    }

    private Button pill(String text, boolean primary, Runnable onClick) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(16);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setTextColor(primary ? Color.BLACK : TEXT);
        b.setBackground(pressable(primary ? ACCENT : CARD, dp(26)));
        b.setPadding(dp(22), 0, dp(22), 0);
        b.setStateListAnimator(null);
        if (onClick != null) b.setOnClickListener(v -> onClick.run());
        return b;
    }

    private Button iconButton(String text, int bg, int fg, Runnable onClick) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(20);
        b.setTextColor(fg);
        b.setPadding(0, 0, 0, 0);
        b.setStateListAnimator(null);
        b.setBackground(pressable(bg, dp(24)));
        b.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            onClick.run();
        });
        return b;
    }

    private LinearLayout.LayoutParams square(int size) {
        return new LinearLayout.LayoutParams(dp(size), dp(size));
    }

    private LinearLayout.LayoutParams matchWrap(int l, int t, int r, int b) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        p.setMargins(dp(l), dp(t), dp(r), dp(b));
        return p;
    }

    private LinearLayout.LayoutParams matchHeight(int height, int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(height));
        p.topMargin = dp(top);
        return p;
    }

    private FrameLayout.LayoutParams padParams(int size, int gravity) {
        return new FrameLayout.LayoutParams(size, size, gravity);
    }

    private LinearLayout buttonRow(View... buttons) {
        LinearLayout r = row();
        for (int i = 0; i < buttons.length; i++) {
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, dp(64), 1);
            if (i > 0) p.leftMargin = dp(10);
            r.addView(buttons[i], p);
        }
        return r;
    }

    /** A big symbol with a small caption. */
    private View labeled(String symbol, String caption, Runnable onClick) {
        LinearLayout b = column();
        b.setGravity(Gravity.CENTER);
        b.setBackground(pressable(CARD, dp(16)));
        TextView s = new TextView(this);
        s.setText(symbol);
        s.setTextColor(TEXT);
        s.setTextSize(20);
        s.setGravity(Gravity.CENTER);
        b.addView(s);
        TextView c = new TextView(this);
        c.setText(caption);
        c.setTextColor(MUTED);
        c.setTextSize(11);
        c.setGravity(Gravity.CENTER);
        b.addView(c);
        b.setContentDescription(caption);
        b.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            onClick.run();
        });
        return b;
    }

    private View app(String name, int color, String link) {
        TextView t = new TextView(this);
        t.setText(name);
        t.setTextColor(Color.WHITE);
        t.setTextSize(15);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setGravity(Gravity.CENTER);
        t.setBackground(pressable(color, dp(16)));
        t.setOnClickListener(v -> {
            v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            run(s -> s.launchApp(link));
        });
        return t;
    }

    private View arrow(String symbol, int keyCode) {
        TextView t = new TextView(this);
        t.setText(symbol);
        t.setTextColor(TEXT);
        t.setTextSize(22);
        t.setGravity(Gravity.CENTER);
        t.setContentDescription(symbol);
        holdToRepeat(t, keyCode);
        return t;
    }

    private View repeating(String symbol, int keyCode) {
        TextView t = new TextView(this);
        t.setText(symbol);
        t.setTextColor(TEXT);
        t.setTextSize(28);
        t.setGravity(Gravity.CENTER);
        t.setBackground(pressable(CARD, dp(16)));
        t.setContentDescription(keyCode == K_VOL_UP ? "Volume up" : "Volume down");
        holdToRepeat(t, keyCode);
        return t;
    }

    /** Sends the key on press, then repeats while the finger stays down. */
    private void holdToRepeat(View v, int keyCode) {
        Runnable[] repeat = new Runnable[1];
        repeat[0] = () -> {
            key(keyCode);
            ui.postDelayed(repeat[0], 110);
        };
        v.setClickable(true);
        v.setOnTouchListener((view, ev) -> {
            switch (ev.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    view.setPressed(true);
                    view.setAlpha(0.6f);
                    view.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                    key(keyCode);
                    ui.postDelayed(repeat[0], 450);
                    return true;
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    view.setPressed(false);
                    view.setAlpha(1f);
                    ui.removeCallbacks(repeat[0]);
                    if (ev.getActionMasked() == MotionEvent.ACTION_UP) view.performClick();
                    return true;
                default:
                    return true;
            }
        });
    }

    private void showKeyboard(View v) {
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null) imm.showSoftInput(v, InputMethodManager.SHOW_IMPLICIT);
    }

    private void hideKeyboard(View v) {
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null) imm.hideSoftInputFromWindow(v.getWindowToken(), 0);
    }

    private static String describe(Exception e) {
        Throwable t = e;
        while (t.getCause() != null && t.getMessage() == null) t = t.getCause();
        String m = t.getMessage();
        if (m == null) return t.getClass().getSimpleName();
        if (m.contains("ECONNREFUSED") || m.contains("Connection refused")) return "the Shield refused the connection.";
        if (m.contains("ETIMEDOUT") || m.contains("timed out")) return "no answer from the Shield.";
        if (m.contains("EHOSTUNREACH") || m.contains("unreachable")) return "the Shield isn't reachable on this network.";
        return m;
    }
}
