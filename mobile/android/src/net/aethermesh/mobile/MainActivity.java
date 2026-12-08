package net.aethermesh.mobile;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.graphics.Color;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.JsResult;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.Toast;
import android.window.BackEvent;
import android.window.OnBackAnimationCallback;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.lang.ref.WeakReference;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public class MainActivity extends Activity {
    private static final String TAG = "AetherMeshMobile";
    private static final String ENGINE_PORT = "18089";
    private static final String BASE_URL = "http://127.0.0.1:" + ENGINE_PORT;
    private static final int REQ_VPN_PREPARE = 1001;
    private static final String PREFS_NAME = "aether_prefs";
    private static final String KEY_PREFER_ROOT = "prefer_root";
    private static final String KEY_ROOT_GRANTED_ONCE = "root_granted_once";

    private static final int SU_NONE = 0;
    private static final int SU_DASH_C = 1;
    private static final int SU_ZERO_SH = 2;

    private static Process engineProcess;
    private static String sessionToken;
    private static volatile boolean engineRunningAsRoot = false;
    private static volatile boolean engineVisionTcpSupported = false;
    private static volatile boolean engineStopping = false;
    private static volatile long lastAutoRestartMs = 0;
    private static volatile int detectedSuMode = SU_NONE;
    private static volatile Boolean cachedSuPresent = null;
    private static final Object ENGINE_LOCK = new Object();
    private static volatile Network lastPhysicalNetwork = null;
    private static WeakReference<MainActivity> currentActivity = new WeakReference<>(null);

    public static Network getLastPhysicalNetwork() {
        return lastPhysicalNetwork;
    }

    private long createdAtMs = 0;
    private FrameLayout rootContainer;
    private WebView webView;
    private String pendingVpnConfigJson;
    private boolean pageLoaded = false;
    private boolean pendingAutoSetupVpn = false;
    private ConnectivityManager.NetworkCallback physicalNetCallback;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService networkRefreshExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "aether-net-refresh");
        t.setDaemon(true);
        return t;
    });
    private Runnable pendingNetworkRefreshTask;
    private volatile String lastNetworkSignature = "";
    private volatile String lastIfaceTransportKey = "";
    private OnBackInvokedCallback predictiveBackCallback;
    private boolean backCallbackRegistered = false;

    public static void dispatchVpnEvent(boolean ok, String message) {
        MainActivity act = currentActivity.get();
        if (act == null || act.webView == null) {
            return;
        }
        final String safeMsg = message == null ? "" : message.replace("\\", "\\\\").replace("'", "\\'");
        act.runOnUiThread(() -> {
            if (act.webView != null) {
                act.webView.evaluateJavascript(
                        "window.onNativeVpnEvent && window.onNativeVpnEvent({ok:" + ok + ",message:'" + safeMsg + "'});",
                        null
                );
            }
        });
    }

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        createdAtMs = System.currentTimeMillis();
        currentActivity = new WeakReference<>(this);
        inspectLaunchIntent(getIntent());

        boolean initialDark = isSystemDarkMode();

        rootContainer = new FrameLayout(this);
        rootContainer.setFitsSystemWindows(true);

        webView = new WebView(this);
        webView.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
        ));

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setDatabaseEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setSupportZoom(false);
        settings.setBuiltInZoomControls(false);

        webView.addJavascriptInterface(new AndroidBridge(), "AndroidBridge");
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                if (url != null && url.startsWith(BASE_URL)) {
                    pageLoaded = true;
                    view.evaluateJavascript("window.__aetherSyncPredictiveBack && window.__aetherSyncPredictiveBack();", null);
                    maybeTriggerAutoSetupVpn();
                }
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onJsConfirm(WebView view, String url, String message, JsResult result) {
                return super.onJsConfirm(view, url, message, result);
            }
        });

        rootContainer.addView(webView);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            rootContainer.setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.ime()
                );
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return WindowInsets.CONSUMED;
            });
        }
        setContentView(rootContainer);
        applyNativeThemeChrome(initialDark);
        initPredictiveBackSupport();
        startKeepAliveService();

        String bootBg = initialDark ? "#101115" : "#F4F7FB";
        String bootAccent = initialDark ? "#00f782" : "#059669";
        String bootMuted = initialDark ? "#8b93a7" : "#64748b";
        webView.loadDataWithBaseURL(null,
                "<html><body style='margin:0;background:" + bootBg + ";color:" + bootAccent + ";font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;'>"
                        + "<div style='text-align:center;'><div style='font-size:22px;font-weight:800;'>AetherMesh</div>"
                        + "<div style='color:" + bootMuted + ";font-size:13px;margin-top:8px;'>正在启动加密传输与 VPN 引擎...</div></div></body></html>",
                "text/html", "utf-8", null);

        registerPhysicalNetworkMonitor();
        new Thread(this::startEngineAndLoadUI, "aethermesh-boot").start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        currentActivity = new WeakReference<>(this);
        startKeepAliveService();
        if (System.currentTimeMillis() - createdAtMs < 3500) {
            return;
        }
        new Thread(() -> {
            if (engineProcess == null || !engineProcess.isAlive() || !checkHealthz()) {
                Log.w(TAG, "onResume detected dead engine; auto-recovering...");
                startEngineAndLoadUI();
            }
        }, "aethermesh-resume-check").start();
    }

    private void startKeepAliveService() {
        try {
            Intent svc = new Intent(this, AetherKeepAliveService.class);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(svc);
            } else {
                startService(svc);
            }
        } catch (Throwable t) {
            Log.w(TAG, "startKeepAliveService failed: " + t.getMessage());
        }
    }

    @Override
    protected void onDestroy() {
        setPredictiveBackIntercept(false);
        unregisterPhysicalNetworkMonitor();
        super.onDestroy();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        inspectLaunchIntent(intent);
        maybeTriggerAutoSetupVpn();
    }

    private void inspectLaunchIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        Uri data = intent.getData();
        if (data != null && "aethermesh".equalsIgnoreCase(data.getScheme())
                && "setup-and-vpn".equalsIgnoreCase(data.getHost())) {
            pendingAutoSetupVpn = true;
        }
    }

    private void maybeTriggerAutoSetupVpn() {
        if (pendingAutoSetupVpn && pageLoaded && webView != null) {
            pendingAutoSetupVpn = false;
            webView.postDelayed(() -> webView.evaluateJavascript(
                    "window.aetherRunAutoSetupVpn && window.aetherRunAutoSetupVpn('AetherPhone-Android');",
                    null
            ), 350);
        }
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
    }

    private static String shellQuote(String s) {
        if (s == null) {
            return "''";
        }
        return "'" + s.replace("'", "'\"'\"'") + "'";
    }

    private static boolean isSuBinaryPresent() {
        Boolean cached = cachedSuPresent;
        if (cached != null) {
            return cached;
        }
        String[] paths = new String[]{
                "/system/bin/su", "/system/xbin/su", "/sbin/su",
                "/debug_ramdisk/su", "/data/adb/magisk", "/data/adb/ksu", "/data/adb/ap"
        };
        boolean found = false;
        for (String p : paths) {
            if (new File(p).exists()) {
                found = true;
                break;
            }
        }
        cachedSuPresent = found;
        return found;
    }

    private static Process startSuShell(int mode, String script) throws Exception {
        ProcessBuilder pb;
        if (mode == SU_ZERO_SH) {
            pb = new ProcessBuilder("/system/bin/su", "0", "/system/bin/sh", "-c", script);
        } else {
            pb = new ProcessBuilder("su", "-c", script);
        }
        pb.redirectErrorStream(true);
        return pb.start();
    }

    private static int probeRootAccess(int timeoutSeconds) {
        int[] modes = new int[]{SU_DASH_C, SU_ZERO_SH};
        for (int mode : modes) {
            Process p = null;
            try {
                p = startSuShell(mode, "id");
                StringBuilder out = new StringBuilder();
                Process ref = p;
                Thread reader = new Thread(() -> {
                    try (BufferedReader br = new BufferedReader(new InputStreamReader(ref.getInputStream()))) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            out.append(line).append('\n');
                        }
                    } catch (Exception ignored) {
                    }
                }, "aether-su-probe");
                reader.start();
                boolean finished = p.waitFor(timeoutSeconds, TimeUnit.SECONDS);
                if (!finished) {
                    p.destroyForcibly();
                    continue;
                }
                reader.join(500);
                if (p.exitValue() == 0 && out.toString().contains("uid=0")) {
                    detectedSuMode = mode;
                    return mode;
                }
            } catch (Exception ignored) {
                if (p != null) {
                    try {
                        p.destroyForcibly();
                    } catch (Exception ignored2) {
                    }
                }
            }
        }
        return SU_NONE;
    }

    private static void runSuQuick(int mode, String script) {
        if (mode == SU_NONE) {
            return;
        }
        Process p = null;
        try {
            p = startSuShell(mode, script);
            p.waitFor(4, TimeUnit.SECONDS);
        } catch (Exception ignored) {
        } finally {
            if (p != null) {
                try {
                    p.destroyForcibly();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private static void requestEngineHttpShutdown() {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(BASE_URL + "/api/engine/shutdown").openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(600);
            conn.setReadTimeout(800);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            if (sessionToken != null) {
                conn.setRequestProperty("X-Aether-Token", sessionToken);
            }
            conn.getOutputStream().write("{}".getBytes());
            conn.getResponseCode();
        } catch (Exception ignored) {
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static void stopRunningEngine(File dataDir) {
        engineStopping = true;
        requestEngineHttpShutdown();
        try {
            Thread.sleep(160);
        } catch (InterruptedException ignored) {
        }
        if (engineProcess != null) {
            try {
                engineProcess.destroyForcibly();
            } catch (Exception ignored) {
            }
            engineProcess = null;
        }
        if (engineRunningAsRoot && detectedSuMode != SU_NONE) {
            int appUid = android.os.Process.myUid();
            String cleanup = "pkill -9 -f aethermesh_engine 2>/dev/null || killall -9 libaethermesh_engine.so aethermesh_engine 2>/dev/null || true; "
                    + "chown -R " + appUid + ":" + appUid + " " + shellQuote(dataDir.getAbsolutePath()) + " 2>/dev/null || true";
            runSuQuick(detectedSuMode, cleanup);
        }
        engineRunningAsRoot = false;
        engineVisionTcpSupported = false;
    }

    private static void attachEngineLogReader(final Context appCtx, Process procRef) {
        final File logFile = new File(new File(appCtx.getFilesDir(), "aethermesh"), "engine.log");
        new Thread(() -> {
            FileOutputStream fos = null;
            try {
                File parent = logFile.getParentFile();
                if (parent != null && !parent.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    parent.mkdirs();
                }
                if (logFile.exists() && logFile.length() > 256 * 1024) {
                    //noinspection ResultOfMethodCallIgnored
                    logFile.delete();
                }
                fos = new FileOutputStream(logFile, true);
            } catch (Exception ignored) {
            }
            try (BufferedReader br = new BufferedReader(new InputStreamReader(procRef.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null) {
                    Log.i(TAG, "[engine] " + line);
                    if (fos != null) {
                        try {
                            fos.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                            fos.flush();
                        } catch (Exception ignored) {
                        }
                    }
                }
            } catch (Exception ignored) {
            } finally {
                if (fos != null) {
                    try {
                        fos.close();
                    } catch (Exception ignored) {
                    }
                }
            }
            // Auto-revive if engine died unexpectedly (e.g. OEM background/phantom kill).
            int exitCode = -999;
            try {
                if (procRef.waitFor(2, TimeUnit.SECONDS)) {
                    exitCode = procRef.exitValue();
                }
            } catch (Exception ignored) {
            }
            Log.w(TAG, "Engine process ended (exitCode=" + exitCode + ", stopping=" + engineStopping + ")");
            if (!engineStopping && engineProcess == procRef) {
                long now = System.currentTimeMillis();
                long elapsed = now - lastAutoRestartMs;
                long delayMs = elapsed >= 5000 ? 1500 : Math.max(1500, 5000 - elapsed);
                lastAutoRestartMs = now + delayMs;
                Log.w(TAG, "Engine exited unexpectedly; auto-restarting in " + delayMs + "ms...");
                try {
                    Thread.sleep(delayMs);
                } catch (InterruptedException ignored) {
                }
                if (!engineStopping && engineProcess == procRef) {
                    MainActivity act = currentActivity.get();
                    if (act != null && !act.isFinishing()) {
                        act.startEngineAndLoadUI();
                    } else {
                        try {
                            ensureEngineStartedStatic(appCtx, false, false);
                        } catch (Exception e) {
                            Log.e(TAG, "Headless engine auto-restart failed", e);
                        }
                    }
                }
            }
        }, "aethermesh-engine-log").start();
    }

    private static boolean waitEngineReady(Process procRef, int maxAttempts) throws InterruptedException {
        for (int i = 0; i < maxAttempts; i++) {
            if (checkHealthz()) {
                return true;
            }
            if (!procRef.isAlive()) {
                return false;
            }
            Thread.sleep(100);
        }
        return checkHealthz();
    }

    private static boolean startEngineWithSu(Context appCtx, int suMode, File engineBin, File dataDir, String dnsList) {
        StringBuilder args = new StringBuilder();
        args.append(" --listen ").append(shellQuote("127.0.0.1:" + ENGINE_PORT));
        args.append(" --data-dir ").append(shellQuote(dataDir.getAbsolutePath()));
        args.append(" --token ").append(shellQuote(sessionToken));
        if (!dnsList.isEmpty()) {
            args.append(" --dns ").append(shellQuote(dnsList));
        }
        String routeFix = "ip route get 10.0.2.2 >/dev/null 2>&1 || (ip route show table 1015 2>/dev/null | grep -Fq '10.0.2.2' && ip rule add prio 31000 from all lookup 1015 2>/dev/null || true); ";
        String envPrefix = routeFix
                + "export HOME=" + shellQuote(dataDir.getAbsolutePath())
                + " AETHERMESH_DATA_DIR=" + shellQuote(dataDir.getAbsolutePath())
                + " PATH='/system/bin:/system/xbin:/sbin:/debug_ramdisk:/data/adb/magisk:/data/adb/ksu/bin:/data/adb/ap/bin'; ";

        // Attempt 1: direct exec from nativeLibraryDir
        String[] scripts = new String[]{
                envPrefix + "exec " + shellQuote(engineBin.getAbsolutePath()) + args,
                envPrefix + "cp " + shellQuote(engineBin.getAbsolutePath()) + " /data/local/tmp/aethermesh_engine && chmod 700 /data/local/tmp/aethermesh_engine && exec /data/local/tmp/aethermesh_engine" + args
        };
        for (String script : scripts) {
            try {
                Process p = startSuShell(suMode, script);
                engineProcess = p;
                attachEngineLogReader(appCtx, p);
                if (waitEngineReady(p, 50) && engineRunningAsRoot) {
                    Log.i(TAG, "AetherMesh engine started with Root (visiontcp=" + engineVisionTcpSupported + ")");
                    return true;
                }
                try {
                    p.destroyForcibly();
                } catch (Exception ignored) {
                }
            } catch (Exception e) {
                Log.w(TAG, "startEngineWithSu attempt failed: " + e.getMessage());
            }
        }
        return false;
    }

    public static void ensureHeadlessEngineAsync(final Context context) {
        if (context == null) {
            return;
        }
        final Context appCtx = context.getApplicationContext();
        new Thread(() -> {
            try {
                isSuBinaryPresent();
                ensureEngineStartedStatic(appCtx, false, false);
            } catch (Throwable t) {
                Log.w(TAG, "ensureHeadlessEngineAsync failed: " + t.getMessage());
            }
        }, "aethermesh-headless-boot").start();
    }

    private void ensureEngineStarted() throws Exception {
        ensureEngineStarted(false, false);
    }

    private void ensureEngineStarted(boolean forceRestart, boolean requestRoot) throws Exception {
        ensureEngineStartedStatic(getApplicationContext(), forceRestart, requestRoot);
    }

    private static void ensureEngineStartedStatic(Context appCtx, boolean forceRestart, boolean requestRoot) throws Exception {
        synchronized (ENGINE_LOCK) {
        if (sessionToken == null || sessionToken.isEmpty()) {
            byte[] buf = new byte[24];
            new SecureRandom().nextBytes(buf);
            StringBuilder sb = new StringBuilder(buf.length * 2);
            for (byte b : buf) {
                sb.append(String.format("%02x", b));
            }
            sessionToken = sb.toString();
        }
        if (!forceRestart && engineProcess != null && engineProcess.isAlive() && checkHealthz()) {
            return;
        }

        File nativeDir = new File(appCtx.getApplicationInfo().nativeLibraryDir);
        File engineBin = new File(nativeDir, "libaethermesh_engine.so");
        if (!engineBin.exists()) {
            throw new IllegalStateException("Engine binary missing: " + engineBin.getAbsolutePath());
        }

        File dataDir = new File(appCtx.getFilesDir(), "aethermesh");
        if (!dataDir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dataDir.mkdirs();
        }

        if (forceRestart || engineProcess != null || checkHealthz()) {
            stopRunningEngine(dataDir);
        }
        engineStopping = false;

        String dnsList = collectActiveDnsServersStatic(appCtx);
        SharedPreferences sp = appCtx.getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        boolean autoRoot = sp.getBoolean(KEY_PREFER_ROOT, false);
        if (requestRoot || autoRoot) {
            int suMode = probeRootAccess(requestRoot ? 20 : 3);
            if (suMode != SU_NONE && startEngineWithSu(appCtx, suMode, engineBin, dataDir, dnsList)) {
                sp.edit().putBoolean(KEY_PREFER_ROOT, true).putBoolean(KEY_ROOT_GRANTED_ONCE, true).apply();
                return;
            }
            if (requestRoot) {
                // Fall back to unprivileged engine so UI remains alive, then caller reports failure.
                Log.w(TAG, "Root request was not granted; falling back to unprivileged engine");
            }
        }

        List<String> cmd = new ArrayList<>();
        cmd.add(engineBin.getAbsolutePath());
        cmd.add("--listen");
        cmd.add("127.0.0.1:" + ENGINE_PORT);
        cmd.add("--data-dir");
        cmd.add(dataDir.getAbsolutePath());
        cmd.add("--token");
        cmd.add(sessionToken);
        if (!dnsList.isEmpty()) {
            cmd.add("--dns");
            cmd.add(dnsList);
        }

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.environment().put("HOME", dataDir.getAbsolutePath());
        pb.environment().put("AETHERMESH_DATA_DIR", dataDir.getAbsolutePath());
        pb.redirectErrorStream(true);
        engineProcess = pb.start();
        attachEngineLogReader(appCtx, engineProcess);

        if (waitEngineReady(engineProcess, 60)) {
            return;
        }
        if (!engineProcess.isAlive()) {
            throw new IllegalStateException("Engine exited early with code " + engineProcess.exitValue());
        }
        throw new IllegalStateException("Engine health check timed out");
        }
    }

    private void startEngineAndLoadUI() {
        try {
            isSuBinaryPresent();
            ensureEngineStarted();
            scheduleNetworkRefresh(true);
            CookieManager cm = CookieManager.getInstance();
            cm.setAcceptCookie(true);
            cm.setCookie(BASE_URL, "aether_mobile_token=" + sessionToken + "; Path=/; SameSite=Strict");
            cm.flush();
            runOnUiThread(() -> webView.loadUrl(BASE_URL + "/"));
        } catch (Exception e) {
            Log.e(TAG, "Failed to start AetherMesh engine", e);
            final String msg = e.getMessage() != null ? e.getMessage() : e.toString();
            final boolean dark = isSystemDarkMode();
            final String errBg = dark ? "#101115" : "#F4F7FB";
            final String errText = dark ? "#f3f6fb" : "#0f172a";
            runOnUiThread(() -> webView.loadDataWithBaseURL(null,
                    "<html><body style='margin:0;padding:24px;background:" + errBg + ";color:#dc2626;font-family:sans-serif;'>"
                            + "<h3>引擎启动失败</h3><pre style='color:" + errText + ";white-space:pre-wrap;'>" + msg + "</pre></body></html>",
                    "text/html", "utf-8", null));
        }
    }

    private void launchVpnService(String configJson) {
        try {
            JSONObject obj = new JSONObject(configJson != null ? configJson : "{}");
            Intent svc = new Intent(this, AetherVpnService.class);
            svc.setAction(AetherVpnService.ACTION_START);
            svc.putExtra(AetherVpnService.EXTRA_VIRTUAL_IP, obj.optString("virtual_ip", "10.24.0.2"));
            svc.putExtra(AetherVpnService.EXTRA_DNS, obj.optString("dns", "10.24.0.1"));
            svc.putExtra(AetherVpnService.EXTRA_MTU, obj.optInt("mtu", 1360));
            svc.putExtra(AetherVpnService.EXTRA_MODE, obj.optString("mode", "global"));
            svc.putExtra(AetherVpnService.EXTRA_PIPE_ADDR, obj.optString("pipe_addr", ""));
            svc.putExtra(AetherVpnService.EXTRA_TOKEN, sessionToken);
            startService(svc);
        } catch (Exception e) {
            Log.e(TAG, "Failed to launch AetherVpnService", e);
            dispatchVpnEvent(false, "VPN 启动参数异常：" + e.getMessage());
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN_PREPARE) {
            if (resultCode == RESULT_OK) {
                launchVpnService(pendingVpnConfigJson);
            } else {
                dispatchVpnEvent(false, "未授予 Android 系统 VPN 权限");
            }
            pendingVpnConfigJson = null;
        }
    }

    private static boolean checkHealthz() {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(BASE_URL + "/healthz").openConnection();
            conn.setConnectTimeout(500);
            conn.setReadTimeout(500);
            if (conn.getResponseCode() != 200) {
                return false;
            }
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line);
                }
            }
            JSONObject obj = new JSONObject(sb.toString());
            engineRunningAsRoot = obj.optBoolean("running_as_root", false);
            engineVisionTcpSupported = obj.optBoolean("visiontcp_supported", false);
            return obj.optBoolean("ok", false);
        } catch (Exception ignored) {
            return false;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static class NetworkSnapshot {
        final List<String> dnsServers = new ArrayList<>();
        Network network = null;
        String ifaceName = "";
        String transport = "";

        String ifaceTransportKey() {
            return ifaceName + "|" + transport;
        }

        String signature() {
            return ifaceName + "|" + transport + "|" + String.join(",", dnsServers);
        }
    }

    private static boolean isVirtualTunnelIface(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        String lower = name.toLowerCase(Locale.US);
        return lower.startsWith("tun")
                || lower.startsWith("utun")
                || lower.startsWith("wg")
                || lower.startsWith("tailscale")
                || lower.startsWith("meta")
                || lower.startsWith("ppp")
                || lower.startsWith("dummy")
                || lower.equals("lo");
    }

    private static boolean isFilteredVpnOrFakeDns(InetAddress addr) {
        if (addr == null || addr.isAnyLocalAddress() || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress() || addr.isMulticastAddress()) {
            return true;
        }
        if (addr instanceof Inet4Address) {
            byte[] b = addr.getAddress();
            int b0 = b[0] & 0xff;
            int b1 = b[1] & 0xff;
            int b2 = b[2] & 0xff;
            // Exclude RFC2544 / Fake-IP benchmark range (198.18.0.0/15)
            if (b0 == 198 && (b1 == 18 || b1 == 19)) {
                return true;
            }
            // Exclude common third-party TUN virtual DNS (172.19.0.x) and internal Mesh DNS (10.24.0.x)
            if (b0 == 172 && b1 == 19 && b2 == 0) {
                return true;
            }
            if (b0 == 10 && b1 == 24 && b2 == 0) {
                return true;
            }
        }
        return false;
    }

    private static String normalizeDnsHost(InetAddress addr) {
        String host = addr.getHostAddress();
        if (host == null) {
            return "";
        }
        int pct = host.indexOf('%');
        if (pct > 0) {
            host = host.substring(0, pct);
        }
        return host.trim();
    }

    private static String transportLabel(NetworkCapabilities nc) {
        if (nc == null) {
            return "";
        }
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            return "wifi";
        }
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
            return "cellular";
        }
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
            return "ethernet";
        }
        return "";
    }

    private NetworkSnapshot collectPhysicalNetworkSnapshot() {
        return collectPhysicalNetworkSnapshotStatic(getApplicationContext(), null);
    }

    private NetworkSnapshot collectPhysicalNetworkSnapshot(Network excludeNetwork) {
        return collectPhysicalNetworkSnapshotStatic(getApplicationContext(), excludeNetwork);
    }

    @SuppressWarnings("deprecation")
    private static NetworkSnapshot collectPhysicalNetworkSnapshotStatic(Context appCtx, Network excludeNetwork) {
        NetworkSnapshot snap = new NetworkSnapshot();
        Set<String> dnsOrdered = new LinkedHashSet<>();
        try {
            ConnectivityManager cm = (ConnectivityManager) appCtx.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return snap;
            }
            Network active = cm.getActiveNetwork();
            Network[] all = cm.getAllNetworks();
            List<Network> candidates = new ArrayList<>();
            if (all != null) {
                for (Network n : all) {
                    if (n != null && !n.equals(excludeNetwork)) {
                        candidates.add(n);
                    }
                }
            }
            if (active != null && !active.equals(excludeNetwork) && !candidates.contains(active)) {
                candidates.add(active);
            }

            Network bestNet = null;
            LinkProperties bestLp = null;
            NetworkCapabilities bestNc = null;
            int bestScore = -1;

            List<LinkProperties> secondaryLps = new ArrayList<>();
            for (Network n : candidates) {
                NetworkCapabilities nc = cm.getNetworkCapabilities(n);
                LinkProperties lp = cm.getLinkProperties(n);
                if (nc == null || lp == null) {
                    continue;
                }
                if (nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        || !nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        || !nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    continue;
                }
                String ifName = lp.getInterfaceName();
                if (isVirtualTunnelIface(ifName)) {
                    continue;
                }
                int score = 0;
                if (nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                    score += 50;
                }
                if (n.equals(active)) {
                    score += 40;
                }
                if (nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                    score += 30;
                } else if (nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                    score += 25;
                } else if (nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                    score += 20;
                }
                if (score > bestScore) {
                    if (bestLp != null) {
                        secondaryLps.add(bestLp);
                    }
                    bestScore = score;
                    bestNet = n;
                    bestLp = lp;
                    bestNc = nc;
                } else {
                    secondaryLps.add(lp);
                }
            }

            if (bestNet != null && bestLp != null) {
                snap.network = bestNet;
                if (bestLp.getInterfaceName() != null) {
                    snap.ifaceName = bestLp.getInterfaceName();
                }
                snap.transport = transportLabel(bestNc);
                for (InetAddress addr : bestLp.getDnsServers()) {
                    if (!isFilteredVpnOrFakeDns(addr)) {
                        String host = normalizeDnsHost(addr);
                        if (!host.isEmpty()) {
                            dnsOrdered.add(host);
                        }
                    }
                }
            }
            for (LinkProperties lp : secondaryLps) {
                for (InetAddress addr : lp.getDnsServers()) {
                    if (!isFilteredVpnOrFakeDns(addr)) {
                        String host = normalizeDnsHost(addr);
                        if (!host.isEmpty()) {
                            dnsOrdered.add(host);
                        }
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "collectPhysicalNetworkSnapshot failed: " + e.getMessage());
        }
        snap.dnsServers.addAll(dnsOrdered);
        return snap;
    }

    private String collectActiveDnsServers() {
        return collectActiveDnsServersStatic(getApplicationContext());
    }

    private static String collectActiveDnsServersStatic(Context appCtx) {
        return String.join(",", collectPhysicalNetworkSnapshotStatic(appCtx, null).dnsServers);
    }

    private void registerPhysicalNetworkMonitor() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getApplicationContext().getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null || physicalNetCallback != null) {
                return;
            }
            NetworkRequest req = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();
            physicalNetCallback = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    scheduleNetworkRefresh(true, null);
                }

                @Override
                public void onLost(Network network) {
                    scheduleNetworkRefresh(true, network);
                }

                @Override
                public void onLinkPropertiesChanged(Network network, LinkProperties linkProperties) {
                    scheduleNetworkRefresh(false, null);
                }

                @Override
                public void onCapabilitiesChanged(Network network, NetworkCapabilities networkCapabilities) {
                    scheduleNetworkRefresh(false, null);
                }
            };
            cm.registerNetworkCallback(req, physicalNetCallback);
        } catch (Exception e) {
            Log.w(TAG, "registerPhysicalNetworkMonitor failed: " + e.getMessage());
        }
    }

    private void unregisterPhysicalNetworkMonitor() {
        try {
            if (pendingNetworkRefreshTask != null) {
                mainHandler.removeCallbacks(pendingNetworkRefreshTask);
                pendingNetworkRefreshTask = null;
            }
            ConnectivityManager cm = (ConnectivityManager) getApplicationContext().getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null && physicalNetCallback != null) {
                cm.unregisterNetworkCallback(physicalNetCallback);
                physicalNetCallback = null;
            }
            networkRefreshExecutor.shutdownNow();
        } catch (Exception ignored) {
        }
    }

    private void scheduleNetworkRefresh(boolean force) {
        scheduleNetworkRefresh(force, null);
    }

    private void scheduleNetworkRefresh(boolean force, Network excludeNetwork) {
        NetworkSnapshot immediateSnap = collectPhysicalNetworkSnapshot(excludeNetwork);
        lastPhysicalNetwork = immediateSnap.network;
        AetherVpnService.updateUnderlyingPhysicalNetwork(immediateSnap.network);

        String nextKey = immediateSnap.ifaceTransportKey();
        boolean ifaceOrTransportChanged = !nextKey.equals(lastIfaceTransportKey)
                && (!immediateSnap.ifaceName.isEmpty() || !lastIfaceTransportKey.isEmpty());

        if (ifaceOrTransportChanged) {
            // Fast path (0~30ms): immediately trigger underlying tunnel handover without resetting engine or VPN.
            lastIfaceTransportKey = nextKey;
            submitNetworkRefresh(immediateSnap, true);
            // Follow up at 400ms to pick up stabilized DNS / LinkProperties on the new physical link.
            mainHandler.post(() -> {
                if (pendingNetworkRefreshTask != null) {
                    mainHandler.removeCallbacks(pendingNetworkRefreshTask);
                }
                pendingNetworkRefreshTask = () -> submitNetworkRefresh(null, false);
                mainHandler.postDelayed(pendingNetworkRefreshTask, 400);
            });
            return;
        }

        if (force) {
            submitNetworkRefresh(immediateSnap, true);
            mainHandler.post(() -> {
                if (pendingNetworkRefreshTask != null) {
                    mainHandler.removeCallbacks(pendingNetworkRefreshTask);
                }
                pendingNetworkRefreshTask = () -> submitNetworkRefresh(null, false);
                mainHandler.postDelayed(pendingNetworkRefreshTask, 400);
            });
            return;
        }

        mainHandler.post(() -> {
            if (pendingNetworkRefreshTask != null) {
                mainHandler.removeCallbacks(pendingNetworkRefreshTask);
            }
            pendingNetworkRefreshTask = () -> submitNetworkRefresh(null, false);
            mainHandler.postDelayed(pendingNetworkRefreshTask, 400);
        });
    }

    private void submitNetworkRefresh(NetworkSnapshot preCaptured, boolean force) {
        try {
            networkRefreshExecutor.execute(() -> pushNetworkRefreshToEngine(preCaptured, force));
        } catch (Exception ignored) {
        }
    }

    private void writeNetworkRefreshFile(JSONObject body) {
        try {
            File dataDir = new File(getFilesDir(), "aethermesh");
            if (!dataDir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                dataDir.mkdirs();
            }
            File tmp = new File(dataDir, "net_refresh.json.tmp");
            File dst = new File(dataDir, "net_refresh.json");
            byte[] data = body.toString().getBytes(StandardCharsets.UTF_8);
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(data);
                fos.flush();
            }
            //noinspection ResultOfMethodCallIgnored
            tmp.setReadable(true, true);
            //noinspection ResultOfMethodCallIgnored
            tmp.setWritable(true, true);
            if (!tmp.renameTo(dst)) {
                try (FileOutputStream fos = new FileOutputStream(dst)) {
                    fos.write(data);
                    fos.flush();
                }
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        } catch (Exception e) {
            Log.w(TAG, "writeNetworkRefreshFile failed: " + e.getMessage());
        }
    }

    private void pushNetworkRefreshToEngine(NetworkSnapshot preCaptured, boolean force) {
        String tok = sessionToken;
        if (tok == null || tok.isEmpty()) {
            return;
        }
        NetworkSnapshot snap = preCaptured != null ? preCaptured : collectPhysicalNetworkSnapshot();
        lastPhysicalNetwork = snap.network;
        AetherVpnService.updateUnderlyingPhysicalNetwork(snap.network);
        String sig = snap.signature();
        if (!force && sig.equals(lastNetworkSignature)) {
            return;
        }
        HttpURLConnection conn = null;
        try {
            JSONObject body = new JSONObject();
            JSONArray dnsArr = new JSONArray();
            for (String s : snap.dnsServers) {
                dnsArr.put(s);
            }
            body.put("dns", dnsArr);
            body.put("interface", snap.ifaceName);
            body.put("transport", snap.transport);
            body.put("ts_ms", System.currentTimeMillis());

            // Always persist atomic IPC file so background/standby eBPF loopback blocks cannot drop DNS/iface updates.
            writeNetworkRefreshFile(body);

            conn = (HttpURLConnection) new URL(BASE_URL + "/api/network/refresh").openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(1500);
            conn.setReadTimeout(2500);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setRequestProperty("X-Aether-Token", tok);
            conn.getOutputStream().write(body.toString().getBytes(StandardCharsets.UTF_8));
            int code = conn.getResponseCode();
            if (code >= 200 && code < 300) {
                lastNetworkSignature = sig;
                lastIfaceTransportKey = snap.ifaceTransportKey();
            }
            Log.i(TAG, "network refresh sent: iface=" + snap.ifaceName + " transport=" + snap.transport
                    + " dns_count=" + snap.dnsServers.size() + " http=" + code);
        } catch (Exception e) {
            lastNetworkSignature = sig;
            lastIfaceTransportKey = snap.ifaceTransportKey();
            Log.i(TAG, "network refresh written via file IPC (http unavailable in background): iface="
                    + snap.ifaceName + " transport=" + snap.transport + " reason=" + e.getMessage());
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private void initPredictiveBackSupport() {
        if (Build.VERSION.SDK_INT >= 34) {
            predictiveBackCallback = new OnBackAnimationCallback() {
                @Override
                public void onBackStarted(BackEvent backEvent) {
                    dispatchPredictiveBackToWeb("start", backEvent.getProgress(), backEvent.getSwipeEdge(), backEvent.getTouchY());
                }

                @Override
                public void onBackProgressed(BackEvent backEvent) {
                    dispatchPredictiveBackToWeb("progress", backEvent.getProgress(), backEvent.getSwipeEdge(), backEvent.getTouchY());
                }

                @Override
                public void onBackCancelled() {
                    dispatchPredictiveBackToWeb("cancel", 0f, 0, 0f);
                }

                @Override
                public void onBackInvoked() {
                    commitPredictiveBackInWeb();
                }
            };
        } else if (Build.VERSION.SDK_INT == 33) {
            predictiveBackCallback = this::commitPredictiveBackInWeb;
        }
    }

    private void setPredictiveBackIntercept(boolean enabled) {
        if (Build.VERSION.SDK_INT < 33 || predictiveBackCallback == null) {
            return;
        }
        try {
            OnBackInvokedDispatcher dispatcher = getOnBackInvokedDispatcher();
            if (dispatcher == null) {
                return;
            }
            if (enabled && !backCallbackRegistered) {
                dispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, predictiveBackCallback);
                backCallbackRegistered = true;
            } else if (!enabled && backCallbackRegistered) {
                dispatcher.unregisterOnBackInvokedCallback(predictiveBackCallback);
                backCallbackRegistered = false;
            }
        } catch (Throwable t) {
            Log.w(TAG, "setPredictiveBackIntercept failed: " + t.getMessage());
        }
    }

    private void dispatchPredictiveBackToWeb(String phase, float progress, int edge, float touchY) {
        if (webView == null || !pageLoaded) {
            return;
        }
        String js = String.format(Locale.US,
                "window.__aetherOnPredictiveBack && window.__aetherOnPredictiveBack('%s', %.4f, %d, %.1f);",
                phase, progress, edge, touchY);
        webView.evaluateJavascript(js, null);
    }

    private void commitPredictiveBackInWeb() {
        if (webView != null && pageLoaded) {
            webView.evaluateJavascript(
                    "window.__aetherCommitPredictiveBack ? window.__aetherCommitPredictiveBack() : (window.handleAndroidBack ? window.handleAndroidBack() : false)",
                    val -> {
                        if (!"true".equals(val)) {
                            setPredictiveBackIntercept(false);
                            finish();
                        }
                    });
            return;
        }
        setPredictiveBackIntercept(false);
        finish();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (webView != null) {
            webView.evaluateJavascript("window.handleAndroidBack ? window.handleAndroidBack() : false", val -> {
                if (!"true".equals(val)) {
                    MainActivity.super.onBackPressed();
                }
            });
            return;
        }
        super.onBackPressed();
    }

    private boolean isSystemDarkMode() {
        int nightMask = getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK;
        return nightMask == Configuration.UI_MODE_NIGHT_YES;
    }

    @SuppressWarnings("deprecation")
    private void applyNativeThemeChrome(boolean dark) {
        int bgColor = Color.parseColor(dark ? "#101115" : "#F4F7FB");
        int navColor = Color.parseColor(dark ? "#181A21" : "#FFFFFF");
        if (rootContainer != null) {
            rootContainer.setBackgroundColor(bgColor);
        }
        if (webView != null) {
            webView.setBackgroundColor(bgColor);
        }
        Window win = getWindow();
        if (win == null) {
            return;
        }
        win.setStatusBarColor(bgColor);
        win.setNavigationBarColor(navColor);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            WindowInsetsController ctrl = win.getInsetsController();
            if (ctrl != null) {
                int mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                        | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                ctrl.setSystemBarsAppearance(dark ? 0 : mask, mask);
            }
        } else {
            View decor = win.getDecorView();
            if (decor != null) {
                int flags = decor.getSystemUiVisibility();
                if (dark) {
                    flags &= ~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        flags &= ~View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                    }
                } else {
                    flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                    }
                }
                decor.setSystemUiVisibility(flags);
            }
        }
    }

    private class AndroidBridge {
        @JavascriptInterface
        public void setTheme(String theme) {
            final boolean dark = "dark".equalsIgnoreCase(theme);
            runOnUiThread(() -> applyNativeThemeChrome(dark));
        }

        @JavascriptInterface
        public void setBackInterceptEnabled(boolean enabled) {
            runOnUiThread(() -> setPredictiveBackIntercept(enabled));
        }

        @JavascriptInterface
        public void copyToClipboard(String text) {
            runOnUiThread(() -> {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("AetherMesh", text));
                }
            });
        }

        @JavascriptInterface
        public void shareText(String text) {
            runOnUiThread(() -> {
                Intent intent = new Intent(Intent.ACTION_SEND);
                intent.setType("text/plain");
                intent.putExtra(Intent.EXTRA_TEXT, text);
                startActivity(Intent.createChooser(intent, "分享 AetherMesh 账号 ID"));
            });
        }

        @JavascriptInterface
        public void showToast(String text) {
            runOnUiThread(() -> Toast.makeText(MainActivity.this, text, Toast.LENGTH_SHORT).show());
        }

        @JavascriptInterface
        public void startSystemVpn(String configJson) {
            runOnUiThread(() -> {
                Intent prep = VpnService.prepare(MainActivity.this);
                if (prep != null) {
                    pendingVpnConfigJson = configJson;
                    //noinspection deprecation
                    startActivityForResult(prep, REQ_VPN_PREPARE);
                } else {
                    launchVpnService(configJson);
                }
            });
        }

        @JavascriptInterface
        public void stopSystemVpn() {
            runOnUiThread(() -> {
                Intent svc = new Intent(MainActivity.this, AetherVpnService.class);
                svc.setAction(AetherVpnService.ACTION_STOP);
                startService(svc);
            });
        }

        @JavascriptInterface
        public boolean isTermuxInstalled() {
            try {
                getPackageManager().getPackageInfo("com.termux", 0);
                return true;
            } catch (Exception ignored) {
                return false;
            }
        }

        @JavascriptInterface
        public boolean launchTermux() {
            try {
                Intent launch = getPackageManager().getLaunchIntentForPackage("com.termux");
                if (launch == null) {
                    return false;
                }
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(launch);
                return true;
            } catch (Exception e) {
                Log.w(TAG, "launchTermux failed: " + e.getMessage());
                return false;
            }
        }

        @JavascriptInterface
        public String getRootInfoJson() {
            JSONObject obj = new JSONObject();
            try {
                obj.put("su_present", isSuBinaryPresent());
                obj.put("prefer_root", prefs().getBoolean(KEY_PREFER_ROOT, false));
                obj.put("running_as_root", engineRunningAsRoot);
                obj.put("visiontcp_supported", engineVisionTcpSupported);
            } catch (Exception ignored) {
            }
            return obj.toString();
        }

        @JavascriptInterface
        public String requestRootAndEnableVisionTcp() {
            JSONObject out = new JSONObject();
            try {
                int suMode = probeRootAccess(20);
                if (suMode == SU_NONE) {
                    out.put("ok", false);
                    out.put("su_present", isSuBinaryPresent());
                    out.put("running_as_root", engineRunningAsRoot);
                    out.put("visiontcp_supported", engineVisionTcpSupported);
                    out.put("error", "未获得 Root 授权：若使用 Magisk 请点击弹窗允许；若使用 KernelSU / APatch 请先在管理器中为 AetherMesh 开启超级用户权限后重试。");
                    return out.toString();
                }
                ensureEngineStarted(true, true);
                scheduleNetworkRefresh(true);
                out.put("ok", engineRunningAsRoot);
                out.put("su_present", true);
                out.put("running_as_root", engineRunningAsRoot);
                out.put("visiontcp_supported", engineVisionTcpSupported);
                if (!engineRunningAsRoot) {
                    out.put("error", "Root 引擎重启失败，已自动回退普通模式。");
                }
            } catch (Exception e) {
                try {
                    out.put("ok", false);
                    out.put("error", e.getMessage() != null ? e.getMessage() : e.toString());
                } catch (Exception ignored) {
                }
            }
            return out.toString();
        }

        @JavascriptInterface
        public String disableRootMode() {
            JSONObject out = new JSONObject();
            try {
                prefs().edit().putBoolean(KEY_PREFER_ROOT, false).apply();
                ensureEngineStarted(true, false);
                scheduleNetworkRefresh(true);
                out.put("ok", true);
                out.put("running_as_root", engineRunningAsRoot);
                out.put("visiontcp_supported", engineVisionTcpSupported);
            } catch (Exception e) {
                try {
                    out.put("ok", false);
                    out.put("error", e.getMessage() != null ? e.getMessage() : e.toString());
                } catch (Exception ignored) {
                }
            }
            return out.toString();
        }

        @JavascriptInterface
        public String wakeTermuxSshd() {
            try {
                Intent intent = new Intent("com.termux.RUN_COMMAND");
                intent.setClassName("com.termux", "com.termux.app.RunCommandService");
                intent.putExtra("com.termux.RUN_COMMAND_PATH", "/data/data/com.termux/files/usr/bin/sshd");
                intent.putExtra("com.termux.RUN_COMMAND_BACKGROUND", true);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    startForegroundService(intent);
                } else {
                    startService(intent);
                }
                return "ok";
            } catch (Exception e) {
                return e.getMessage() != null ? e.getMessage() : e.toString();
            }
        }
    }
}
