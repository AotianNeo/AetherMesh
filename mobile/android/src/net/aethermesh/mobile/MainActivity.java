package net.aethermesh.mobile;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.JsResult;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.lang.ref.WeakReference;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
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
    private static volatile int detectedSuMode = SU_NONE;
    private static WeakReference<MainActivity> currentActivity = new WeakReference<>(null);

    private WebView webView;
    private String pendingVpnConfigJson;
    private boolean pageLoaded = false;
    private boolean pendingAutoSetupVpn = false;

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
        currentActivity = new WeakReference<>(this);
        inspectLaunchIntent(getIntent());

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#101115"));
        root.setFitsSystemWindows(true);

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#101115"));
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

        root.addView(webView);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            root.setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.ime()
                );
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return WindowInsets.CONSUMED;
            });
        }
        setContentView(root);

        webView.loadDataWithBaseURL(null,
                "<html><body style='margin:0;background:#101115;color:#00f782;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;'>"
                        + "<div style='text-align:center;'><div style='font-size:22px;font-weight:800;'>AetherMesh</div>"
                        + "<div style='color:#8b93a7;font-size:13px;margin-top:8px;'>正在启动加密传输与 VPN 引擎...</div></div></body></html>",
                "text/html", "utf-8", null);

        new Thread(this::startEngineAndLoadUI, "aethermesh-boot").start();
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

    private boolean isSuBinaryPresent() {
        String[] paths = new String[]{
                "/system/bin/su", "/system/xbin/su", "/sbin/su",
                "/debug_ramdisk/su", "/data/adb/magisk", "/data/adb/ksu", "/data/adb/ap"
        };
        for (String p : paths) {
            if (new File(p).exists()) {
                return true;
            }
        }
        return false;
    }

    private Process startSuShell(int mode, String script) throws Exception {
        ProcessBuilder pb;
        if (mode == SU_ZERO_SH) {
            pb = new ProcessBuilder("/system/bin/su", "0", "/system/bin/sh", "-c", script);
        } else {
            pb = new ProcessBuilder("su", "-c", script);
        }
        pb.redirectErrorStream(true);
        return pb.start();
    }

    private int probeRootAccess(int timeoutSeconds) {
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

    private void runSuQuick(int mode, String script) {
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

    private void requestEngineHttpShutdown() {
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

    private void stopRunningEngine(File dataDir) {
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

    private void attachEngineLogReader(Process procRef) {
        new Thread(() -> {
            try (BufferedReader br = new BufferedReader(new InputStreamReader(procRef.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null) {
                    Log.i(TAG, "[engine] " + line);
                }
            } catch (Exception ignored) {
            }
        }, "aethermesh-engine-log").start();
    }

    private boolean waitEngineReady(Process procRef, int maxAttempts) throws InterruptedException {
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

    private boolean startEngineWithSu(int suMode, File engineBin, File dataDir, String dnsList) {
        StringBuilder args = new StringBuilder();
        args.append(" --listen ").append(shellQuote("127.0.0.1:" + ENGINE_PORT));
        args.append(" --data-dir ").append(shellQuote(dataDir.getAbsolutePath()));
        args.append(" --token ").append(shellQuote(sessionToken));
        if (!dnsList.isEmpty()) {
            args.append(" --dns ").append(shellQuote(dnsList));
        }
        String envPrefix = "export HOME=" + shellQuote(dataDir.getAbsolutePath())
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
                attachEngineLogReader(p);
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

    private synchronized void ensureEngineStarted() throws Exception {
        ensureEngineStarted(false, false);
    }

    private synchronized void ensureEngineStarted(boolean forceRestart, boolean requestRoot) throws Exception {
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

        File nativeDir = new File(getApplicationInfo().nativeLibraryDir);
        File engineBin = new File(nativeDir, "libaethermesh_engine.so");
        if (!engineBin.exists()) {
            throw new IllegalStateException("Engine binary missing: " + engineBin.getAbsolutePath());
        }

        File dataDir = new File(getFilesDir(), "aethermesh");
        if (!dataDir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dataDir.mkdirs();
        }

        if (forceRestart || engineProcess != null || checkHealthz()) {
            stopRunningEngine(dataDir);
        }

        String dnsList = collectActiveDnsServers();
        boolean autoRoot = prefs().getBoolean(KEY_PREFER_ROOT, false) && prefs().getBoolean(KEY_ROOT_GRANTED_ONCE, false);
        if (requestRoot || autoRoot) {
            int suMode = probeRootAccess(requestRoot ? 20 : 3);
            if (suMode != SU_NONE && startEngineWithSu(suMode, engineBin, dataDir, dnsList)) {
                prefs().edit().putBoolean(KEY_PREFER_ROOT, true).putBoolean(KEY_ROOT_GRANTED_ONCE, true).apply();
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
        attachEngineLogReader(engineProcess);

        if (waitEngineReady(engineProcess, 60)) {
            return;
        }
        if (!engineProcess.isAlive()) {
            throw new IllegalStateException("Engine exited early with code " + engineProcess.exitValue());
        }
        throw new IllegalStateException("Engine health check timed out");
    }

    private void startEngineAndLoadUI() {
        try {
            ensureEngineStarted();
            runOnUiThread(() -> {
                CookieManager cm = CookieManager.getInstance();
                cm.setAcceptCookie(true);
                cm.setCookie(BASE_URL, "aether_mobile_token=" + sessionToken + "; Path=/; SameSite=Strict");
                cm.flush();
                webView.loadUrl(BASE_URL + "/");
            });
        } catch (Exception e) {
            Log.e(TAG, "Failed to start AetherMesh engine", e);
            final String msg = e.getMessage() != null ? e.getMessage() : e.toString();
            runOnUiThread(() -> webView.loadDataWithBaseURL(null,
                    "<html><body style='margin:0;padding:24px;background:#101115;color:#ff4d67;font-family:sans-serif;'>"
                            + "<h3>引擎启动失败</h3><pre style='color:#f3f6fb;white-space:pre-wrap;'>" + msg + "</pre></body></html>",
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

    private boolean checkHealthz() {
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

    private String collectActiveDnsServers() {
        List<String> list = new ArrayList<>();
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    LinkProperties lp = cm.getLinkProperties(active);
                    if (lp != null) {
                        for (InetAddress addr : lp.getDnsServers()) {
                            String host = addr.getHostAddress();
                            if (host != null && !host.isEmpty()) {
                                list.add(host);
                            }
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return String.join(",", list);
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

    private class AndroidBridge {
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
