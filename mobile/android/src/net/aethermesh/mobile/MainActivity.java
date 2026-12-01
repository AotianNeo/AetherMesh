package net.aethermesh.mobile;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.os.Build;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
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

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

public class MainActivity extends Activity {
    private static final String TAG = "AetherMeshMobile";
    private static final String ENGINE_PORT = "18089";
    private static final String BASE_URL = "http://127.0.0.1:" + ENGINE_PORT;

    private static Process engineProcess;
    private static String sessionToken;

    private WebView webView;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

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
        webView.setWebViewClient(new WebViewClient());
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
                        + "<div style='color:#8b93a7;font-size:13px;margin-top:8px;'>正在启动加密传输引擎...</div></div></body></html>",
                "text/html", "utf-8", null);

        new Thread(this::startEngineAndLoadUI, "aethermesh-boot").start();
    }

    private synchronized void ensureEngineStarted() throws Exception {
        if (sessionToken == null || sessionToken.isEmpty()) {
            byte[] buf = new byte[24];
            new SecureRandom().nextBytes(buf);
            StringBuilder sb = new StringBuilder(buf.length * 2);
            for (byte b : buf) {
                sb.append(String.format("%02x", b));
            }
            sessionToken = sb.toString();
        }
        if (engineProcess != null && engineProcess.isAlive() && checkHealthz()) {
            return;
        }
        if (engineProcess != null) {
            try {
                engineProcess.destroyForcibly();
            } catch (Exception ignored) {
            }
            engineProcess = null;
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

        String dnsList = collectActiveDnsServers();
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
        pb.redirectErrorStream(true);
        engineProcess = pb.start();

        Process procRef = engineProcess;
        new Thread(() -> {
            try (BufferedReader br = new BufferedReader(new InputStreamReader(procRef.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null) {
                    Log.i(TAG, "[engine] " + line);
                }
            } catch (Exception ignored) {
            }
        }, "aethermesh-engine-log").start();

        for (int i = 0; i < 60; i++) {
            if (checkHealthz()) {
                return;
            }
            if (!engineProcess.isAlive()) {
                throw new IllegalStateException("Engine exited early with code " + engineProcess.exitValue());
            }
            Thread.sleep(100);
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

    private boolean checkHealthz() {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(BASE_URL + "/healthz").openConnection();
            conn.setConnectTimeout(500);
            conn.setReadTimeout(500);
            return conn.getResponseCode() == 200;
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
    }
}
