package net.aethermesh.mobile;

import android.content.Intent;
import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.ref.WeakReference;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

public class AetherVpnService extends VpnService {
    private static final String TAG = "AetherVpnService";
    private static volatile WeakReference<AetherVpnService> activeInstance = new WeakReference<>(null);

    public static final String ACTION_START = "net.aethermesh.mobile.VPN_START";
    public static final String ACTION_STOP = "net.aethermesh.mobile.VPN_STOP";

    public static final String EXTRA_VIRTUAL_IP = "virtual_ip";
    public static final String EXTRA_DNS = "dns";
    public static final String EXTRA_MTU = "mtu";
    public static final String EXTRA_MODE = "mode";
    public static final String EXTRA_PIPE_ADDR = "pipe_addr";
    public static final String EXTRA_TOKEN = "token";

    private volatile boolean running = false;
    private volatile ParcelFileDescriptor tunPfd;
    private Socket pipeSocket;
    private Thread txThread;
    private Thread rxThread;

    public static void updateUnderlyingPhysicalNetwork(Network activeNet) {
        AetherVpnService svc = activeInstance.get();
        if (svc == null) {
            return;
        }
        svc.applyUnderlyingNetwork(activeNet);
    }

    private void applyUnderlyingNetwork(Network activeNet) {
        if (!running || tunPfd == null) {
            return;
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                setUnderlyingNetworks(activeNet != null ? new Network[]{activeNet} : null);
                Log.i(TAG, "VPN underlying network roamed smoothly (TUN preserved): " + activeNet);
            }
        } catch (Exception e) {
            Log.w(TAG, "setUnderlyingNetworks failed: " + e.getMessage());
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        activeInstance = new WeakReference<>(this);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null) {
            return START_NOT_STICKY;
        }
        String action = intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopTunnel();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_START.equals(action)) {
            String virtualIp = intent.getStringExtra(EXTRA_VIRTUAL_IP);
            if (virtualIp == null || virtualIp.isEmpty()) {
                virtualIp = "10.24.0.2";
            }
            String dns = intent.getStringExtra(EXTRA_DNS);
            if (dns == null || dns.isEmpty()) {
                dns = "10.24.0.1";
            }
            int mtu = intent.getIntExtra(EXTRA_MTU, 1360);
            String mode = intent.getStringExtra(EXTRA_MODE);
            if (mode == null || mode.isEmpty()) {
                mode = "global";
            }
            String pipeAddr = intent.getStringExtra(EXTRA_PIPE_ADDR);
            String token = intent.getStringExtra(EXTRA_TOKEN);
            final String fVirtualIp = virtualIp;
            final String fDns = dns;
            final int fMtu = mtu;
            final String fMode = mode;
            final String fPipeAddr = pipeAddr;
            final String fToken = token;
            new Thread(() -> startTunnel(fVirtualIp, fDns, fMtu, fMode, fPipeAddr, fToken), "aether-vpn-start").start();
        }
        return START_STICKY;
    }

    private synchronized void startTunnel(
            String virtualIp,
            String dns,
            int mtu,
            String mode,
            String pipeAddr,
            String token
    ) {
        stopTunnel();

        try {
            Builder builder = new Builder();
            builder.setSession("AetherMesh");
            builder.setMtu(mtu > 576 ? mtu : 1360);
            builder.addAddress(virtualIp, 16);
            builder.addDnsServer(dns);
            if ("split".equalsIgnoreCase(mode)) {
                builder.addRoute("10.24.0.0", 16);
            } else {
                builder.addRoute("0.0.0.0", 0);
            }
            // Exclude our own app UID (including child Go engine sockets) from tun0 to prevent loops.
            try {
                builder.addDisallowedApplication(getPackageName());
            } catch (Exception e) {
                Log.w(TAG, "addDisallowedApplication failed", e);
            }

            tunPfd = builder.establish();
            if (tunPfd == null) {
                Log.e(TAG, "VpnService.Builder.establish() returned null");
                MainActivity.dispatchVpnEvent(false, "系统未授权创建 VPN 虚拟网卡");
                stopSelf();
                return;
            }

            if (pipeAddr == null || !pipeAddr.contains(":")) {
                throw new IllegalArgumentException("Invalid pipe_addr: " + pipeAddr);
            }
            String[] parts = pipeAddr.split(":");
            String host = parts[0];
            int port = Integer.parseInt(parts[1]);

            Socket sock = new Socket();
            sock.setTcpNoDelay(true);
            sock.connect(new InetSocketAddress(host, port), 3000);
            DataOutputStream sockOut = new DataOutputStream(new BufferedOutputStream(sock.getOutputStream(), 65536));
            DataInputStream sockIn = new DataInputStream(new BufferedInputStream(sock.getInputStream(), 65536));

            String authLine = (token != null ? token : "") + "\n";
            sockOut.write(authLine.getBytes(StandardCharsets.UTF_8));
            sockOut.flush();

            pipeSocket = sock;
            running = true;
            activeInstance = new WeakReference<>(this);
            applyUnderlyingNetwork(MainActivity.getLastPhysicalNetwork());

            final ParcelFileDescriptor pfdRef = tunPfd;
            txThread = new Thread(() -> runUplinkLoop(pfdRef, sockOut), "aether-vpn-tx");
            rxThread = new Thread(() -> runDownlinkLoop(pfdRef, sockIn), "aether-vpn-rx");
            txThread.start();
            rxThread.start();

            Log.i(TAG, "System VPN established: vip=" + virtualIp + " mode=" + mode + " pipe=" + pipeAddr);
            MainActivity.dispatchVpnEvent(true, "Android 系统 VPN 隧道已开启 (" + virtualIp + ")");
        } catch (Exception e) {
            Log.e(TAG, "Failed to establish system VPN", e);
            stopTunnel();
            MainActivity.dispatchVpnEvent(false, "VPN 启动失败：" + e.getMessage());
            stopSelf();
        }
    }

    private void runUplinkLoop(ParcelFileDescriptor pfd, DataOutputStream sockOut) {
        byte[] buf = new byte[4096];
        try (FileInputStream tunIn = new FileInputStream(pfd.getFileDescriptor())) {
            while (running) {
                int n = tunIn.read(buf);
                if (n <= 0) {
                    if (n < 0) {
                        break;
                    }
                    continue;
                }
                if (n > 65535) {
                    continue;
                }
                synchronized (sockOut) {
                    sockOut.writeShort(n);
                    sockOut.write(buf, 0, n);
                    sockOut.flush();
                }
            }
        } catch (Exception e) {
            if (running) {
                Log.w(TAG, "Uplink loop ended: " + e.getMessage());
            }
        } finally {
            if (running) {
                stopTunnel();
                MainActivity.dispatchVpnEvent(false, "系统 VPN 管道已断开");
                stopSelf();
            }
        }
    }

    private void runDownlinkLoop(ParcelFileDescriptor pfd, DataInputStream sockIn) {
        byte[] buf = new byte[65536];
        try (FileOutputStream tunOut = new FileOutputStream(pfd.getFileDescriptor())) {
            while (running) {
                int len = sockIn.readUnsignedShort();
                if (len <= 0 || len > buf.length) {
                    break;
                }
                sockIn.readFully(buf, 0, len);
                tunOut.write(buf, 0, len);
            }
        } catch (Exception e) {
            if (running) {
                Log.w(TAG, "Downlink loop ended: " + e.getMessage());
            }
        }
    }

    private synchronized void stopTunnel() {
        running = false;
        if (pipeSocket != null) {
            try {
                pipeSocket.close();
            } catch (Exception ignored) {
            }
            pipeSocket = null;
        }
        if (tunPfd != null) {
            try {
                tunPfd.close();
            } catch (Exception ignored) {
            }
            tunPfd = null;
        }
        if (txThread != null) {
            txThread.interrupt();
            txThread = null;
        }
        if (rxThread != null) {
            rxThread.interrupt();
            rxThread = null;
        }
    }

    @Override
    public void onRevoke() {
        stopTunnel();
        MainActivity.dispatchVpnEvent(false, "系统已回收 VPN 权限");
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        if (activeInstance.get() == this) {
            activeInstance.clear();
        }
        stopTunnel();
        super.onDestroy();
    }
}
