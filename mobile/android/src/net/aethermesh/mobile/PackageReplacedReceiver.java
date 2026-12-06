package net.aethermesh.mobile;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Log;

/**
 * Automatically relaunches the AetherMesh foreground service and embedded Go
 * Mesh engine immediately after an APK self-upgrade (MY_PACKAGE_REPLACED) or
 * device reboot (BOOT_COMPLETED), even when the screen is locked.
 */
public class PackageReplacedReceiver extends BroadcastReceiver {
    private static final String TAG = "AetherPkgReceiver";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        String action = intent.getAction();
        if (!Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)
                && !Intent.ACTION_BOOT_COMPLETED.equals(action)) {
            return;
        }
        Log.i(TAG, "Received " + action + "; starting AetherKeepAliveService & headless engine");
        final Context appCtx = context.getApplicationContext();
        try {
            Intent svc = new Intent(appCtx, AetherKeepAliveService.class);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                appCtx.startForegroundService(svc);
            } else {
                appCtx.startService(svc);
            }
        } catch (Throwable t) {
            Log.w(TAG, "startForegroundService from receiver failed: " + t.getMessage());
        }
        MainActivity.ensureHeadlessEngineAsync(appCtx);
    }
}
