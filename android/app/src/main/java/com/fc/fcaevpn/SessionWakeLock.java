package com.fc.fcaevpn;

import android.content.Context;
import android.os.PowerManager;
import android.util.Log;

/** CPU-only wake lock owned by a foreground session service, never the Activity.
 * The display is allowed to turn off. Each service releases its own lock on
 * teardown and destruction; Android releases it automatically if the process dies.
 */
final class SessionWakeLock {
    private static final String TAG = "FCAE_WAKE";
    private final PowerManager.WakeLock lock;

    SessionWakeLock(Context context, String owner) {
        PowerManager manager = (PowerManager) context.getApplicationContext()
                .getSystemService(Context.POWER_SERVICE);
        PowerManager.WakeLock created = null;
        if (manager != null) {
            try {
                created = manager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,
                        "FCAEVPN:" + owner);
                created.setReferenceCounted(false);
            } catch (RuntimeException error) {
                Log.w(TAG, "Cannot create wake lock", error);
            }
        }
        lock = created;
    }

    synchronized void acquire() {
        if (lock == null || lock.isHeld()) return;
        try {
            // The foreground session is the lifetime bound: a VPN may be used
            // for hours, and an arbitrary timeout would silently disable it.
            lock.acquire();
        } catch (RuntimeException error) {
            Log.w(TAG, "Cannot acquire wake lock", error);
        }
    }

    synchronized void release() {
        if (lock == null || !lock.isHeld()) return;
        try {
            lock.release();
        } catch (RuntimeException error) {
            Log.w(TAG, "Cannot release wake lock", error);
        }
    }
}
