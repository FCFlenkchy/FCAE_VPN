package com.fc.fcaevpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Log;

public class VpnNotification {
    // New id: Android ignores importance changes on an existing channel.
    public static final String CHANNEL_ID = "fcaevpn_service_hi";
    public static final int NOTIFICATION_ID = 1;
    /**
     * The "the VPN slot is not ours any more" notice. Not 3: the proxy owner
     * still cancels 3 to clear a notification id older builds used.
     */
    public static final int NOTICE_ID = 4;

    /** Connecting / establishing: the full running controls — Stop cancels
        the dial and leaves the session resumable. */
    public static final int BUTTONS_CONNECTING = 0;
    /** Tunnel up: Disconnect (kill) + Stop (pause, keep process). */
    public static final int BUTTONS_RUNNING = 1;
    /** Paused from Stop: Disconnect + Start (resume last session). */
    public static final int BUTTONS_PAUSED = 2;

    private final Context context;
    private final NotificationManager manager;
    private final PendingIntent piMain;
    private final Notification.Action disconnectAction;
    private final Notification.Action stopAction;
    private final Notification.Action startAction;

    /**
     * When the current foreground session began, in wall-clock milliseconds.
     * Android renders the chronometer from Notification.when itself, so every
     * traffic refresh must stamp the same value or the displayed timer would
     * restart on each tick. Zero means no session timer is running.
     */
    private static volatile long sSessionStartedAtMs;

    static synchronized void resetSessionTimer() {
        sSessionStartedAtMs = 0L;
    }

    private static synchronized long sessionStartedAtMs() {
        if (sSessionStartedAtMs <= 0L)
            sSessionStartedAtMs = System.currentTimeMillis();
        return sSessionStartedAtMs;
    }

    /**
     * Apply the elapsed-time counter to a foreground status notification.
     * The system owns the ticking (it shows minutes and seconds from `when`);
     * this only opts the notification into the chronometer and keeps the
     * original session start across live traffic updates. Paused sessions
     * show no timer and clear it, so resuming starts a fresh count.
     */
    @SuppressWarnings("deprecation")
    static void applySessionTimer(Notification.Builder nb, long startedAtMs, boolean running) {
        if (running) {
            nb.setWhen(startedAtMs)
              .setShowWhen(true)
              .setUsesChronometer(true);
        } else {
            nb.setShowWhen(false)
              .setUsesChronometer(false);
        }
    }

    public VpnNotification(Context context) {
        this.context = context;
        this.manager = context.getSystemService(NotificationManager.class);
        createChannel();

        Intent mainIntent = new Intent(context, MainActivity.class);
        piMain = PendingIntent.getActivity(context, 0, mainIntent,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        disconnectAction = buildAction("Disconnect", FCAEVpnService.ACTION_DISCONNECT, 11);
        stopAction = buildAction("Stop", FCAEVpnService.ACTION_STOP, 10);
        startAction = buildAction("Start", FCAEVpnService.ACTION_START, 12);
    }

    private void createChannel() {
        ensureChannel(manager);
    }

    /** Idempotent: the consent notice posts from the service, which has no
        instance of this class in hand. */
    private static void ensureChannel(NotificationManager manager) {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O && manager != null) {
            NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID, "FCAE VPN",
                NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription("FCAE VPN tunnel controls");
            ch.setShowBadge(false);
            ch.setSound(null, null);
            ch.enableVibration(false);
            manager.createNotificationChannel(ch);
            // Drop the old low-importance channel so it is not used.
            try { manager.deleteNotificationChannel("fcaevpn_service"); } catch (Exception ignored) {}
        }
    }

    // Notification.Builder.setPriority is deprecated since API 26 because
    // channels own importance there. Keep it for compatibility with the
    // legacy builder path; the app's minimum supported API is 26.
    @SuppressWarnings("deprecation")
    public Notification build(String text, int buttons) {
        Notification.Builder nb = android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O
                ? new Notification.Builder(context, CHANNEL_ID)
                : new Notification.Builder(context);

        nb.setContentTitle("FCAE VPN")
          .setContentText(text)
          .setSmallIcon(R.drawable.ic_fcae_vpn)
          .setContentIntent(piMain)
          .setOngoing(true)
          .setOnlyAlertOnce(true)
          .setCategory(Notification.CATEGORY_SERVICE)
          .setVisibility(Notification.VISIBILITY_PUBLIC)
          .setPriority(Notification.PRIORITY_HIGH)
          .setStyle(new Notification.BigTextStyle().bigText(text));

        // Android draws the elapsed time itself in the notification header;
        // it is not part of the title or body text.
        final boolean timerRunning = buttons != BUTTONS_PAUSED;
        if (timerRunning)
            applySessionTimer(nb, sessionStartedAtMs(), true);
        else {
            resetSessionTimer();
            applySessionTimer(nb, 0L, false);
        }

        // Notification actions are the command source of truth. The app UI
        // follows whatever these send into FCAEVpnService.
        switch (buttons) {
            case BUTTONS_PAUSED:
                nb.addAction(disconnectAction);
                nb.addAction(startAction);
                break;
            // Connecting shows the same controls as running, so the button
            // set never appears incomplete while a dial is in flight.
            case BUTTONS_CONNECTING:
            case BUTTONS_RUNNING:
            default:
                nb.addAction(disconnectAction);
                nb.addAction(stopAction);
                break;
        }

        return nb.build();
    }

    /**
     * The only text the status notifications ever show: byte flow. Shared by
     * every state and every mode, so a Psiphon exit and a plain Aether
     * protocol look exactly alike.
     */
    public static String trafficText(long rx, long tx, long totalRx, long totalTx) {
        return String.format(
            "↓ %s  %s  |  ↑ %s  %s",
            fmtBytes(totalRx), fmtRate(rx),
            fmtBytes(totalTx), fmtRate(tx));
    }

    /** Byte flow before the first sample: zeroed, same shape. */
    public static String zeroTrafficText() {
        return trafficText(0, 0, 0, 0);
    }

    /**
     * The notification shown while a tunnel dials, buildable from any process
     * of the package: the Psiphon foreground service posts it under this
     * same id, so the shared entry never differs from what this owner shows
     * at that moment. Runs this class's own build path, channel creation
     * included.
     */
    public static Notification buildConnecting(Context context) {
        return new VpnNotification(context)
                .build(zeroTrafficText(), BUTTONS_CONNECTING);
    }

    public void show(String text, int buttons) {
        try {
            if (manager != null) {
                manager.notify(NOTIFICATION_ID, build(text, buttons));
            }
        } catch (Exception e) {
            Log.w("VpnNotification", "show failed: " + e.getMessage());
        }
    }

    public void dismiss() {
        resetSessionTimer();
        try {
            if (manager != null) manager.cancel(NOTIFICATION_ID);
        } catch (Exception e) {
            Log.w("VpnNotification", "dismiss failed: " + e.getMessage());
        }
    }

    /**
     * The system's VPN slot no longer belongs to this app.
     *
     * Android grants the slot to one app at a time, and the grant is taken away
     * the moment another VPN asks for it. Without it `Builder.establish()`
     * returns null and no TUN can exist, so a session started from the widget,
     * the tile or the notification used to end on a toast nobody could act on.
     * The intent goes straight to the Activity because the consent dialog can
     * only be raised from one -- and because a notification that reached an
     * Activity through a service would be a blocked trampoline on Android 12+.
     */
    public static void notifyPermissionRequired(Context context) {
        try {
            NotificationManager manager = context.getSystemService(NotificationManager.class);
            if (manager == null) return;
            ensureChannel(manager);
            Intent grant = new Intent(context, MainActivity.class)
                .putExtra(MainActivity.EXTRA_GRANT_VPN, true)
                .setFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            PendingIntent pi = PendingIntent.getActivity(context, 2, grant,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            String text = "Tap to grant it and connect";
            Notification.Builder nb = android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O
                ? new Notification.Builder(context, CHANNEL_ID)
                : new Notification.Builder(context);
            nb.setContentTitle("FCAE VPN lost its VPN access")
              .setContentText(text)
              .setSmallIcon(R.drawable.ic_fcae_vpn)
              .setContentIntent(pi)
              .setAutoCancel(true)
              .setOnlyAlertOnce(true)
              .setCategory(Notification.CATEGORY_STATUS)
              .setVisibility(Notification.VISIBILITY_PUBLIC)
              .setPriority(Notification.PRIORITY_HIGH)
              .setStyle(new Notification.BigTextStyle().bigText(
                  "Android gives the VPN slot to one app at a time, and FCAE VPN does not "
                      + "hold it any more. It cannot connect without it."));
            manager.notify(NOTICE_ID, nb.build());
        } catch (Exception e) {
            Log.w("VpnNotification", "permission notice failed: " + e.getMessage());
        }
    }

    /** Drop the consent notice: the slot is ours again, or the user asked for it. */
    public static void clearPermissionRequired(Context context) {
        try {
            NotificationManager manager = context.getSystemService(NotificationManager.class);
            if (manager != null) manager.cancel(NOTICE_ID);
        } catch (Exception ignored) {
        }
    }

    private Notification.Action buildAction(String label, String action, int requestCode) {
        Intent intent = new Intent(context, FCAEVpnService.class);
        intent.setAction(action);
        if (FCAEVpnService.ACTION_STOP.equals(action)) {
            intent.putExtra(FCAEVpnService.EXTRA_FROM_NOTIFICATION, true);
        }
        // Explicit component + foreground service so a tap is delivered even
        // when the app is backgrounded (Android 12+).
        PendingIntent pi;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            pi = PendingIntent.getForegroundService(context, requestCode,
                intent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        } else {
            pi = PendingIntent.getService(context, requestCode,
                intent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        }
        return new Notification.Action.Builder(null, label, pi).build();
    }

    static String fmtBytes(long b) {
        if (b >= 1073741824L) {
            double v = b / 1073741824.0;
            long whole = (long) v;
            long frac = (long) ((v - whole) * 10.0);
            return whole + "." + frac + " GB";
        }
        if (b >= 1048576L) {
            double v = b / 1048576.0;
            long whole = (long) v;
            long frac = (long) ((v - whole) * 10.0);
            return whole + "." + frac + " MB";
        }
        if (b >= 1024L) {
            return (b / 1024L) + " KB";
        }
        return b + " B";
    }

    static String fmtRate(long bps) {
        if (bps >= 1073741824L) {
            double v = bps / 1073741824.0;
            long whole = (long) v;
            long frac = (long) ((v - whole) * 10.0);
            return whole + "." + frac + " GB/s";
        }
        if (bps >= 1048576L) {
            double v = bps / 1048576.0;
            long whole = (long) v;
            long frac = (long) ((v - whole) * 10.0);
            return whole + "." + frac + " MB/s";
        }
        if (bps >= 1024L) {
            double v = bps / 1024.0;
            long whole = (long) v;
            long frac = (long) ((v - whole) * 10.0);
            return whole + "." + frac + " KB/s";
        }
        return bps + " B/s";
    }
}
