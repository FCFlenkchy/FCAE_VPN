package com.fc.fcaevpn;

import android.app.Notification;
import android.app.PendingIntent;
import android.content.Intent;
import android.app.Service;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.Log;

public class ProxyNotification extends Service {
    private static final String TAG = "FCAE_PROXY";
    private SessionWakeLock sessionWakeLock;
    private static final String CHANNEL_ID = "fcaevpn_proxy_hi";
    public static final int NOTIFICATION_ID = 2;
    private static final long PROCESS_KILL_DELAY_MS = 250L;

    public static final String ACTION_START = "com.fc.fcaevpn.PROXY_START";
    public static final String ACTION_DISCONNECT = "com.fc.fcaevpn.PROXY_DISCONNECT";
    /** The notification, widget and tile use this terminal Disconnect.
     *  MainActivity uses ACTION_DISCONNECT so its UI can reconnect. */
    public static final String ACTION_DISCONNECT_KILL = "com.fc.fcaevpn.PROXY_DISCONNECT_KILL";
    public static final String EXTRA_EXPECT_GENERATION = "expectGeneration";

    private static final int BUTTONS_CONNECTING = 0;
    private static final int BUTTONS_RUNNING = 1;

    private Handler handler;
    private PendingIntent piMain;
    private Notification.Action disconnectAction;
    private volatile boolean nativeFreed = false;
    public static final String ACTION_PSIPHON = "com.fc.fcaevpn.PROXY_PSIPHON";
    public static final String ACTION_PSIPHON_REGIONS = "com.fc.fcaevpn.PROXY_PSIPHON_REGIONS";
    private static ProxyNotification instance;
    // Main-process snapshot kept by the foreground notification owner. The
    // Activity's dynamic receiver is not sticky and may miss broadcasts while
    // it is being recreated, so resume can rehydrate from this copy without
    // asking the native engine for Psiphon state.
    private static volatile Intent latestPsiphonStats;
    private static final String PSI_SNAPSHOT_PREFS = "psiphon_ui_snapshot";
    private boolean externalPsiphon;

    /** Session start for the notification chronometer; shared across owner
     *  recreation in this process so traffic updates never reset the timer. */
    private static volatile long sSessionStartedAtMs;

    private static synchronized long sessionStartedAtMs() {
        if (sSessionStartedAtMs <= 0L)
            sSessionStartedAtMs = System.currentTimeMillis();
        return sSessionStartedAtMs;
    }

    private static synchronized void resetSessionTimer() {
        sSessionStartedAtMs = 0L;
    }

    /**
     * A session was asked of this owner. The service is also started for
     * one-shot commands — the Psiphon region refresh — and an instance that was
     * never asked for a session must not answer "a session is up" to the
     * widget, to the app's own exit check or to any other consumer. That false
     * yes is what kept answering for a process with nothing behind it.
     */
    private volatile boolean sessionRequested;

    /**
     * The Psiphon service measures this session's traffic. Its counters and its tunnel RTT
     * are then the session's only real numbers — a chained proxy session is
     * measured by Psiphon outside and by the engine inside, and they are two
     * different readings of the same traffic.
     */
    private boolean psiTelemetry;

        /**
         * The Psiphon service reported a live tunnel for this session. Set by its own signals
         * (READY, a stats sample), cleared by them (STOPPED, FAILED) — never by
         * one missing tick, which is what a rebind looks like and is exactly what
         * made the status flip CONNECTED -> CONNECTING -> CONNECTED.
         */
    private volatile boolean psiLive;
    /** The exit was up at some point this session, so a gap is a reconnect. */
    private volatile boolean psiWasLive;
    private boolean handingOff;
    private long ownerGeneration;
    private Intent lastPsiphonStats;
    private Intent pendingPsiphonSession;

    public static void cachePsiphonStats(Intent stats) {
        latestPsiphonStats = stats == null ? null : new Intent(stats);
    }

    /**
     * Keep the latest service snapshot outside the Activity as well as in
     * memory. The foreground owner continues receiving PSI_STATS while the
     * Activity is gone; SharedPreferences covers a notification-owner or
     * Activity recreation before the next non-sticky broadcast arrives.
     */
    public static void cachePsiphonStats(android.content.Context context, Intent stats) {
        cachePsiphonStats(stats);
        android.content.SharedPreferences.Editor e = context.getApplicationContext()
                .getSharedPreferences(PSI_SNAPSHOT_PREFS, android.content.Context.MODE_PRIVATE).edit();
        if (stats == null) {
            e.clear().apply();
            return;
        }
        e.putLong("psiSession", stats.getLongExtra("psiSession", -1L));
        e.putLong("requestId", stats.getLongExtra("requestId", 0L));
        e.putString(PsiphonTunnelService.EXTRA_LAN,
                stats.getStringExtra(PsiphonTunnelService.EXTRA_LAN));
        e.putInt(PsiphonTunnelService.EXTRA_SOCKS,
                stats.getIntExtra(PsiphonTunnelService.EXTRA_SOCKS, 0));
        e.putInt(PsiphonTunnelService.EXTRA_HTTP,
                stats.getIntExtra(PsiphonTunnelService.EXTRA_HTTP, 0));
        e.putInt(PsiphonTunnelService.EXTRA_RTT,
                stats.getIntExtra(PsiphonTunnelService.EXTRA_RTT, 0));
        e.putLong(PsiphonTunnelService.EXTRA_UP_BPS,
                stats.getLongExtra(PsiphonTunnelService.EXTRA_UP_BPS, 0L));
        e.putLong(PsiphonTunnelService.EXTRA_DOWN_BPS,
                stats.getLongExtra(PsiphonTunnelService.EXTRA_DOWN_BPS, 0L));
        e.putLong(PsiphonTunnelService.EXTRA_TOTAL_UP,
                stats.getLongExtra(PsiphonTunnelService.EXTRA_TOTAL_UP, 0L));
        e.putLong(PsiphonTunnelService.EXTRA_TOTAL_DOWN,
                stats.getLongExtra(PsiphonTunnelService.EXTRA_TOTAL_DOWN, 0L));
        e.apply();
    }

    public static Intent latestPsiphonStats() {
        Intent stats = latestPsiphonStats;
        return stats == null ? null : new Intent(stats);
    }

    /** Return the in-memory snapshot, or the last owner snapshot after a
     * process/Activity recreation. */
    public static Intent latestPsiphonStats(android.content.Context context) {
        Intent stats = latestPsiphonStats();
        if (stats != null) return stats;
        android.content.SharedPreferences p = context.getApplicationContext()
                .getSharedPreferences(PSI_SNAPSHOT_PREFS, android.content.Context.MODE_PRIVATE);
        if (!p.contains("psiSession")) return null;
        Intent restored = new Intent(PsiphonTunnelService.BROADCAST_STATS);
        restored.setPackage(context.getPackageName());
        restored.putExtra("psiSession", p.getLong("psiSession", -1L));
        restored.putExtra("requestId", p.getLong("requestId", 0L));
        restored.putExtra(PsiphonTunnelService.EXTRA_LAN,
                p.getString(PsiphonTunnelService.EXTRA_LAN, ""));
        restored.putExtra(PsiphonTunnelService.EXTRA_SOCKS,
                p.getInt(PsiphonTunnelService.EXTRA_SOCKS, 0));
        restored.putExtra(PsiphonTunnelService.EXTRA_HTTP,
                p.getInt(PsiphonTunnelService.EXTRA_HTTP, 0));
        restored.putExtra(PsiphonTunnelService.EXTRA_RTT,
                p.getInt(PsiphonTunnelService.EXTRA_RTT, 0));
        restored.putExtra(PsiphonTunnelService.EXTRA_UP_BPS,
                p.getLong(PsiphonTunnelService.EXTRA_UP_BPS, 0L));
        restored.putExtra(PsiphonTunnelService.EXTRA_DOWN_BPS,
                p.getLong(PsiphonTunnelService.EXTRA_DOWN_BPS, 0L));
        restored.putExtra(PsiphonTunnelService.EXTRA_TOTAL_UP,
                p.getLong(PsiphonTunnelService.EXTRA_TOTAL_UP, 0L));
        restored.putExtra(PsiphonTunnelService.EXTRA_TOTAL_DOWN,
                p.getLong(PsiphonTunnelService.EXTRA_TOTAL_DOWN, 0L));
        latestPsiphonStats = new Intent(restored);
        return restored;
    }

    /** Remove only the obsolete notification owned by older Psiphon builds. */
    public static void clearLegacyPsiphonNotification(android.content.Context context) {
        android.app.NotificationManager manager = context.getSystemService(android.app.NotificationManager.class);
        if (manager == null) return;
        manager.cancel(3); // Old PsiphonTunnelService.NOTIF_ID; app owners use 1/2.
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            manager.deleteNotificationChannel("fcaevpn_psiphon");
        }
    }

    public static void handoffToVpn() {
        ProxyNotification current = instance;
        if (current == null || !current.externalPsiphon) return;
        current.handingOff = true;
        current.handler.removeCallbacks(current.statsRunnable);
        current.stopForeground(STOP_FOREGROUND_REMOVE);
        current.stopSelf();
    }
    public static String psiphonTrafficText(Intent stats) {
        return String.format("↓ %s  %s  |  ↑ %s  %s",
                VpnNotification.fmtBytes(stats.getLongExtra(PsiphonTunnelService.EXTRA_TOTAL_DOWN, 0)),
                VpnNotification.fmtRate(stats.getLongExtra(PsiphonTunnelService.EXTRA_DOWN_BPS, 0)),
                VpnNotification.fmtBytes(stats.getLongExtra(PsiphonTunnelService.EXTRA_TOTAL_UP, 0)),
                VpnNotification.fmtRate(stats.getLongExtra(PsiphonTunnelService.EXTRA_UP_BPS, 0)));
    }

    private final android.content.BroadcastReceiver psiphonReceiver = new android.content.BroadcastReceiver() {
        @Override public void onReceive(android.content.Context context, Intent intent) {
            if (stopping || handingOff || !PsiphonTunnelService.isCurrentBroadcast(intent)) return;
            final Intent pending = pendingPsiphonSession;
            if (pending != null && PsiphonTunnelService.BROADCAST_READY.equals(intent.getAction())) {
                if (intent.getBooleanExtra("regionsOnly", false)
                        || (intent.getIntExtra(PsiphonTunnelService.EXTRA_SOCKS, 0) <= 0
                            && intent.getIntExtra(PsiphonTunnelService.EXTRA_HTTP, 0) <= 0)) return;
                pendingPsiphonSession = null;
                pending.putExtra("psiphonSocksPort",
                        intent.getIntExtra(PsiphonTunnelService.EXTRA_SOCKS, 0));
                pending.putExtra("psiphonHttpPort",
                        intent.getIntExtra(PsiphonTunnelService.EXTRA_HTTP, 0));
                psiTelemetry = FCAEVpnService.finalBackend(pending) == 1;
                startEngineFromSession(pending);
                handler.post(statsRunnable);
                return;
            }
            if (pending != null && PsiphonTunnelService.BROADCAST_FAILED.equals(intent.getAction())) {
                pendingPsiphonSession = null;
                stopProxy();
                return;
            }
            if (PsiphonTunnelService.BROADCAST_STATS.equals(intent.getAction())) {
                lastPsiphonStats = new Intent(intent);
                cachePsiphonStats(context, lastPsiphonStats);
                psiLive = PsiphonTunnelService.tunnelUp(intent);
                psiWasLive |= psiLive;
                updateNotification();
                return;
            }
            if (!psiTelemetry) return;
            // The Psiphon service's own word on its tunnel: up, or down. These are signals
            // about the session, not samples of it, so they are the only thing
            // allowed to move the phase.
            final boolean ready = PsiphonTunnelService.BROADCAST_READY.equals(intent.getAction());
            final boolean stopped = PsiphonTunnelService.BROADCAST_STOPPED.equals(intent.getAction())
                    || PsiphonTunnelService.BROADCAST_FAILED.equals(intent.getAction());
            if (!ready && !stopped) return;
            psiLive = ready;
            psiWasLive |= ready;
            if (!externalPsiphon) return;
            if (stopped) {
                stopProxy();
            } else if (!intent.getBooleanExtra("regionsOnly", false)) {
                showNotification(VpnNotification.zeroTrafficText(), BUTTONS_RUNNING);
            }
        }
    };
    /** Set once teardown starts, so the watchdog cannot re-enter stopProxy(). */
    private volatile boolean stopping = false;
    private boolean engineStartPending;
    private long engineStartDeadline;
    private static final long ENGINE_START_TIMEOUT_MS = 60000L;

    private final Runnable statsRunnable = new Runnable() {
        @Override
        public void run() {
                        // Engine-death watchdog: the engine can die after nativeStart()
                        // returned, and then nothing is listening on the SOCKS port while
                        // this notification still claims "connected". Terminal states are
                        // 0 and 5; 1..4 and 6 are transient. Pure Psiphon proxy mode is
                        // owned by the Psiphon service, so an idle native state there means nothing.
            if (!stopping && !externalPsiphon) {
                int engineState = 5; // pessimistic if the JNI call throws
                try {
                    engineState = NativeEngine.nativeGetState();
                } catch (Exception ignored) {}
                if (FCAEVpnService.engineSessionLive(engineState)) engineStartPending = false;
                if ((engineState == 0 || engineState == 5) && engineStartPending
                        && android.os.SystemClock.elapsedRealtime() < engineStartDeadline) {
                    updateNotification();
                    publishState();
                    watchPhase();
                    handler.postDelayed(this, 1000);
                    return;
                }
                if (engineState == 0 || engineState == 5) {
                    engineStartPending = false;
                    Log.w(TAG, "Engine reached terminal state " + engineState
                            + " \u2014 stopping proxy service");
                    stopProxy();
                    return;
                }
            }
            if (!stopping && !externalPsiphon) PsiphonTunnelService.pollChainedRequest(ProxyNotification.this);
            updateNotification();
            publishState();
            watchPhase();
            handler.postDelayed(this, 1000);
        }
    };

    /** How often a session that is still coming up is asked for its phase. */
    private static final long PHASE_WATCH_MS = 150L;

    /** The phase publishState() published last: what phaseWatch compares with. */
    private SessionState.Phase publishedPhase;

    /**
     * Between the ticks, a session that is still coming up is asked for its
     * phase more often: the next one is what the user is waiting for. The
     * first tick of a session is two seconds after its start and the others a
     * second apart, so "connected" reached every surface that much after the
     * engine had said so -- by which time the latency was usually there too,
     * as if the one had waited for the other. Only the phase is read here; the
     * notification and the published state are refreshed once, when it has
     * changed.
     */
    private final Runnable phaseWatch = new Runnable() {
        @Override
        public void run() {
            if (stopping || !sessionRequested) return;
            // The phase is the engine's to tell, and the first question would
            // load the engine on this thread: that is left to the session's
            // own start.
            if (NativeEngine.Loaded.value && phase() != publishedPhase) {
                updateNotification();
                publishState();
            }
            if (arriving(publishedPhase)) handler.postDelayed(this, PHASE_WATCH_MS);
        }
    };

    private static boolean arriving(SessionState.Phase phase) {
        return phase == SessionState.Phase.CONNECTING || phase == SessionState.Phase.RECONNECTING;
    }

    /** Runs phaseWatch for as long as the published phase is one a session passes through. */
    private void watchPhase() {
        handler.removeCallbacks(phaseWatch);
        if (arriving(publishedPhase)) handler.postDelayed(phaseWatch, PHASE_WATCH_MS);
    }

    @Override
    public void onCreate() {
        super.onCreate();
        sessionWakeLock = new SessionWakeLock(this, "proxy");
        clearLegacyPsiphonNotification(this);
        Log.i(TAG, "ProxyNotification created");
        instance = this;
        ownerGeneration = FCAEVpnService.sGeneration.get();
        android.content.IntentFilter filter = new android.content.IntentFilter();
        filter.addAction(PsiphonTunnelService.BROADCAST_READY);
        filter.addAction(PsiphonTunnelService.BROADCAST_STATS);
        filter.addAction(PsiphonTunnelService.BROADCAST_FAILED);
        filter.addAction(PsiphonTunnelService.BROADCAST_STOPPED);
        androidx.core.content.ContextCompat.registerReceiver(this, psiphonReceiver, filter,
                androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED);
        handler = new Handler(Looper.getMainLooper());

        ensureChannel(this);

        Intent mainIntent = new Intent(this, MainActivity.class);
        piMain = PendingIntent.getActivity(this, 20, mainIntent,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        disconnectAction = buildAction(this, "Disconnect", ACTION_DISCONNECT_KILL, 21);
    }

    /**
     * Idempotent channel creation, callable from any process of the package:
     * the Psiphon foreground service must be able to raise the channel
     * before posting this class's notification.
     */
    public static void ensureChannel(android.content.Context context) {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            android.app.NotificationChannel ch = new android.app.NotificationChannel(
                CHANNEL_ID, "FCAE Proxy",
                android.app.NotificationManager.IMPORTANCE_HIGH);
            ch.setSound(null, null);
            ch.enableVibration(false);
            ch.setDescription("FCAE VPN proxy mode status");
            ch.setShowBadge(false);
            android.app.NotificationManager mgr = context.getSystemService(android.app.NotificationManager.class);
            if (mgr != null) {
                mgr.createNotificationChannel(ch);
                try { mgr.deleteNotificationChannel("fcaevpn_proxy"); } catch (Exception ignored) {}
            }
        }
    }

    /**
     * The exact connecting-state notification of an external Psiphon session,
     * buildable from any process of the package: the Psiphon foreground
     * service posts it under this same id while the tunnel dials, so the
     * shared entry never differs from what this owner shows. Mirrors
     * showNotification(VpnNotification.zeroTrafficText(), BUTTONS_CONNECTING).
     */
    @SuppressWarnings("deprecation")
    public static Notification buildConnecting(android.content.Context context) {
        PendingIntent piMain = PendingIntent.getActivity(context, 20,
            new Intent(context, MainActivity.class),
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Builder nb = (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O
            ? new Notification.Builder(context, CHANNEL_ID)
            : new Notification.Builder(context))
            .setContentTitle("FCAE VPN (Proxy)")
            .setContentText(VpnNotification.zeroTrafficText())
            .setSmallIcon(R.drawable.ic_fcae_vpn)
            .setContentIntent(piMain)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setStyle(new Notification.BigTextStyle().bigText(VpnNotification.zeroTrafficText()));
        VpnNotification.applySessionTimer(nb, sessionStartedAtMs(), true);
        nb.addAction(buildAction(context, "Disconnect", ACTION_DISCONNECT_KILL, 21));
        return nb.build();
    }

    private static Notification.Action buildAction(android.content.Context context,
            String label, String action, int requestCode) {
        Intent intent = new Intent(context, ProxyNotification.class);
        intent.setAction(action);
        PendingIntent pi;
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O) {
            pi = PendingIntent.getForegroundService(context, requestCode,
                intent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        } else {
            pi = PendingIntent.getService(context, requestCode,
                intent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        }
        return new Notification.Action.Builder(null, label, pi).build();
    }

    private void beginSessionIfNew() {
        if (!sessionRequested && !PsiphonTunnelService.hasActiveBinding()
                && !(NativeEngine.Loaded.value && engineAlive())) {
            FCAEVpnService.beginProxySessionEpoch();
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_PSIPHON_REGIONS.equals(intent.getAction())) {
            PsiphonTunnelService.startBound(this,
                    new Intent(this, PsiphonTunnelService.class)
                            .setAction(PsiphonTunnelService.ACTION_REGIONS));
            // A region refresh is a one-shot command, and the binding above
            // outlives it (the Psiphon service answers later). It is not a session, so this
            // instance must not hold the foreground state — or the zeroed
            // notification that goes with it — and the post below is only what
            // startForegroundService obliges this start to answer.
            if (!sessionRequested) {
                showNotification(VpnNotification.zeroTrafficText(), BUTTONS_CONNECTING);
                resetSessionTimer();
                stopForeground(STOP_FOREGROUND_REMOVE);
            }
            return START_STICKY;
        }
        if (intent != null && ACTION_PSIPHON.equals(intent.getAction())) {
            ProcessExit.cancel();
            beginSessionIfNew();
            ownerGeneration = FCAEVpnService.sGeneration.incrementAndGet();
            sessionRequested = true;
            sessionWakeLock.acquire();
            externalPsiphon = true;
            psiTelemetry = true;
            psiLive = false;
            psiWasLive = false;
            showNotification(VpnNotification.zeroTrafficText(), BUTTONS_CONNECTING);
            Intent psi = new Intent(this, PsiphonTunnelService.class).setAction(PsiphonTunnelService.ACTION_START);
            if (intent.getExtras() != null) psi.putExtras(intent.getExtras());
            psi.putExtra(PsiphonTunnelService.EXTRA_OWNER, PsiphonTunnelService.OWNER_PROXY);
            PsiphonTunnelService.startBound(this, psi);
            return START_STICKY;
        }
        if (intent != null && ACTION_DISCONNECT_KILL.equals(intent.getAction())) {
            // The Psiphon service can keep the shared notification alive after
            // this owner was recreated. A foreground-service PendingIntent must
            // promote a newly created owner before it can process teardown.
            showNotification(VpnNotification.zeroTrafficText(), BUTTONS_CONNECTING);
            SessionState.command(SessionState.Command.DISCONNECT);
            terminalTeardown("Remote Disconnect");
            return START_NOT_STICKY;
        }
        if (intent != null && ACTION_DISCONNECT.equals(intent.getAction())) {
            long expect = intent.getLongExtra(EXTRA_EXPECT_GENERATION, -1L);
            if (expect >= 0 && expect != FCAEVpnService.sGeneration.get()) {
                Log.i(TAG, "Disconnect ignored: superseded by a newer session");
                return START_NOT_STICKY;
            }
            SessionState.command(SessionState.Command.DISCONNECT);
            showNotification(VpnNotification.zeroTrafficText(), BUTTONS_CONNECTING);
            stopProxy(false);
            return START_NOT_STICKY;
        }
        if (intent == null) {
            // A task removal or service recreation is not a user disconnect.
            // Do not call stopProxy(): that detaches Psiphon and causes the
            // next Activity launch to start a second tunnel.
            return START_STICKY;
        }

        // Anything but ACTION_START reaching this point is the task-removal
        // redelivery (the launcher base intent replayed to every started
        // service on swipe) or another stray delivery — not a session
        // request. Starting a "fresh" session for it would bump the
        // generation and reset a live session's notification to connecting.
        if (!ACTION_START.equals(intent.getAction())) {
            return START_STICKY;
        }

        final long replayToken = intent.getLongExtra(FCAEVpnService.EXTRA_REPLAY_HANDOFF, 0L);
        if (replayToken != 0 && !FCAEVpnService.proxyReplayPending(replayToken)) {
            if (sessionRequested && !stopping) {
                updateNotification();
                return START_STICKY;
            }
            showNotification(VpnNotification.zeroTrafficText(), BUTTONS_CONNECTING);
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf(startId);
            return START_NOT_STICKY;
        }

        // A fresh proxy session: bump the shared generation counter so this
        // session's later disconnect broadcast is never mistaken for a stale
        // one from a previous connect/disconnect cycle.
        ProcessExit.cancel();
        beginSessionIfNew();
        ownerGeneration = FCAEVpnService.sGeneration.incrementAndGet();
        sessionRequested = true;
        sessionWakeLock.acquire();
        stopping = false;
        nativeFreed = false;
        engineStartPending = true;
        engineStartDeadline = android.os.SystemClock.elapsedRealtime() + ENGINE_START_TIMEOUT_MS;

        // A description on the intent means a surface without an Activity is
        // asking for this session (the widget). MainActivity's own ACTION_START
        // carries no description: it starts the engine itself, from its live
        // views, racing this start. Only a start with no extras at all is
        // headless CONNECT, whose saved session is loaded here, after the
        // foreground notification is up; recalling one for MainActivity's start
        // made its freshly started engine look like a session already up.
        Intent session = intent;
        android.os.Bundle extras = intent.getExtras();
        if (extras == null || extras.isEmpty()) {
            Intent recalled = FCAEVpnService.recalledSession(this);
            if (recalled != null && recalled.hasExtra("protocol")) session = recalled;
        }
        final boolean described = session.hasExtra("protocol");
        pendingPsiphonSession = null;
        psiTelemetry = FCAEVpnService.finalBackend(session) == 1;
        // The stats tick is the only proxy-mode poller of the chained Psiphon
        // attach request, so every live session needs it, including one this
        // start leaves untouched.
        handler.removeCallbacks(statsRunnable);
        if (described && engineAlive()) {
            // Already up (second tap, stale widget, redelivery). The TUN owner
            // ignores a start on a live tunnel for the same reason: rebuilding
            // the session under it would drop everything in flight.
            Log.i(TAG, "Start ignored: session already up");
            engineStartPending = false;
            boolean promoted = showNotification(VpnNotification.zeroTrafficText(), BUTTONS_RUNNING);
            if (replayToken != 0) FCAEVpnService.finishProxyReplay(replayToken, promoted);
            if (!promoted) { sessionRequested = false; sessionWakeLock.release(); stopSelf(startId); return START_NOT_STICKY; }
            handler.post(statsRunnable);
            return START_STICKY;
        }

        boolean promoted = showNotification(VpnNotification.zeroTrafficText(), BUTTONS_CONNECTING);
        if (replayToken != 0) FCAEVpnService.finishProxyReplay(replayToken, promoted);
        if (!promoted) { sessionRequested = false; sessionWakeLock.release(); stopSelf(startId); return START_NOT_STICKY; }
        handler.postDelayed(statsRunnable, 2000L);
        // The session's phase is watched from here, not from that first tick.
        publishedPhase = SessionState.Phase.CONNECTING;
        watchPhase();

        if (described && session.getIntExtra("backend", 0) == 1) {
            // A pure Psiphon session is entirely service-owned. With downstream
            // hops, park the native start until READY supplies the carrier's
            // live listener; starting earlier would dial an unbound port.
            externalPsiphon = !FCAEVpnService.hasChain(session);
            pendingPsiphonSession = externalPsiphon ? null : new Intent(session);
            if (!externalPsiphon) handler.removeCallbacks(statsRunnable);
            psiLive = false;
            psiWasLive = false;
            Intent psi = new Intent(this, PsiphonTunnelService.class)
                    .setAction(PsiphonTunnelService.ACTION_START)
                    .putExtras(session)
                    .putExtra(PsiphonTunnelService.EXTRA_OWNER, PsiphonTunnelService.OWNER_PROXY);
            PsiphonTunnelService.startBound(this, psi);
            return START_STICKY;
        }
        externalPsiphon = false;
        psiLive = false;
        psiWasLive = false;
        if (described) startEngineFromSession(session);
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    // startForeground(int, Notification) is deprecated on API 34; the
    // manifest's specialUse covers it.
    @SuppressWarnings("deprecation")
    private boolean showNotification(String text, int buttons) {
        Notification.Builder nb = (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.O
            ? new Notification.Builder(this, CHANNEL_ID)
            : new Notification.Builder(this))
            .setContentTitle("FCAE VPN (Proxy)")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_fcae_vpn)
            .setContentIntent(piMain)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setStyle(new Notification.BigTextStyle().bigText(text));
        VpnNotification.applySessionTimer(nb, sessionStartedAtMs(), true);

        // Disconnect only, in every state: Stop/Start are TUN-mode
        // controls (the data plane can be halted and resumed there); a
        // proxy session has nothing to pause, so the button must never
        // appear here.
        switch (buttons) {
            case BUTTONS_CONNECTING:
            case BUTTONS_RUNNING:
            default:
                nb.addAction(disconnectAction);
                break;
        }

        try {
            startForeground(NOTIFICATION_ID, nb.build());
            return true;
        } catch (Exception e) {
            Log.e(TAG, "startForeground failed: " + e.getMessage());
            return false;
        }
    }

    /**
     * Start the engine for a session described by an intent, from this owner
     * rather than from an Activity (the widget's connect). Runs on the same
     * lifecycle executor as the UI's connect worker, and is generation-checked
     * around the stop/start pair so a disconnect that lands mid-way wins.
     */
    private void startEngineFromSession(Intent session) {
        engineStartPending = true;
        engineStartDeadline = android.os.SystemClock.elapsedRealtime() + ENGINE_START_TIMEOUT_MS;
        final Intent described = new Intent(session);
        final long generation = ownerGeneration;
        NativeEngine.lifecycleExecutor.execute(() -> {
            if (generation != FCAEVpnService.sGeneration.get() || stopping) return;
            try { NativeEngine.nativeStop(); } catch (Throwable ignored) {}
            if (generation != FCAEVpnService.sGeneration.get() || stopping) return;
            boolean started = false;
            try {
                started = NativeEngine.startSession(this, described);
            } catch (Throwable t) {
                Log.e(TAG, "headless start failed: " + t);
            }
            if (!started) {
                Log.w(TAG, "headless start refused — ending the session");
                handler.post(() -> {
                    if (generation == FCAEVpnService.sGeneration.get() && !stopping) stopProxy();
                });
            }
        });
    }

    /** True while a session of this process is up or still dialing. */
    private boolean engineAlive() {
        try {
            int state = NativeEngine.nativeGetState();
            return state != 0 && state != 5;
        } catch (Throwable t) {
            return false;
        }
    }

        /**
         * Publish this owner's state for Activity-less consumers. The engine state
         * decides, not "the owner is alive": a session still dialing must not
         * render as connected.
         */
    private void publishState() {
        if (stopping) return;
        // A pure Psiphon exit lives entirely in the Psiphon service, so this owner is the
        // only publisher its session has; a chained one is measured by the Psiphon service
        // as well, and its numbers are one session's worth of telemetry. Both
        // are decided per session, not per tick.
        final long[] stats = SessionState.stats(psiTelemetry ? lastPsiphonStats : null, psiTelemetry);
        final SessionState.Phase phase = phase();
        publishedPhase = phase;
        SessionState.publish(this, phase, 0,
                stats[0], stats[1], stats[2], stats[3], (int) stats[4],
                psiTelemetry ? SessionState.SOURCE_PSIPHON : SessionState.SOURCE_ENGINE);
    }

    /**
     * The phase of this session, decided here: an exit-measured session is the
     * exit's to describe (the engine is idle on that path, or is only the
     * carrier), and this owner is the party that hears from it.
     */
    private SessionState.Phase phase() {
        if (psiTelemetry) {
            // An exit-measured session is described by the exit: it is the only
            // party that knows whether the final hop is up. The carrier's state
            // says nothing about it — it reads CONNECTED as soon as the first
            // hop is, while the exit may still be dialing.
            if (psiLive) return SessionState.Phase.CONNECTED;
            if (psiWasLive) return SessionState.Phase.RECONNECTING;
            int carrier = 0;
            try { carrier = NativeEngine.nativeGetState(); } catch (Exception ignored) {}
            return carrier == 6 ? SessionState.Phase.RECONNECTING : SessionState.Phase.CONNECTING;
        }
        int state = 5;
        try { state = NativeEngine.nativeGetState(); } catch (Exception ignored) {}
        if (state == 6) return SessionState.Phase.RECONNECTING;
        if (engineStartPending && (state == 0 || state == 5)) return SessionState.Phase.CONNECTING;
        // 0 = not reported yet: the session exists (this owner is running) and is
        // not passing traffic — dialing, not disconnected.
        if (state <= 3) return SessionState.Phase.CONNECTING;
        if (state == 5) return SessionState.Phase.DISCONNECTED;
        return SessionState.Phase.CONNECTED;
    }

    // Byte-flow text only — no state words — so Psiphon exits and plain
    // Aether protocols look identical. Re-posts every call on purpose: the
    // Psiphon foreground service shares this notification id while its
    // tunnel (re)dials, and the next tick must always restore the owner's
    // content.
    private void updateNotification() {
        // This session's numbers: while the exit owns the session its last
        // sample is the reading, rebind or not, and before the first one there
        // is nothing to show but zeros (see SessionState.stats).
        if (psiTelemetry) {
            showNotification(lastPsiphonStats != null
                    ? psiphonTrafficText(lastPsiphonStats)
                    : VpnNotification.zeroTrafficText(), BUTTONS_RUNNING);
            return;
        }
        long rx = 0, tx = 0, totalRx = 0, totalTx = 0;
        try {
            long[] stats = FCAEVpnService.nativeGetTrafficStats();
            if (stats != null && stats.length >= 4) {
                rx = stats[0];
                tx = stats[1];
                totalRx = stats[2];
                totalTx = stats[3];
            }
        } catch (Exception ignored) {}

        showNotification(VpnNotification.trafficText(rx, tx, totalRx, totalTx), BUTTONS_RUNNING);
    }


    /**
     * @return true when this call performed the teardown, false when it was
     *         already stopping or another owner holds the session. Callers
     *         that must not leave the process behind use it to decide whether
     *         to end the process themselves.
     */
    private synchronized boolean stopProxy() {
        return stopProxy(true, false);
    }

    private synchronized boolean stopProxy(boolean allowProcessExit) {
        return stopProxy(allowProcessExit, false);
    }

    /** Stop an older proxy owner before a new TUN owner takes over. */
    private synchronized boolean stopProxyForModeSwitch() {
        return stopProxy(false, true);
    }

    private synchronized boolean stopProxy(boolean allowProcessExit, boolean allowStale) {
        if (stopping || (!allowStale && ownerGeneration != FCAEVpnService.sGeneration.get())) return false;
        lastPsiphonStats = null;
        stopping = true;
        sessionRequested = false;
        resetSessionTimer();
        if (sessionWakeLock != null) sessionWakeLock.release();
        engineStartPending = false;
        pendingPsiphonSession = null;
        psiTelemetry = false;
        psiLive = false;
        psiWasLive = false;
        handler.removeCallbacks(statsRunnable);
        PsiphonTunnelService.stopForExit(this);
        // Proxy mode has no VpnService, so nothing else broadcasts state. The
        // UI listens for these actions to clear its CONNECTED indicator; omit
        // this and the app keeps showing a live session after the engine died.
        broadcastStopped();
        // Committed synchronously, and pushed to the widget with it: this owner
        // can end this process moments later (notification Disconnect), and a
        // frame still in flight would die with it.
        SessionState.markIdle(this);
        // Abort the engine immediately, then reap on the cleanup thread.
        if (!externalPsiphon) {
            try { NativeEngine.nativeStopBegin(); } catch (Exception ignored) {}
        }
        try {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } catch (Exception e) {
            Log.w(TAG, "stopForeground failed: " + e.getMessage());
        }
        stopSelf();
        Log.i(TAG, "ProxyNotification stopped");

        freeNativeOnce();

        // Same rule as the TUN owner (see FCAEVpnService.fullShutdown). Queued,
        // not fired here: the stop broadcast above is already on the main looper
        // and has to land before the process goes.
        if (allowProcessExit && !FCAEApplication.uiVisibleNow() && handler != null) {
            handler.postDelayed(this::killOwnProcess, PROCESS_KILL_DELAY_MS);
        }

        return true;
    }

    /** Explicit Disconnect from the notification, widget or tile. */
    private void terminalTeardown(String reason) {
        Log.i(TAG, reason + " — ending the session");
        boolean tornDown = false;
        try {
            tornDown = stopProxy(false);
        } catch (Throwable t) {
            Log.w(TAG, "teardown failed: " + t);
        }
        if (!tornDown) {
            // An earlier stop can already be in flight; it must still exit
            // when this remote Disconnect arrives.
            resetSessionTimer();
            try {
                stopForeground(STOP_FOREGROUND_REMOVE);
            } catch (Throwable ignored) {
            }
            stopSelf();
        }
        final long generation = ownerGeneration;
        final long exitTicket = ProcessExit.currentTicket();
        if (generation != FCAEVpnService.stateGeneration()) return;
        Runnable exit = () -> {
            if (generation == FCAEVpnService.stateGeneration()
                    && ProcessExit.isCurrentTicket(exitTicket)) {
                ProcessExit.request(this, true);
            }
        };
        if (handler != null) handler.postDelayed(exit, PROCESS_KILL_DELAY_MS);
        else exit.run();
    }

    private void killOwnProcess() {
        ProcessExit.request(this);
    }

    public static boolean disconnectNow() {
        ProxyNotification current = instance;
        if (current == null) return false;
        final long generation;
        synchronized (current) {
            if (current.stopping || !current.sessionRequested) return false;
            generation = current.ownerGeneration;
        }
        Runnable disconnect = () -> {
            if (instance == current && generation == current.ownerGeneration) {
                current.terminalTeardown("Direct Disconnect");
            }
        };
        if (Looper.myLooper() == Looper.getMainLooper()) disconnect.run();
        else current.handler.post(disconnect);
        return true;
    }

    public static boolean disconnectFromUiIfCurrent(long generation) {
        ProxyNotification current = instance;
        if (current == null || current.ownerGeneration != generation) return false;
        current.handler.post(() -> {
            if (instance == current && generation == current.ownerGeneration
                    && generation == FCAEVpnService.stateGeneration()) {
                current.stopProxy(false);
            }
        });
        return true;
    }

    /**
     * TUN and proxy owners are mutually exclusive. A stale proxy owner can
     * otherwise keep its own foreground notification after the UI has selected
     * TUN and the VPN owner has taken over.
     */
    public static boolean stopForModeSwitch() {
        ProxyNotification current = instance;
        if (current == null) return false;
        Runnable stop = () -> {
            if (instance == current) {
                current.stopProxyForModeSwitch();
            }
        };
        if (Looper.myLooper() == Looper.getMainLooper()) stop.run();
        else current.handler.post(stop);
        return true;
    }

    public static boolean isAlive() {
        return instance != null;
    }

    /** Whether this owner has a session up, dialing or held open. */
    public static boolean sessionActive() {
        ProxyNotification current = instance;
        return current != null && !current.stopping && current.sessionRequested;
    }

    public static boolean publishCurrentState() {
        ProxyNotification current = instance;
        if (current == null || !sessionActive()) return false;
        if (Looper.myLooper() == Looper.getMainLooper()) current.publishState();
        else current.handler.post(current::publishState);
        return true;
    }

    /** Mirrors FCAEVpnService's disconnect broadcast so MainActivity resets. */
    private void broadcastStopped() {
        try {
            Intent i = new Intent(FCAEVpnService.BROADCAST_VPN_DISCONNECTED);
            i.putExtra("running", false);
            i.putExtra("paused", false);
            i.putExtra("generation", FCAEVpnService.sGeneration.get());
            i.setPackage(getPackageName());
            sendBroadcast(i);
        } catch (Exception e) {
            Log.w(TAG, "state broadcast failed: " + e.getMessage());
        }
    }

    public static void notifyCleanupComplete(android.content.Context context) {
        Intent done = new Intent(FCAEVpnService.BROADCAST_VPN_DISCONNECTED).setPackage(context.getPackageName());
        done.putExtra("cleanupComplete", true);
        done.putExtra("generation", FCAEVpnService.sGeneration.get());
        context.sendBroadcast(done);
    }

    private synchronized void freeNativeOnce() {
        if (nativeFreed) return;
        nativeFreed = true;
        final long generation = ownerGeneration;
        if (generation != FCAEVpnService.sGeneration.get()) return;
        if (externalPsiphon) { notifyCleanupComplete(this); return; }
        NativeEngine.lifecycleExecutor.execute(() -> {
            if (generation != FCAEVpnService.sGeneration.get()) return;
            try { NativeEngine.nativeStopBegin(); } catch (Exception ignored) {}
            try { NativeEngine.nativeStop(); } catch (Exception ignored) {}
            // Keep the process-global FFI and Android hooks alive for reconnect.
            if (generation == FCAEVpnService.sGeneration.get()) notifyCleanupComplete(this);
        });
    }

    @Override
    public void onDestroy() {
        if (sessionWakeLock != null) sessionWakeLock.release();
        handler.removeCallbacks(statsRunnable);
        unregisterReceiver(psiphonReceiver);
        if (instance == this) instance = null;
        if (handingOff || ownerGeneration != FCAEVpnService.sGeneration.get()) { super.onDestroy(); return; }
        Log.i(TAG, "ProxyNotification onDestroy");
        // Android may recreate the notification owner while Psiphon is live.
        // Only an explicit stop may detach the Psiphon service or reset stats.
        if (stopping) {
            broadcastStopped();
            freeNativeOnce();
        }


        super.onDestroy();
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        // Removing the task is not a disconnect request. Keep proxy mode alive;
        // the notification and explicit Disconnect own teardown.
        Log.i(TAG, "App removed from recent tasks — keeping proxy session alive");
        super.onTaskRemoved(rootIntent);
    }
}
