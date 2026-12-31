package com.fc.fcaevpn;

import android.app.Notification;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.telephony.TelephonyManager;
import android.util.Log;
import android.widget.Toast;
import java.net.InetAddress;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

public class FCAEVpnService extends VpnService {

    /** TUN DNS defaults (also the reset-to values in the UI text fields).
     *  User-configurable in Settings; comma separated per family. */
    public static final String DEFAULT_TUN_DNS_V4 = "1.1.1.1,1.0.0.1";
    public static final String DEFAULT_TUN_DNS_V6 = "2606:4700:4700::1111,2606:4700:4700::1001";
    /** MainActivity's settings store. */
    private static final String PREFS_MAIN = "fcae_vpn";

    /**
     * {@code 0.0.0.0/0} minus every block the runtime leaves alone: RFC1918,
     * carrier-grade NAT, this-network, loopback, link-local, multicast and the
     * reserved top quarter. VpnService routes are an allowlist -- whatever is
     * missing here keeps using the physical network -- so "exclude private IPs"
     * is spelled as the globally reachable remainder rather than as a list of
     * blocks. Exactly the complement of {@code PRIVATE_PREFIXES} in the
     * runtime's config.rs; there is no route here that overlaps one of them.
     */
    private static final String[] PUBLIC_V4_ROUTES = {
            "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/7",
            "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3",
            "64.0.0.0/3", "96.0.0.0/6", "100.0.0.0/10", "100.128.0.0/9",
            "101.0.0.0/8", "102.0.0.0/7", "104.0.0.0/5", "112.0.0.0/5",
            "120.0.0.0/6", "124.0.0.0/7", "126.0.0.0/8", "128.0.0.0/3",
            "160.0.0.0/5", "168.0.0.0/8", "169.0.0.0/9", "169.128.0.0/10",
            "169.192.0.0/11", "169.224.0.0/12", "169.240.0.0/13", "169.248.0.0/14",
            "169.252.0.0/15", "169.255.0.0/16", "170.0.0.0/7", "172.0.0.0/12",
            "172.32.0.0/11", "172.64.0.0/10", "172.128.0.0/9", "173.0.0.0/8",
            "174.0.0.0/7", "176.0.0.0/4", "192.0.0.0/9", "192.128.0.0/11",
            "192.160.0.0/13", "192.169.0.0/16", "192.170.0.0/15", "192.172.0.0/14",
            "192.176.0.0/12", "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7",
            "196.0.0.0/6", "200.0.0.0/5", "208.0.0.0/4",
    };

    /**
     * The IPv6 counterpart: global unicast only, which is the complement of
     * {@code PRIVATE_PREFIXES_V6} -- unique local, link-local, the deprecated
     * site-local scope, multicast and loopback all fall outside it.
     */
    private static final String[] PUBLIC_V6_ROUTES = { "2000::/3" };

        /** Keeps the Android TUN MTU at least 1280 for IPv6 and matches tun2socks to avoid dropped packets. */
    private volatile int sessionTunMtu = 1500;
    /** Psiphon is this session's exit. Set before the core requests the TUN interface. */
    private volatile boolean sessionPsiphonExit = false;
    /** Retains a Psiphon TUN start until the Psiphon service supplies live ports, even if the Activity closes. */
    private volatile Intent pendingPsiphonStart;
    private static final String TAG = "FCAE_VPN";
    private SessionWakeLock sessionWakeLock;

    /** A connect may stay unresolved this long before it is declared dead. */
    private static final long CONNECT_WATCHDOG_MS = 60000L;

    public static final String ACTION_STOP       = "com.fc.fcaevpn.STOP";
    public static final String EXTRA_FROM_NOTIFICATION = "fromNotification";
    /** Notification Stop only. The shade has already dropped the activity poll. */
    public static volatile boolean notificationPause;
    /** Keeps the connected label through a TUN fd transition so native state does not flicker. */
    public static volatile boolean holdConnectedUi;
    public static final String ACTION_DISCONNECT = "com.fc.fcaevpn.DISCONNECT";
    public static final String ACTION_START      = "com.fc.fcaevpn.START";
    public static final String ACTION_REPLAY     = "com.fc.fcaevpn.REPLAY";
    public static final String ACTION_PSIPHON_REGIONS = "com.fc.fcaevpn.PSIPHON_REGIONS";
    public static final String ACTION_PSIPHON_START = "com.fc.fcaevpn.PSIPHON_START";

    public static final String BROADCAST_VPN_DISCONNECTED  = "com.fc.fcaevpn.VPN_DISCONNECTED";
    public static final String BROADCAST_VPN_STATE_CHANGED = "com.fc.fcaevpn.VPN_STATE_CHANGED";

    // Both session owners share this counter to invalidate stale broadcasts.
    static final AtomicLong sGeneration = new AtomicLong(0);

    /** Session identity for the readings; see {@link #sessionEpoch()}. */
    private static final AtomicLong sessionEpoch = new AtomicLong(0);
    private static volatile FCAEVpnService instance; // Provides immediate UI disconnect.

    /** Generation stamped on shared session-state publications. */
    public static long stateGeneration() {
        return sGeneration.get();
    }

        /** Identity for session measurements, distinct from state generation that also cancels in-flight work. */
    public static long sessionEpoch() {
        return sessionEpoch.get();
    }

    static void beginProxySessionEpoch() {
        sessionEpoch.incrementAndGet();
    }

    private final AtomicLong cleanupGeneration = new AtomicLong(0);
    /** Session that requested a deferred TUN. Reject it after disconnect advances cleanupGeneration. */
    private volatile long pendingSessionGen = -1;
    /** Serialises TUN fd ownership between establishTunNow and teardown. */
    private final Object tunLock = new Object();
    /** Serialises TUN creation between startup and the JNI fd request. */
    private final Object tunEstablishLock = new Object();
    private volatile ParcelFileDescriptor vpnInterface;
    private volatile Runnable vpnThread; // Queued native startup, not a waiting thread.
    private volatile boolean running = false;
    private volatile boolean vpnPaused = false;
    private volatile boolean shuttingDown = false;
    /** Teardown can end with process exit only after the native engine stops. */
    private volatile boolean killProcessOnCleanup = false;
    /** Remote Disconnect ends the process even when an Activity remains open. */
    private volatile boolean remoteDisconnect = false;
    private volatile boolean disconnectFromUi = false;

    private Intent lastStartIntent;
    private VpnNotification notification;
    private Handler handler;
    /** True only after every JNI library and service callback registered. */
    private volatile boolean nativeReady;
    private boolean replayHandedOff;
    private boolean replayLoading;
    private long replayLoadGeneration;
    private int replayLoadStartId;
    private Intent replayDeferredStart;
    private final Runnable replayLoadWatchdog = () -> {
        if (!replayLoading) return;
        replayLoading = false;
        ++replayLoadGeneration;
        replayDeferredStart = null;
        failReplay(replayLoadStartId, "VPN engine startup timed out. Open FCAE VPN to retry.");
    };
    private int replayHandoffStartId;
    private long replayHandoffToken;
    private static final AtomicLong replayTokens = new AtomicLong();
    private final Runnable replayHandoffWatchdog = () -> {
        if (replayHandedOff) finishProxyReplay(replayHandoffToken, false);
    };
    static final String EXTRA_REPLAY_HANDOFF = "com.fc.fcaevpn.REPLAY_HANDOFF";

    static boolean proxyReplayPending(long token) {
        FCAEVpnService current = instance;
        return current != null && current.replayHandedOff && current.uiConnecting
                && !current.shuttingDown && current.replayHandoffToken == token;
    }

    static void finishProxyReplay(long token, boolean promoted) {
        FCAEVpnService current = instance;
        if (!proxyReplayPending(token) || current == null) return;
        current.replayHandedOff = false;
        current.handler.removeCallbacks(current.replayHandoffWatchdog);
        current.uiConnecting = false;
        if (!promoted) {
            Log.e(TAG, "proxy replay could not enter foreground");
            SessionState.command(SessionState.Command.NONE);
            SessionState.markIdle(current);
            Toast.makeText(current, "Could not start proxy. Open FCAE VPN to retry.", Toast.LENGTH_LONG).show();
        }
        current.notification.dismiss();
        current.stopForeground(STOP_FOREGROUND_REMOVE);
        current.stopSelf(current.replayHandoffStartId);
    }

    private final Object cmdLock = new Object();
    private volatile boolean engineOpInFlight = false;
    private volatile Intent queuedStart = null;
    private volatile boolean uiConnecting = false;

    private final Runnable statsRunnable = new Runnable() {
        @Override
        public void run() {
                    // Engine-death watchdog: the engine can die on its own (no endpoint,
                    // permanent tunnel failure) and nativeStart() has long returned, so
                    // without this the TUN fd stays open with every packet routed into a
                    // dead interface and the notification still up. Terminal states are
                    // 0 (idle) and 5 (error); 1..4 and 6 never tear down.
            if (running && !shuttingDown && !vpnPaused) {
                int engineState = 5; // pessimistic default if the JNI call throws
                try {
                    engineState = NativeEngine.nativeGetState();
                } catch (Exception ignored) {}
                if (engineState == 0 || engineState == 5) {
                    Log.w(TAG, "Engine reached terminal state " + engineState
                            + " — tearing down VPN service");
                    fullShutdown();
                    return;
                }
            }
            if (running && !shuttingDown && !vpnPaused) PsiphonTunnelService.pollChainedRequest(FCAEVpnService.this);
            updateNotification();
            notifyUi();
            watchPhase();
            // Keep ticking while paused: Stop only turns the TUN off, so
            // the notification flows on like a live session's.
            if (running || vpnPaused) handler.postDelayed(this, 1000);
        }
    };

    /** How often a session that is still coming up is asked for its phase. */
    private static final long PHASE_WATCH_MS = 150L;

    /** The phase notifyUi() published last: what phaseWatch compares with. */
    private SessionState.Phase publishedPhase;

    /**
     * Between the one-second ticks, a session that is still coming up is asked
     * for its phase more often: the next one is what the user is waiting for,
     * and the tick alone put "connected" on every surface up to a second after
     * the engine had said so -- by which time the latency was usually there
     * too, as if the one had waited for the other. Only the phase is read
     * here; the notification and the published state are refreshed once, when
     * it has changed.
     */
    private final Runnable phaseWatch = new Runnable() {
        @Override
        public void run() {
            if (!running || shuttingDown || vpnPaused) return;
            if (phase() != publishedPhase) {
                updateNotification();
                notifyUi();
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

    // Psiphon network state from JNI.
    //
    // These three describe the network BENEATH our tunnel. Psiphon dials on
    // that network with its sockets protected, so it must not be told about
    // the VPN's own interface.
    //
    // Resolved reflectively by name/signature in android_jni.cpp; keep the
    // names and signatures in sync with the GetMethodID calls there, and keep
    // them out of ProGuard's reach (proguard-rules.pro keeps this package).

        /**
         * Resolvers tunnel-core may use for its OWN lookups (fronting domains,
         * server-list hosts, tactics), comma delimited, IP:port. Mandatory: with
         * the protect hook installed, Psiphon stops using the platform resolver.
         *
         * Never the carrier's resolvers: tunnel-core appends this list behind its
         * own, so reporting the underlying network's servers left a path back to
         * one the operator controls.
         */
    @SuppressWarnings("unused")
    public String psiphonDnsServers() {
        return PSIPHON_BOOTSTRAP_DNS;
    }

    /** Same list as PsiphonTunnelService's DNSResolver*AlternateServers. */
    public static final String PSIPHON_BOOTSTRAP_DNS =
        "208.67.222.222:5353,9.9.9.9:9953,208.67.220.220:5353";

    /** True when a usable underlying network exists. */
    @SuppressWarnings("unused")
    public boolean psiphonHasConnectivity() {
        try {
            ConnectivityManager cm =
                (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return true;
            Network active = underlyingNetwork(cm);
            if (active == null) return false;
            NetworkCapabilities caps = cm.getNetworkCapabilities(active);
            if (caps == null) return false;
            return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
        } catch (Throwable t) {
            // Unknown: claim connectivity rather than stalling a tunnel that
            // might have worked.
            return true;
        }
    }

    /**
     * Identity of the underlying network.
     *
     * Psiphon keys its tactics, server affinity and dial parameters on this.
     * A constant value meant parameters learned on an uncensored Wi-Fi link
     * were replayed on a censored mobile carrier, so each network change
     * started from a poisoned cache. Mirrors the scheme upstream's own client
     * uses: transport type plus a per-network discriminator.
     */
    @SuppressWarnings("unused")
    public String psiphonNetworkId() {
        try {
            ConnectivityManager cm =
                (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return "UNKNOWN";
            Network active = underlyingNetwork(cm);
            if (active == null) return "UNKNOWN";
            NetworkCapabilities caps = cm.getNetworkCapabilities(active);
            if (caps == null) return "UNKNOWN";

            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                // The BSSID distinguishes access points. It needs location
                // permission on newer releases; without it the platform
                // returns a placeholder, which still beats one global id.
                String bssid = wifiBssid(caps);
                if (bssid != null) return "WIFI-" + bssid;
                return "WIFI";
            }

            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                try {
                    TelephonyManager tm =
                        (TelephonyManager) getSystemService(TELEPHONY_SERVICE);
                    if (tm != null) {
                        String operator = tm.getNetworkOperator();
                        if (operator != null && !operator.isEmpty()) {
                            return "MOBILE-" + operator;
                        }
                    }
                } catch (Throwable ignored) {}
                return "MOBILE";
            }

            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                return "ETHERNET";
            }
        } catch (Throwable t) {
            Log.w(TAG, "psiphonNetworkId failed: " + t);
        }
        return "UNKNOWN";
    }

    /** Return the active physical network, never the VPN interface.
     *  When VPN is up, getActiveNetwork() returns the VPN itself, so we must
     *  scan all networks to find the underlying Wi-Fi/cellular with INTERNET+NOT_VPN.
     *  This prevents Psiphon from losing connectivity or resetting on STOP/START. */
    private Network underlyingNetwork(ConnectivityManager cm) {
        try {
            Network active = cm.getActiveNetwork();
            if (active != null) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                if (caps != null
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    return active;
                }
            }
            final Network[] physical = new Network[1];
            final CountDownLatch delivered = new CountDownLatch(1);
            final ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network network) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                    if (caps != null
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                            && !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                            && physical[0] == null) {
                        physical[0] = network;
                        delivered.countDown();
                    }
                }
            };
            NetworkRequest request = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();
            cm.registerNetworkCallback(request, callback);
            try { delivered.await(250, TimeUnit.MILLISECONDS); }
            finally { cm.unregisterNetworkCallback(callback); }
            return physical[0];
        } catch (Throwable t) {
            Log.w(TAG, "underlyingNetwork failed: " + t);
            return null;
        }
    }

    /**
     * BSSID of the current Wi-Fi network, or null when unknown.
     *
     * WifiManager.getConnectionInfo() is deprecated on API 31+; prefer
     * NetworkCapabilities.getTransportInfo() there.
     */
    @SuppressWarnings("deprecation")
    private String wifiBssid(NetworkCapabilities caps) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            try {
                Object ti = caps.getTransportInfo();
                if (ti instanceof WifiInfo) {
                    String bssid = ((WifiInfo) ti).getBSSID();
                    if (isUsableBssid(bssid)) return bssid;
                }
            } catch (Throwable ignored) {}
        }
        try {
            WifiManager wm = (WifiManager)
                getApplicationContext().getSystemService(WIFI_SERVICE);
            if (wm != null) {
                WifiInfo info = wm.getConnectionInfo();
                if (info != null && isUsableBssid(info.getBSSID())) {
                    return info.getBSSID();
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static boolean isUsableBssid(String bssid) {
        return bssid != null && !bssid.isEmpty()
            && !bssid.equals("02:00:00:00:00:00");
    }

    /**
     * startForeground(int, Notification) is deprecated on API 34; pass the
     * specialUse type already declared in the manifest.
     */
    @SuppressWarnings("deprecation")
    private void startFg(Notification n) {
        startFg(n, true);
    }

    private void startFg(Notification n, boolean handoffProxy) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                VpnNotification.NOTIFICATION_ID,
                n,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(VpnNotification.NOTIFICATION_ID, n);
        }
        if (handoffProxy) ProxyNotification.handoffToVpn();
    }

    /** Whitelist or blacklist of apps from the user's split-tunnel settings. */
    private void configureSplitTunnel(Builder builder) {
        try {
            SharedPreferences p = getSharedPreferences(PREFS_MAIN, MODE_PRIVATE);
            int mode = p.getInt("splitTunnelMode", 0);
            Set<String> pkgs = p.getStringSet("splitTunnelApps", null);

            if (mode == 1 && pkgs != null && !pkgs.isEmpty()) {
                // Whitelist: ONLY selected apps use the VPN.
                // Do NOT call addDisallowedApplication() because VpnService allows either allowed OR disallowed, not both.
                int allowed = 0;
                for (String pkg : pkgs) {
                    if (pkg.equals(getPackageName())) continue;
                    try {
                        builder.addAllowedApplication(pkg);
                        allowed++;
                    } catch (Exception e) {
                        Log.w(TAG, "Failed to allow app in split tunnel: " + pkg, e);
                    }
                }
                // An empty platform allowlist means capture everything, including
                // this process. Never allow that to loop direct router sockets.
                if (allowed == 0) throw new IllegalStateException("No installed apps in VPN include selection");
            } else if (mode == 2 && pkgs != null && !pkgs.isEmpty()) {
                // Blacklist: All apps EXCEPT selected apps use the VPN.
                builder.addDisallowedApplication(getPackageName());
                for (String pkg : pkgs) {
                    if (pkg.equals(getPackageName())) continue;
                    try {
                        builder.addDisallowedApplication(pkg);
                    } catch (Exception e) {
                        Log.w(TAG, "Failed to disallow app in split tunnel: " + pkg, e);
                    }
                }
            } else {
                // Off / Default: All apps routed through VPN except the VPN app itself
                builder.addDisallowedApplication(getPackageName());
            }
        } catch (Exception e) {
            Log.w(TAG, "configureSplitTunnel error", e);
            throw new IllegalStateException("Cannot safely configure VPN app selection", e);
        }
    }

    /** Adds each "a.b.c.d/len" entry to the interface's allowlist. */
    private static void addRoutes(Builder builder, String[] cidrs) {
        for (String cidr : cidrs) {
            int slash = cidr.indexOf('/');
            builder.addRoute(cidr.substring(0, slash), Integer.parseInt(cidr.substring(slash + 1)));
        }
    }

    /**
     * TUN DNS servers from the user's settings (comma separated per family):
     * blanks skipped, invalid addresses rejected by addDnsServer() and
     * skipped, and the hardcoded defaults when nothing valid remains, so the
     * interface is never left resolver-less.
     */
    private void configureTunDns(Builder builder) {
        SharedPreferences p = getSharedPreferences(PREFS_MAIN, MODE_PRIVATE);
        String v4 = p.getString("tunDnsV4", DEFAULT_TUN_DNS_V4);
                // A Psiphon exit is IPv4-only and this session's TUN is v4-only with
                // it (no fd00::2, no ::/0 route). Advertising a v6 resolver here is not
                // dead weight but a leak: on some Android versions the query leaves
                // over the physical network, on the rest the platform stalls on the
                // unreachable entry before falling back.
        String v6 = sessionPsiphonExit
            ? null
            : p.getString("tunDnsV6", DEFAULT_TUN_DNS_V6);
        int added = 0;
        added += addDnsEach(builder, v4, false);
        added += addDnsEach(builder, v6, true);
        if (added == 0) {
            addDnsEach(builder, DEFAULT_TUN_DNS_V4, false);
        }
    }

    /**
     * A resolver of the other family would silently allow that family on the
     * interface (VpnService.Builder.allowFamily), so each field only accepts
     * its own.
     */
    private static int addDnsEach(Builder builder, String csv, boolean v6) {
        int added = 0;
        if (csv == null) return 0;
        for (String entry : csv.split(",")) {
            String s = entry.trim();
            if (s.isEmpty()) continue;
            // VpnService only carries a bare resolver IP for plain DNS:
            // "1.1.1.1:53" and "[2606:...::1111]:53" are accepted with their
            // default port stripped; a non-53 port, a scheme (tls://…) or a
            // hostname cannot be honoured here and is skipped, not guessed.
            if (s.startsWith("[") && s.endsWith("]:53")) {
                s = s.substring(1, s.length() - 4);
            } else if (s.endsWith(":53") && s.indexOf(':') == s.lastIndexOf(':')) {
                s = s.substring(0, s.length() - 3);
            }
            if ((s.indexOf(':') >= 0) != v6) {
                Log.w(TAG, "skipping " + (v6 ? "IPv4" : "IPv6") + " resolver '" + s + "' in the "
                    + (v6 ? "IPv6" : "IPv4") + " DNS field");
                continue;
            }
            try {
                builder.addDnsServer(s);
                added++;
            } catch (Exception e) {
                Log.w(TAG, "addDnsServer rejected '" + s + "': " + e.getMessage());
            }
        }
        return added;
    }

    /**
     * Why the host could not hand the core a TUN descriptor. The values are the
     * JNI contract with `establish_now()` in bridges/tun2socks: the core reads
     * them to turn a refusal into something the user can act on, so they must
     * not be renumbered on one side only.
     */
    static final int TUN_FD_FAILED = -1;
    /** The session ended while the interface was being asked for. */
    static final int TUN_FD_STALE = -2;
    /** The system revoked this app's VPN permission; it must be granted again. */
    static final int TUN_FD_REVOKED = -3;
    /** Another VPN app holds the slot, which Android hands to one app at a time. */
    static final int TUN_FD_OCCUPIED = -4;
    /** The native side has no VpnService attached, so nobody could ask at all. */
    static final int TUN_FD_NO_SERVICE = -5;

    /**
     * Whether this package no longer holds the system's VPN consent.
     *
     * Android gives the VPN slot to one app at a time and takes the grant away
     * from the previous holder the moment another VPN asks for it, so consent
     * is not a one-time fact about the app -- it is state that another app can
     * change while this one is disconnected. `prepare()` answers null only when
     * the grant is still ours.
     */
    private boolean vpnConsentMissing() {
        try {
            return VpnService.prepare(this) != null;
        } catch (Throwable error) {
            // A system that cannot answer is not a reason to refuse a session:
            // establish() will say so itself if the slot really is gone.
            Log.w(TAG, "VpnService.prepare failed: " + error);
            return false;
        }
    }

    /**
     * End this start attempt and send the user to the one surface that can ask
     * for the slot back: the Activity. Dialling anyway can only end in a TUN
     * that the system refuses to create, which is how a start from the widget,
     * the tile or the notification died on a toast nobody could act on.
     */
    private void endStartForVpnConsent() {
        if (sessionWakeLock != null) sessionWakeLock.release();
        Log.w(TAG, "the VPN slot is not ours; only the Activity can ask for it");
        handler.removeCallbacks(connectWatchdog);
        uiConnecting = false;
        SessionState.command(SessionState.Command.NONE);
        SessionState.markIdle(this);
        notification.dismiss();
        stopForeground(STOP_FOREGROUND_REMOVE);
        // Posted before any teardown, so it is not swept up with the session's
        // own notification.
        VpnNotification.notifyPermissionRequired(this);
        // A paused or dialling session still owns a live engine, and losing the
        // slot does not end it by itself: the full teardown is what reclaims it.
        if (running || vpnPaused || vpnThread != null || engineOpInFlight) {
            fullShutdown();
        } else {
            stopSelf();
        }
    }

    /**
     * How long the system is given to hand over the VPN slot.
     *
     * `Builder.establish()` answers null when this app is not prepared *or* is
     * revoked, which is the documented way it reports a race with another VPN
     * app: a slot that is still being torn down reads exactly like a refusal.
     * Disconnecting another VPN and immediately connecting this one is the
     * case, so the interface is asked for again over this window before the
     * refusal is believed.
     */
    private static final int TUN_ESTABLISH_ATTEMPTS = 9;
    private static final long TUN_ESTABLISH_RETRY_MS = 250L;

    /**
     * Create or reuse the connected session's TUN interface; a negative
     * `TUN_FD_*` code when the system will not give one.
     *
     * Called from the core through the fd provider registered in
     * android_jni.cpp (reflectively, by name and signature) once a backend has
     * reported a live SOCKS endpoint, so routes never point at a VPN with
     * nothing behind it. The descriptor stays owned by this service — the
     * native side dups it.
     */
    @SuppressWarnings("unused")
    public int establishTunNow() {
        synchronized (tunEstablishLock) {
            synchronized (tunLock) {
                if (vpnInterface != null) {
                    // Reuse the interface already owned by this session.
                    return vpnInterface.getFd();
                }
            }
            return establishTunLocked();
        }
    }

    /** True once a disconnect, or a newer connect, has ended this session. */
    private boolean tunSessionStale() {
        synchronized (tunLock) {
            return shuttingDown || pendingSessionGen != cleanupGeneration.get();
        }
    }

    private int establishTunLocked() {
        // A disconnect may have arrived while the backend was still dialling.
        // Building an interface for a session nobody wants any more would
        // strand a live TUN behind a disconnected UI.
        if (tunSessionStale()) {
            Log.w(TAG, "establishTunNow: session is stale, refusing");
            return TUN_FD_STALE;
        }

        try {
            Builder builder = new Builder();
            builder.setSession("FCAE VPN");
            // This session snapshot is shared with nativeStart: this is the local tun device MTU, not the
            // tunnel MTU. Must stay in sync with cfg.tun_mtu on the native
            // side.
            builder.setMtu(sessionTunMtu);
            boolean excludePrivate = getSharedPreferences(PREFS_MAIN, MODE_PRIVATE)
                    .getBoolean("tunExcludePrivate", true);
            builder.addAddress("10.0.0.2", 32);
            if (excludePrivate) {
                addRoutes(builder, PUBLIC_V4_ROUTES);
            } else {
                builder.addRoute("0.0.0.0", 0);
            }
                        // IPv6 on the interface only when the exit can carry it. With
                        // fd00::2 + ::/0 advertised, every app lookup asked for AAAA and
                        // connected to the v6 literal first — which a v4-only exit rejects
                        // as "administratively prohibited". No v6 address or route makes
                        // Android treat the VPN as v4-only and AI_ADDRCONFIG suppress AAAA.
            if (!sessionPsiphonExit) {
                builder.addAddress("fd00::2", 128);
                if (excludePrivate) {
                    addRoutes(builder, PUBLIC_V6_ROUTES);
                } else {
                    builder.addRoute("::", 0);
                }
            }
            configureSplitTunnel(builder);
            configureTunDns(builder);

            for (int attempt = 1; ; attempt++) {
                ParcelFileDescriptor pfd = builder.establish();
                if (pfd != null) {
                    // Re-check under the same lock as teardown: establish() can
                    // block, and a Disconnect landing in that window would
                    // otherwise leave a live PFD behind a session that is
                    // already over — or be missed by the teardown that ran
                    // between the check and the store, leaving the interface
                    // up with nothing holding it.
                    synchronized (tunLock) {
                        if (shuttingDown || pendingSessionGen != cleanupGeneration.get()) {
                            closeQuiet(pfd);
                            Log.w(TAG, "establishTunNow: session went stale while establishing");
                            return TUN_FD_STALE;
                        }
                        vpnInterface = pfd;
                        return pfd.getFd();
                    }
                }
                // Consent missing is not a race: retrying asks the system the
                // same question, and only the user can answer it.
                if (VpnService.prepare(this) != null) {
                    Log.e(TAG, "establishTunNow: VPN permission is not granted"
                            + " (another VPN took the slot); it must be granted again");
                    return TUN_FD_REVOKED;
                }
                if (attempt >= TUN_ESTABLISH_ATTEMPTS) {
                    Log.e(TAG, "establishTunNow: another VPN is holding the slot after "
                            + attempt + " attempts");
                    return TUN_FD_OCCUPIED;
                }
                if (tunSessionStale()) {
                    Log.w(TAG, "establishTunNow: session ended while waiting for the slot");
                    return TUN_FD_STALE;
                }
                try {
                    Thread.sleep(TUN_ESTABLISH_RETRY_MS);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return TUN_FD_STALE;
                }
            }
        } catch (Throwable t) {
            Log.e(TAG, "establishTunNow failed: " + t);
            return TUN_FD_FAILED;
        }
    }

    /**
     * Publish a descriptor up front.
     *
     * Unused by the normal connect path, which defers creation to
     * establishTunNow(). Kept for callers that already hold an interface.
     */
    private static native void nativeSetTunFd(int fd);
    // Hands this VpnService to the native side so Psiphon's own sockets can be
    // excluded from the tunnel via protect(fd).
    private native void nativeRegisterVpnService();
    private native void nativeUnregisterVpnService();
    public static native long[] nativeGetTrafficStats();

    public static boolean disconnectNow() {
        FCAEVpnService current = instance;
        if (current == null) return false;
        synchronized (current) {
            boolean owns = current.running || current.uiConnecting || current.vpnPaused
                    || current.engineOpInFlight || current.vpnThread != null
                    || current.vpnInterface != null;
            if (!owns) return false;
            current.requestDisconnect();
            return true;
        }
    }

    public static boolean disconnectIfCurrent(long generation) {
        FCAEVpnService current = instance;
        if (current == null) return false;
        synchronized (current) {
            if (generation != sGeneration.get()) return false;
            current.fullShutdown(true);
            return true;
        }
    }

    public static boolean ownsSession() {
        FCAEVpnService current = instance;
        if (current == null) return false;
        return current.running || current.uiConnecting || current.vpnPaused
                || current.engineOpInFlight || current.vpnThread != null
                || current.vpnInterface != null;
    }

    /**
     * A session is up or coming up. Narrower than ownsSession(), which also
     * reports a teardown in flight — in that window a connect tap must stay a
     * connect rather than read as "something is running".
     */
    static boolean protectPsiphonSocket(int fd) {
        FCAEVpnService current = instance;
        if (current == null || !ownsSession()) return true;
        try { return current.protect(fd); }
        catch (Throwable error) { return false; }
    }

    public static boolean sessionActive() {
        FCAEVpnService current = instance;
        if (current == null) return false;
        return current.running || current.uiConnecting || current.vpnPaused
                || current.vpnThread != null;
    }

    public static boolean publishCurrentState() {
        FCAEVpnService current = instance;
        if (current == null || !sessionActive()) return false;
        if (Looper.myLooper() == Looper.getMainLooper()) current.notifyUi();
        else current.handler.post(current::notifyUi);
        return true;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        sessionWakeLock = new SessionWakeLock(this, "tun");
        ProxyNotification.clearLegacyPsiphonNotification(this);
        instance = this;

        // The status notification must not wait for the native libraries
        // below: post it the moment the service spawns so a connect click
        // surfaces it immediately. This also satisfies the
        // startForegroundService obligation for every command the UI sends
        // (including region refreshes).
        notification = new VpnNotification(this);
        startFg(notification.build(VpnNotification.zeroTrafficText(),
                VpnNotification.BUTTONS_RUNNING), false);

        // An existing engine may survive service recreation and still needs
        // its protect callback rebound. A cold start must not load the native
        // libraries until the replay command has painted its connecting state.
        if (NativeEngine.Loaded.value && !ProxyNotification.sessionActive()) initializeNative();

        handler = new Handler(Looper.getMainLooper());
        android.content.IntentFilter psiphonFilter = new android.content.IntentFilter();
        psiphonFilter.addAction(PsiphonTunnelService.BROADCAST_READY);
        psiphonFilter.addAction(PsiphonTunnelService.BROADCAST_STATS);
        psiphonFilter.addAction(PsiphonTunnelService.BROADCAST_FAILED);
        androidx.core.content.ContextCompat.registerReceiver(this, psiphonStatsReceiver,
                psiphonFilter, androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_REPLAY.equals(intent.getAction())) {
            boolean current = WidgetActions.consume(this, intent);
            if (!current || sessionActive() || ProxyNotification.sessionActive()) {
                VpnWidgetProvider.refreshControls(this);
                if (ownsSession()) return START_STICKY;
                notification.dismiss();
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf(startId);
                return START_NOT_STICKY;
            }
        }
        if (replayLoading) {
            String action = intent != null ? intent.getAction() : null;
            if (ACTION_DISCONNECT.equals(action) || ACTION_STOP.equals(action)) {
                cancelReplayLoading(ACTION_DISCONNECT.equals(action));
                return START_NOT_STICKY;
            }
            if (ACTION_START.equals(action) || ACTION_PSIPHON_START.equals(action)) {
                replayDeferredStart = new Intent(intent);
                replayLoadStartId = startId;
            } else if (ACTION_REPLAY.equals(action)) {
                replayLoadStartId = startId;
            } else if (ACTION_PSIPHON_REGIONS.equals(action)) {
                PsiphonTunnelService.startBound(this,
                        new Intent(this, PsiphonTunnelService.class)
                                .setAction(PsiphonTunnelService.ACTION_REGIONS));
            }
            return START_STICKY;
        }
        // Non-replay starts preserve the existing registration behavior.
        if (intent == null || !ACTION_REPLAY.equals(intent.getAction())) initializeNative();
        if (intent != null && intent.getAction() != null) {
            switch (intent.getAction()) {
                case ACTION_STOP:
                    // Latched here as well as at the caller: all three surfaces
                    // send this and each deserves the same flinch-free display.
                    boolean fromNotification = intent.getBooleanExtra(EXTRA_FROM_NOTIFICATION, false);
                    if (fromNotification) {
                        notificationPause = true;
                        if (notification != null) {
                            try {
                                startFg(notification.build(sessionTrafficText(),
                                        VpnNotification.BUTTONS_PAUSED));
                            } catch (Exception ignored) {}
                        }
                        if (vpnPaused) return START_STICKY;
                    }
                    handler.removeCallbacks(connectWatchdog);
                    SessionState.command(SessionState.Command.PAUSE);
                    // The shade has no live poll. Paint the held session now,
                    // with the readings it already has, so Stop is not a blank
                    // frame while pauseVpn() closes the interface.
                    if (fromNotification) SessionState.markPause(this, true);
                    requestPause();
                    return START_STICKY;

                case ACTION_DISCONNECT:
                    requestDisconnect();
                    return START_NOT_STICKY;

                case ACTION_PSIPHON_START:
                    if (!requireNativeEngine(startId)) return START_NOT_STICKY;
                    ProcessExit.cancel();
                    armConnectWatchdog();
                    pendingPsiphonStart = new Intent(intent);
                    preparePsiphonConnect(intent);
                    PsiphonTunnelService.startBound(this,
                            new Intent(this, PsiphonTunnelService.class)
                                    .setAction(PsiphonTunnelService.ACTION_START)
                                    .putExtras(intent)
                                    .putExtra(PsiphonTunnelService.EXTRA_OWNER,
                                            PsiphonTunnelService.OWNER_VPN));
                    return START_STICKY;

                case ACTION_PSIPHON_REGIONS:
                    PsiphonTunnelService.startBound(this,
                            new Intent(this, PsiphonTunnelService.class)
                                    .setAction(PsiphonTunnelService.ACTION_REGIONS));
                    // onCreate's foreground post satisfied the
                    // startForegroundService obligation; with nothing to
                    // show, drop it instead of leaving a zeroed status
                    // notification behind.
                    if (!running && !uiConnecting && vpnThread == null
                            && !vpnPaused && !engineOpInFlight) {
                        notification.dismiss();
                        stopForeground(STOP_FOREGROUND_REMOVE);
                        stopSelf();
                    }
                    return START_STICKY;

                case ACTION_REPLAY:
                    if (replayHandedOff) {
                        replayHandoffStartId = startId;
                        return START_NOT_STICKY;
                    }
                    if (sessionActive()) return START_STICKY;
                    if (ProxyNotification.sessionActive()) {
                        notification.dismiss();
                        stopForeground(STOP_FOREGROUND_REMOVE);
                        stopSelf(startId);
                        return START_NOT_STICKY;
                    }
                    ProcessExit.cancel();
                    VpnTileService.Companion.clearPendingExit(this);
                    // A reconnect supersedes any pending remote-exit request.
                    killProcessOnCleanup = false;
                    remoteDisconnect = false;
                    shuttingDown = false;
                    uiConnecting = true;
                    SessionState.command(SessionState.Command.CONNECT);
                    SessionState.markConnecting(this, recalledMode(this));
                    replayLoading = true;
                    replayLoadStartId = startId;
                    final long loadGeneration = ++replayLoadGeneration;
                    Thread loader = new Thread(() -> {
                        boolean available;
                        try {
                            available = NativeEngine.ensureLoaded();
                        } catch (Throwable error) {
                            Log.e(TAG, "replay native load failed", error);
                            available = false;
                        }
                        final boolean loaded = available;
                        handler.post(() -> {
                            if (instance != this || !replayLoading || loadGeneration != replayLoadGeneration) return;
                            replayLoading = false;
                            handler.removeCallbacks(replayLoadWatchdog);
                            Intent deferred = replayDeferredStart;
                            replayDeferredStart = null;
                            if (!loaded) {
                                failReplay(replayLoadStartId, "VPN engine unavailable. Open FCAE VPN for details.");
                                return;
                            }
                            if (deferred != null) onStartCommand(deferred, 0, replayLoadStartId);
                            else continueReplay(replayLoadStartId);
                        });
                    }, "FCAE-ReplayLoader");
                    try {
                        loader.start();
                        handler.postDelayed(replayLoadWatchdog, 60000L);
                    } catch (Throwable error) {
                        Log.e(TAG, "could not start replay loader", error);
                        replayLoading = false;
                        failReplay(startId, "VPN engine unavailable. Open FCAE VPN for details.");
                    }
                    return START_STICKY;

                case ACTION_START:
                    if (!requireNativeEngine(startId)) return START_NOT_STICKY;
                    notificationPause = false;
                    // Resume and connect look the same on the wire and are not
                    // the same thing on screen: only the connect may show the
                    // dialing state.
                    armConnectWatchdog();
                    SessionState.command(vpnPaused
                            ? SessionState.Command.RESUME
                            : SessionState.Command.CONNECT);
                    requestStart(intent);
                    return START_STICKY;
            }
        }

        // An unknown action is never a command. Removing the app from
        // recents redelivers the launcher's base intent (action MAIN) to
        // every started service of the package; that must not flip a live,
        // paused or connecting session to "Ready".
        if (running || uiConnecting || vpnThread != null || engineOpInFlight || vpnPaused) {
            updateNotification();
            return START_STICKY;
        }

        showReady();
        return START_STICKY;
    }

    private void failReplay(int startId, String message) {
        Log.e(TAG, message);
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
        uiConnecting = false;
        SessionState.command(SessionState.Command.NONE);
        SessionState.markIdle(this);
        notification.dismiss();
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf(startId);
    }

    private void cancelReplayLoading(boolean remoteDisconnect) {
        replayLoading = false;
        ++replayLoadGeneration;
        replayDeferredStart = null;
        handler.removeCallbacks(replayLoadWatchdog);
        uiConnecting = false;
        SessionState.command(SessionState.Command.NONE);
        SessionState.markIdle(this);
        notification.dismiss();
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
        if (remoteDisconnect) {
            PsiphonTunnelService.stopForExit(this);
            ProcessExit.request(this, true);
        }
    }

    private void continueReplay(int startId) {
        if (!requireNativeEngine(startId)) return;
        Intent recalled = recalledSession(this);
        if (recalled == null || !recalled.hasExtra("protocol")) {
            failReplay(startId, "Open FCAE VPN and check your settings before connecting.");
            return;
        }
        if (recalled.getIntExtra("mode", 1) == 0) {
            SessionState.markConnecting(this, 0);
            replayHandedOff = true;
            replayHandoffStartId = startId;
            replayHandoffToken = replayTokens.incrementAndGet();
            Intent proxy = new Intent(this, ProxyNotification.class)
                    .setAction(ProxyNotification.ACTION_START)
                    .putExtras(recalled)
                    .putExtra(EXTRA_REPLAY_HANDOFF, replayHandoffToken);
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    startForegroundService(proxy);
                } else {
                    startService(proxy);
                }
            } catch (RuntimeException error) {
                Log.e(TAG, "proxy replay could not start", error);
                finishProxyReplay(replayHandoffToken, false);
                return;
            }
            handler.removeCallbacks(replayHandoffWatchdog);
            handler.postDelayed(replayHandoffWatchdog, 15000L);
            return;
        }
        // The slot is asked for in requestStart(), which every connect path
        // shares: one gate, one behaviour, whatever started this session. A
        // replay that meets a slot another VPN took therefore ends on the
        // consent notice rather than here, and the tap on it connects again
        // from the top -- the recorded session below is left untouched, so that
        // connect starts the same configuration this replay would have.
        notificationPause = false;
        armConnectWatchdog();
        SessionState.command(SessionState.Command.CONNECT);
        requestStart(recalled);
    }

    private boolean initializeNative() {
        if (nativeReady) return true;
        if (!NativeEngine.ensureLoaded()) return false;
        try {
            nativeRegisterVpnService();
            nativeReady = true;
            return true;
        } catch (Throwable t) {
            Log.e(TAG, "native register failed", t);
            return false;
        }
    }

    /** Stop and remove this owner when JNI could not be loaded. */
    private boolean requireNativeEngine(int startId) {
        if (initializeNative()) return true;
        String detail = NativeEngine.nativeLoadFailure();
        Log.e(TAG, "refusing VPN start: native engine is unavailable"
                + (detail.isEmpty() ? "" : " (" + detail + ")"));
        Toast.makeText(this, "VPN engine unavailable. Open FCAE VPN for details.", Toast.LENGTH_LONG).show();
        handler.removeCallbacks(connectWatchdog);
        uiConnecting = false;
        replayHandedOff = false;
        SessionState.command(SessionState.Command.NONE);
        SessionState.markIdle(this);
        notification.dismiss();
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf(startId);
        return false;
    }

    /**
     * Notification / UI command: Stop. Highest priority after Disconnect.
     * Cancels a queued Start; if a start is in flight the generation bump
     * in pauseVpn() makes that worker exit.
     */
    private void requestPause() {
        synchronized (cmdLock) {
            queuedStart = null;
        }
        pauseVpn();
    }

    /** Notification, widget and tile Disconnect end the service and process. */
    private void requestDisconnect() {
        if (replayLoading) {
            cancelReplayLoading(true);
            return;
        }
        handler.removeCallbacks(connectWatchdog);
        SessionState.command(SessionState.Command.DISCONNECT);
        synchronized (cmdLock) {
            queuedStart = null;
        }
        remoteDisconnect = true;
        handler.removeCallbacks(replayHandoffWatchdog);
        replayHandedOff = false;
        killProcessOnCleanup = true;
        if (shuttingDown) {
            scheduleProcessKill();
            return;
        }
        // On non-Psiphon protocols connecting defers Builder.establish()
        // until SOCKS is up, so vpnInterface is often still null; a Psiphon
        // exit raises it up front. Either way fullShutdown() invalidates the
        // session so a late establishTunNow cannot leave a TUN up after
        // notification Disconnect.
        if (vpnInterface == null && vpnThread == null && !running
                && !engineOpInFlight && !uiConnecting) {
            handler.removeCallbacks(statsRunnable);
            notification.dismiss();
            stopForeground(STOP_FOREGROUND_REMOVE);
            // A batch of commands can arrive while the latch still holds a
            // phase (connect then disconnect, say). Dropping it first is what
            // lets this honest frame through.
            SessionState.command(SessionState.Command.NONE);
            SessionState.markIdle(this);
            stopSelf();
            try {
                PsiphonTunnelService.stopForExit(this);
            } catch (Throwable ignored) {}
            // Already nothing running: stop Psiphon as well, then exit.
            scheduleProcessKill();
            return;
        }
        fullShutdown();
    }

    /**
     * Notification / UI command: Start. If a stop is still joining the
     * engine, queue this until that cleanup returns — never start on top
     * of an aborting warp-in-warp task.
     */
    private synchronized void requestStart(Intent intent) {
        if (!nativeReady || !NativeEngine.ensureLoaded()) {
            Log.e(TAG, "start ignored: native engine is unavailable");
            showReady();
            return;
        }
        Intent src = intent;
        if (src == null || !src.hasExtra("protocol")) {
            src = recalledStart();
            if (src == null && !getSharedPreferences(PREFS_LAST, MODE_PRIVATE).getBoolean("blocked", false)) {
                src = lastStartIntent;
            }
        }
        if (src == null || !src.hasExtra("protocol")) {
            showReady();
            return;
        }
        ProcessExit.cancel();
        lastStartIntent = new Intent(src);
        rememberStart(lastStartIntent);

        // Only a TUN session needs the slot, and only a TUN session can lose it.
        // Checked for every entry point -- notification Start, widget, tile,
        // replay -- because they all land here, and none of them had a way to
        // reach the consent dialog on its own.
        if (lastStartIntent.getIntExtra("mode", 1) != 0 && vpnConsentMissing()) {
            endStartForVpnConsent();
            return;
        }

        sessionWakeLock.acquire();
        synchronized (cmdLock) {
            if (vpnPaused) {
                if (engineOpInFlight) {
                    queuedStart = lastStartIntent;
                    Log.i(TAG, "Start queued until TUN pause finishes");
                    uiConnecting = true;
                    notification.show(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_CONNECTING);
                    startFg(notification.build(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_CONNECTING));
                    notifyUi();
                    return;
                }
                engineOpInFlight = true;
                resumeVpn();
                return;
            }
            if (engineOpInFlight || running) {
                if (running) {
                    Log.i(TAG, "Start ignored: tunnel already up");
                    return;
                }
                queuedStart = lastStartIntent;
                Log.i(TAG, "Start queued until current stop finishes");
                shuttingDown = false;
                killProcessOnCleanup = false;
                remoteDisconnect = false;
                uiConnecting = true;
                notification.show(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_CONNECTING);
                startFg(notification.build(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_CONNECTING));
                notifyUi();
                return;
            }
        }
        // A Psiphon session's engine attaches to the Psiphon service's SOCKS listener and
        // would dial a port nobody holds, so dial Psiphon first; its READY arm
        // patches the live ports into this session and re-enters here. Same
        // order the UI's connect click uses.
        if (lastStartIntent.getIntExtra("backend", 0) == 1
                && !PsiphonTunnelService.hasActiveBinding()) {
            pendingPsiphonStart = new Intent(lastStartIntent);
            preparePsiphonConnect(pendingPsiphonStart);
            PsiphonTunnelService.startBound(this,
                    new Intent(this, PsiphonTunnelService.class)
                            .setAction(PsiphonTunnelService.ACTION_START)
                            .putExtras(lastStartIntent)
                            .putExtra(PsiphonTunnelService.EXTRA_OWNER,
                                    PsiphonTunnelService.OWNER_VPN));
            return;
        }
        // Claim the engine slot only for a start that runs an engine: the
        // Psiphon-first path above leaves it free for the READY arm.
        synchronized (cmdLock) {
            engineOpInFlight = true;
        }
        startVpn(lastStartIntent);
    }

    private void showReady() {
        if (!running && !vpnPaused && vpnThread == null && sessionWakeLock != null)
            sessionWakeLock.release();
        uiConnecting = false;
        notification.show(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_PAUSED);
        startFg(notification.build(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_PAUSED));
    }

    private synchronized void finishEngineOp() {
        Intent next;
        boolean resumePaused;
        synchronized (cmdLock) {
            engineOpInFlight = false;
            next = queuedStart;
            queuedStart = null;
            resumePaused = vpnPaused && next != null;
        }
        if (next != null && !shuttingDown) {
            Log.i(TAG, resumePaused
                    ? "Running queued Start as TUN resume"
                    : "Running queued Start from notification");
            synchronized (cmdLock) {
                engineOpInFlight = true;
            }
            if (resumePaused) {
                resumeVpn();
            } else {
                startVpn(next);
            }
        }
    }

    /** Watch a fresh dial; cancelled by any command that ends it. */
    private void armConnectWatchdog() {
        handler.removeCallbacks(connectWatchdog);
        handler.postDelayed(connectWatchdog, CONNECT_WATCHDOG_MS);
    }

    public static boolean hasChain(Intent session) {
        return session != null && NativeEngine.sessionChainTransports(session).length > 0;
    }

    public static int finalBackend(Intent session) {
        if (session == null) return 0;
        final int[] chain = NativeEngine.sessionChainTransports(session);
        if (chain.length > 0) {
            final int transport = chain[chain.length - 1];
            return transport == 5 ? 1 : transport == 10 ? 2 : 0;
        }
        return session.getIntExtra("backend", 0);
    }

    public static boolean routeIncludesPsiphon(Intent session) {
        if (session == null) return false;
        if (session.getIntExtra("backend", 0) == 1) return true;
        for (int transport : NativeEngine.sessionChainTransports(session)) {
            if (transport == 5) return true;
        }
        return false;
    }

    private void preparePsiphonConnect(Intent intent) {
        if (running || vpnThread != null) return;
        sessionWakeLock.acquire();
        disconnectFromUi = false;
        remoteDisconnect = false;
        killProcessOnCleanup = false;
        sessionEpoch.incrementAndGet();
        // Same connect-window reset startVpn() performs: invalidate anything
        // still tearing down from a previous session and claim this one.
        vpnPaused = false;
        shuttingDown = false;
        running = false;
        uiConnecting = true;
        sessionPsiphonExit = finalBackend(intent) == 1;
        sessionTunMtu = Math.max(1280, Math.min(9000,
                intent.getIntExtra("tunMtu", 1500)));
        pendingSessionGen = cleanupGeneration.incrementAndGet();
        notification.show(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_CONNECTING);
        startFg(notification.build(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_CONNECTING));
        // No notifyUi() here on purpose: the connecting broadcast starts
        // MainActivity's engine poll, and no engine exists yet — the poll
        // would read state 0 and flash DISCONNECTED for the whole dial.
        // The activity already shows CONNECTING from the click; READY and
        // the start worker's own broadcasts take it from there.
    }

    private synchronized void startVpn(Intent intent) {
        disconnectFromUi = false;
        remoteDisconnect = false;
        killProcessOnCleanup = false;
        sessionEpoch.incrementAndGet();
        final int tunMtu = intent.getIntExtra("tunMtu", 1500);
        if (tunMtu < 1280 || tunMtu > 9000) {
            Log.e(TAG, "Invalid TUN MTU: " + tunMtu);
            if (sessionWakeLock != null) sessionWakeLock.release();
            synchronized (cmdLock) { engineOpInFlight = false; }
            showReady();
            return;
        }

        sGeneration.incrementAndGet();
        // The worker validates this after every slow step (establish,
        // nativeStart): a disconnect/pause/new connect that lands in the
        // connect window must not be overridden by a late "running=true".
        final long sessionGen = cleanupGeneration.incrementAndGet();
        vpnPaused = false;
        shuttingDown = false;
        uiConnecting = true;

        running = false;

        // The previous session is stopped on the worker thread below, NOT
        // here. startVpn() runs on the main thread (onStartCommand), and
        // nativeStop schedules reaping; nativeStart enforces the cleanup
        // barrier and may wait. Keep the command queue off the main thread.
        final ParcelFileDescriptor oldPfd;
        synchronized (tunLock) {
            oldPfd = vpnInterface;
            vpnInterface = null;
        }

        rememberStart(intent);
        notification.show(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_CONNECTING);
        startFg(notification.build(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_CONNECTING));
        notifyUi();

        final int protocol    = intent.getIntExtra("protocol", 0);
        // Mode is protocol-independent: a selected TUN session is always
        // FCAE_MODE_TUN, including Tor, Psiphon, and every Aether protocol.
        final int mode        = intent.getIntExtra("mode", 1) == 1 ? 1 : 0;
        final int scanMode    = intent.getIntExtra("scanMode", 0);
        final int ipVersion   = intent.getIntExtra("ipVersion", 10);
        final boolean quick   = intent.getBooleanExtra("quickReconnect", false);
        final boolean h2      = intent.getBooleanExtra("h2Enabled", true);
        final boolean ech     = intent.getBooleanExtra("echEnabled", true);
        final boolean fragment = intent.getBooleanExtra("fragmentEnabled", false);
        final int fragMinSize  = intent.getIntExtra("fragMinSize", 16);
        final int fragMaxSize  = intent.getIntExtra("fragMaxSize", 32);
        final int fragMinDelay = intent.getIntExtra("fragMinDelay", 2);
        final int fragMaxDelay = intent.getIntExtra("fragMaxDelay", 10);
        final boolean lan     = intent.getBooleanExtra("lanSharing", false);
        final int socks       = intent.getIntExtra("socksPort", 1819);
        final int http        = mode == 1 && !intent.getBooleanExtra("tunHttpEnabled", false)
                ? 0 : intent.getIntExtra("httpPort", 1820);
        final int socksPortForMode = socks;
        final String noize    = intent.getStringExtra("noizeProfile");
        final String peer     = intent.getStringExtra("forcePeer");
        final String cfg      = intent.getStringExtra("configPath");
        final String sni      = intent.getStringExtra("sni");
        final String cfgPath  = (cfg == null || cfg.isEmpty()) ? "aether.toml" : cfg;
        final String sniVal   = (sni == null) ? "" : sni;
        final String echDns        = orEmpty(intent.getStringExtra("echDns"));
        final String echDomain     = orEmpty(intent.getStringExtra("echDomain"));
        final String goolInner     = orEmpty(intent.getStringExtra("goolInner"));
        final String tlsCiphers    = orEmpty(intent.getStringExtra("tlsCiphers"));
        final String apiAddress    = orEmpty(intent.getStringExtra("apiAddress"));
        final String apiHost       = orEmpty(intent.getStringExtra("apiHost"));
        final String apiSni        = orEmpty(intent.getStringExtra("apiSni"));
        final String exitLoc       = orEmpty(intent.getStringExtra("exitLoc"));
        final String tls13Ciphers  = orEmpty(intent.getStringExtra("tls13Ciphers"));
        final String tlsGroups     = orEmpty(intent.getStringExtra("tlsGroups"));
        final String tlsKeyShares  = orEmpty(intent.getStringExtra("tlsKeyShares"));
        final String tlsSigalgs    = orEmpty(intent.getStringExtra("tlsSigalgs"));
        final String tlsCertCompression = orEmpty(intent.getStringExtra("tlsCertCompression"));
        final String tlsAlps       = orEmpty(intent.getStringExtra("tlsAlps"));
        final String tlsTrustAnchors = orEmpty(intent.getStringExtra("tlsTrustAnchors"));
        final String tlsServerPadding = orEmpty(intent.getStringExtra("tlsServerPadding"));
        final boolean tlsVerify     = intent.getBooleanExtra("tlsVerify", false);
        final boolean disableGrease = intent.getBooleanExtra("disableGrease", false);
        final boolean enableGreaseSigalgs = intent.getBooleanExtra("enableGreaseSigalgs", false);
        final boolean enableEchGrease = intent.getBooleanExtra("enableEchGrease", false);
        final boolean disableOcspStapling = intent.getBooleanExtra("disableOcspStapling", false);
        final boolean disableSct = intent.getBooleanExtra("disableSct", false);
        final boolean disableSessionTicket = intent.getBooleanExtra("disableSessionTicket", false);
        final boolean disableExtensionPermutation = intent.getBooleanExtra("disableExtensionPermutation", false);
        final boolean fragmentSni   = intent.getBooleanExtra("fragmentSni", false);
        final String handshakeVia   = orEmpty(intent.getStringExtra("handshakeVia"));
        final String nat64          = orEmpty(intent.getStringExtra("nat64"));
        final String engineConfigDir = orEmpty(intent.getStringExtra("engineConfigDir"));
        final boolean aetherInsecure = intent.getBooleanExtra("aetherInsecure", false);
        final String upstreamProxy = orEmpty(intent.getStringExtra("upstreamProxy")).trim();
        final int[] chainTransports = NativeEngine.sessionChainTransports(intent);
        // Saved Xray/sing-box configs: the library document that the
        // protocol-list positions above point into, and the entry the main
        // protocol runs.
        final String coreConfigs = orEmpty(intent.getStringExtra("coreConfigs"));
        // Preserve dangling references so native validation refuses the route.
        final String coreConfigId = orEmpty(intent.getStringExtra("coreConfigId"));
        final String firefoxAccountId = orEmpty(intent.getStringExtra("firefoxAccountId"));
        final String firefoxLocation = orEmpty(intent.getStringExtra("firefoxLocation"));
        final String firefoxServer = orEmpty(intent.getStringExtra("firefoxServer"));
        final String firefoxTransport = orEmpty(intent.getStringExtra("firefoxTransport"));
        final String noizeVal = (noize == null || noize.isEmpty()) ? "balanced" : noize;
        final String peerVal  = (peer == null) ? "" : peer;
        final int sysProfile  = intent.getIntExtra("sysProfile", 0);
        final String teamName  = intent.getStringExtra("teamName");
        final String accessTok = intent.getStringExtra("accessToken");
        final String accessEm  = intent.getStringExtra("accessEmail");
        final String routesI   = intent.getStringExtra("routesInline");
        final int torMode      = intent.getIntExtra("torMode", 0);
        final int torBridges   = intent.getIntExtra("torBridges", 0);
        final String torLines  = intent.getStringExtra("torBridgeLines");
        final String torLinesV = (torLines == null) ? "" : torLines;
        final int engineLog    = intent.getIntExtra("engineLog", 3);
        final int coreLog      = intent.getIntExtra("coreLog", 0);
        final int backend = intent.getIntExtra("backend", 0);
        // 0 = defer to the engine default (config.rs DEFAULT_TOR_SOCKS_PORT);
        // MainActivity sends 0 when the field still holds the default.
        final int torSocksPort = intent.getIntExtra("torSocksPort", 0);
        sessionTunMtu = tunMtu;
        final int tunTcpSndbuf = intent.getIntExtra("tunTcpSndbuf", 256000);
        final int tunTcpRcvbuf = intent.getIntExtra("tunTcpRcvbuf", 256000);
        final boolean tunTcpAutoTuning = intent.getBooleanExtra("tunTcpAutoTuning", false);
        // tun2socks data-plane log level (FcaeT2sLog); 0 = silent.
        final int t2sLog = intent.getIntExtra("t2sLog", 0);
        // TUN data-plane engine (FCAE_TUN_ENGINE_*): 0 = tun2socks, 1 = zeptun,
        // 2 = hev-socks5-tunnel.
        final int tunEngine = intent.getIntExtra("tunEngine", 0);
        final int torHttpPort = intent.getIntExtra("torHttpPort", 0);
        final boolean throughPsiphon = intent.getBooleanExtra("psiphonThroughTunnel", false);
        final boolean psiphonInRoute = routeIncludesPsiphon(intent);
        final String psiphonCfg    = intent.getStringExtra("psiphonConfig");
        final String psiphonRegion = intent.getStringExtra("psiphonRegion");
        final String psiphonCfgV    = (psiphonCfg == null) ? "" : psiphonCfg;
        final String psiphonRegionV = (psiphonRegion == null) ? "" : psiphonRegion;
        final int psiphonSocks = intent.getIntExtra("psiphonSocksPort", 0);
        final int psiphonHttp  = intent.getIntExtra("psiphonHttpPort", 0);
        // Only the last hop supplies session DNS policy and traffic counters.
        // A Psiphon carrier or intermediate still uses the native final exit's
        // counters, even though its Psiphon service remains bound for attach supervision.
        sessionPsiphonExit = finalBackend(intent) == 1;
        final String teamVal   = (teamName == null) ? "" : teamName;
        final String tokenVal  = (accessTok == null) ? "" : accessTok;
        final String emailVal  = (accessEm == null) ? "" : accessEm;
        final String routesVal = "";
        final String routesIVal = (routesI == null) ? "" : routesI;

        final Runnable startup = () -> {
            try {
                if (sessionGen != cleanupGeneration.get() || shuttingDown) {
                    closeQuiet(oldPfd);
                    return;
                }
                // Stop any previous session and release its descriptor before
                // building a new interface. Blocking is fine here -- this is
                // the worker thread, not the main thread -- but release the
                // device first so the old interface is gone before
                // Builder.establish() creates the new one; otherwise the two
                // overlap and the system briefly routes through a TUN whose
                // backend has already been cancelled.
                try { NativeEngine.nativeStopBegin(); } catch (Exception ignored) {}
                closeQuiet(oldPfd);
                try { NativeEngine.nativeStop(); } catch (Exception ignored) {}

                pendingSessionGen = sessionGen;

                NativeEngine.nativeInit();
                try {
                    // tun2socks runs IN-PROCESS: its Go code is linked into
                    // libfcae_go_bridge.so, which the dynamic linker loads
                    // alongside libfcaevpn_native.so. There is no tun2socks
                    // binary to locate or execute any more, and the TUN fd is
                    // supplied on demand by establishTunNow().
                    NativeEngine.nativeSetNativeLibDir(getApplicationInfo().nativeLibraryDir);
                } catch (Exception ignored) {}

                // The UI's TUN DNS servers (the same prefs configureTunDns
                // reads for the builder) also feed the core: the in-tunnel
                // Psiphon gateway then queries THESE resolvers. Blanks
                // collapse to "" so the core keeps its defaults.
                final android.content.SharedPreferences dnsPrefs =
                    getSharedPreferences(PREFS_MAIN, MODE_PRIVATE);
                String dnsV4 = dnsPrefs.getString("tunDnsV4", DEFAULT_TUN_DNS_V4);
                // Same v4-only rule as configureTunDns(): the resolver list
                // fed to the core must not name a v6 resolver that a v4-only
                // exit cannot carry.
                String dnsV6 = sessionPsiphonExit
                    ? null
                    : dnsPrefs.getString("tunDnsV6", DEFAULT_TUN_DNS_V6);
                StringBuilder dnsSb = new StringBuilder();
                if (dnsV4 != null && !dnsV4.trim().isEmpty()) dnsSb.append(dnsV4.trim());
                if (dnsV6 != null && !dnsV6.trim().isEmpty()) {
                    if (dnsSb.length() > 0) dnsSb.append(',');
                    dnsSb.append(dnsV6.trim());
                }
                final String tunDnsCfgV = dnsSb.toString();

                boolean ok = NativeEngine.nativeStart(
                    protocol, mode, lan, scanMode,
                    ipVersion, quick, noizeVal,
                    fragment, fragMinSize, fragMaxSize, fragMinDelay, fragMaxDelay,
                    socksPortForMode, http,
                    peerVal, cfgPath, h2, ech,
                    sniVal, sysProfile,
                    teamVal, tokenVal, emailVal, routesVal, routesIVal,
                    torMode, torBridges, torLinesV, engineLog,
                    backend, torSocksPort, torHttpPort, throughPsiphon,
                    psiphonCfgV, psiphonRegionV, psiphonSocks, psiphonHttp,
                    tunTcpSndbuf, tunTcpRcvbuf, tunTcpAutoTuning, t2sLog, tunEngine, tunMtu,
                    tunDnsCfgV,
                    echDns, echDomain, goolInner, tlsCiphers, apiAddress, apiHost, apiSni, exitLoc,
                    tls13Ciphers, tlsGroups, tlsKeyShares, tlsSigalgs, tlsCertCompression, tlsAlps,
                    tlsTrustAnchors, tlsServerPadding,
                    tlsVerify, disableGrease, enableGreaseSigalgs, enableEchGrease, disableOcspStapling,
                    disableSct, disableSessionTicket, disableExtensionPermutation, fragmentSni,
                    handshakeVia, nat64, engineConfigDir, aetherInsecure,
                    upstreamProxy,
                    chainTransports,
                    coreConfigs, coreConfigId,
                    firefoxAccountId, firefoxLocation, firefoxServer, firefoxTransport,
                    coreLog
                );
                if (ok && psiphonInRoute) {
                    // nativeStart creates downstream attach requests. Poll only
                    // after startup has installed the ordered route.
                    PsiphonTunnelService.pollChainedRequest(this);
                }
                if (!ok) {
                    handler.post(() -> {
                        if (sessionGen != cleanupGeneration.get()) return;
                        // The engine can still lose the slot between the check
                        // in requestStart() and establish(), and the message the
                        // session ended with would then be the only trace of it.
                        // The notice outlives this process, so tearing down
                        // stays as complete as it is for any other failure.
                        if (vpnConsentMissing()) VpnNotification.notifyPermissionRequired(this);
                        fullShutdown();
                    });
                    return;
                }

                // The handshake is the long pole: the user can disconnect
                // (app or notification) in the middle of it. If this session
                // went stale, tear the engine down again and exit WITHOUT
                // claiming "running" — the disconnect already broadcast its
                // own state, so no extra notifyUi() here.
                if (sessionGen != cleanupGeneration.get() || shuttingDown) {
                    try { NativeEngine.nativeStopBegin(); } catch (Exception ignored) {}
                    sweepTun();
                    try { NativeEngine.nativeStop(); } catch (Exception ignored) {}
                    return;
                }

                handler.post(() -> {
                    synchronized (FCAEVpnService.this) {
                        if (sessionGen != cleanupGeneration.get() || shuttingDown) return;
                        running = true;
                        uiConnecting = false;
                        synchronized (cmdLock) { engineOpInFlight = false; }
                        updateNotification();
                        handler.post(statsRunnable);
                        notifyUi();
                    }
                });

            } catch (Exception e) {
                Log.e(TAG, "Native startup failed", e);
                handler.post(() -> {
                    if (sessionGen == cleanupGeneration.get()) fullShutdown();
                });
            }
        };

        vpnThread = startup;
        NativeEngine.lifecycleExecutor.execute(startup);
    }

    private static void closeQuiet(ParcelFileDescriptor pfd) {
        if (pfd == null) return;
        try { pfd.close(); } catch (Exception ignored) {}
    }

    /** Whether this service currently holds an established TUN interface. */
    private boolean hasTunInterface() {
        synchronized (tunLock) {
            return vpnInterface != null;
        }
    }

    /** Close any TUN PFD that landed after teardown snapped a null. */
    private void sweepTun() {
        final ParcelFileDescriptor pfd;
        synchronized (tunLock) {
            pfd = vpnInterface;
            vpnInterface = null;
        }
        closeQuiet(pfd);
    }

    /**
     * Whether an engine state means a session exists.
     *
     * 1..4 are provisioning/scanning/connecting/connected and 6 is a tunnel
     * being recovered — a session by any measure. 0 is nothing having run and 5
     * is ERROR, which is where a session that ENDED leaves the engine parked:
     * counting that one as a session is what kept promising owners, a widget and
     * a whole process that a tunnel was still there.
     */
    static boolean engineSessionLive(int state) {
        return state >= 1 && state <= 4 || state == 6;
    }

    /** Stop the session; remote Disconnect requests process exit after native
     *  cleanup, while in-app Disconnect keeps the Activity for reconnection. */
    private synchronized void fullShutdown() {
        fullShutdown(false);
    }

    private synchronized void fullShutdown(boolean fromUi) {
        if (sessionWakeLock != null) sessionWakeLock.release();
        if (fromUi) disconnectFromUi = true;
        notificationPause = false;
        holdConnectedUi = false;
        // The session is over: the next one starts its own measurements, and no
        // sample of this one can be published under it.
        sessionEpoch.incrementAndGet();
        lastPsiphonStats = null;
        sessionPsiphonExit = false;
                // Idempotent: Disconnect, onRevoke and onDestroy can all land for one
                // session, and a second pass would repeat nativeStopBegin/nativeStop
                // ("tun2socks 2 times torn down"). Every field below is cleared by the
                // first pass, so a repeat call has nothing to do.
        if (!disconnectFromUi && !shuttingDown && !FCAEApplication.uiVisibleNow()) {
            killProcessOnCleanup = true;
        }
        if (shuttingDown && !running && vpnThread == null
                && vpnInterface == null) {
            // Nothing left to tear down, so the async completion that normally
            // carries the kill will never run. Do it here or not at all.
            if (killProcessOnCleanup) scheduleProcessKill();
            return;
        }
        sGeneration.incrementAndGet();
        final long myGen = cleanupGeneration.incrementAndGet();
        running = false;
        vpnPaused = false;
        uiConnecting = false;
        shuttingDown = true;
        pendingSessionGen = -1;
        synchronized (cmdLock) {
            queuedStart = null;
            engineOpInFlight = true;
        }
        forgetLiveSession();

        vpnThread = null;
        pendingPsiphonStart = null;
        final ParcelFileDescriptor pfd;
        synchronized (tunLock) {
            pfd = vpnInterface;
            vpnInterface = null;
        }
        lastStartIntent = null;

        // Closing the service-owned fd drops the Android VPN interface
        // immediately. Publish teardown to the user before calling native code:
        // stop-begin can contend with an in-flight start, and the notification
        // must not remain actionable while that control call is delayed.
        closeQuiet(pfd);

        Runnable uiCleanup = () -> {
            handler.removeCallbacks(statsRunnable);
            handler.removeCallbacks(connectWatchdog);
            notifyUi();
            notification.dismiss();
            stopForeground(STOP_FOREGROUND_REMOVE);
            SessionState.markIdle(this);
        };

        if (Looper.myLooper() == Looper.getMainLooper()) {
            uiCleanup.run();
        } else {
            handler.post(uiCleanup);
        }

        // Signal the Psiphon service before the potentially contended
        // native stop path. This is idempotent and also releases its TUN owner.
        PsiphonTunnelService.stopForExit(this);
        try { NativeEngine.nativeStopBegin(); } catch (Exception ignored) {}
        sweepTun();

        NativeEngine.lifecycleExecutor.execute(() -> {
            if (myGen != cleanupGeneration.get()) return;
            try { NativeEngine.nativeStop(); } catch (Exception ignored) {}
            finishTeardown(myGen);
        });
        if (killProcessOnCleanup) scheduleProcessKill();
    }

    /**
     * The tail of a teardown: TUN swept, service stopped, UI told, process
     * ended if the caller asked for it.
     */
    private void finishTeardown(long myGen) {
        sweepTun();
        handler.post(() -> {
            synchronized (FCAEVpnService.this) {
                if (myGen != cleanupGeneration.get()) return;
                final Intent next;
                synchronized (cmdLock) {
                    engineOpInFlight = false;
                    next = queuedStart;
                    queuedStart = null;
                }
                if (next != null) {
                    shuttingDown = false;
                    killProcessOnCleanup = false;
                    remoteDisconnect = false;
                    armConnectWatchdog();
                    requestStart(next);
                    return;
                }
                // The replay loader can outlast teardown. Its foreground owner
                // must remain alive until the saved start can be dispatched.
                if (replayLoading) return;
                stopSelf();
                ProxyNotification.notifyCleanupComplete(this);
                // Queued, not immediate: notifyCleanupComplete's broadcast is
                // already on the main looper's queue and must be delivered
                // before the process disappears.
                if (killProcessOnCleanup) scheduleProcessKill();
            }
        });
        // Activity absence/recreation is not process shutdown. The kill is
        // decided by the caller, never by teardown itself.
    }

        /**
         * A connect that never resolves: a dial can die without publishing a
         * terminal state (killed Psiphon service, lost broadcast), leaving uiConnecting set
         * and the service claiming a session forever. Declares it dead when no
         * engine session, binding or activity exists by the deadline.
         */
    private final Runnable connectWatchdog = () -> {
        synchronized (FCAEVpnService.this) {
            if (!uiConnecting || running || vpnPaused) return;
            if (PsiphonTunnelService.hasActiveBinding()) return;
            int state = 0;
            try { state = NativeEngine.nativeGetState(); } catch (Exception ignored) {}
            if (engineSessionLive(state)) return;
            Log.w(TAG, "connect never resolved (engine state " + state
                    + ") — tearing the session down");
            fullShutdown();
        }
    };

    /**
     * End the process — unless a new session has claimed it since.
     *
     * The kill is posted, and a connect can arrive on the main thread before it
     * runs (a widget Connect right after a Disconnect, a retry): the session
     * generation says whether this process is still the one being torn down.
     */
    private void scheduleProcessKill() {
        final long gen = cleanupGeneration.get();
        final long exitTicket = ProcessExit.currentTicket();
        final boolean remote = remoteDisconnect;
        handler.post(() -> {
            if (gen == cleanupGeneration.get() && ProcessExit.isCurrentTicket(exitTicket)
                    && (remote || !FCAEApplication.uiVisibleNow())) {
                ProcessExit.request(this, remote);
            }
        });
    }

    /**
     * Last resort so nothing of this app survives in the background. Safe from
     * any thread; used once the tunnel and the native engine are already down.
     */
    static void killProcessQuietly() {
        try {
            android.os.Process.killProcess(android.os.Process.myPid());
        } catch (Throwable ignored) {
        }
    }

    private synchronized void pauseVpn() {
        sGeneration.incrementAndGet();
        // Invalidate any in-flight startVpn() session: without this bump a
        // pause landing in the connect window would not stop the worker, and
        // it would resurrect "running" (live TUN) after the pause.
        final long myGen = cleanupGeneration.incrementAndGet();
        // A live session keeps its status word. A dial that never connected
        // does not: Stop there is a cancel, and CONNECTING may stay.
        final boolean wasUp = running || vpnPaused;
        running = false;
        vpnPaused = true;
        uiConnecting = false;
        holdConnectedUi = wasUp;
        pendingSessionGen = -1;
        synchronized (cmdLock) {
            engineOpInFlight = true;
        }

        vpnThread = null;
        pendingPsiphonStart = null;
        final ParcelFileDescriptor pfd;
        synchronized (tunLock) {
            pfd = vpnInterface;
            vpnInterface = null;
        }
        // The fd stays open until the engine's pause flag is set. Closing it
        // first is what made the session report "tunnel dropped" and the
        // status line flinch off CONNECTED and back.

        Runnable uiCleanup = () -> {
            notifyUi();
            updateNotification();
        };

        if (Looper.myLooper() == Looper.getMainLooper()) {
            uiCleanup.run();
        } else {
            handler.post(uiCleanup);
        }

        // TUN data plane only. The session and backend stay up so Start can
        // re-enable the interface without a full reconnect.
        NativeEngine.lifecycleExecutor.execute(() -> {
            if (myGen != cleanupGeneration.get()) {
                handler.post(() -> closeQuiet(pfd));
                return;
            }
            try { NativeEngine.nativePauseTun(); } catch (Exception ignored) {}
            handler.post(() -> {
                closeQuiet(pfd);
                sweepTun();
                if (myGen == cleanupGeneration.get()) finishEngineOp();
            });
        });
    }

    /**
     * Notification Start after Stop: recreate the VpnService interface and
     * re-attach the TUN engine. The backend is already up.
     */
    private synchronized void resumeVpn() {
        if (shuttingDown) {
            synchronized (cmdLock) { engineOpInFlight = false; }
            return;
        }
        if (lastStartIntent == null) {
            Intent recalled = recalledStart();
            if (recalled == null) {
                Log.w(TAG, "resumeVpn: no last session");
                vpnPaused = false;
                synchronized (cmdLock) { engineOpInFlight = false; }
                showReady();
                return;
            }
            Log.w(TAG, "resumeVpn: no last session; falling back to a full start");
            vpnPaused = false;
            startVpn(recalled);
            return;
        }
        sGeneration.incrementAndGet();
        // Start after Stop is not a new dial. uiConnecting would publish
        // CONNECTING and the status line would leave "CONNECTED - TUN"
        // and come back. Hold the word until the interface is up again.
        vpnPaused = false;
        shuttingDown = false;
        uiConnecting = false;
        holdConnectedUi = true;
        pendingSessionGen = cleanupGeneration.get();
        updateNotification();
        try {
            startFg(notification.build(sessionTrafficText(), VpnNotification.BUTTONS_RUNNING));
        } catch (Exception ignored) {}
        notifyUi();

        final Intent fallback = lastStartIntent;
        final long myGen = cleanupGeneration.get();
        NativeEngine.lifecycleExecutor.execute(() -> {
            if (myGen != cleanupGeneration.get() || shuttingDown) return;
            // A pause can land while the connect is still running. Resuming
            // then would raise an interface over a session with no data plane
            // — exactly the TUN-before-connected order this service avoids —
            // so the fast path is for a session that is known live: it reports
            // CONNECTED, or it is paused (only a live session can be). Anything
            // else reconnects, which is connected-first by construction.
            //
            // The pause flag, not the status word, settles the paused case: a
            // paused session is live by construction -- nothing stopped the
            // tunnel that carries it -- while its status word may legitimately
            // have left CONNECTED on a carrier reconnect inside the engine.
            // Reconnecting from here is what made Stop then Start tear the
            // tunnel down and re-dial it.
            boolean sessionPaused = false;
            try { sessionPaused = NativeEngine.nativeTunPaused(); } catch (Exception ignored) {}
            int state = 5;
            try { state = NativeEngine.nativeGetState(); } catch (Exception ignored) {}
            if (!sessionPaused && state != 4) {
                Log.w(TAG, "resumeVpn: session is not connected (state " + state
                        + "); full start");
                handler.post(() -> {
                    if (myGen != cleanupGeneration.get() || shuttingDown) return;
                    holdConnectedUi = false;
                    vpnPaused = false;
                    startVpn(fallback);
                });
                return;
            }
            int fd = establishTunNow();
            if (fd < 0) {
                Log.w(TAG, "resumeVpn: establish failed; full start");
                handler.post(() -> {
                    if (myGen != cleanupGeneration.get() || shuttingDown) return;
                    holdConnectedUi = false;
                    vpnPaused = false;
                    startVpn(fallback);
                });
                return;
            }
            try { nativeSetTunFd(fd); } catch (Exception ignored) {}
            boolean ok = false;
            try { ok = NativeEngine.nativeResumeTun(); } catch (Exception ignored) {}
            if (!ok) {
                Log.w(TAG, "resumeVpn: native resume failed; full start");
                handler.post(() -> {
                    if (myGen != cleanupGeneration.get() || shuttingDown) return;
                    holdConnectedUi = false;
                    vpnPaused = false;
                    startVpn(fallback);
                });
                return;
            }
            handler.post(() -> {
                synchronized (FCAEVpnService.this) {
                    if (myGen != cleanupGeneration.get() || shuttingDown) return;
                    running = true;
                    vpnPaused = false;
                    uiConnecting = false;
                    holdConnectedUi = false;
                    synchronized (cmdLock) { engineOpInFlight = false; }
                    updateNotification();
                    handler.post(statsRunnable);
                    notifyUi();
                }
            });
        });
    }

    private void notifyUi() {
        // The source is the session's own decision, taken at start — never a
        // freshness test on the last sample. See SessionState.stats().
        final boolean psiTelemetry = sessionPsiphonExit;
        final long[] stats = SessionState.stats(lastPsiphonStats, psiTelemetry);
        final SessionState.Phase phase = phase();
        publishedPhase = phase;
        SessionState.publish(this, phase, 1,
                stats[0], stats[1], stats[2], stats[3], (int) stats[4],
                psiTelemetry ? SessionState.SOURCE_PSIPHON : SessionState.SOURCE_ENGINE);
    }

    /**
     * The phase of this session — the one word the user sees, decided here
     * because this service is the only party that knows the state machine.
     *
     * Consumers never re-derive it. Deriving it downstream from running and
     * paused alone is exactly how the widget came to show a dead tunnel as
     * CONNECTED, with no RECONNECTING and no CONNECTING at all.
     */
    private SessionState.Phase phase() {
        if (shuttingDown && !holdConnectedUi) return SessionState.Phase.DISCONNECTED;
        // Stop/Start of a live session never publishes CONNECTING. That frame
        // is what flashed the status line on every surface.
        if (holdConnectedUi) return vpnPaused
                ? SessionState.Phase.PAUSED : SessionState.Phase.CONNECTED;
        if (uiConnecting) return SessionState.Phase.CONNECTING;
        if (vpnPaused) return SessionState.Phase.PAUSED;
        if (!running) return SessionState.Phase.DISCONNECTED;
        int state;
        try {
            state = NativeEngine.nativeGetState();
        } catch (Exception e) {
            state = 4;
        }
        if (state == 6) return SessionState.Phase.RECONNECTING;
        // 0 = the engine has not reported yet, 1..3 = provisioning/scanning/
        // connecting: a session that exists and is not passing traffic yet.
        if (state <= 3) return SessionState.Phase.CONNECTING;
        if (state == 5) return SessionState.Phase.DISCONNECTED;
        // The engine only sees the Psiphon service's local SOCKS listener, which stays up
        // while tunnel-core redials; the exit's own word decides.
        if (sessionPsiphonExit && !PsiphonTunnelService.tunnelUp(lastPsiphonStats)) {
            return SessionState.Phase.RECONNECTING;
        }
        return SessionState.Phase.CONNECTED;
    }

    /** Newest Psiphon sample of the running session; written by the receiver,
     *  read by the publishers on the main thread and cleared by teardown. */
    private volatile Intent lastPsiphonStats;
    private final android.content.BroadcastReceiver psiphonStatsReceiver = new android.content.BroadcastReceiver() {
        @Override public void onReceive(android.content.Context context, Intent intent) {
            if (PsiphonTunnelService.BROADCAST_READY.equals(intent.getAction())) {
                // The parked Psiphon connect: the tunnel is up and its ports
                // are live, so the session starts here — without MainActivity,
                // which may be swiped away. The stash carries the full config
                // sent at the connect click; the live Psiphon ports replace the
                // UI-field values the activity could not know yet.
                Intent start = pendingPsiphonStart;
                if (start != null && !intent.getBooleanExtra("regionsOnly", false)
                        && vpnThread == null && !running && !shuttingDown
                        && !engineOpInFlight && !vpnPaused
                        && PsiphonTunnelService.isCurrentBroadcast(intent)
                        && intent.getIntExtra(PsiphonTunnelService.EXTRA_SOCKS, 0) > 0) {
                    pendingPsiphonStart = null;
                    start.putExtra("psiphonSocksPort",
                            intent.getIntExtra(PsiphonTunnelService.EXTRA_SOCKS, 0));
                    start.putExtra("psiphonHttpPort",
                            intent.getIntExtra(PsiphonTunnelService.EXTRA_HTTP, 0));
                    requestStart(start);
                }
                return;
            }
            if (PsiphonTunnelService.BROADCAST_FAILED.equals(intent.getAction())) {
                if (!shuttingDown && !running && !vpnPaused && vpnThread == null
                        && PsiphonTunnelService.isCurrentBroadcast(intent)
                        && pendingPsiphonStart != null) {
                    fullShutdown();
                }
                return;
            }
            // Accept while paused too: Stop only turns the TUN off — the
            // Psiphon exit stays up and keeps broadcasting every second.
            // Dropping the broadcasts here froze lastPsiphonStats at the
            // last pre-stop sample, so the notification kept re-rendering
            // the old rate until Start (the stuck psiphon-exit stats).
            if (shuttingDown || (!running && !vpnPaused)
                    || !PsiphonTunnelService.isCurrentBroadcast(intent)) return;
            lastPsiphonStats = new Intent(intent);
            ProxyNotification.cachePsiphonStats(context, lastPsiphonStats);
            updateNotification();
        }
    };

    // The notification text is byte flow only — no state words — so it is
    // identical for Psiphon exits and plain Aether protocols. Re-posts every
    // call on purpose: the Psiphon foreground service shares this
    // notification id while its tunnel (re)dials, and the next tick must
    // always restore the owner's content.
    private void updateNotification() {
        if (holdConnectedUi) {
            notification.show(sessionTrafficText(),
                    vpnPaused ? VpnNotification.BUTTONS_PAUSED : VpnNotification.BUTTONS_RUNNING);
        } else if (uiConnecting) {
            notification.show(sessionTrafficText(), VpnNotification.BUTTONS_CONNECTING);
        } else if (vpnPaused || running) {
            notification.show(sessionTrafficText(),
                    vpnPaused ? VpnNotification.BUTTONS_PAUSED : VpnNotification.BUTTONS_RUNNING);
        } else {
            lastPsiphonStats = null;
            notification.show(VpnNotification.zeroTrafficText(), VpnNotification.BUTTONS_PAUSED);
        }
    }

    /**
     * The readings the session has so far, from its own meter (see
     * SessionState.stats): the exit's sample when there is one, nothing while
     * an exit is still dialling, the engine's counters otherwise. Shared by
     * every live frame -- CONNECTING included, so a Start after Stop keeps the
     * live session's counters on screen instead of flashing them to zero.
     */
    private String sessionTrafficText() {
        if (sessionPsiphonExit && lastPsiphonStats != null) {
            return ProxyNotification.psiphonTrafficText(lastPsiphonStats);
        }
        if (sessionPsiphonExit) return VpnNotification.zeroTrafficText();
        try {
            long[] s = nativeGetTrafficStats();
            if (s != null && s.length >= 4) return VpnNotification.trafficText(s[0], s[1], s[2], s[3]);
        } catch (Exception ignored) {}
        return VpnNotification.zeroTrafficText();
    }

    private static final String PREFS_LAST = "fcae_vpn_last_start";

    /**
     * Persist a session description. Surfaces without an Activity -- the widget,
     * the notification after a process restart -- have no views to read a config
     * from, so the session the app last ran is the session they ask for.
     */
    public static void rememberSession(Context context, Intent session) {
        if (context == null || session == null || !session.hasExtra("protocol")) return;
        context.getSharedPreferences(PREFS_LAST, MODE_PRIVATE).edit().putBoolean("blocked", false).apply();
        writeSession(context, session);
    }

    public static void invalidateRecalledSession(Context context) {
        if (context == null) return;
        SharedPreferences prefs = context.getSharedPreferences(PREFS_LAST, MODE_PRIVATE);
        if (prefs.getBoolean("blocked", false)) return;
        prefs.edit().putBoolean("blocked", true).putBoolean("has", false).apply();
    }

    /** The persisted session as an ACTION_START intent, or null if none. */
    public static Intent recalledSession(Context context) {
        if (context == null) return null;
        return readSession(context);
    }

    /** Cheap: does not open the session blob. Widget CONNECT must know
     *  whether there is something to replay before starting the owner. */
    public static boolean hasRecalledSession(Context context) {
        if (context == null) return false;
        return context.getSharedPreferences(PREFS_LAST, MODE_PRIVATE).getBoolean("has", false);
    }

    /** The last complete saved mode, without loading JNI or parsing the session. */
    public static int recalledMode(Context context) {
        if (context == null) return 1;
        SharedPreferences prefs = context.getSharedPreferences(PREFS_LAST, MODE_PRIVATE);
        return prefs.getBoolean("has", false) && prefs.getInt("mode", 1) == 0 ? 0 : 1;
    }

    private void rememberStart(Intent i) {
        SharedPreferences prefs = getSharedPreferences(PREFS_LAST, MODE_PRIVATE);
        if (i == null || prefs.getBoolean("blocked", false) || prefs.getBoolean("has", false)) return;
        writeSession(this, i);
    }

    private static void writeSession(Context context, Intent i) {
        SharedPreferences.Editor e = context.getSharedPreferences(PREFS_LAST, MODE_PRIVATE).edit();
        e.putBoolean("has", true);
        putInt(e, i, "protocol", 0);
        putInt(e, i, "mode", 1);
        putInt(e, i, "scanMode", 0);
        putInt(e, i, "ipVersion", 10);
        putBool(e, i, "quickReconnect", false);
        putBool(e, i, "h2Enabled", true);
        putBool(e, i, "echEnabled", true);
        putBool(e, i, "fragmentEnabled", false);
        putInt(e, i, "fragMinSize", 16);
        putInt(e, i, "fragMaxSize", 32);
        putInt(e, i, "fragMinDelay", 2);
        putInt(e, i, "fragMaxDelay", 10);
        putBool(e, i, "lanSharing", false);
        putInt(e, i, "socksPort", 1819);
        putInt(e, i, "httpPort", 1820);
        putBool(e, i, "tunHttpEnabled", false);
        putStr(e, i, "noizeProfile");
        putStr(e, i, "forcePeer");
        putStr(e, i, "configPath");
        putStr(e, i, "sni");
        putStr(e, i, "echDns");
        putStr(e, i, "echDomain");
        putStr(e, i, "goolInner");
        putStr(e, i, "tlsCiphers");
        putStr(e, i, "apiAddress");
        putStr(e, i, "apiHost");
        putStr(e, i, "apiSni");
        putStr(e, i, "exitLoc");
        putStr(e, i, "tls13Ciphers");
        putStr(e, i, "tlsGroups");
        putStr(e, i, "tlsKeyShares");
        putStr(e, i, "tlsSigalgs");
        putStr(e, i, "tlsCertCompression");
        putStr(e, i, "tlsAlps");
        putStr(e, i, "tlsTrustAnchors");
        putStr(e, i, "tlsServerPadding");
        putBool(e, i, "tlsVerify", false);
        putBool(e, i, "disableGrease", false);
        putBool(e, i, "enableGreaseSigalgs", false);
        putBool(e, i, "enableEchGrease", false);
        putBool(e, i, "disableOcspStapling", false);
        putBool(e, i, "disableSct", false);
        putBool(e, i, "disableSessionTicket", false);
        putBool(e, i, "disableExtensionPermutation", false);
        putBool(e, i, "fragmentSni", false);
        putStr(e, i, "handshakeVia");
        putStr(e, i, "nat64");
        putStr(e, i, "engineConfigDir");
        putBool(e, i, "aetherInsecure", false);
        putInt(e, i, "sysProfile", 0);
        putStr(e, i, "teamName");
        putStr(e, i, "accessToken");
        putStr(e, i, "accessEmail");
        putStr(e, i, "routesInline");
        putInt(e, i, "torMode", 0);
        putInt(e, i, "torBridges", 0);
        putStr(e, i, "torBridgeLines");
        putInt(e, i, "engineLog", 3);
        putInt(e, i, "coreLog", 0);
        putInt(e, i, "backend", 0);
        e.putInt("coreTransportBase", NativeEngine.CORE_TRANSPORT_BASE);
        e.putString("chainTransports", NativeEngine.encodeChainTransports(NativeEngine.sessionChainTransports(i)));
        putStr(e, i, "coreConfigs");
        putStr(e, i, "coreConfigId");
        putStr(e, i, "firefoxAccountId");
        putStr(e, i, "firefoxLocation");
        putStr(e, i, "firefoxServer");
        putStr(e, i, "firefoxTransport");
        putBool(e, i, "psiphonThroughTunnel", false);
        putInt(e, i, "tunMtu", 1500);
        putInt(e, i, "tunTcpSndbuf", 256000);
        putInt(e, i, "tunTcpRcvbuf", 256000);
        putBool(e, i, "tunTcpAutoTuning", false);
        putInt(e, i, "t2sLog", 0);
        putInt(e, i, "tunEngine", 0);
        putInt(e, i, "torHttpPort", 0);
        putInt(e, i, "torSocksPort", 0); // 0 = engine default (defer)
        putStr(e, i, "psiphonConfig");
        putStr(e, i, "psiphonRegion");
        putStr(e, i, "upstreamProxy");
        putInt(e, i, "psiphonSocksPort", 0);
        putInt(e, i, "psiphonHttpPort", 0);
        // The Psiphon service's transport is not a native config field, but a headless
        // replay has to start Psiphon with the same one the UI picked.
        putInt(e, i, "psiphonTransport", 0);
        e.apply();
    }

    private static Intent readSession(Context context) {
        SharedPreferences p = context.getSharedPreferences(PREFS_LAST, MODE_PRIVATE);
        if (!p.getBoolean("has", false)) return null;
        Intent i = new Intent(context, FCAEVpnService.class);
        i.setAction(ACTION_START);
        copyInt(p, i, "protocol", 0);
        copyInt(p, i, "mode", 1);
        copyInt(p, i, "scanMode", 0);
        copyInt(p, i, "ipVersion", 10);
        copyBool(p, i, "quickReconnect", false);
        copyBool(p, i, "h2Enabled", true);
        copyBool(p, i, "echEnabled", true);
        copyBool(p, i, "fragmentEnabled", false);
        copyInt(p, i, "fragMinSize", 16);
        copyInt(p, i, "fragMaxSize", 32);
        copyInt(p, i, "fragMinDelay", 2);
        copyInt(p, i, "fragMaxDelay", 10);
        copyBool(p, i, "lanSharing", false);
        copyInt(p, i, "socksPort", 1819);
        copyInt(p, i, "httpPort", 1820);
        copyBool(p, i, "tunHttpEnabled", false);
        copyStr(p, i, "noizeProfile");
        copyStr(p, i, "forcePeer");
        copyStr(p, i, "configPath");
        copyStr(p, i, "sni");
        copyStr(p, i, "echDns");
        copyStr(p, i, "echDomain");
        copyStr(p, i, "goolInner");
        copyStr(p, i, "tlsCiphers");
        if (p.contains("apiAddress")) {
            copyStr(p, i, "apiAddress");
        } else {
            // Preserve sessions saved by the v2.3 integration after the
            // Aether API-address rename.
            i.putExtra("apiAddress", p.getString("enrollAddress", ""));
        }
        copyStr(p, i, "apiHost");
        copyStr(p, i, "apiSni");
        copyStr(p, i, "exitLoc");
        copyStr(p, i, "tls13Ciphers");
        copyStr(p, i, "tlsGroups");
        copyStr(p, i, "tlsKeyShares");
        copyStr(p, i, "tlsSigalgs");
        copyStr(p, i, "tlsCertCompression");
        copyStr(p, i, "tlsAlps");
        copyStr(p, i, "tlsTrustAnchors");
        copyStr(p, i, "tlsServerPadding");
        copyBool(p, i, "tlsVerify", false);
        copyBool(p, i, "disableGrease", false);
        copyBool(p, i, "enableGreaseSigalgs", false);
        copyBool(p, i, "enableEchGrease", false);
        copyBool(p, i, "disableOcspStapling", false);
        copyBool(p, i, "disableSct", false);
        copyBool(p, i, "disableSessionTicket", false);
        copyBool(p, i, "disableExtensionPermutation", false);
        copyBool(p, i, "fragmentSni", false);
        copyStr(p, i, "handshakeVia");
        copyStr(p, i, "nat64");
        copyStr(p, i, "engineConfigDir");
        copyBool(p, i, "aetherInsecure", false);
        copyInt(p, i, "sysProfile", 0);
        copyStr(p, i, "teamName");
        copyStr(p, i, "accessToken");
        copyStr(p, i, "accessEmail");
        copyStr(p, i, "routesInline");
        copyInt(p, i, "torMode", 0);
        copyInt(p, i, "torBridges", 0);
        copyStr(p, i, "torBridgeLines");
        copyInt(p, i, "engineLog", 3);
        copyInt(p, i, "coreLog", 0);
        copyInt(p, i, "backend", 0);
        if (p.contains("chainTransports")) {
            int[] transports = NativeEngine.parseChainTransports(p.getString("chainTransports", ""));
            int oldBase = p.getInt("coreTransportBase", 11);
            for (int n = 0; n < transports.length; ++n)
                if (transports[n] >= oldBase) transports[n] += NativeEngine.CORE_TRANSPORT_BASE - oldBase;
            i.putExtra("chainTransports", transports);
        } else {
            copyInt(p, i, "chainCount", 0);
            copyInt(p, i, "chainExit0", 1);
            copyInt(p, i, "chainExit1", 2);
            copyInt(p, i, "chainExit2", 0);
        }
        copyStr(p, i, "coreConfigs");
        copyStr(p, i, "coreConfigId");
        copyStr(p, i, "firefoxAccountId");
        copyStr(p, i, "firefoxLocation");
        copyStr(p, i, "firefoxServer");
        copyStr(p, i, "firefoxTransport");
        copyBool(p, i, "psiphonThroughTunnel", false);
        copyInt(p, i, "tunMtu", 1500);
        copyInt(p, i, "tunTcpSndbuf", 256000);
        copyInt(p, i, "tunTcpRcvbuf", 256000);
        copyBool(p, i, "tunTcpAutoTuning", false);
        copyInt(p, i, "t2sLog", 0);
        copyInt(p, i, "tunEngine", 0);
        copyInt(p, i, "torHttpPort", 0);
        copyInt(p, i, "torSocksPort", 0); // 0 = engine default (defer)
        copyStr(p, i, "psiphonConfig");
        copyStr(p, i, "psiphonRegion");
        copyStr(p, i, "upstreamProxy");
        copyInt(p, i, "psiphonSocksPort", 0);
        copyInt(p, i, "psiphonHttpPort", 0);
        copyInt(p, i, "psiphonTransport", 0);
        return i;
    }

    private Intent recalledStart() {
        return readSession(this);
    }

    /**
     * A disconnect ends the session, not the description of it: the record is
     * what lets CONNECT work again afterwards without the app. Only the
     * in-memory reference goes, so nothing can resume a session the user ended.
     */
    private void forgetLiveSession() {
        lastStartIntent = null;
    }

    private static String orEmpty(String s) {
        return s == null ? "" : s;
    }

    private static void putInt(SharedPreferences.Editor e, Intent i, String k, int d) {
        e.putInt(k, i.getIntExtra(k, d));
    }
    private static void putBool(SharedPreferences.Editor e, Intent i, String k, boolean d) {
        e.putBoolean(k, i.getBooleanExtra(k, d));
    }
    private static void putStr(SharedPreferences.Editor e, Intent i, String k) {
        String v = i.getStringExtra(k);
        e.putString(k, v == null ? "" : v);
    }
    private static void copyInt(SharedPreferences p, Intent i, String k, int d) {
        i.putExtra(k, p.getInt(k, d));
    }
    private static void copyBool(SharedPreferences p, Intent i, String k, boolean d) {
        i.putExtra(k, p.getBoolean(k, d));
    }
    private static void copyStr(SharedPreferences p, Intent i, String k) {
        i.putExtra(k, p.getString(k, ""));
    }

    @Override
    public void onDestroy() {
        if (sessionWakeLock != null) sessionWakeLock.release();
        replayLoading = false;
        ++replayLoadGeneration;
        replayDeferredStart = null;
        handler.removeCallbacks(replayLoadWatchdog);
        handler.removeCallbacks(replayHandoffWatchdog);
        unregisterReceiver(psiphonStatsReceiver);
        instance = null;
        // Task removal or service recreation is not a user disconnect. Do not
        // tear down a live TUN/Psiphon session from onDestroy; explicit
        // Disconnect, Stop, and Revoke already perform fullShutdown().
        if (shuttingDown || killProcessOnCleanup) fullShutdown();
        // Drop the global ref before the service object dies, or the native
        // side keeps a stale reference and protect() calls a dead object.
        // Keep the native callback registered across an Android service
        // recreation; unregister only on an explicit teardown. Otherwise a
        // task swipe/recreate leaves the live Psiphon/TUN path with a stale
        // host hook and triggers a reconnect or crash.
        if (shuttingDown || killProcessOnCleanup) {
            try { nativeUnregisterVpnService(); } catch (Throwable ignored) {}
        }
        super.onDestroy();
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        // Removing the task is not a disconnect request. Keep the foreground
        // VPN alive; the notification and explicit Disconnect own teardown.
        Log.i(TAG, "App removed from recent tasks — keeping VPN session alive");
        super.onTaskRemoved(rootIntent);
    }

    @Override
    public void onRevoke() {
        // Reached both when the user turns the VPN off from system settings and
        // when another VPN app asks for the slot. Only the second takes the
        // grant away, and only a lost grant needs the notice -- it is held by
        // the system, so it outlives the teardown below.
        if (vpnConsentMissing()) VpnNotification.notifyPermissionRequired(this);
        fullShutdown();
        super.onRevoke();
    }
}
