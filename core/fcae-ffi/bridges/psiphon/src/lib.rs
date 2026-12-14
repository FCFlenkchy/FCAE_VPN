//! # fcae-bridge-psiphon
//!
//! Adapts Psiphon to the [`Backend`] trait.
//!
//! This is a *tunnel* bridge: it implements [`Backend`], meaning it
//! **produces** a SOCKS endpoint. Contrast `fcae-go-bridge`, which
//! implements `TunBridge` and **consumes** one. Because Psiphon terminates in
//! a local SOCKS5 proxy, **TUN mode works for free**: the supervisor layers
//! the in-process tun2socks bridge over whatever SOCKS endpoint a backend
//! reports, without knowing which backend produced it.
//!
//! ## MobileLibrary, not ClientLibrary
//!
//! Upstream's `ClientLibrary` ships a ready-made cgo C ABI, which is what this
//! bridge used first. It cannot work on Android: its `PsiphonProvider` has no
//! `BindToDevice`, so Psiphon's own sockets are captured by our TUN and the
//! tunnel tries to reach the internet through itself.
//!
//! `MobileLibrary/psi` exposes `BindToDevice` — the hook that maps onto
//! `VpnService.protect(fd)` — but it is a gobind package with no C surface.
//!
//! **Android:** the host service owns Psiphon in the combined Go shared library.
//! **Desktop:** Psiphon and tun2socks share a single Go archive and runtime.
//!
//! ## Lifecycle
//!
//! `psi.Start()` is **non-blocking**: it returns once the controller goroutine
//! is launched, and "connected" arrives later as a notice. So unlike the old
//! ClientLibrary path (which blocked until connected and returned the ports in
//! its result JSON), this bridge polls `psi_state()` and reads the SOCKS port
//! from `psi_socks_port()` once the handshake lands.
//!
//! The egress region list has the same shape: Psiphon only reports it after a
//! successful handshake, which is why the UI offers "Auto" until the first
//! connect completes and then fills the list from [`regions`].

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fcae_abi::FcaeState;
use fcae_runtime::backend::{
    Backend, BackendContext, BackendHandle, BackendId, CancelToken, Capabilities, Endpoints,
};
use fcae_runtime::error::{CoreError, Result};

/// Serialises tunnel startup. Upstream also guards this, but refusing here
/// produces a better message and avoids touching Go at all.
#[cfg(all(feature = "enabled", psiphon_linked))]
static STARTING: AtomicBool = AtomicBool::new(false);

// Psiphon shutdown is a native Go call. It must not be owned by the Tokio
// runtime: dropping a runtime waits for blocking tasks, so a slow Go shutdown
// could keep the session reaper alive forever. A dedicated thread owns the
// call, and the next start joins it before starting a new controller.
#[cfg(all(feature = "enabled", psiphon_linked))]
static STOP_THREAD: parking_lot::Mutex<Option<std::thread::JoinHandle<()>>> =
    parking_lot::Mutex::new(None);


/// Egress regions reported by the last successful handshake.
///
/// Psiphon only learns these after connecting, so the UI shows "Auto" until
/// the first connect populates this list. Kept process-wide (rather than on
/// the handle) so the list survives a disconnect and the user can pick a
/// region for the *next* session.
static REGIONS: parking_lot::Mutex<Vec<String>> = parking_lot::Mutex::new(Vec::new());


/// Actual bound desktop listener ports. Android reports them by broadcast.
pub fn proxy_ports() -> (u16, u16) {
    #[cfg(all(feature = "enabled", psiphon_linked))]
    { (ffi::socks_port(), ffi::http_port()) }
    #[cfg(not(all(feature = "enabled", psiphon_linked)))]
    { (0, 0) } // Android learns these from the isolated service broadcasts.
}

/// Egress regions discovered so far, as ISO country codes.
///
/// Returns discovered regions, merging newly received notices from Go.
pub fn regions() -> Vec<String> {
    #[cfg(all(feature = "enabled", psiphon_linked))]
    {
        let found = ffi::regions();
        if !found.is_empty() {
            let mut lock = REGIONS.lock();
            for r in found {
                let trimmed = r.trim().to_uppercase();
                if !trimmed.is_empty() && !lock.contains(&trimmed) {
                    lock.push(trimmed);
                }
            }
            lock.sort();
        }
    }
    REGIONS.lock().clone()
}

/// Android's `VpnService.protect(fd)`, installed by the FFI layer.
///
/// Stored as a raw pointer because it crosses the C ABI. Null on desktop,
/// where the routing table already excludes our own sockets.
static PROTECT: std::sync::atomic::AtomicPtr<std::ffi::c_void> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// Install the socket-protection callback. Android calls this before start.
pub fn set_protect_callback(cb: Option<unsafe extern "C" fn(std::ffi::c_int) -> std::ffi::c_int>) {
    let raw = cb.map(|f| f as *mut std::ffi::c_void).unwrap_or(std::ptr::null_mut());
    PROTECT.store(raw, Ordering::SeqCst);
}

/// Host view of the underlying network, supplied by the platform layer.
///
/// Android must provide all three: once `DeviceBinder` is set, upstream stops
/// using the standard library resolver, so `dns` becomes the only source of
/// DNS servers and an absent hook means no name resolution at all.
pub type DnsFn = unsafe extern "C" fn() -> *mut std::ffi::c_char;
pub type ConnectivityFn = unsafe extern "C" fn() -> std::ffi::c_int;
pub type NetworkIdFn = unsafe extern "C" fn() -> *mut std::ffi::c_char;

static DNS_HOOK: std::sync::atomic::AtomicPtr<std::ffi::c_void> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
static CONNECTIVITY_HOOK: std::sync::atomic::AtomicPtr<std::ffi::c_void> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
static NETWORK_ID_HOOK: std::sync::atomic::AtomicPtr<std::ffi::c_void> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// Install (or clear, with `None`) the network-state callbacks.
pub fn set_network_callbacks(
    dns: Option<DnsFn>,
    connectivity: Option<ConnectivityFn>,
    network_id: Option<NetworkIdFn>,
) {
    // `as` casts rather than transmutes: a function item coerces to a plain
    // data pointer directly, so there is nothing unsafe to get wrong here.
    let dns = dns.map_or(std::ptr::null_mut(), |f| f as *mut std::ffi::c_void);
    let connectivity =
        connectivity.map_or(std::ptr::null_mut(), |f| f as *mut std::ffi::c_void);
    let network_id =
        network_id.map_or(std::ptr::null_mut(), |f| f as *mut std::ffi::c_void);

    DNS_HOOK.store(dns, Ordering::SeqCst);
    CONNECTIVITY_HOOK.store(connectivity, Ordering::SeqCst);
    NETWORK_ID_HOOK.store(network_id, Ordering::SeqCst);
}

#[cfg(all(feature = "enabled", psiphon_linked))]
fn network_hooks() -> (Option<DnsFn>, Option<ConnectivityFn>, Option<NetworkIdFn>) {
    let dns = DNS_HOOK.load(Ordering::SeqCst);
    let connectivity = CONNECTIVITY_HOOK.load(Ordering::SeqCst);
    let network_id = NETWORK_ID_HOOK.load(Ordering::SeqCst);

    // SAFETY: each slot only ever holds a pointer stored by
    // set_network_callbacks, from a value of exactly the matching
    // function-pointer type.
    unsafe {
        (
            (!dns.is_null()).then(|| std::mem::transmute::<_, DnsFn>(dns)),
            (!connectivity.is_null())
                .then(|| std::mem::transmute::<_, ConnectivityFn>(connectivity)),
            (!network_id.is_null())
                .then(|| std::mem::transmute::<_, NetworkIdFn>(network_id)),
        )
    }
}

#[cfg(all(feature = "enabled", psiphon_linked))]
fn protect_hook() -> Option<unsafe extern "C" fn(std::ffi::c_int) -> std::ffi::c_int> {
    let raw = PROTECT.load(Ordering::SeqCst);
    if raw.is_null() {
        None
    } else {
        // SAFETY: only ever set from set_protect_callback, which takes the
        // same fn pointer type.
        Some(unsafe {
            std::mem::transmute::<
                *mut std::ffi::c_void,
                unsafe extern "C" fn(std::ffi::c_int) -> std::ffi::c_int,
            >(raw)
        })
    }
}

/// Register the Psiphon backend. Always call this: when the `enabled` feature
/// is off the backend still registers, but `start` returns a clear
/// "not available in this build" error instead of the id silently missing.
pub fn register() {
    fcae_runtime::registry::register(fcae_abi::FcaeBackend::Psiphon, || Arc::new(PsiphonBackend));
}

pub struct PsiphonBackend;

// App-process handshake with the Android service owner. IDs prevent a late READY
// from an old binding attaching its ports to a new session. No native restart
// is needed: the carrier stays alive while the supervisor waits for this exit.
struct HostAttach {
    id: u64,
    request: String,
    ports: Option<(u16, u16)>,
    failed: bool,
}
static HOST_ATTACH: parking_lot::Mutex<Option<HostAttach>> = parking_lot::Mutex::new(None);
#[cfg(not(all(feature = "enabled", psiphon_linked)))]
static NEXT_HOST_ATTACH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

pub fn host_request() -> String {
    HOST_ATTACH.lock().as_ref().map(|s| s.request.clone()).unwrap_or_default()
}

pub fn host_complete(id: u64, socks: u16, http: u16) {
    let mut state = HOST_ATTACH.lock();
    if let Some(s) = state.as_mut().filter(|s| s.id == id) {
        if socks == 0 && http == 0 { s.failed = true; s.ports = None; }
        else if !s.failed { s.ports = Some((socks, http)); }
    }
}

struct HostLease(u64);
impl Drop for HostLease {
    fn drop(&mut self) {
        let mut state = HOST_ATTACH.lock();
        if state.as_ref().is_some_and(|s| s.id == self.0) { *state = None; }
    }
}

/// Grace given to an already-announced exit to accept its first connection.
///
/// The port arrives with the attach handshake or with the connected notices,
/// so this absorbs scheduling latency on a loaded device -- it is not a window
/// for a tunnel to finish dialling.
const PROXY_READY_GRACE: Duration = Duration::from_secs(10);
/// Per-attempt budget; loopback refuses instantly when nothing listens.
const PROXY_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const PROXY_PROBE_INTERVAL: Duration = Duration::from_millis(100);

fn listener_disabled(config: &fcae_runtime::config::SessionConfig, key: &str) -> bool {
    config.psiphon.config_json.as_deref()
        .and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok())
        .and_then(|value| value.get(key).and_then(|value| value.as_bool()))
        .unwrap_or(false)
}

/// The upstream the Android host must dial the exit through, if any.
///
/// The session's own proxy comes first, exactly as the desktop build injects
/// it over whatever the config carries; a URL the config already names (a
/// chain hop) is the fallback.
///
/// A route tested beside a live tunnel is handed the session's upstream proxy
/// and nothing in its Psiphon config. Without this the host was never asked
/// for a tunnel at all, and the start waited out its whole grace on a port
/// nothing had been told to bind.
#[cfg(any(test, not(all(feature = "enabled", psiphon_linked))))]
fn host_upstream(config: &fcae_runtime::config::SessionConfig, json: &serde_json::Value) -> Option<String> {
    config.upstream_proxy.as_ref().map(|proxy| proxy.url()).or_else(|| {
        json.get("UpstreamProxyURL")
            .or_else(|| json.get("UpstreamProxyUrl"))
            .and_then(|value| value.as_str())
            .map(str::to_string)
    })
}

async fn wait_for_local_proxy(port: u16, cancel: &CancelToken) -> Result<()> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = tokio::time::Instant::now() + PROXY_READY_GRACE;
    let mut announced = false;
    loop {
        let probe = tokio::time::timeout(
            PROXY_PROBE_TIMEOUT,
            tokio::net::TcpStream::connect(addr),
        )
        .await;
        if let Ok(Ok(_accepted)) = probe {
            return Ok(());
        }
        if cancel.is_cancelled() {
            return Err(CoreError::StartFailed("cancelled".into()));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(CoreError::StartFailed(format!(
                "Psiphon's local proxy {addr} accepted no connection: the exit \
                 is not there (restart Psiphon and connect again)"
            )));
        }
        if !announced {
            announced = true;
            log::info!("[psiphon] waiting for the local proxy on {addr}");
        }
        tokio::time::sleep(PROXY_PROBE_INTERVAL).await;
    }
}

#[async_trait]
impl Backend for PsiphonBackend {
    fn id(&self) -> BackendId {
        BackendId::Psiphon
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            // Psiphon's defining feature for us: it ends in a local SOCKS5
            // proxy, which is exactly what the TUN bridge needs.
            socks: true,
            http_proxy: true,
            // No Cloudflare-style gateway scanning; the UI should hide scan
            // modes when this backend is selected.
            gateway_scanning: false,
            // Routing is handled by our own supervisor, not by Psiphon.
            routing_rules: false,
            requires_privileges: false,
        }
    }

    #[cfg(not(all(feature = "enabled", psiphon_linked)))]
    fn availability(&self) -> std::result::Result<(), String> {
        // Android: the Android service owns the tunnel core. This backend
        // attaches to the service's local SOCKS once the host passes the port.
        Ok(())
    }

    #[cfg(not(all(feature = "enabled", psiphon_linked)))]
    async fn start(&self, cx: BackendContext) -> Result<Box<dyn BackendHandle>> {
        // Android service owns the tunnel core and the config JSON. Attach needs only the
        // local SOCKS port — do not require a pasted sponsor config.
        let json: serde_json::Value = serde_json::from_str(
            cx.config.psiphon.config_json.as_deref().unwrap_or("{}")).unwrap_or_default();
        let mut lease = None;
        let mut socks = if listener_disabled(&cx.config, "DisableLocalSocksProxy") { 0 } else { cx.config.psiphon.socks_port };
        let mut http = if listener_disabled(&cx.config, "DisableLocalHTTPProxy") { 0 } else { cx.config.psiphon.http_port };
        if let Some(upstream) = host_upstream(&cx.config, &json) {
            let id = NEXT_HOST_ATTACH.fetch_add(1, Ordering::SeqCst);
            let request = serde_json::json!({
                "requestId": id, "upstreamProxy": upstream,
                "psiphonRegion": cx.config.psiphon.egress_region.as_deref().unwrap_or(""),
                "psiphonSocksPort": socks, "psiphonHttpPort": http,
                "psiphonDisableSocks": json.get("DisableLocalSocksProxy").and_then(|v| v.as_bool()).unwrap_or(false),
                "psiphonDisableHttp": json.get("DisableLocalHTTPProxy").and_then(|v| v.as_bool()).unwrap_or(false),
                "psiphonTransport": json.get("FCAETransport").and_then(|v| v.as_i64()).unwrap_or(0),
                "lanSharing": cx.config.lan_sharing,
            }).to_string();
            *HOST_ATTACH.lock() = Some(HostAttach { id, request, ports: None, failed: false });
            lease = Some(HostLease(id));
            cx.report(FcaeState::Connecting, "Establishing tunnel…");
            loop {
                if cx.cancel.is_cancelled() { return Err(CoreError::StartFailed("chain cancelled".into())); }
                let result = HOST_ATTACH.lock().as_ref().filter(|s| s.id == id)
                    .map(|s| (s.failed, s.ports));
                match result {
                    Some((false, Some(ports))) => { (socks, http) = ports; break; }
                    Some((false, None)) => {},
                    _ => return Err(CoreError::StartFailed("Android Psiphon exit failed".into())),
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        if socks == 0 && http == 0 {
            return Err(CoreError::StartFailed("Psiphon has no enabled local proxy; enable SOCKS5 or HTTP".into()));
        }
        wait_for_local_proxy(if socks != 0 { socks } else { http }, &cx.cancel).await?;
        Ok(Box::new(PsiphonHandle {
            socks_port: socks,
            http_port: http,
            host_lease: lease,
            stopped: AtomicBool::new(false),
        }))
    }

    #[cfg(all(feature = "enabled", psiphon_linked))]
    async fn start(&self, cx: BackendContext) -> Result<Box<dyn BackendHandle>> {
        let inputs = validate(&cx.config)?;

        if STARTING.swap(true, Ordering::SeqCst) {
            return Err(CoreError::StartFailed(
                "a Psiphon tunnel is already starting".into(),
            ));
        }
        // From here on every exit path must clear STARTING. The guard stops
        // the Go controller only once this start has launched one.
        let mut guard = StartGuard { armed: false, abandoned: Arc::new(AtomicBool::new(false)) };
        {
            ffi::wait_previous_stop().await?;
        }

        ffi::install_log_hook()?;
        // Android hands the protect hook in through
        // fcae_set_psiphon_protect(); on desktop it stays unset and
        // BindToDevice is a no-op.
        let protect = protect_hook();
        if cfg!(target_os = "android") && protect.is_none() {
            // Starting here would dial with every socket captured by our own
            // TUN: the tunnel tries to reach the internet through itself and
            // hangs until the start timeout with nothing in the log to say
            // why. Refuse instead of reproducing that silently.
            return Err(CoreError::StartFailed(
                "the VpnService protect hook is not installed; refusing to start Psiphon \
                 inside our own tunnel (call fcae_set_psiphon_protect first)"
                    .into(),
            ));
        }
        ffi::set_protect(protect)?;

        let (dns, connectivity, network_id) = network_hooks();
        if cfg!(target_os = "android") && dns.is_none() {
            // With DeviceBinder set, upstream disables the standard library
            // resolver, so without this hook there are no DNS servers at all
            // and every dial fails with an opaque resolver error.
            return Err(CoreError::StartFailed(
                "no DNS hook installed; with VpnService protection enabled Psiphon has no \
                 resolver (call fcae_set_psiphon_network_callbacks first)"
                    .into(),
            ));
        }
        ffi::set_network_callbacks(dns, connectivity, network_id)?;

        cx.report(FcaeState::Connecting, "Connecting…");

        // psi.Start() only launches the controller; it does not wait for a
        // tunnel. Kick it off, then poll for the handshake.
        let launch = inputs.clone();
        let use_binder = cfg!(target_os = "android");
        let abandoned = guard.abandoned.clone();
        let started = tokio::task::spawn_blocking(move || {
            let _launch = ffi::LAUNCH.lock();
            let result = ffi::start(&launch, use_binder);
            if result.is_ok() && abandoned.load(Ordering::SeqCst) {
                // The owner went away while this start was in flight. Only a
                // controller this call launched may be stopped, and only here,
                // under the launch lock: a start that found one already
                // running -- the tunnel the user is on -- owns nothing.
                ffi::stop();
            }
            result
        })
            .await
            .map_err(|e| CoreError::Internal(format!("psiphon start task panicked: {e}")))?;
        // The controller is this start's own from here: every later exit path
        // stops it, through the guard.
        guard.armed = started.is_ok();
        started?;

        cx.report(FcaeState::Connecting, "Establishing tunnel…");

        let deadline = std::time::Instant::now() + cx.config.start_timeout();
        let disable_socks = listener_disabled(&cx.config, "DisableLocalSocksProxy");
        let disable_http = listener_disabled(&cx.config, "DisableLocalHTTPProxy");
        if disable_socks && disable_http {
            return Err(CoreError::InvalidConfig("Psiphon has no enabled local proxy; enable SOCKS5 or HTTP".into()));
        }
        let (socks_port, http_port) = loop {
            if cx.cancel.is_cancelled() {
                ffi::request_stop()?;
                return Err(CoreError::StartFailed("cancelled".into()));
            }
            if ffi::state() == ffi::STATE_CONNECTED {
                let socks = if disable_socks { 0 } else { ffi::socks_port() };
                let http = if disable_http { 0 } else { ffi::http_port() };
                if (disable_socks || socks != 0) && (disable_http || http != 0) {
                    break (socks, http);
                }
            }
            if std::time::Instant::now() >= deadline {
                ffi::request_stop()?;
                return Err(CoreError::StartFailed(format!(
                    "Psiphon did not establish its enabled listeners within {:?}",
                    cx.config.start_timeout()
                )));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };

        let found = ffi::regions();
        if !found.is_empty() {
            let mut lock = REGIONS.lock();
            for r in found {
                let trimmed = r.trim().to_uppercase();
                if !trimmed.is_empty() && !lock.contains(&trimmed) {
                    lock.push(trimmed);
                }
            }
            lock.sort();
            log::info!("[psiphon] egress regions: {}", lock.join(","));
        }

        log::info!("[psiphon] tunnel established, SOCKS port {socks_port}, HTTP port {http_port}");
        wait_for_local_proxy(if socks_port != 0 { socks_port } else { http_port }, &cx.cancel).await?;

        guard.armed = false;
        Ok(Box::new(PsiphonHandle {
            socks_port,
            http_port,
            host_lease: None,
            stopped: AtomicBool::new(false),
            sink: cx.telemetry.clone(),
            tunnel_up: AtomicBool::new(true),
        }))
    }

    async fn drain(&self) {
        #[cfg(not(all(feature = "enabled", psiphon_linked)))]
        {
            // The foreground owner polls this queue and stops a controller whose
            // request disappeared before an attach lease was returned.
            HOST_ATTACH.lock().take();
        }
        #[cfg(all(feature = "enabled", psiphon_linked))]
        {
            let stop_pending = STOP_THREAD.lock().is_some();
            if stop_pending || ffi::state() != ffi::STATE_STOPPED {
                let _ = ffi::request_stop();
            }
            if let Err(error) = ffi::wait_previous_stop().await {
                log::warn!("[psiphon] controller drain failed: {error}");
            }
        }
    }

    /// Stop the controller without a runtime, and wait for it here.
    ///
    /// The tunnel is a goroutine tree plus its share of the shared Go heap, and
    /// the only thing that reclaims it is a `psi_stop` that actually returns:
    /// a controller left running still redials, still holds both listeners and
    /// refuses every later start with "a Psiphon tunnel is already running".
    /// The async drain cannot be reached when the worker that owned it is gone,
    /// so the stop is asked for through the same single-flight thread it uses
    /// elsewhere and joined on this one.
    fn reclaim_blocking(&self) {
        #[cfg(all(feature = "enabled", psiphon_linked))]
        {
            // A stop is only worth a thread when there is something to stop:
            // this runs on every disconnect, including the many that follow a
            // controller that is already down.
            let pending = STOP_THREAD.lock().is_some();
            if pending || ffi::state() != ffi::STATE_STOPPED {
                if let Err(error) = ffi::request_stop() {
                    log::warn!("[psiphon] cannot request the controller stop: {error}");
                    return;
                }
                if let Some(thread) = STOP_THREAD.lock().take() {
                    if thread.join().is_err() {
                        log::warn!("[psiphon] the controller stop thread panicked");
                    }
                }
            }
        }
        #[cfg(not(all(feature = "enabled", psiphon_linked)))]
        {
            // The tunnel belongs to the Android service that started it; what
            // this side owns is the attach lease that asked for it, and a lease
            // left behind keeps the pending request alive for a session that is
            // over.
            HOST_ATTACH.lock().take();
        }
    }

    fn recover_stale_state(&self) {
        // Psiphon runs in-process; a dead process leaves no orphan to reap.
        // Its datastore is crash-safe and recovered on next start.
        log::debug!("[psiphon] nothing to recover (in-process design)");
    }
}

/// Clears [`STARTING`] and stops an incomplete Go start, however `start` exits.
///
/// `armed` means this start launched a controller, and so owns it. A start
/// that found one already running owns nothing, and stopping it would take
/// down the tunnel that is already carrying the user's traffic.
#[cfg(all(feature = "enabled", psiphon_linked))]
struct StartGuard {
    armed: bool,
    abandoned: Arc<AtomicBool>,
}

#[cfg(all(feature = "enabled", psiphon_linked))]
impl Drop for StartGuard {
    fn drop(&mut self) {
        STARTING.store(false, Ordering::SeqCst);
        // An owner that went away mid-launch leaves the stop to the launch
        // itself: it knows whether it started a controller, and this guard
        // does not.
        self.abandoned.store(true, Ordering::SeqCst);
        if self.armed {
            let _ = ffi::request_stop();
        }
    }
}

/// The config values Psiphon needs, validated and owned.
///
/// The fields are consumed by the `ffi` module, which only exists when the
/// c-archive is linked; they are still constructed (and asserted on) by
/// `validate` in every build.
#[derive(Debug, Clone)]
#[cfg_attr(not(all(feature = "enabled", psiphon_linked)), allow(dead_code))]
pub(crate) struct StartInputs {
    /// Already carries EgressRegion and DataRootDirectory: psi.Start() takes
    /// the config object and nothing else.
    pub config_json: String,
    pub embedded_server_list: String,
}

/// Validate config up front so the user gets the same quality of error as
/// with Aether, rather than a Go-side string.
///
/// Takes the config rather than the whole `BackendContext` so it is directly
/// unit-testable without constructing a telemetry sink and cancel token.
///
/// Everything from here to the SERVER_LIST key is only consumed by the
/// desktop live path (`#[cfg(all(feature = "enabled", psiphon_linked)))]`
/// `start()`) and by unit tests. The Android attach stub builds configs
/// on the Java side, so these are gated out there instead of warning.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
pub(crate) fn validate(cfg: &fcae_runtime::config::SessionConfig) -> Result<StartInputs> {
    let p = &cfg.psiphon;

    let config_json = p
        .config_json
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::InvalidConfig(
                "psiphon.config_json is required when the Psiphon backend is selected".into(),
            )
        })?;

    // Fail here rather than inside Go: upstream would reject it too, but the
    // error would arrive as an opaque trace string.
    if !config_json.starts_with('{') {
        return Err(CoreError::InvalidConfig(
            "psiphon.config_json must be a JSON object (it is the Psiphon config, not a path)"
                .into(),
        ));
    }

    // Psiphon needs a writable datastore. Prefer an explicit
    // psiphon.data_root_dir, but fall back to a subdirectory of the session
    // data_dir so a caller that already set one does not have to repeat it.
    let data_root_dir = match p
        .data_root_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(d) => d.to_string(),
        None => {
            let base = cfg
                .data_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::InvalidConfig(
                        "psiphon needs a writable datastore: set psiphon.data_root_dir \
                         (or data_dir, which it will use a `psiphon` subdirectory of)"
                            .into(),
                    )
                })?;
            format!("{}/psiphon", base.trim_end_matches('/'))
        }
    };

    // Psiphon takes the egress region from the config JSON, and
    // MobileLibrary has no setter for it, so splice it in. "" means auto,
    // which is also what upstream treats as "no preference" -- so an unset
    // or empty region is simply left out.
    let region = p
        .egress_region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let config_json = match region {
        Some(r) => inject_egress_region(config_json, r)?,
        None => config_json.to_string(),
    };

    // MobileLibrary's psi.Start() takes the config JSON and nothing else --
    // unlike ClientLibrary, which had a dedicated dataRootDirectory parameter.
    // Psiphon reads it from Config.DataRootDirectory, so it has to go into the
    // object. Without this the field was computed, validated and then thrown
    // away (the compiler's "never read" warning), and Psiphon fell back to the
    // process working directory -- not writable on Android.
    let mut config_json = inject_string_field(&config_json, "DataRootDirectory", &data_root_dir)?;
    config_json = inject_psiphon_ports(&config_json, p.socks_port, p.http_port)?;
    config_json = inject_string_field(&config_json, "ListenInterface", if cfg.lan_sharing { "any" } else { "" })?;
    if let Some(proxy) = &cfg.upstream_proxy {
        config_json = inject_upstream_proxy(&config_json, &proxy.url())?;
        log::info!("[psiphon] dialling out through the upstream proxy {proxy}");
    }
    config_json = inject_bootstrap_resolvers(&config_json)?;

    // Do not volunteer as an in-proxy proxy unless explicitly configured.
    // This is distinct from client dialing, which Auto/tactics may select.
    // InproxyEnabled is not a core field; InproxyAllowClient is server-side
    // and never disabled client WebRTC/STUN participation here.
    if !config_json.contains("\"InproxyEnableProxy\"") {
        config_json = inject_bool_field(&config_json, "InproxyEnableProxy", false)?;
    }

    // An explicit transport family (LimitTunnelProtocols, spliced in by the
    // host UI) must survive contact with the server. tunnel-core applies the
    // tactics payload AFTER the config values and the last map wins, so
    // production tactics carrying LimitTunnelProtocols silently replaced the
    // user's pick — the transport option appeared to do nothing.
    // DisableTactics skips tactics requests, payload handling and parameter
    // application, pinning the choice. Auto (no LimitTunnelProtocols) keeps
    // tactics fully enabled. Exception: in-proxy dials receive their broker
    // parameters through the broker's tactics, so an in-proxy-only pick must
    // leave tactics running or its handshake can never start.
    if config_json.contains("\"LimitTunnelProtocols\"")
        && !config_json.contains("\"DisableTactics\"")
        && !config_json.contains("INPROXY-WEBRTC")
    {
        config_json = inject_bool_field(&config_json, "DisableTactics", true)?;
    }
    // BytesTransferred notices feed the UI/notification counters; without
    // this a working tunnel displays 0 B everywhere.
    if !config_json.contains("\"EmitBytesTransferred\"") {
        config_json = inject_bool_field(&config_json, "EmitBytesTransferred", true)?;
    }

    // Server entries fetched out-of-band (tunneled DSL fetches, entry
    // updates pushed by the server) are individually signed and verified
    // against ServerEntrySignaturePublicKey. Without it every tunneled DSL
    // fetch dies with "protocol.ServerEntryFields.VerifySignature: missing
    // public key" even though the tunnel itself is fine. The standard
    // ed25519 key below is the value the open-source Psiphon clients embed;
    // a config that deliberately sets its own key wins.
    if !config_json.contains("\"ServerEntrySignaturePublicKey\"") {
        config_json = inject_string_field(
            &config_json,
            "ServerEntrySignaturePublicKey",
            DEFAULT_SERVER_ENTRY_SIGNATURE_KEY,
        )?;
    }

    // A fresh datastore with no server-entry source can never connect (the
    // bootstrap chicken-and-egg). Fall back to the LEGACY PUBLIC remote
    // server list — the same URL + signature key the open-source Psiphon 3
    // clients shipped — so
    // an unprovisioned build works out of the box. Explicit user config
    // (embedded list / remote list / obfuscated lists / target entry) always
    // wins. NOTE: this is legacy infrastructure; partner provisioning from
    // Psiphon-Labs remains the supported long-term path.
    let mut fell_back = false;
    if !has_server_entry_source(&config_json, p.embedded_server_list.as_deref()) {
        config_json = inject_string_field(
            &config_json,
            "RemoteServerListUrl",
            DEFAULT_SERVER_LIST_URL,
        )?;
        config_json = inject_string_field(
            &config_json,
            "RemoteServerListSignaturePublicKey",
            DEFAULT_SERVER_LIST_SIGNATURE_KEY,
        )?;
        fell_back = true;
    }
    if fell_back {
        log::info!(
            "[psiphon] no server-entry source configured; using the built-in legacy public \
             remote server list (set psiphon.embedded_server_list or RemoteServerListUrl to \
             override)"
        );
    }

    Ok(StartInputs {
        config_json,
        embedded_server_list: p.embedded_server_list.clone().unwrap_or_default(),
    })
}

/// Legacy PUBLIC remote server list served by Psiphon's old S3 bucket — the
/// bootstrap source of the open-source Psiphon 3 clients. Still reachable;
/// hosted and signed by Psiphon infrastructure; may be retired at any time.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
pub(crate) const DEFAULT_SERVER_LIST_URL: &str =
    "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";

/// Standard ed25519 public key used to verify individually signed server
/// entries (DSL fetches, server-pushed updates) — the same value the
/// open-source Psiphon clients embed. Public; not provisioning.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
pub(crate) const DEFAULT_SERVER_ENTRY_SIGNATURE_KEY: &str =
    "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=";

/// Signature public key that authenticates the legacy public remote server
/// list payload (the same value embedded in the open-source Psiphon 3
/// clients). Pairs with [`DEFAULT_SERVER_LIST_URL`].
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
pub(crate) const DEFAULT_SERVER_LIST_SIGNATURE_KEY: &str = concat!(
    "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH",
    "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5",
    "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot",
    "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6",
    "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G",
    "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O",
    "geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8",
    "u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz",
    "31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal",
    "KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
);

/// True when at least one tunnel-core server-entry source is configured.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
fn has_server_entry_source(config_json: &str, embedded: Option<&str>) -> bool {
    if embedded.map(str::trim).unwrap_or("") != "" {
        return true;
    }
    [
        "\"RemoteServerListUrl\"",
        "\"RemoteServerListURLs\"",
        "\"ObfuscatedServerListRootURL\"",
        "\"ObfuscatedServerListRootURLs\"",
        "\"TargetServerEntry\"",
    ]
    .iter()
    .any(|k| config_json.contains(k))
}

/// Set `EgressRegion` in a Psiphon config object.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
fn inject_egress_region(config_json: &str, region: &str) -> Result<String> {
    if !region.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(CoreError::InvalidConfig(format!(
            "psiphon.egress_region {region:?} is not an alphanumeric country code"
        )));
    }
    inject_string_field(config_json, "EgressRegion", region)
}

/// Resolvers for tunnel-core's OWN lookups (fronting domains, remote server
/// list hosts, tactics). Those never enter the tunnel: the resolver opens its
/// own UDP socket bound to the underlying network, so they leave on the
/// carrier link. Networks that hijack UDP/53 answer with a private address,
/// tunnel-core rejects it ("IP is bogon"), and nothing resolves -- the
/// tunnel sits at CandidateServers 0 with a healthy transport. The TUN's
/// resolvers do not help: the interception is by port, not destination.
///
/// Public resolvers on ports the interception does not sit on. This is the
/// resolver set tunnel-core is pinned to; the default-resolver escape hatch
/// is closed so a failed bound lookup cannot drop to the carrier resolver.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
const BOOTSTRAP_RESOLVERS: &[&str] = &[
    "208.67.222.222:5353",
    "9.9.9.9:9953",
    "208.67.220.220:5353",
];

/// Pin tunnel-core's resolver to [`BOOTSTRAP_RESOLVERS`].
///
/// * `DNSResolverAlternateServers`: the list used when tunnel-core sees no
///   system resolvers at all (desktop without a resolv.conf, sandboxed).
/// * `DNSResolverPreferredAlternateServers` at probability 1.0: the same
///   list, tried first and unconditionally, on hosts where tunnel-core does
///   discover system resolvers. Probability defaults to 0.0 -- configured
///   but effectively never chosen -- so 1.0 is load-bearing.
/// * Two attempts per preferred server: one lost UDP packet on a mobile
///   link must not exhaust the list.
/// * `AllowDefaultDNSResolverWithBindToDevice` off: that flag lets Android
///   builds drop to Go's default resolver -- the carrier one -- when bound
///   lookups fail. Off, a failure is a failure.
///
/// Keys the caller already set are kept.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
fn inject_bootstrap_resolvers(config_json: &str) -> Result<String> {
    let mut object: serde_json::Value = serde_json::from_str(config_json).map_err(|e| {
        CoreError::InvalidConfig(format!("psiphon.config_json is invalid JSON: {e}"))
    })?;
    let map = object.as_object_mut().ok_or_else(|| {
        CoreError::InvalidConfig("psiphon.config_json must be a JSON object".into())
    })?;
    let list = || {
        serde_json::Value::Array(
            BOOTSTRAP_RESOLVERS.iter().map(|s| serde_json::Value::String((*s).into())).collect(),
        )
    };
    map.entry("DNSResolverAlternateServers").or_insert_with(list);
    map.entry("DNSResolverPreferredAlternateServers").or_insert_with(list);
    map.entry("DNSResolverPreferAlternateServerProbability").or_insert(serde_json::json!(1.0));
    map.entry("DNSResolverAttemptsPerPreferredServer").or_insert(serde_json::json!(2));
    map.entry("AllowDefaultDNSResolverWithBindToDevice").or_insert(serde_json::Value::Bool(false));
    serde_json::to_string(&object).map_err(|e| {
        CoreError::InvalidConfig(format!("could not render psiphon.config_json: {e}"))
    })
}

/// Set a bool field in a flat Psiphon config object.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
fn inject_bool_field(config_json: &str, key: &str, value: bool) -> Result<String> {
    let mut object: serde_json::Value = serde_json::from_str(config_json).map_err(|e| {
        CoreError::InvalidConfig(format!("psiphon.config_json is invalid JSON: {e}"))
    })?;
    let map = object.as_object_mut().ok_or_else(|| {
        CoreError::InvalidConfig("psiphon.config_json must be a JSON object".into())
    })?;
    map.insert(key.to_string(), serde_json::Value::Bool(value));
    serde_json::to_string(&object).map_err(|e| {
        CoreError::InvalidConfig(format!("could not render psiphon.config_json: {e}"))
    })
}

/// Set a string field in a flat Psiphon config object.
///
/// Done textually rather than with serde: the crate is compiled into every
/// build and the rest of this bridge is already dependency-free.
///
/// `value` is JSON-escaped, because unlike a country code a filesystem path
/// can legitimately contain a backslash (Windows) or a quote.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
fn inject_string_field(config_json: &str, key: &str, value: &str) -> Result<String> {
    let mut object: serde_json::Value = serde_json::from_str(config_json).map_err(|e| {
        CoreError::InvalidConfig(format!("psiphon.config_json is invalid JSON: {e}"))
    })?;
    let map = object.as_object_mut().ok_or_else(|| {
        CoreError::InvalidConfig("psiphon.config_json must be a JSON object".into())
    })?;
    map.insert(key.to_string(), serde_json::Value::String(value.to_string()));
    serde_json::to_string(&object).map_err(|e| {
        CoreError::InvalidConfig(format!("could not render psiphon.config_json: {e}"))
    })
}

/// Sets `UpstreamProxyURL`, dropping any differently-cased spelling: Go's
/// case-insensitive decoder would otherwise let whichever sorts last win.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
fn inject_upstream_proxy(config_json: &str, url: &str) -> Result<String> {
    let mut object: serde_json::Value = serde_json::from_str(config_json).map_err(|e| {
        CoreError::InvalidConfig(format!("psiphon.config_json is invalid JSON: {e}"))
    })?;
    let map = object.as_object_mut().ok_or_else(|| {
        CoreError::InvalidConfig("psiphon.config_json must be a JSON object".into())
    })?;
    map.retain(|key, _| !key.eq_ignore_ascii_case("UpstreamProxyURL"));
    map.insert("UpstreamProxyURL".into(), serde_json::Value::String(url.to_string()));
    serde_json::to_string(&object).map_err(|e| {
        CoreError::InvalidConfig(format!("could not render psiphon.config_json: {e}"))
    })
}

/// Apply the FCAE Psiphon port fields to the real Psiphon config names.
/// Zero removes an existing value so Psiphon is free to choose a port.
#[cfg(any(test, all(feature = "enabled", psiphon_linked)))]
fn inject_psiphon_ports(config_json: &str, socks: u16, http: u16) -> Result<String> {
    let mut object: serde_json::Value = serde_json::from_str(config_json).map_err(|e| {
        CoreError::InvalidConfig(format!("psiphon.config_json is invalid JSON: {e}"))
    })?;
    let map = object.as_object_mut().ok_or_else(|| {
        CoreError::InvalidConfig("psiphon.config_json must be a JSON object".into())
    })?;
    if socks == 0 { map.remove("LocalSocksProxyPort"); }
    else { map.insert("LocalSocksProxyPort".into(), serde_json::Value::from(socks)); }
    if http == 0 { map.remove("LocalHttpProxyPort"); }
    else { map.insert("LocalHttpProxyPort".into(), serde_json::Value::from(http)); }
    serde_json::to_string(&object).map_err(|e| {
        CoreError::InvalidConfig(format!("could not render psiphon.config_json: {e}"))
    })
}



/// The Go boundary. Only compiled when the bridge was actually built.
#[cfg(all(feature = "enabled", psiphon_linked))]
mod ffi {
    use fcae_runtime::error::{CoreError, Result};
    use std::ffi::{c_char, c_int, CStr, CString};
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

    // The tun2socks crate builds and links the single Go archive containing
    // both sets of exports. Keep the dependency visible to rustc's linker.
    use fcae_bridge_tun2socks as _;

    extern "C" {
        fn psi_set_log_callback(cb: Option<unsafe extern "C" fn(c_int, *const c_char)>);
        fn psi_set_protect_callback(cb: Option<unsafe extern "C" fn(c_int) -> c_int>);
        fn psi_set_network_callbacks(dns: Option<super::DnsFn>, connectivity: Option<super::ConnectivityFn>, network_id: Option<super::NetworkIdFn>);
        fn psi_start(config: *const c_char, servers: *const c_char, binder: c_int) -> c_int;
        fn psi_stop() -> c_int;
        fn psi_state() -> c_int;
        fn psi_socks_port() -> c_int;
        fn psi_http_port() -> c_int;
        fn psi_regions() -> *mut c_char;
        fn psi_string_free(value: *mut c_char);
        fn psi_bytes(up: *mut i64, down: *mut i64);
    }

    struct Syms {
        set_log_callback: unsafe extern "C" fn(Option<unsafe extern "C" fn(c_int, *const c_char)>),
        set_protect_callback: unsafe extern "C" fn(Option<unsafe extern "C" fn(c_int) -> c_int>),
        set_network_callbacks: unsafe extern "C" fn(Option<super::DnsFn>, Option<super::ConnectivityFn>, Option<super::NetworkIdFn>),
        start: unsafe extern "C" fn(*const c_char, *const c_char, c_int) -> c_int,
        stop: unsafe extern "C" fn() -> c_int,
        state: unsafe extern "C" fn() -> c_int,
        socks_port: unsafe extern "C" fn() -> c_int,
        http_port: unsafe extern "C" fn() -> c_int,
        regions: unsafe extern "C" fn() -> *mut c_char,
        string_free: unsafe extern "C" fn(*mut c_char),
        bytes: unsafe extern "C" fn(*mut i64, *mut i64),
    }

    fn syms() -> Result<&'static Syms> {
        static SYMS: Syms = Syms {
            set_log_callback: psi_set_log_callback,
            set_protect_callback: psi_set_protect_callback,
            set_network_callbacks: psi_set_network_callbacks,
            start: psi_start,
            stop: psi_stop,
            state: psi_state,
            socks_port: psi_socks_port,
            http_port: psi_http_port,
            regions: psi_regions,
            string_free: psi_string_free,
            bytes: psi_bytes,
        };
        Ok(&SYMS)
    }

    pub(super) const STATE_STOPPED: i32 = 0;
    pub(super) const STATE_CONNECTED: i32 = 2;

    /// Serialises one launch with the stop that abandons it.
    ///
    /// A start that is abandoned while `psi_start` is still running stops its
    /// own controller once that call returns. Holding this across both keeps
    /// a later start from claiming the controller in between and having the
    /// abandoned start's stop take it down.
    pub(super) static LAUNCH: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    /// Forwards Psiphon's notices into the host log.
    unsafe extern "C" fn log_trampoline(level: c_int, message: *const c_char) {
        if message.is_null() {
            return;
        }
        let text = CStr::from_ptr(message).to_string_lossy();
        match level {
            1 => log::error!("{text}"),
            2 => log::warn!("{text}"),
            4 => log::debug!("{text}"),
            _ => log::info!("{text}"),
        }
    }

    pub(super) fn install_log_hook() -> Result<()> {
        let s = syms()?;
        unsafe { (s.set_log_callback)(Some(log_trampoline)) };
        Ok(())
    }

    /// Install the Android socket-protection hook.
    ///
    /// Without this Psiphon's own sockets are routed into our TUN and the
    /// tunnel deadlocks reaching the internet through itself.
    pub(super) fn set_protect(cb: Option<unsafe extern "C" fn(c_int) -> c_int>) -> Result<()> {
        let s = syms()?;
        unsafe { (s.set_protect_callback)(cb) };
        Ok(())
    }

    /// Install the host's view of the underlying network.
    ///
    /// `dns` is mandatory on Android: with BindToDevice configured upstream
    /// refuses the standard library resolver, so this is the only place DNS
    /// servers can come from.
    pub(super) fn set_network_callbacks(
        dns: Option<super::DnsFn>,
        connectivity: Option<super::ConnectivityFn>,
        network_id: Option<super::NetworkIdFn>,
    ) -> Result<()> {
        let s = syms()?;
        unsafe { (s.set_network_callbacks)(dns, connectivity, network_id) };
        Ok(())
    }

    pub(super) fn start(inputs: &super::StartInputs, use_binder: bool) -> Result<()> {
        // Fresh session: drop the previous tunnel's RTT measurement.
        reset_rtt();
        let config = CString::new(inputs.config_json.as_str())
            .map_err(|_| CoreError::InvalidConfig("psiphon.config_json contains a NUL".into()))?;
        let servers = CString::new(inputs.embedded_server_list.as_str()).map_err(|_| {
            CoreError::InvalidConfig("psiphon.embedded_server_list contains a NUL".into())
        })?;

        let s = syms()?;
        let rc = unsafe {
            (s.start)(
                config.as_ptr(),
                servers.as_ptr(),
                if use_binder { 1 } else { 0 },
            )
        };

        match rc {
            0 => Ok(()),
            -1 => Err(CoreError::StartFailed(
                "a Psiphon tunnel is already running".into(),
            )),
            -2 => Err(CoreError::InvalidConfig(
                "Psiphon rejected the config json".into(),
            )),
            -3 => Err(CoreError::StartFailed(
                "Psiphon failed to start; see the log for the controller error".into(),
            )),
            other => Err(CoreError::StartFailed(format!(
                "psi_start returned {other}"
            ))),
        }
    }

    pub(super) fn stop() {
        let Ok(s) = syms() else { return };
        unsafe { (s.stop)() };
    }

    pub(super) fn request_stop() -> Result<()> {
        let mut slot = super::STOP_THREAD.lock();
        if slot.is_some() {
            return Ok(());
        }
        let thread = std::thread::Builder::new()
            .name("psiphon-stop".into())
            .spawn(stop)
            .map_err(|e| CoreError::Internal(format!("cannot spawn Psiphon stop thread: {e}")))?;
        *slot = Some(thread);
        Ok(())
    }

    pub(super) async fn wait_previous_stop() -> Result<()> {
        let thread = super::STOP_THREAD.lock().take();
        let Some(thread) = thread else { return Ok(()); };
        tokio::task::spawn_blocking(move || {
            thread.join().map_err(|_| CoreError::Internal("Psiphon stop thread panicked".into()))
        })
        .await
        .map_err(|e| CoreError::Internal(format!("Psiphon stop waiter panicked: {e}")))??;
        Ok(())
    }

    pub(super) fn state() -> i32 {
        syms().map(|s| unsafe { (s.state)() }).unwrap_or(STATE_STOPPED)
    }

    pub(super) fn socks_port() -> u16 {
        let Ok(s) = syms() else { return 0 };
        let p = unsafe { (s.socks_port)() };
        if p > 0 { p as u16 } else { 0 }
    }

    pub(super) fn http_port() -> u16 {
        let Ok(s) = syms() else { return 0 };
        let p = unsafe { (s.http_port)() };
        if p > 0 { p as u16 } else { 0 }
    }

    /// Live counters for the telemetry pump: cumulative totals plus a naive
    /// bytes/sec rate between successive polls (1 s apart).
    pub(super) fn counters() -> fcae_runtime::backend::Counters {
        refresh_rtt();
        let (up, down) = bytes();
        let (total_tx, total_rx, tx_rate, rx_rate) = super::counters_state::sample(up, down);
        fcae_runtime::backend::Counters {
            total_rx,
            total_tx,
            tx_bytes_sec: tx_rate,
            rx_bytes_sec: rx_rate,
            rtt_ms: PSI_RTT_MS.load(Ordering::Acquire) as u32,
        }
    }

    // The psiphon shim exports no latency telemetry, so the bridge measures
    // it: one HTTP round trip through the shim's local HTTP proxy
    // (absolute-URI HEAD against Google's generate_204 edge) -- a full tunnel
    // round trip to the internet. Like the Android service, it is measured
    // once per connect and then held. A failed probe leaves the reading
    // unavailable for that session; the telemetry pump never blocks on it.
    const RTT_ATTEMPTS: u32 = 1;
    static PSI_RTT_MS: AtomicU64 = AtomicU64::new(0);
    static PSI_RTT_ATTEMPTS: AtomicU32 = AtomicU32::new(0);
    static PSI_RTT_NEXT_PROBE_SECS: AtomicU64 = AtomicU64::new(0);
    static PSI_RTT_PROBE_ACTIVE: AtomicBool = AtomicBool::new(false);
    /// Bumped per session so a probe still in flight from the previous
    /// tunnel cannot publish into the new one.
    static PSI_RTT_SESSION: AtomicU64 = AtomicU64::new(0);

    fn reset_rtt() {
        PSI_RTT_SESSION.fetch_add(1, Ordering::AcqRel);
        PSI_RTT_MS.store(0, Ordering::Release);
        PSI_RTT_ATTEMPTS.store(0, Ordering::Relaxed);
        PSI_RTT_NEXT_PROBE_SECS.store(0, Ordering::Relaxed);
    }

    /// Time to a successful status line; error pages and resets are not a
    /// tunnel round trip and must not be held for the whole session.
    fn probe_rtt_once(port: u16) -> Option<u64> {
        use std::io::{Read, Write};
        const TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1500);
        let mut stream = std::net::TcpStream::connect_timeout(&std::net::SocketAddr::from(([127, 0, 0, 1], port)), TIMEOUT).ok()?;
        stream.set_read_timeout(Some(TIMEOUT)).ok()?;
        stream.set_write_timeout(Some(TIMEOUT)).ok()?;
        let started = std::time::Instant::now();
        stream
            .write_all(b"HEAD http://www.gstatic.com/generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n")
            .ok()?;
        let mut status = [0u8; 12];
        stream.read_exact(&mut status).ok()?;
        let elapsed = started.elapsed();
        let success = status.starts_with(b"HTTP/1.") && status[8] == b' ' && matches!(status[9], b'2' | b'3');
        success.then(|| elapsed.as_millis().max(1) as u64)
    }

    fn refresh_rtt() {
        if PSI_RTT_MS.load(Ordering::Acquire) != 0 {
            return;
        }
        let attempts = PSI_RTT_ATTEMPTS.load(Ordering::Relaxed);
        if attempts >= RTT_ATTEMPTS {
            return;
        }
        let port = http_port();
        if port == 0 {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now < PSI_RTT_NEXT_PROBE_SECS.load(Ordering::Relaxed) || PSI_RTT_PROBE_ACTIVE.swap(true, Ordering::AcqRel) {
            return;
        }
        let attempt = attempts + 1;
        PSI_RTT_ATTEMPTS.store(attempt, Ordering::Relaxed);
        PSI_RTT_NEXT_PROBE_SECS.store(now + (1u64 << attempt.min(3)), Ordering::Relaxed);
        let session = PSI_RTT_SESSION.load(Ordering::Acquire);
        let spawned = std::thread::Builder::new().name("fcae-psi-rtt".into()).spawn(move || {
            if let Some(ms) = probe_rtt_once(port) {
                if PSI_RTT_SESSION.load(Ordering::Acquire) == session {
                    PSI_RTT_MS.store(ms, Ordering::Release);
                }
            }
            PSI_RTT_PROBE_ACTIVE.store(false, Ordering::Release);
        });
        if spawned.is_err() {
            PSI_RTT_PROBE_ACTIVE.store(false, Ordering::Release);
        }
    }

    /// Cumulative tunneled bytes from the shim's BytesTransferred notices.
    /// Returns (up, down).
    pub(super) fn bytes() -> (u64, u64) {
        let Ok(s) = syms() else { return (0, 0) };
        let mut up: i64 = 0;
        let mut down: i64 = 0;
        unsafe { (s.bytes)(&mut up, &mut down) };
        (up.max(0) as u64, down.max(0) as u64)
    }

    /// Egress regions reported after the handshake, as country codes.
    pub(super) fn regions() -> Vec<String> {
        let Ok(s) = syms() else { return Vec::new() };
        let raw = unsafe { (s.regions)() };
        if raw.is_null() {
            return Vec::new();
        }
        let text = unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned();
        // The buffer is C.CString'd on the Go side, so it must be released
        // through the Go allocator's free, never Rust's.
        unsafe { (s.string_free)(raw) };
        text.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }
}

/// Rate calculation state for [`ffi::counters`]: totals are cumulative, the
/// UI wants bytes/sec, so keep the previous sample here. Everything is
/// lock-free: three atomic snapshots plus a single `OnceLock` epoch that
/// anchors the monotonic clock.
#[cfg(all(feature = "enabled", psiphon_linked))]
mod counters_state {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;
    use std::time::Instant;

    static LAST_UP: AtomicU64 = AtomicU64::new(0);
    static LAST_DOWN: AtomicU64 = AtomicU64::new(0);
    /// Milliseconds since [`EPOCH`] at the previous sample; 0 = never sampled.
    static LAST_MS: AtomicU64 = AtomicU64::new(0);
    static EPOCH: OnceLock<Instant> = OnceLock::new();

    pub fn sample(up: u64, down: u64) -> (u64, u64, u64, u64) {
        let now_ms = EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64;
        let prev_ms = LAST_MS.swap(now_ms, Ordering::Relaxed);
        let prev_up = LAST_UP.swap(up, Ordering::Relaxed);
        let prev_down = LAST_DOWN.swap(down, Ordering::Relaxed);
        // The first sample has no baseline: report the totals with zero rates
        // rather than a one-off spike of (lifetime bytes / 1s).
        if prev_ms == 0 {
            return (up, down, 0, 0);
        }
        // bytes/sec between successive samples (1 s apart), computed in
        // milliseconds so a fast pump does not collapse to 0/1. Saturating
        // end to end: a restarted shim resets its counters to 0 and the
        // deltas must clamp instead of wrapping.
        let dt_ms = now_ms.saturating_sub(prev_ms).max(1);
        let up_rate = up
            .saturating_sub(prev_up)
            .saturating_mul(1_000)
            / dt_ms;
        let down_rate = down
            .saturating_sub(prev_down)
            .saturating_mul(1_000)
            / dt_ms;
        (up, down, up_rate, down_rate)
    }
}

/// Consecutive one-second polls without a tunnel before the loss is shown,
/// so a tunnel swap does not flicker the status.
#[cfg(all(feature = "enabled", psiphon_linked))]
const TUNNEL_LOST_TICKS: u32 = 2;

/// Handle over a running Psiphon tunnel.
#[cfg_attr(not(all(feature = "enabled", psiphon_linked)), allow(dead_code))]
struct PsiphonHandle {
    host_lease: Option<HostLease>,
    socks_port: u16,
    http_port: u16,
    stopped: AtomicBool,
    /// tunnel-core redials on its own after losing every tunnel; `wait`
    /// mirrors that gap into the session state instead of returning.
    #[cfg(all(feature = "enabled", psiphon_linked))]
    sink: fcae_runtime::telemetry::TelemetrySink,
    #[cfg(all(feature = "enabled", psiphon_linked))]
    tunnel_up: AtomicBool,
}

#[async_trait]
impl BackendHandle for PsiphonHandle {
    fn endpoints(&self) -> Endpoints {
        Endpoints {
            socks: (self.socks_port != 0).then(|| format!("127.0.0.1:{}", self.socks_port).parse().ok()).flatten(),
            http: (self.http_port != 0)
                .then(|| format!("127.0.0.1:{}", self.http_port).parse().ok())
                .flatten(),
            // Psiphon does not expose the selected server's address, and we
            // do not need it: it dials out through the OS routing table
            // before TUN is raised, and the supervisor excludes the SOCKS
            // loopback rather than a peer IP.
            peer_ip: None,
            // Psiphon's local SOCKS5 is CONNECT-only: no UDP ASSOCIATE.
            udp: false,
            psiphon_dns: true,
        }
    }

    /// Live traffic counters, fed by the shim's BytesTransferred notices
    /// (enabled by default in validate). Without this the UI and
    /// notification would show 0 B for a fully working Psiphon tunnel.
    /// On Android the service owns the tunnel and reports through its own
    /// notification; the shim's counters do not exist there, so report the
    /// zero default (the TUN-side counters stay the source of truth).
    fn counters(&self) -> fcae_runtime::backend::Counters {
        #[cfg(all(feature = "enabled", psiphon_linked))]
        {
            ffi::counters()
        }
        #[cfg(not(all(feature = "enabled", psiphon_linked)))]
        {
            fcae_runtime::backend::Counters::default()
        }
    }

    async fn wait(&self) -> Result<()> {
        // A stopped controller ends the session so the supervisor restarts
        // it. Losing every tunnel does not: tunnel-core redials by itself,
        // so the gap is reported as Reconnecting (debounced like Aether's
        // carrier) and Connected again once a tunnel is back -- never left
        // showing Connected over a dead exit.
        #[cfg(all(feature = "enabled", psiphon_linked))]
        {
            let mut down_ticks = 0u32;
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if self.stopped.load(Ordering::SeqCst) {
                    return Ok(());
                }
                match ffi::state() {
                    ffi::STATE_STOPPED => {
                        return Err(CoreError::Internal("the Psiphon tunnel dropped".into()));
                    }
                    ffi::STATE_CONNECTED => {
                        down_ticks = 0;
                        if !self.tunnel_up.swap(true, Ordering::AcqRel) {
                            log::info!("[psiphon] tunnel re-established");
                            self.sink.set_state(FcaeState::Connected, "Tunnel reconnected".into());
                        }
                    }
                    _ => {
                        down_ticks = down_ticks.saturating_add(1);
                        if down_ticks == TUNNEL_LOST_TICKS && self.tunnel_up.swap(false, Ordering::AcqRel) {
                            log::warn!("[psiphon] every tunnel lost; tunnel-core is redialing");
                            self.sink.set_state(
                                FcaeState::Reconnecting,
                                "Psiphon lost its tunnel; reconnecting…".into(),
                            );
                        }
                    }
                }
            }
        }
        #[cfg(not(all(feature = "enabled", psiphon_linked)))]
        {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if let Some(lease) = self.host_lease.as_ref() {
                    let alive = HOST_ATTACH.lock().as_ref()
                        .is_some_and(|s| s.id == lease.0 && !s.failed && s.ports.is_some());
                    if !alive { return Err(CoreError::Internal("Android Psiphon exit dropped".into())); }
                }
                if self.stopped.load(Ordering::SeqCst) {
                    return Ok(());
                }
            }
        }
    }

    #[cfg(all(feature = "enabled", psiphon_linked))]
    fn carrier_up(&self) -> bool {
        self.tunnel_up.load(Ordering::Acquire)
    }

    async fn stop(&self, _timeout: Duration) -> Result<()> {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        if let Some(lease) = self.host_lease.as_ref() {
            let mut state = HOST_ATTACH.lock();
            if state.as_ref().is_some_and(|s| s.id == lease.0) { *state = None; }
        }
        #[cfg(all(feature = "enabled", psiphon_linked))]
        {
            // Keep the blocking Go shutdown off the Tokio runtime. The
            // session worker must be able to finish and drop its runtime even
            // when Psiphon takes time to join its controller goroutines.
            ffi::request_stop()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn egress_region_is_inserted_when_absent() {
        let out = inject_egress_region(r#"{"PropagationChannelId":"X"}"#, "GB").unwrap();
        assert!(out.contains(r#""EgressRegion":"GB""#), "got: {out}");
        assert!(out.contains(r#""PropagationChannelId":"X""#), "got: {out}");
    }

    /// Go's json decoder takes the LAST duplicate key, so an existing region
    /// must be replaced in place rather than a second one appended.
    #[test]
    fn egress_region_replaces_an_existing_value() {
        let out = inject_egress_region(r#"{"EgressRegion":"US","A":1}"#, "DE").unwrap();
        assert!(out.contains(r#""EgressRegion":"DE""#), "got: {out}");
        assert!(!out.contains("US"), "the old region survived: {out}");
        assert_eq!(out.matches("EgressRegion").count(), 1, "duplicated: {out}");
        assert!(out.contains(r#""A":1"#), "lost a sibling key: {out}");
    }

    #[test]
    fn egress_region_rejects_injection_attempts() {
        assert!(inject_egress_region(r#"{}"#, r#"a","X":"b"#).is_err());
    }

    /// An explicit transport family must survive the server: tunnel-core
    /// applies tactics parameters after the config values (last map wins),
    /// so DisableTactics pins the choice the UI spliced in.
    #[test]
    fn explicit_transport_pins_protocols_with_disable_tactics() {
        let cfg = make_config(
            Some(r#"{"LimitTunnelProtocols":["QUIC-OSSH"]}"#),
            Some("/tmp/psi"),
        );
        let local: serde_json::Value =
            serde_json::from_str(&validate(&cfg).unwrap().config_json).unwrap();
        assert_eq!(local["DisableTactics"], true);
        assert_eq!(local["LimitTunnelProtocols"][0], "QUIC-OSSH");
    }

    /// A route tested beside a live tunnel carries the session's upstream
    /// proxy and nothing in its Psiphon config, and the host is what turns an
    /// attach request into a tunnel: the proxy has to reach the request.
    #[test]
    fn the_sessions_upstream_proxy_reaches_the_host_attach() {
        let mut cfg = make_config(Some("{}"), Some("/tmp/psi"));
        assert_eq!(host_upstream(&cfg, &serde_json::json!({})), None);
        cfg.upstream_proxy = Some("socks5://127.0.0.1:1080".parse().unwrap());
        assert_eq!(
            host_upstream(&cfg, &serde_json::json!({})).as_deref(),
            Some("socks5://127.0.0.1:1080")
        );
        // The session's proxy wins over a URL the config names, as on desktop.
        assert_eq!(
            host_upstream(&cfg, &serde_json::json!({"UpstreamProxyUrl": "http://old:1"})).as_deref(),
            Some("socks5://127.0.0.1:1080")
        );
        // A chain hop carries no session proxy: the URL in its config is used.
        cfg.upstream_proxy = None;
        assert_eq!(
            host_upstream(&cfg, &serde_json::json!({"UpstreamProxyURL": "socks5://127.0.0.1:1819"})).as_deref(),
            Some("socks5://127.0.0.1:1819")
        );
    }

    #[test]
    fn user_proxy_replaces_any_configured_upstream() {
        let mut cfg = make_config(
            Some(r#"{"UpstreamProxyUrl":"http://old:1","A":1}"#),
            Some("/tmp/psi"),
        );
        cfg.upstream_proxy = Some("socks5://u:p%40ss@10.0.0.1:1080".parse().unwrap());
        let out = validate(&cfg).unwrap().config_json;
        let local: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(local["UpstreamProxyURL"], "socks5://u:p%40ss@10.0.0.1:1080");
        assert!(!out.contains("old:1"), "{out}");
        assert_eq!(local["A"], 1);
    }

    #[test]
    fn auto_transport_keeps_tactics_enabled() {
        let cfg = make_config(Some("{}"), Some("/tmp/psi"));
        let local: serde_json::Value =
            serde_json::from_str(&validate(&cfg).unwrap().config_json).unwrap();
        assert!(local.get("DisableTactics").is_none());
        assert!(local.get("LimitTunnelProtocols").is_none());
    }

    /// In-proxy-only picks keep tactics enabled: the broker parameters the
    /// first WebRTC hop dials with arrive via tactics, so pinning the
    /// protocol set must not kill them.
    #[test]
    fn inproxy_only_transport_keeps_tactics_enabled() {
        let cfg = make_config(
            Some(r#"{"LimitTunnelProtocols":["INPROXY-WEBRTC-OSSH"]}"#),
            Some("/tmp/psi"),
        );
        let local: serde_json::Value =
            serde_json::from_str(&validate(&cfg).unwrap().config_json).unwrap();
        assert!(local.get("DisableTactics").is_none());
        assert_eq!(local["LimitTunnelProtocols"][0], "INPROXY-WEBRTC-OSSH");
    }

    /// A caller that deliberately sets DisableTactics (even to false) wins
    /// over the injection.
    #[test]
    fn caller_provided_disable_tactics_is_not_overwritten() {
        let cfg = make_config(
            Some(r#"{"LimitTunnelProtocols":["OSSH"],"DisableTactics":false}"#),
            Some("/tmp/psi"),
        );
        let local: serde_json::Value =
            serde_json::from_str(&validate(&cfg).unwrap().config_json).unwrap();
        assert_eq!(local["DisableTactics"], false);
    }

    #[test]
    fn lan_toggle_controls_the_actual_psiphon_listen_interface() {
        let mut cfg = make_config(Some(r#"{"ListenInterface":"any"}"#), Some("/tmp/psi"));
        cfg.lan_sharing = false;
        let local: serde_json::Value = serde_json::from_str(&validate(&cfg).unwrap().config_json).unwrap();
        assert_eq!(local["ListenInterface"], "");
        cfg.lan_sharing = true;
        let shared: serde_json::Value = serde_json::from_str(&validate(&cfg).unwrap().config_json).unwrap();
        assert_eq!(shared["ListenInterface"], "any");
    }

    #[test]
    fn disabled_psiphon_listeners_are_read_independently() {
        let cfg = make_config(Some(r#"{"DisableLocalSocksProxy":true,"DisableLocalHTTPProxy":false}"#), Some("/tmp/psi"));
        assert!(listener_disabled(&cfg, "DisableLocalSocksProxy"));
        assert!(!listener_disabled(&cfg, "DisableLocalHTTPProxy"));
        let projected: serde_json::Value = serde_json::from_str(&validate(&cfg).unwrap().config_json).unwrap();
        assert_eq!(projected["DisableLocalSocksProxy"], true);
        assert_eq!(projected["DisableLocalHTTPProxy"], false);
    }

    #[test]
    fn host_attachment_ignores_old_bindings_and_cannot_revive_failed_exit() {
        *HOST_ATTACH.lock() = Some(HostAttach {
            id: 42, request: "request".into(), ports: None, failed: false,
        });
        host_complete(41, 1080, 8080);
        assert!(HOST_ATTACH.lock().as_ref().unwrap().ports.is_none());
        host_complete(42, 0, 8080);
        assert_eq!(HOST_ATTACH.lock().as_ref().unwrap().ports, Some((0, 8080)));
        host_complete(42, 1080, 8080);
        assert_eq!(HOST_ATTACH.lock().as_ref().unwrap().ports, Some((1080, 8080)));
        host_complete(42, 0, 0);
        host_complete(42, 1080, 8080);
        assert!(HOST_ATTACH.lock().as_ref().unwrap().failed);
        assert!(HOST_ATTACH.lock().as_ref().unwrap().ports.is_none());
        drop(HostLease(41));
        assert!(!host_request().is_empty());
        drop(HostLease(42));
        assert!(host_request().is_empty());
    }

    #[test]
    fn psiphon_endpoint_requires_native_dns() {
        let handle = PsiphonHandle {
            host_lease: None,
            socks_port: 1080,
            http_port: 8080,
            stopped: AtomicBool::new(false),
            #[cfg(all(feature = "enabled", psiphon_linked))]
            sink: fcae_runtime::telemetry::TelemetrySink::new(Arc::new(fcae_runtime::telemetry::TelemetryCell::new())),
            #[cfg(all(feature = "enabled", psiphon_linked))]
            tunnel_up: AtomicBool::new(true),
        };
        let endpoints = handle.endpoints();
        assert!(!endpoints.udp);
        assert!(endpoints.psiphon_dns);
    }

    #[test]
    fn config_json_must_be_json_not_a_path() {
        // A path is the likely mistake; it must be rejected with a message
        // that says so rather than being handed to Go.
        let cfg = make_config(Some("/etc/psiphon.conf"), Some("/tmp/psi"));
        let err = validate(&cfg).unwrap_err();
        assert!(format!("{err}").contains("JSON object"), "got: {err}");
    }

    #[test]
    fn config_json_is_required() {
        let cfg = make_config(None, Some("/tmp/psi"));
        let err = validate(&cfg).unwrap_err();
        assert!(format!("{err}").contains("config_json"), "got: {err}");
    }

    #[test]
    fn data_root_dir_is_required_when_no_data_dir() {
        let cfg = make_config(Some("{}"), None);
        let err = validate(&cfg).unwrap_err();
        assert!(format!("{err}").contains("data_root_dir"), "got: {err}");
    }

    /// psi.Start() takes only the config object, so the datastore path has to
    /// be spliced into it -- it used to be computed and then dropped.
    #[test]
    fn data_root_dir_lands_in_the_config_json() {
        let cfg = make_config(Some(r#"{"PropagationChannelId":"x"}"#), Some("/tmp/psi"));
        let inputs = validate(&cfg).expect("should validate");
        assert!(
            inputs.config_json.contains(r#""DataRootDirectory":"/tmp/psi""#),
            "got: {}",
            inputs.config_json
        );
    }

    /// Falls back to <data_dir>/psiphon so a caller that already set data_dir
    /// does not have to repeat it.
    #[test]
    fn data_root_dir_falls_back_to_the_session_data_dir() {
        let mut cfg = make_config(Some("{}"), None);
        cfg.data_dir = Some("/var/app".into());
        let inputs = validate(&cfg).expect("should validate");
        assert!(
            inputs.config_json.contains(r#""DataRootDirectory":"/var/app/psiphon""#),
            "got: {}",
            inputs.config_json
        );
    }

    /// A Windows path contains backslashes, which must not corrupt the JSON.
    #[test]
    fn a_path_with_backslashes_is_escaped() {
        let cfg = make_config(Some("{}"), Some(r"C:\Users\me\psi"));
        let inputs = validate(&cfg).expect("should validate");
        assert!(
            inputs.config_json.contains(r#""DataRootDirectory":"C:\\Users\\me\\psi""#),
            "got: {}",
            inputs.config_json
        );
    }




    /// tunnel-core's own lookups are pinned to one resolver set, with the
    /// escape hatch back to the carrier resolver closed.
    #[test]
    fn bootstrap_resolvers_are_pinned() {
        let cfg = make_config(Some(r#"{"PropagationChannelId":"x"}"#), Some("/tmp/psi"));
        let inputs = validate(&cfg).expect("should validate");
        let v: serde_json::Value = serde_json::from_str(&inputs.config_json).unwrap();
        let list = serde_json::json!(["208.67.222.222:5353", "9.9.9.9:9953", "208.67.220.220:5353"]);
        assert_eq!(v["DNSResolverAlternateServers"], list);
        assert_eq!(v["DNSResolverPreferredAlternateServers"], list);
        assert_eq!(v["DNSResolverPreferAlternateServerProbability"], 1.0);
        assert_eq!(v["DNSResolverAttemptsPerPreferredServer"], 2);
        assert_eq!(v["AllowDefaultDNSResolverWithBindToDevice"], false);
    }

    /// A caller's explicit choice survives; only missing keys are filled.
    #[test]
    fn an_explicit_bootstrap_resolver_policy_is_kept() {
        let cfg = make_config(
            Some(r#"{"DNSResolverPreferredAlternateServers":["1.2.3.4:5353"],"AllowDefaultDNSResolverWithBindToDevice":true}"#),
            Some("/tmp/psi"),
        );
        let inputs = validate(&cfg).expect("should validate");
        let v: serde_json::Value = serde_json::from_str(&inputs.config_json).unwrap();
        assert_eq!(v["DNSResolverPreferredAlternateServers"], serde_json::json!(["1.2.3.4:5353"]));
        assert_eq!(v["AllowDefaultDNSResolverWithBindToDevice"], true);
        assert_eq!(v["DNSResolverAttemptsPerPreferredServer"], 2);
    }

    #[test]
    fn a_valid_config_passes() {
        let cfg = make_config(Some(r#"{"PropagationChannelId":"x"}"#), Some("/tmp/psi"));
        let inputs = validate(&cfg).expect("should validate");
        assert!(inputs.config_json.contains(r#""PropagationChannelId":"x""#));
        assert!(inputs.embedded_server_list.is_empty());
    }

    /// The out-of-the-box path: a bare config (the all-F sponsor IDs ship no
    /// entries) must gain a server-entry source via the legacy public list
    /// fallback — otherwise a fresh datastore stalls on CandidateServers 0.
    #[test]
    fn the_bare_config_falls_back_to_the_legacy_public_list() {
        let bare = r#"{"PropagationChannelId":"FFFFFFFFFFFFFFFF","SponsorId":"FFFFFFFFFFFFFFFF"}"#;
        assert!(!has_server_entry_source(bare, None));

        // What validate() does when the predicate says "no source":
        let json = inject_string_field(bare, "RemoteServerListUrl", DEFAULT_SERVER_LIST_URL).unwrap();
        let json = inject_string_field(
            &json,
            "RemoteServerListSignaturePublicKey",
            DEFAULT_SERVER_LIST_SIGNATURE_KEY,
        )
        .unwrap();
        assert!(has_server_entry_source(&json, None));
        assert!(json.contains("server_list_compressed"));
        // User fields survive the splice.
        assert!(json.contains(r#""PropagationChannelId":"FFFFFFFFFFFFFFFF""#));
    }

    /// With neither an embedded list nor a remote/obfuscated server list in
    /// config_json, tunnel-core has no way to learn its first server entry:
    /// the predicate behind the startup warning must flag exactly this shape.
    #[test]
    fn the_default_ui_config_has_no_server_entry_source() {
        // kDefaultPsiphonConfig from ui_render.h (plus the injected data dir).
        let bare = concat!(
            r#"{"PropagationChannelId":"FFFFFFFFFFFFFFFF","SponsorId":"FFFFFFFFFFFFFFFF","#,
            r#""ClientVersion":"1","TunnelPoolSize":1,"DisableLocalSocksAuth":true,"#,
            r#""EmitDiagnosticNotices":true,"UseIndistinguishableTLS":true,"#,
            r#""DataRootDirectory":"/tmp/psi"}"#
        );
        assert!(!has_server_entry_source(bare, None));
        assert!(!has_server_entry_source(bare, Some("")));
        // Whitespace-only is still no source...
        assert!(!has_server_entry_source(bare, Some("  \n")));

        // An embedded list satisfies it...
        assert!(has_server_entry_source(bare, Some("oNNXuM6b5Wl3BwEX4xNw")));
        // ...as does any recognised remote/obfuscated list field.
        assert!(has_server_entry_source(
            r#"{"RemoteServerListUrl":"https://example.invalid/server_list"}"#,
            None
        ));
        assert!(has_server_entry_source(
            r#"{"RemoteServerListSignaturePublicKey":"k","RemoteServerListURLs":[{"URL":"aGk="}]}"#,
            None
        ));
    }

    fn make_config(
        config_json: Option<&str>,
        data_root_dir: Option<&str>,
    ) -> fcae_runtime::config::SessionConfig {
        let mut cfg = fcae_runtime::config::SessionConfig::default();
        cfg.psiphon.config_json = config_json.map(str::to_string);
        cfg.psiphon.data_root_dir = data_root_dir.map(str::to_string);
        cfg
    }

}
