//! Session supervisor.
//!
//! Owns the tokio runtime thread and the strict teardown order that the old
//! FFI implemented by scattering `catch_unwind` blocks, detached PowerShell
//! threads and duplicate cleanups across three files:
//!
//! 1. stop the TUN bridge (so no packets are in flight),
//! 2. stop the backend (sockets, engine threads),
//! 3. run OS-level cleanup (routes/DNS) exactly once,
//! 4. shut the runtime down.
//!
//! Because tun2socks is now in-process, step 1 is a function call and a join
//! rather than `taskkill`/`SIGKILL` plus a hopeful sleep.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fcae_abi::{FcaeBackend, FcaeMode, FcaeProtocol, FcaeState, FcaeTorMode};
use parking_lot::Mutex;

use crate::backend::{Backend, BackendContext, BackendHandle, CancelToken, Counters, Endpoints};
use crate::config::{backend_label, ChainHop, SessionConfig};
use crate::error::{CoreError, Result};
use crate::registry;
use crate::telemetry::{TelemetryCell, TelemetrySink};

/// Grace period after a TUN pause/resume during which health checks are
/// skipped. The device is being torn down or rebuilt and the platform routes
/// are moving with it, so a probe inside this window says nothing about the
/// tunnel that carries it. Pausing the data plane must never be able to end
/// the session -- that is what a stop/start button in TUN mode means.
const TUN_SETTLE: Duration = Duration::from_secs(5);
/// Consecutive failed health ticks before a TUN device that is no longer
/// running ends the session and gets re-dialled. One failure is a rebuild in
/// flight, not a dropped tunnel; a device that is really gone fails every tick
/// and still reconnects within a few seconds. A device that IS running but
/// fails its checks is never counted as dead: those checks read the platform
/// routing table, and the physical network blinking away fails every one of
/// them at once (see `pump_counters`).
const TUN_HEALTH_FAIL_TICKS: u32 = 3;
/// How often the session samples the carrier's link state while chained.
const CARRIER_POLL: Duration = Duration::from_millis(500);
/// Margin past the chained Psiphon backend's own start deadline.
const CHAIN_START_GRACE: Duration = Duration::from_secs(10);

/// How long a session end may spend waiting for an engine to release itself.
///
/// The reclaim is a join, a controller stop and a heap hand-back, all of which
/// finish in milliseconds when the engine was already stopped. The budget exists
/// so that a wedged one cannot hold the only path to the next connect: this is
/// the last step before the reaper clears the start barrier.
const RECLAIM_BUDGET: Duration = Duration::from_secs(10);

/// Hook that raises a TUN device on top of a backend's SOCKS endpoint.
///
/// The supervisor stays independent of the tun2socks bridge crate (which
/// links Go code) so `fcae-runtime` remains pure Rust and unit-testable; the
/// `fcae-ffi` crate installs the real implementation.
pub trait TunBridge: Send + Sync {
    /// Start forwarding TUN traffic into `endpoints.socks`.
    fn start(&self, cfg: &SessionConfig, endpoints: &Endpoints) -> Result<()>;
    /// Start against the owning session's cancellation token.
    fn start_cancellable(&self, cfg: &SessionConfig, endpoints: &Endpoints, cancel: &CancelToken) -> Result<()> {
        if cancel.is_cancelled() {
            return Err(CoreError::Internal("TUN start cancelled (session is stopping)".into()));
        }
        self.start(cfg, endpoints)
    }
    /// Stop forwarding and release the device. Must be idempotent.
    fn stop(&self, timeout: Duration);
    /// Release the data-plane engine unconditionally: the last word of a
    /// session, not a request from one.
    ///
    /// [`stop`] is what a live session calls, and every path that reaches it
    /// knows a device is up. This is the net under those paths, and its whole
    /// reason to exist is the case where nothing here believes one is: a start
    /// that landed after its session was cancelled leaves the engine up with
    /// every flag on this side saying down, and a gate on [`is_running`] is
    /// what let such an engine outlive its session with its stack, its
    /// goroutines and its memory. The bridge is the authority on its own
    /// engine, so it is asked every time; implementations make this cheap when
    /// there is nothing to release.
    fn reclaim(&self, timeout: Duration) {
        self.stop(timeout);
    }
    /// Drop the TUN fds immediately. Must not wait on the data-plane engine.
    ///
    /// Default calls [`stop`] with a zero timeout. Bridges whose `stop`
    /// waits on a Go mutex (tun2socks `engine.Start`) must override this so
    /// notification Disconnect can tear the kernel interface down in
    /// microseconds.
    fn abort(&self) {
        self.stop(Duration::ZERO);
    }
    /// True if a device is currently up.
    fn is_running(&self) -> bool;

    fn check_health(&self, _cfg: &SessionConfig) -> Result<()> { Ok(()) }

    /// A TUN fd the platform already created and handed to us, if any.
    ///
    /// Android's VpnService creates the interface in the JVM and passes the
    /// descriptor down, which IS the authorisation to run TUN mode -- there is
    /// no elevation to acquire and `geteuid() == 0` is never true for an app.
    /// Bridges that create the device themselves keep the default of `None`.
    fn preauthorised_fd(&self) -> Option<i32> {
        None
    }
}

/// A no-op bridge used when the build has no TUN support (or in tests).
pub struct NullTunBridge;

impl TunBridge for NullTunBridge {
    fn start(&self, _cfg: &SessionConfig, _e: &Endpoints) -> Result<()> {
        Err(CoreError::Internal(
            "TUN mode requested but no TUN bridge is installed in this build".into(),
        ))
    }
    fn stop(&self, _timeout: Duration) {}
    fn is_running(&self) -> bool {
        false
    }
}

/// Every backend a session teardown has to reclaim, this session's own first.
///
/// The engines are process-global -- one Go runtime under both cores, one
/// Aether engine, one Psiphon controller -- while reclaiming used to be scoped
/// to the backends the ending session happened to name. Whatever an earlier
/// session, a cancelled start or a stop that ran out of budget left resident was
/// then only collected if the next session happened to use that same engine, so
/// disconnecting a two-core chain and connecting one core could keep the other
/// instance alive for the life of the process. Draining every registered backend
/// is what makes "no engine outlives its session" a property of the process
/// rather than a hope. A backend with nothing to release returns at once.
fn reclaim_targets(own: Vec<Arc<dyn Backend>>) -> Vec<Arc<dyn Backend>> {
    let mut targets = own;
    for id in registry::available() {
        let Ok(provider) = registry::resolve(id) else { continue };
        if targets.iter().any(|present| present.id() == provider.id()) {
            continue;
        }
        targets.push(provider);
    }
    targets
}

/// Run one teardown step so a panic cannot take the rest of the teardown with
/// it.
///
/// The steps of a session end are independent engines, and every one of them is
/// third-party code: a panic in the first must not decide that the others stay
/// resident for the life of the process, which is exactly what an unwinding
/// worker thread used to do -- it skipped the runtime shutdown, the remaining
/// engines and the state the UI waits for.
fn guarded(step: &str, work: impl FnOnce()) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).is_err() {
        log::error!("[session] {step} panicked; the teardown continues");
    }
}

/// Release every engine this process can carry, without a session and without
/// a runtime to run on.
///
/// The session worker's own teardown is the first word on this; this is the
/// last one, called on the paths where no worker gets to say it: a start that
/// was cancelled, a worker that died inside its cleanup, a disconnect that
/// arrived for a session that was already gone. Both the TUN engine and every
/// registered backend are asked, because the engines are process-global -- one
/// Go runtime under tun2socks, Xray-core, sing-box and Psiphon, one Aether
/// engine, one Firefox engine -- so "the session used it" and "the process
/// still holds it" are different questions. Every implementation is idempotent:
/// over a clean teardown this closes nothing.
fn reclaim_engines(tun_bridge: &dyn TunBridge, stop_timeout: Duration) {
    guarded("the TUN engine reclaim", || tun_bridge.reclaim(stop_timeout));
    for provider in reclaim_targets(Vec::new()) {
        let name = provider.id().as_str();
        guarded(&format!("the {name} reclaim"), || provider.reclaim_blocking());
    }
}

/// Platform privilege probe, injected for the same reason as `TunBridge`.
pub type PrivilegeCheck = fn() -> bool;

pub struct SupervisorConfig {
    pub tun_bridge: Arc<dyn TunBridge>,
    pub is_privileged: PrivilegeCheck,
    /// Bounded wait for the backend to release resources on stop.
    pub stop_timeout: Duration,
    /// Automatically re-dial when the tunnel drops.
    pub auto_reconnect: bool,
    /// Give up after this many consecutive failed reconnects (0 = never).
    pub max_reconnects: u32,
    /// An isolated session owns only the engines it starts, so its teardown
    /// must release those and nothing else.
    ///
    /// The real session reclaims every engine the process can carry, because
    /// "the session used it" and "the process still holds it" are different
    /// questions when one session runs at a time. A route test is a second,
    /// temporary session, and it may run beside a live one: the test lane
    /// deliberately does not stop a connected tunnel to make room for a test.
    /// A teardown that reached past its own handles would therefore not just
    /// stop another test's core mid-measurement -- it would take the user's
    /// tunnel down. Every engine an isolated session starts is owned by a
    /// handle or a start guard that stops exactly that instance, so its
    /// teardown needs no process-wide reclaim at all, and must not do one.
    pub isolated: bool,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            tun_bridge: Arc::new(NullTunBridge),
            is_privileged: || true,
            // 2s was too short: a cancelled start still has to abort the
            // engine task and shut the runtime down, and dropping the
            // JoinHandle instead leaked that work into a later connect
            // (crash / "address already in use").
            stop_timeout: Duration::from_millis(250),
            auto_reconnect: true,
            max_reconnects: 0,
            isolated: false,
        }
    }
}

struct Running {
    cancel: CancelToken,
    thread: std::thread::JoinHandle<()>,
}

/// Snapshot the session thread publishes so [`Supervisor::resume_tun`] can
/// restart the data plane without cancelling the backend.
#[derive(Clone)]
struct LiveTun {
    config: SessionConfig,
    endpoints: Endpoints,
    /// The route's final hop, kept so a caller can ask whether the exit is
    /// passing traffic and not only whether a listener was published.
    exit: Option<Arc<dyn BackendHandle>>,
}

/// Every publication or removal of a live route advances this value. A lookup
/// that started through an earlier listener can therefore never be published
/// as the answer for a later connection, even when both listeners happen to
/// use the same port.
fn advance_route_generation(generation: &AtomicU64) {
    generation.fetch_add(1, Ordering::AcqRel);
}

fn publish_route(slot: &Arc<Mutex<Option<LiveTun>>>, generation: &AtomicU64, live: LiveTun) {
    let mut slot = slot.lock();
    *slot = Some(live);
    advance_route_generation(generation);
}

fn clear_route(slot: &Arc<Mutex<Option<LiveTun>>>, generation: &AtomicU64) {
    let mut slot = slot.lock();
    if slot.take().is_some() {
        advance_route_generation(generation);
    }
}

fn reset_route(slot: &Arc<Mutex<Option<LiveTun>>>, generation: &AtomicU64) {
    let mut slot = slot.lock();
    *slot = None;
    advance_route_generation(generation);
}

/// A consistent-enough view of the route a network request may use.
///
/// `generation` identifies the route lifecycle, while `listener` identifies
/// the exact final proxy. `starting` distinguishes a session that is still
/// coming up from a genuinely disconnected one: only the latter may use the
/// optional direct lookup for the disconnected-real-IP setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSnapshot {
    pub generation: u64,
    pub listener: Option<(std::net::SocketAddr, bool)>,
    pub connected: bool,
    pub starting: bool,
}

/// A listener on this machine, from what a backend published: an unspecified
/// bind address means the local listener, and anything that is not loopback is
/// refused, so a probe can only ever reach this session's own endpoint.
fn local_listener(mut addr: std::net::SocketAddr) -> Option<std::net::SocketAddr> {
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() { std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) }
                    else { std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST) });
    }
    if !addr.ip().is_loopback() || addr.port() == 0 { return None; }
    Some(addr)
}

/// The single live session.
pub struct Supervisor {
    cfg: SupervisorConfig,
    telemetry: Arc<TelemetryCell>,
    running: Mutex<Option<Running>>,
    /// Set while a stop is in progress so a concurrent start waits rather
    /// than racing the teardown. Arc so a timed-out join can still clear it
    /// from the reaper thread once the session actually exits.
    stopping: Arc<AtomicBool>,
    /// An isolated engine-owning operation (a config or route test) holds the
    /// engines. This is deliberately not `stopping`: a test batch is neither a
    /// session nor a teardown, and folding it into that flag made a test look
    /// like a draining stop -- a Connect stalled behind it and the exit-IP
    /// cache hid the device's address for a session that did not exist.
    engines_held: AtomicBool,
    /// TUN data plane is down while the session/backend stay up (Android
    /// notification Stop). Resume re-raises TUN on the stored endpoints.
    tun_paused: Arc<AtomicBool>,
    tun_control: Arc<Mutex<()>>,
    live_tun: Arc<Mutex<Option<LiveTun>>>,
    route_generation: Arc<AtomicU64>,
    /// Deadline of the current TUN transition window ([`TUN_SETTLE`]); health
    /// checks stay out of it so a rebuild cannot be mistaken for a drop.
    tun_settle: Arc<Mutex<Option<std::time::Instant>>>,
}

impl Supervisor {
    pub fn new(telemetry: Arc<TelemetryCell>, cfg: SupervisorConfig) -> Self {
        Self {
            cfg,
            telemetry,
            running: Mutex::new(None),
            stopping: Arc::new(AtomicBool::new(false)),
            engines_held: AtomicBool::new(false),
            tun_paused: Arc::new(AtomicBool::new(false)),
            tun_control: Arc::new(Mutex::new(())),
            live_tun: Arc::new(Mutex::new(None)),
            route_generation: Arc::new(AtomicU64::new(1)),
            tun_settle: Arc::new(Mutex::new(None)),
        }
    }

    /// Open (or extend) the transition window that keeps TUN health checks
    /// quiet while the data plane is being rebuilt.
    fn hold_tun_settle(&self) {
        *self.tun_settle.lock() = Some(std::time::Instant::now() + TUN_SETTLE);
    }

    pub fn telemetry(&self) -> &Arc<TelemetryCell> {
        &self.telemetry
    }

    /// Return the final SOCKS endpoint for this session, if it has been
    /// published. This is a snapshot; the owner must keep the session alive
    /// while using it. Unspecified bind addresses mean the local listener.
    pub fn final_socks_endpoint(&self) -> Option<std::net::SocketAddr> {
        let live = self.live_tun.lock();
        local_listener(live.as_ref()?.endpoints.socks?)
    }

    /// Whether a session thread is currently in the slot at all, connected or
    /// not, alive or already finished.
    ///
    /// [`Self::final_listener`] answers only once the endpoints are published,
    /// which happens when the tunnel carries traffic. Between "the user pressed
    /// connect" and that moment the slot is occupied and the listener is
    /// `None`, and a caller that treats those two the same would start an
    /// isolated engine right beside a session that is still coming up.
    pub fn session_attached(&self) -> bool {
        self.running.lock().is_some()
    }

    /// The listener this session can be exercised through, and which kind of
    /// proxy it is: its final SOCKS5 endpoint, or its HTTP proxy when the
    /// route opens no SOCKS5 one. A snapshot, like
    /// [`Self::final_socks_endpoint`]; the owner must keep the session alive
    /// while using it.
    pub fn final_listener(&self) -> Option<(std::net::SocketAddr, bool)> {
        let live = self.live_tun.lock();
        let endpoints = &live.as_ref()?.endpoints;
        let (listener, socks) = endpoints
            .socks
            .map(|listener| (listener, true))
            .or_else(|| endpoints.http.map(|listener| (listener, false)))?;
        Some((local_listener(listener)?, socks))
    }

    /// The route identity and final listener for a network lookup.
    ///
    /// The generation is read while holding the same live-route lock as the
    /// listener. Publishers advance it before releasing that lock, so a caller
    /// cannot pair a new generation with an old listener (or vice versa).
    pub fn route_snapshot(&self) -> RouteSnapshot {
        let telemetry = self.telemetry.snapshot();
        let connected = telemetry.state == FcaeState::Connected;
        let (generation, listener) = {
            let live = self.live_tun.lock();
            let listener = live.as_ref().and_then(|live| {
                let endpoints = &live.endpoints;
                let (listener, socks) = endpoints
                    .socks
                    .map(|listener| (listener, true))
                    .or_else(|| endpoints.http.map(|listener| (listener, false)))?;
                Some((local_listener(listener)?, socks))
            });
            (self.route_generation.load(Ordering::Acquire), listener)
        };
        // A backend can publish its final listener before telemetry reaches
        // Connected. That is still an attached session, not a disconnected
        // device: the lookup must use the listener (or wait for it), never
        // silently fall back to the direct Internet path.
        // A finished worker can remain in `running` until the next start or
        // explicit stop reaps it. It is no longer an attached route: using
        // session_attached() here would leave a disconnected/error session
        // permanently "starting" and suppress the optional real-IP lookup.
        // is_running() still protects direct lookups throughout active teardown.
        let attached = self.is_running();
        // `begin_session` publishes Provisioning before the worker is inserted
        // into `running`.  Treat that state and an in-progress stop as attached
        // too, so a concurrent poll cannot turn a connection edge into a direct
        // Internet lookup.  The listener check still covers a backend that has
        // not published its final endpoint yet.
        let lifecycle_starting = matches!(
            telemetry.state,
            FcaeState::Provisioning
                | FcaeState::Scanning
                | FcaeState::Connecting
                | FcaeState::Reconnecting
        );
        let starting = lifecycle_starting
            || self.stopping.load(Ordering::SeqCst)
            || (attached && !connected)
            || (connected && listener.is_none());
        RouteSnapshot {
            generation,
            listener,
            connected,
            starting,
        }
    }

    /// Whether the route's final hop is passing traffic right now.
    ///
    /// A session is Connected as soon as its backend is up, and a backend
    /// that finds its exit afterwards (URnetwork's device has no provider
    /// yet) reports the gap here while its listener is already published. A
    /// caller about to send a request through [`Self::final_listener`] waits
    /// for this first. The handle is asked outside the lock, since answering
    /// can cross into the engine.
    pub fn exit_up(&self) -> bool {
        let exit = self.live_tun.lock().as_ref().and_then(|live| live.exit.clone());
        exit.is_some_and(|handle| handle.carrier_up())
    }

    /// The config the live session is running, if one is published.
    ///
    /// A test can be asked whether it is about *this* connection or about some
    /// other route, and answering that needs the route that is actually up
    /// rather than the candidate's. A snapshot, like the listener above.
    pub fn live_config(&self) -> Option<SessionConfig> {
        let live = self.live_tun.lock();
        live.as_ref().map(|tun| tun.config.clone())
    }

    /// True only while the session thread is actually alive.
    ///
    /// A finished-but-unreaped session must not report as running, or the UI
    /// keeps showing "establishing" for a tunnel that already died and never
    /// re-enables its connect button.
    pub fn is_running(&self) -> bool {
        self.running
            .lock()
            .as_ref()
            .is_some_and(|r| !r.thread.is_finished())
    }

    /// Reserve the engine barrier while an isolated operation owns a core.
    /// The running-slot lock makes the reservation atomic with a concurrent
    /// start or stop. Drop clears it even on panic.
    pub fn with_idle_engines<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let mut slot = self.running.lock();
        // A session that exited on its own has completed its worker cleanup,
        // but stays in the slot until reaped. Treating that stale slot as a
        // live session made all later config tests fail until the next start.
        // Reap under the same lock as start/stop; never touch a live worker.
        if slot.as_ref().is_some_and(|running| running.thread.is_finished()) {
            if let Some(finished) = slot.take() {
                if finished.thread.join().is_err() {
                    log::warn!("[session] ended session worker panicked before a config test");
                }
            }
        }
        if slot.is_some()
            || self.stopping.load(Ordering::SeqCst)
            || self.engines_held.swap(true, Ordering::SeqCst)
        {
            return Err(CoreError::Internal("Disconnect and wait for cleanup before testing configs".into()));
        }
        struct Release<'a>(&'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) { self.0.store(false, Ordering::SeqCst); }
        }
        let _release = Release(&self.engines_held);
        drop(slot);
        operation()
    }

    /// The barrier, taken only when it happens to be free.
    ///
    /// A test runs beside a live session instead of being refused for one or
    /// waiting for it to end: there is nothing to wait for. A route test starts
    /// its own cores and its supervisor is `isolated`, so its teardown leaves a
    /// session's instances alone, and the gates above keep tests from sharing an
    /// engine with each other. When the slot is free the reservation is taken,
    /// which keeps the other isolated operations off the engines; it never
    /// blocks a session lifecycle, because a test already runs beside a live
    /// session and reports whatever it measured.
    pub fn with_idle_engines_best_effort<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let mut slot = self.running.lock();
        // A session that exited on its own has completed its worker cleanup but
        // stays in the slot until reaped; never touch a live worker.
        if slot.as_ref().is_some_and(|running| running.thread.is_finished()) {
            if let Some(finished) = slot.take() {
                if finished.thread.join().is_err() {
                    log::warn!("[session] ended session worker panicked before a config test");
                }
            }
        }
        // A live session, a draining teardown, or another operation already
        // holding the engines: run beside them without a reservation of our
        // own, so the owner's release is never stolen from under it.
        if slot.is_some()
            || self.stopping.load(Ordering::SeqCst)
            || self.engines_held.swap(true, Ordering::SeqCst)
        {
            drop(slot);
            return operation();
        }
        struct Release<'a>(&'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) { self.0.store(false, Ordering::SeqCst); }
        }
        let _release = Release(&self.engines_held);
        drop(slot);
        operation()
    }

    /// Start a session. Returns as soon as the worker thread is spawned; the
    /// caller polls telemetry (or gets `state_cb`) for progress.
    pub fn start(&self, config: SessionConfig) -> Result<()> {
        // A stop that is still draining must finish first, otherwise the new
        // session's TUN setup races the old session's DNS restore — the
        // classic "reconnect leaves DNS pointing at a dead adapter" bug.
        // stop() returns before native cleanup finishes. Reconnect must wait
        // for the background reaper rather than racing that cleanup.
        const DRAIN_BUDGET: Duration = Duration::from_secs(5);
        let deadline = std::time::Instant::now() + DRAIN_BUDGET;
        let (_control, mut slot) = loop {
            let control = self.tun_control.lock();
            let slot = self.running.lock();
            if !self.stopping.load(Ordering::SeqCst) { break (control, slot); }
            drop(slot);
            drop(control);
            if std::time::Instant::now() >= deadline {
                return Err(CoreError::Timeout(DRAIN_BUDGET));
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        // Reap a session that already ended by itself.
        //
        // `running` is only cleared by stop(). When the engine terminated on
        // its own -- it errored, the tunnel dropped, or run_session returned
        // -- the thread finished but the slot stayed occupied, so every later
        // start() returned AlreadyRunning. The UI's connect did nothing and
        // it sat on "Disconnected"/"Establishing" until the app was killed,
        // which is exactly the connect-once-then-never-again symptom.
        if slot.as_ref().is_some_and(|r| r.thread.is_finished()) {
            if let Some(dead) = slot.take() {
                let _ = dead.thread.join();
            }
            log::info!("[session] reaped a session that had already exited");
        }
        if slot.is_some() {
            return Err(CoreError::AlreadyRunning);
        }

        if config.is_tun() {
            // On Android the VpnService fd is the authorisation; elsewhere we
            // need real elevation. Check before doing any work so the user
            // gets an immediate, specific error.
            //
            // The fd can arrive by either route: in the config (desktop/tests)
            // or -- on Android -- through fcae_set_tun_fd() straight into the
            // bridge, before fcae_start() is ever called. Only consulting
            // config.tun.fd made Android always look unprivileged, so every
            // TUN start failed with "requires administrator/root privileges".
            let external_fd =
                config.tun.fd.is_some() || self.cfg.tun_bridge.preauthorised_fd().is_some();
            if cfg!(target_os = "ios") && !external_fd {
                return Err(CoreError::PermissionDenied(
                    "iOS TUN mode requires a Network Extension packet-flow adapter".into(),
                ));
            }
            if !external_fd && !config.uses_macos_ne() && !(self.cfg.is_privileged)() {
                return Err(CoreError::PermissionDenied(
                    "TUN mode requires administrator/root privileges. \
                     On Windows: run as Administrator. On Linux/macOS: use sudo."
                        .into(),
                ));
            }
        }

        let backend = registry::resolve(config.backend)?;
        let caps = backend.capabilities();
        if config.is_tun() && !caps.socks {
            return Err(CoreError::InvalidConfig(format!(
                "backend `{}` provides no SOCKS endpoint, so TUN mode cannot be layered on it",
                backend.id().as_str()
            )));
        }
        if caps.requires_privileges && !(self.cfg.is_privileged)() {
            return Err(CoreError::PermissionDenied(format!(
                "backend `{}` requires elevated privileges",
                backend.id().as_str()
            )));
        }

        // Keep every route provider alive through final draining. A cancelled
        // downstream start has no handle for stop_all(), so draining only the
        // carrier would leak its listeners or controller past session teardown.
        let mut drain_backends = vec![backend.clone()];
        let ordered_exits: Vec<FcaeBackend> = if config.chain.is_empty()
            && config.psiphon.through_tunnel
            && config.backend != FcaeBackend::Psiphon
        {
            vec![FcaeBackend::Psiphon]
        } else {
            config.chain.iter().map(|hop| hop.backend).collect()
        };
        for exit in ordered_exits {
            let downstream = registry::resolve(exit)?;
            if !drain_backends.iter().any(|present| present.id() == downstream.id()) {
                drain_backends.push(downstream);
            }
        }
        // A start that cannot work is refused here, on the caller's thread:
        // a backend that already knows why (no account, nothing signed in)
        // says so before a worker exists to attempt it.
        for provider in &drain_backends {
            provider.preflight(&config)?;
        }
        for provider in &drain_backends {
            provider.recover_stale_state();
        }

        self.telemetry
            .begin_session(config.backend, config.mode, config.lan_sharing);

        self.tun_paused.store(false, Ordering::SeqCst);
        reset_route(&self.live_tun, &self.route_generation);

        let cancel = CancelToken::new();
        let telemetry = self.telemetry.clone();
        let sink = TelemetrySink::new(telemetry.clone());
        let tun_bridge = self.cfg.tun_bridge.clone();
        let stop_timeout = self.cfg.stop_timeout;
        let auto_reconnect = self.cfg.auto_reconnect;
        let max_reconnects = self.cfg.max_reconnects;
        let isolated = self.cfg.isolated;
        let cancel_for_thread = cancel.clone();
        let tun_paused = self.tun_paused.clone();
        let tun_control = self.tun_control.clone();
        let live_tun = self.live_tun.clone();
        let route_generation = self.route_generation.clone();
        let tun_settle = self.tun_settle.clone();

        let thread = std::thread::Builder::new()
            .name("fcae-session".into())
            .spawn(move || {
                log::info!("[session] worker entered; initializing async runtime");
                let workers = if cfg!(any(target_os = "android", target_os = "ios")) { 2 } else { 4 };
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .worker_threads(workers)
                    .thread_name("fcae-worker")
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        telemetry.set_error(format!("failed to build tokio runtime: {e}"));
                        return;
                    }
                };

                // Catch panics so a backend blowing up cannot poison the
                // runtime drop and leave the session flagged as running.
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    rt.block_on(run_session(
                        backend.clone(),
                        config,
                        sink,
                        cancel_for_thread,
                        tun_bridge.clone(),
                        stop_timeout,
                        auto_reconnect,
                        max_reconnects,
                        tun_paused,
                        tun_control,
                        live_tun,
                        route_generation,
                        tun_settle,
                    ))
                }));

                // Every engine this process can run is reclaimed here, on the
                // one path every session end goes through: the attempt loop
                // takes down what it started, a panic or a cancelled start may
                // not have, and a session that ended before it started
                // anything still owes the process a clear one.
                //
                // Each step is guarded: they are independent engines written by
                // other people, and one of them unwinding used to skip the ones
                // after it -- the runtime shutdown, the remaining engines, the
                // state the UI waits for -- leaving an engine with nothing left
                // that knows it is running.
                // An isolated session (a route test) reclaims nothing here.
                // Its handles and start guards have already stopped every
                // instance it started, by handle; a provider drain is a
                // process-wide stop of that provider's engine, and beside a
                // live session that engine is the tunnel the user is on.
                if !isolated {
                    guarded("the TUN engine reclaim", || tun_bridge.reclaim(stop_timeout));
                    // A cancelled start may not have returned a BackendHandle.
                    // Drain every provider while its runtime is still alive, not
                    // just the carrier. Dropping the runtime early force-cancelled
                    // Tor despite the no-abort policy in BackendHandle::stop, and
                    // let the reaper release the next-start barrier too soon.
                    let targets = reclaim_targets(drain_backends.clone());
                    for provider in &targets {
                        let name = provider.id().as_str();
                        guarded(&format!("the {name} drain"), || {
                            let released = rt.block_on(async {
                                tokio::time::timeout(RECLAIM_BUDGET, provider.drain()).await
                            });
                            if released.is_err() {
                                log::warn!(
                                    "[session] an engine did not release itself within {RECLAIM_BUDGET:?}"
                                );
                            }
                        });
                    }
                }
                // Bounded, because this thread *is* the next session's gate: the
                // reaper clears the start barrier when it ends, so waiting here
                // without a limit is how one stuck call kept a dead session's
                // runtime -- its four workers, its blocking pool and whatever
                // they were inside -- alive while the UI showed Disconnected and
                // refused to connect again. A blocking task that outlives the
                // budget is a Go stop nothing can interrupt; it is left detached
                // rather than allowed to hold the process.
                guarded("the runtime shutdown", || {
                    rt.shutdown_timeout(stop_timeout.max(Duration::from_secs(1)));
                });
                // The net under the net: whatever a drain could not release is
                // released without the runtime this thread just gave up, so a
                // teardown that lost a step above still ends with every engine
                // closed. An isolated session closes nothing here: the rest of
                // the process's engines are not its to reclaim, and beside a
                // live session they are the tunnel it must never stop.
                if !isolated {
                    reclaim_engines(tun_bridge.as_ref(), stop_timeout);
                }

                match outcome {
                    Ok(Ok(())) => {
                        telemetry.set_state(FcaeState::Disconnected, "Disconnected".into())
                    }
                    Ok(Err(e)) => {
                        log::error!("[session] {e}");
                        telemetry.set_error(format!("{e}"));
                    }
                    Err(_) => telemetry.set_error("session thread panicked"),
                }
            })
            .map_err(|e| CoreError::Internal(format!("failed to spawn session thread: {e}")))?;

        *slot = Some(Running { cancel, thread });
        Ok(())
    }

    /// Cancel and abort the TUN descriptors without native joins or OS restore.
    /// The caller must close any platform-owned descriptor separately. Follow
    /// with `stop()` to schedule reaping; the session worker owns full cleanup.
    /// Idempotent, including repeated notification/UI disconnect requests.
    pub fn begin_stop(&self) {
        let slot = self.running.lock();
        if let Some(running) = slot.as_ref() {
            if !self.stopping.swap(true, Ordering::SeqCst) {
                running.cancel.cancel();
                // Keep ownership while aborting so a new start cannot install
                // a TUN between cancellation and descriptor closure.
                self.cfg.tun_bridge.abort();
            }
        }
    }

    /// Request shutdown without waiting on Go, backend joins, or OS restore.
    /// Abort descriptors on the caller and let the session worker perform full
    /// cleanup. A background reaper retains the reconnect barrier until that
    /// worker exits. This is a fast control path, not a hard realtime deadline.
    pub fn stop(&self) -> Result<()> {
        // An isolated supervisor (a route test) never runs the process-wide
        // reclaim below: its worker has stopped the instances it owned, and
        // the engines a reclaim closes may be a live session's tunnel.
        let isolated = self.cfg.isolated;
        let (running, already_stopping) = {
            let mut slot = self.running.lock();
            let Some(running) = slot.take() else {
                // No worker to join. If none is being torn down either, then
                // nothing owns the process-global engines, and anything still
                // open belongs to a session that ended without saying so --
                // the case that left a core resident for the life of the
                // process. The reclaim runs off this thread: a Disconnect is
                // never allowed to wait on an engine, and `stopping` is what a
                // connect waits behind meanwhile.
                drop(slot);
                self.reclaim_when_idle();
                return Ok(());
            };
            let already_stopping = self.stopping.swap(true, Ordering::SeqCst);
            (running, already_stopping)
        };

        running.cancel.cancel();

        if !already_stopping {
            // Only close descriptors here. stop() may block in platform::restore
            // or Go engine.Stop(); the session worker already owns those calls.
            self.cfg.tun_bridge.abort();
        }
        self.telemetry
            .set_state(FcaeState::Disconnected, "Disconnected".into());

        if running.thread.is_finished() {
            let _ = running.thread.join();
            // The worker's own teardown has run; this is the net under it, and
            // it is cheap because every engine is already closed.
            if !isolated {
                reclaim_engines(self.cfg.tun_bridge.as_ref(), self.cfg.stop_timeout);
            }
            self.stopping.store(false, Ordering::SeqCst);
        } else {
            // No polling/sleep budget on the UI thread. Keep the barrier set
            // until cleanup completes, including when Disconnect is repeated.
            //
            // The worker is handed over through a slot rather than moved into
            // the closure: a reaper that cannot be spawned must still be able
            // to finish the teardown here, or the barrier stays set for the
            // life of the process and every later connect times out waiting on
            // a reaper that does not exist.
            let flag = self.stopping.clone();
            let bridge = self.cfg.tun_bridge.clone();
            let stop_timeout = self.cfg.stop_timeout;
            let worker = Arc::new(Mutex::new(Some(running)));
            let handed = worker.clone();
            let spawned = std::thread::Builder::new()
                .name("fcae-session-reaper".into())
                .spawn(move || {
                    if let Some(running) = handed.lock().take() {
                        let _ = running.thread.join();
                    }
                    // After the join and before the barrier lifts: a connect
                    // waits behind `stopping`, so nothing can be starting an
                    // engine while this closes the ones left behind.
                    if !isolated {
                        reclaim_engines(bridge.as_ref(), stop_timeout);
                    }
                    flag.store(false, Ordering::SeqCst);
                });
            if spawned.is_err() {
                log::error!("[session] cannot spawn the reaper; finishing the teardown here");
                if let Some(running) = worker.lock().take() {
                    let _ = running.thread.join();
                }
                if !isolated {
                    reclaim_engines(self.cfg.tun_bridge.as_ref(), self.cfg.stop_timeout);
                }
                self.stopping.store(false, Ordering::SeqCst);
            }
        }
        Ok(())
    }

    /// Reclaim the engines when nothing is running and nothing is being torn
    /// down. Called by [`Self::stop`] for a session that is already gone.
    ///
    /// It takes the same start barrier a teardown does, so a connect that
    /// arrives meanwhile waits for the reclaim instead of racing it, and a
    /// process that is exiting waits for it through [`Self::wait_stopped`].
    fn reclaim_when_idle(&self) {
        if self.cfg.isolated {
            // Nothing of this supervisor's is running, and an isolated
            // supervisor owns nothing process-wide to reclaim.
            self.stopping.store(false, Ordering::SeqCst);
            return;
        }
        if self.stopping.swap(true, Ordering::SeqCst) {
            // A teardown owns the barrier and will reclaim on its own path.
            return;
        }
        let bridge = self.cfg.tun_bridge.clone();
        let stop_timeout = self.cfg.stop_timeout;
        let flag = self.stopping.clone();
        let spawned = std::thread::Builder::new()
            .name("fcae-idle-reclaim".into())
            .spawn(move || {
                reclaim_engines(bridge.as_ref(), stop_timeout);
                flag.store(false, Ordering::SeqCst);
            });
        if spawned.is_err() {
            // Nothing to wait for: releasing the barrier is the honest answer,
            // and the next start re-checks every engine anyway.
            self.stopping.store(false, Ordering::SeqCst);
        }
    }

    /// Wait for the [`stop`] reaper to finish: the session worker has then
    /// completed its full teardown (TUN down, routes/DNS restored, backend
    /// drained). Returns false when the budget lapses first.
    ///
    /// Disconnects must stay instant, so stop() itself never joins; but a
    /// process that is about to die must not exit before the worker's OS
    /// restore ran — macOS in particular rewrites the physical service's
    /// DNS, and a restore lost to process exit leaves the machine pointing
    /// at a dead resolver until fixed by hand. The restore is the FIRST step
    /// of the worker's teardown, so this budget does not need to cover the
    /// slow tail (a Psiphon controller join); whatever still runs past the
    /// deadline dies with the process, which the kernel cleans up (the
    /// datastores are crash-safe).
    pub fn wait_stopped(&self, timeout: Duration) -> bool {
        let start = std::time::Instant::now();
        while self.stopping.load(Ordering::SeqCst) {
            if start.elapsed() >= timeout {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }

    /// Bring the TUN data plane down without cancelling the session. The host
    /// closes its own VPN descriptor; [`Self::resume_tun`] re-raises TUN on a
    /// fresh fd. No-op when no session is alive.
    pub fn pause_tun(&self) {
        let _control = self.tun_control.lock();
        if !self.is_running() || self.stopping.load(Ordering::SeqCst) {
            return;
        }
        if self.tun_paused.swap(true, Ordering::SeqCst) {
            return;
        }
        self.hold_tun_settle();
        self.cfg.tun_bridge.stop(self.cfg.stop_timeout);
    }

    /// Re-raise TUN on a live paused session. The host must publish a fresh
    /// descriptor first (`fcae_set_tun_fd` or the fd provider).
    pub fn resume_tun(&self) -> Result<()> {
        let _control = self.tun_control.lock();
        if !self.is_running() || self.stopping.load(Ordering::SeqCst) {
            return Err(CoreError::Internal(
                "no session to resume TUN for".into(),
            ));
        }
        if !self.tun_paused.load(Ordering::SeqCst) {
            return Ok(());
        }
        // Without a stored live session there is nothing to re-raise the
        // device on. Clearing the pause flag anyway would hand the session a
        // data plane that is not running: the next health tick would then end
        // it -- and with it the backend and its tunnel -- which is exactly the
        // "starting the TUN disconnected Aether" failure. Stay paused and
        // report; a session that is gone is the caller's to reconnect.
        let live = self.live_tun.lock().clone();
        let Some(live) = live.filter(|live| live.config.is_tun()) else {
            return Err(CoreError::Internal(
                "no live session to re-raise the TUN data plane on".into(),
            ));
        };
        let cancel = self.running.lock().as_ref().map(|running| running.cancel.clone())
            .ok_or_else(|| CoreError::Internal("no session to resume TUN for".into()))?;
        self.cfg.tun_bridge.start_cancellable(&live.config, &live.endpoints, &cancel)?;
        if self.stopping.load(Ordering::SeqCst) || !self.is_running() {
            self.cfg.tun_bridge.stop(self.cfg.stop_timeout);
            return Err(CoreError::Internal("session stopped during TUN resume".into()));
        }
        self.hold_tun_settle();
        self.tun_paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// True while a session is alive and its TUN data plane is paused.
    pub fn tun_is_paused(&self) -> bool {
        self.is_running() && self.tun_paused.load(Ordering::SeqCst)
    }
}

struct LiveGuard {
    live: Arc<Mutex<Option<LiveTun>>>,
    generation: Arc<AtomicU64>,
    paused: Arc<AtomicBool>,
    control: Arc<Mutex<()>>,
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        let _control = self.control.lock();
        clear_route(&self.live, &self.generation);
        self.paused.store(false, Ordering::SeqCst);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    backend: Arc<dyn crate::backend::Backend>,
    config: SessionConfig,
    sink: TelemetrySink,
    cancel: CancelToken,
    tun_bridge: Arc<dyn TunBridge>,
    stop_timeout: Duration,
    auto_reconnect: bool,
    max_reconnects: u32,
    tun_paused: Arc<AtomicBool>,
    tun_control: Arc<Mutex<()>>,
    live_tun: Arc<Mutex<Option<LiveTun>>>,
    route_generation: Arc<AtomicU64>,
    tun_settle: Arc<Mutex<Option<std::time::Instant>>>,
) -> Result<()> {
    let _live_guard = LiveGuard {
        live: live_tun.clone(),
        generation: route_generation.clone(),
        paused: tun_paused.clone(),
        control: tun_control.clone(),
    };
    let mut config = config;
    if config.chain.is_empty() && config.psiphon.through_tunnel && config.backend != FcaeBackend::Psiphon {
        config.chain.push(ChainHop::new(FcaeBackend::Psiphon, config.protocol, config.obfuscation.h2_enabled));
    }
    if config.is_tun() {
        let exit = config.exit_backend();
        let exit_protocol = config.chain.last().map(|hop| hop.protocol).unwrap_or(config.protocol);
        let tor_exit = exit == FcaeBackend::Aether && (exit_protocol == FcaeProtocol::Tor
            || (config.chain.is_empty() && matches!(config.tor.mode, FcaeTorMode::Only | FcaeTorMode::Chain)));
        let psiphon_socks_disabled = config.psiphon.config_json.as_deref()
            .and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok())
            .and_then(|json| json.get("DisableLocalSocksProxy").and_then(|v| v.as_bool()))
            .unwrap_or(false);
        let missing = if exit == FcaeBackend::Psiphon { psiphon_socks_disabled }
            else { !tor_exit && config.socks_port == 0 };
        if missing {
            return Err(CoreError::InvalidConfig(format!(
                "TUN mode requires SOCKS5; enable SOCKS5 for the {} exit proxy", backend_label(exit)
            )));
        }
    }
    let mut attempt: u32 = 0;

    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let mut carrier_config = config.clone();
        if !config.chain.is_empty() {
            configure_internal_listeners(&mut carrier_config, &config)?;
            carrier_config.require_udp_proxy = config
                .chain
                .first()
                .is_some_and(|hop| hop_needs_udp(&config, hop));
        }
        let cx = BackendContext::new(carrier_config.clone(), sink.clone(), cancel.clone());
        cx.report(
            if attempt == 0 { FcaeState::Connecting } else { FcaeState::Reconnecting },
            if attempt == 0 { "Connecting…".to_string() } else { format!("Reconnecting (attempt {attempt})…") },
        );
        let start_budget = if carrier_config.tor.is_enabled() {
            carrier_config.tor_start_timeout()
        } else {
            carrier_config.start_timeout()
        };
        log::info!("[session] starting carrier backend (attempt {})", attempt + 1);
        let handle = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            started = backend.start(cx) => started,
            _ = tokio::time::sleep(start_budget) => Err(CoreError::Timeout(start_budget)),
        };
        let handle: Box<dyn BackendHandle> = match handle {
            Ok(handle) => handle,
            Err(error) => {
                let transient = error.is_transient();
                if !transient || !should_retry(auto_reconnect, max_reconnects, attempt, &cancel) {
                    return Err(error);
                }
                attempt += 1;
                sink.set_state(FcaeState::Reconnecting, format!("Connect failed ({error}); retrying…"));
                if backoff(&cancel, attempt).await.is_break() {
                    return Ok(());
                }
                continue;
            }
        };
        log::info!("[session] carrier started; preparing exit route");
        let carrier: Arc<dyn BackendHandle> = Arc::from(handle);
        let mut handles: Vec<Arc<dyn BackendHandle>> = vec![carrier];
        let mut endpoints = handles[0].endpoints();
        if let Some(peers) = &endpoints.peer_ip {
            let display = peers.split(',').next().unwrap_or(peers).trim();
            if !display.is_empty() {
                sink.set_peer(display.to_string());
            }
        }
        let carrier_peers = endpoints.peer_ip.clone();

        if let Err(error) = start_downstream(&config, &mut handles, &mut endpoints, &sink, &cancel, stop_timeout).await {
            stop_all(&mut handles, stop_timeout).await;
            if cancel.is_cancelled() {
                return Ok(());
            }
            if !error.is_transient() || !should_retry(auto_reconnect, max_reconnects, attempt, &cancel) {
                return Err(error);
            }
            attempt += 1;
            sink.set_state(FcaeState::Reconnecting, format!("Chain startup failed ({error}); retrying…"));
            if backoff(&cancel, attempt).await.is_break() {
                return Ok(());
            }
            continue;
        }

        if config.is_tun() && cfg!(not(any(target_os = "android", target_os = "ios"))) {
            if let Some(proxy) = &config.upstream_proxy {
                let bypass = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        stop_all(&mut handles, stop_timeout).await;
                        return Ok(());
                    }
                    ips = proxy.bypass_addresses() => ips,
                };
                endpoints.peer_ip = crate::backend::append_bypass(endpoints.peer_ip.as_deref(), &bypass);
            }
        }

        if config.is_tun() && endpoints.socks.is_none() {
            stop_all(&mut handles, stop_timeout).await;
            return Err(CoreError::StartFailed(
                "TUN mode requires a SOCKS5 endpoint; enable SOCKS5 for the exit proxy".into(),
            ));
        }

        let tun_start = {
            let _control = tun_control.lock();
            publish_route(&live_tun, &route_generation, LiveTun { config: config.clone(), endpoints: endpoints.clone(), exit: handles.last().cloned() });
            if config.is_tun() && !cancel.is_cancelled() && !tun_paused.load(Ordering::SeqCst) {
                let started = tun_bridge.start_cancellable(&config, &endpoints, &cancel);
                if started.is_ok() {
                    *tun_settle.lock() = Some(std::time::Instant::now() + TUN_SETTLE);
                }
                started
            } else {
                Ok(())
            }
        };
        if let Err(error) = tun_start {
            log::error!("[session] TUN startup failed: {error}");
            // There is no session to re-raise a device on while this attempt
            // unwinds; leaving the snapshot published let resume_tun believe
            // otherwise and build a TUN over the backends being torn down.
            clear_route(&live_tun, &route_generation);
            stop_all(&mut handles, stop_timeout).await;
            if cancel.is_cancelled() {
                return Ok(());
            }
            // A data plane that could not be raised is not necessarily a
            // session that cannot work. The classic case is a host with one
            // VPN slot: another VPN that was just disconnected still reads as
            // occupying it for a moment, and Android reports that as a refusal
            // to create the interface. Ending the session there left the user
            // with a dead-end sentence and a button to press again, so a
            // transient refusal retries the same way every other startup
            // failure in this loop does. A deterministic one -- no elevation,
            // a permission the user revoked -- still surfaces at once.
            if !error.is_transient() || !should_retry(auto_reconnect, max_reconnects, attempt, &cancel) {
                return Err(error);
            }
            attempt += 1;
            sink.set_state(
                FcaeState::Reconnecting,
                format!("TUN startup failed ({error}); retrying…"),
            );
            if backoff(&cancel, attempt).await.is_break() {
                return Ok(());
            }
            continue;
        }
        if cancel.is_cancelled() {
            tun_bridge.stop(stop_timeout);
            stop_all(&mut handles, stop_timeout).await;
            return Ok(());
        }
        if !config.is_tun() {
            debug_assert!(!tun_bridge.is_running(), "proxy mode must never leave a TUN device up");
        }

        // Publish what is already measured before Connected, so the first UI
        // snapshot carries it. No backend's start waits for a round trip any
        // more: a session is connected as soon as its backend is up, and the
        // latency fills in behind that, as a number or as a failed measurement.
        let chained = !config.chain.is_empty();
        let live = Arc::new(Mutex::new(LiveHops::new(&handles, &config).probing(&endpoints)));
        {
            let mut live = live.lock();
            if live.measures() {
                sink.set_counters(live.counters());
            }
        }
        sink.set_state(
            FcaeState::Connected,
            format!("Connected ({} {})", route_name(&config), if config.mode == FcaeMode::Tun { "TUN" } else { "Proxy" }),
        );

        let carrier_wait_handle = handles[0].clone();
        let carrier_ended = async move { carrier_wait_handle.wait().await };
        let pump_live = live.clone();
        let pump_sink = sink.clone();
        let pump_config = config.clone();
        let pump_tun = tun_bridge.clone();
        let pump_paused = tun_paused.clone();
        let pump_control = tun_control.clone();
        let pump_settle = tun_settle.clone();
        let pump_peers = carrier_peers.clone();
        let pump = async move {
            pump_counters(
                &pump_live,
                &pump_sink,
                &pump_config,
                &*pump_tun,
                &pump_paused,
                &pump_control,
                &pump_settle,
                pump_peers.as_deref(),
            ).await
        };
        tokio::pin!(carrier_ended, pump);
        let mut hop_up = vec![true; handles.len()];
        // The last hop may still be bringing its exit up: URnetwork's start does
        // not wait for a provider. Nothing is downstream of it to stop, so it
        // starts as what it is instead of being reported as dropped.
        if let (Some(up), Some(handle)) = (hop_up.last_mut(), handles.last()) {
            *up = handle.carrier_up();
        }
        let outcome = loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    tun_bridge.stop(stop_timeout);
                    stop_all(&mut handles, stop_timeout).await;
                    return Ok(());
                }
                result = &mut carrier_ended => break result,
                (_, result) = exits_ended(handles[1..].to_vec()), if chained && handles.len() > 1 => break result,
                (index, up) = chain_carrier_changed(handles.clone(), hop_up.clone()), if chained => {
                    if index >= handles.len() {
                        continue;
                    }
                    hop_up[index] = up;
                    if !up {
                        log::info!("[session] chain hop {index} dropped; stopping its downstream exits");
                        stop_after(&mut handles, index, stop_timeout).await;
                        // The endpoints this rebuild measures through are the new
                        // final hop's, so the probe is rebuilt after them.
                        let peer_ip = endpoints.peer_ip.clone();
                        endpoints = Endpoints { peer_ip, ..handles[index].endpoints() };
                        *live.lock() = LiveHops::new(&handles, &config).probing(&endpoints);
                        hop_up.truncate(handles.len());
                        clear_route(&live_tun, &route_generation);
                        continue;
                    }
                    if handles.len() != index + 1 {
                        continue;
                    }
                    log::info!("[session] chain hop {index} is back; rebuilding its downstream exits");
                    let previous = endpoints.clone();
                    let peer_ip = previous.peer_ip.clone();
                    let mut rebuilt = Endpoints { peer_ip, ..handles[index].endpoints() };
                    let restarted = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {
                            tun_bridge.stop(stop_timeout);
                            stop_all(&mut handles, stop_timeout).await;
                            return Ok(());
                        }
                        result = &mut carrier_ended => break result,
                        result = start_downstream(&config, &mut handles, &mut rebuilt, &sink, &cancel, stop_timeout) => result,
                    };
                    match restarted {
                        Ok(()) => {
                            *live.lock() = LiveHops::new(&handles, &config).probing(&rebuilt);
                            let listener_changed = rebuilt.socks != previous.socks || rebuilt.http != previous.http;
                            if listener_changed && config.is_tun() {
                                let _control = tun_control.lock();
                                tun_bridge.stop(stop_timeout);
                                if !tun_paused.load(Ordering::SeqCst) {
                                    if let Err(error) = tun_bridge.start_cancellable(&config, &rebuilt, &cancel) {
                                        break if cancel.is_cancelled() { Ok(()) } else { Err(error) };
                                    }
                                    *tun_settle.lock() = Some(std::time::Instant::now() + TUN_SETTLE);
                                }
                            }
                            endpoints = rebuilt;
                            publish_route(&live_tun, &route_generation, LiveTun { config: config.clone(), endpoints: endpoints.clone(), exit: handles.last().cloned() });
                            hop_up = vec![true; handles.len()];
                            sink.set_state(
                                FcaeState::Connected,
                                format!("Connected ({} {})", route_name(&config), if config.mode == FcaeMode::Tun { "TUN" } else { "Proxy" }),
                            );
                        }
                        Err(error) => break Err(error),
                    }
                }
                result = &mut pump => break result,
            }
        };

        if should_retry(auto_reconnect, max_reconnects, attempt, &cancel) {
            sink.set_state(FcaeState::Reconnecting, "Tunnel dropped; reconnecting…".into());
        }
        {
            let _control = tun_control.lock();
            clear_route(&live_tun, &route_generation);
            tun_bridge.stop(stop_timeout);
        }
        stop_all(&mut handles, stop_timeout).await;

        match outcome {
            Ok(()) if cancel.is_cancelled() => return Ok(()),
            Ok(()) | Err(_) if !should_retry(auto_reconnect, max_reconnects, attempt, &cancel) => return outcome,
            _ => {}
        }
        attempt += 1;
        sink.cell().note_reconnect();
        if backoff(&cancel, attempt).await.is_break() {
            return Ok(());
        }
    }
}

async fn chain_carrier_changed(handles: Vec<Arc<dyn BackendHandle>>, previous: Vec<bool>) -> (usize, bool) {
    loop {
        tokio::time::sleep(CARRIER_POLL).await;
        for (index, handle) in handles.iter().enumerate() {
            let up = handle.carrier_up();
            if previous.get(index).copied() != Some(up) {
                return (index, up);
            }
        }
    }
}

/// How long a hop may take to bring its own exit up before the hop after it is
/// started through it.
const CHAIN_CARRIER_TIMEOUT: Duration = Duration::from_secs(60);

/// Wait until the last started hop carries traffic, for the hop that is about
/// to be started through it.
///
/// A backend that is up when its start returns passes straight through. Only a
/// single session, or the last hop of a chain, is connected before its exit is.
async fn await_carrier(handles: &[Arc<dyn BackendHandle>], name: &str, cancel: &CancelToken) -> Result<()> {
    let Some(carrier) = handles.last() else {
        return Ok(());
    };
    if carrier.carrier_up() {
        return Ok(());
    }
    let ended = exits_ended(handles.to_vec());
    let deadline = tokio::time::sleep(CHAIN_CARRIER_TIMEOUT);
    tokio::pin!(ended, deadline);
    loop {
        if carrier.carrier_up() {
            return Ok(());
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(CoreError::StartFailed("chain cancelled".into())),
            (index, result) = &mut ended => {
                let detail = result.err().map(|error| format!(": {error}")).unwrap_or_default();
                return Err(CoreError::StartFailed(format!("chain hop {index} dropped before {name} had an exit{detail}")));
            }
            _ = &mut deadline => {
                return Err(CoreError::StartFailed(format!(
                    "{name} could not establish an exit within {} seconds",
                    CHAIN_CARRIER_TIMEOUT.as_secs()
                )));
            }
            _ = tokio::time::sleep(CARRIER_POLL) => {}
        }
    }
}

async fn exits_ended(handles: Vec<Arc<dyn BackendHandle>>) -> (usize, Result<()>) {
    if handles.is_empty() {
        return std::future::pending().await;
    }
    let (result, index, _) = futures::future::select_all(handles.iter().map(|handle| handle.wait())).await;
    (index, result)
}

async fn stop_after(handles: &mut Vec<Arc<dyn BackendHandle>>, index: usize, timeout: Duration) {
    while handles.len() > index + 1 {
        if let Some(handle) = handles.pop() {
            stop_handle(handle.as_ref(), timeout).await;
        }
    }
}

async fn stop_all(handles: &mut Vec<Arc<dyn BackendHandle>>, timeout: Duration) {
    while let Some(handle) = handles.pop() {
        stop_handle(handle.as_ref(), timeout).await;
    }
}

/// Stop one hop, and say so when it did not come down.
///
/// A stop that fails used to be dropped on the floor: the session ended, the UI
/// said Disconnected, and whatever the hop still held -- a core instance, a
/// listener, a controller -- stayed resident with nothing left that knew about
/// it. The teardown still moves on (the net at the end of the worker reclaims
/// the engines wholesale), but a hop that misses its budget is worth a line.
async fn stop_handle(handle: &dyn BackendHandle, timeout: Duration) {
    if let Err(error) = handle.stop(timeout).await {
        log::warn!("[session] a hop did not release its engine within {timeout:?}: {error}");
    }
}

async fn start_downstream(
    config: &SessionConfig,
    handles: &mut Vec<Arc<dyn BackendHandle>>,
    endpoints: &mut Endpoints,
    sink: &TelemetrySink,
    cancel: &CancelToken,
    stop_timeout: Duration,
) -> Result<()> {
    let target_len = config.chain.len() + 1;
    while handles.len() < target_len {
        let hop = handles.len();
        let exit = config.chain[hop - 1].clone();
        let final_hop = hop == config.chain.len();
        let previous = handles[hop - 1].endpoints();
        let (previous_backend, previous_protocol) = if hop == 1 {
            (config.backend, config.protocol)
        } else {
            let prior = &config.chain[hop - 2];
            (prior.backend, prior.protocol)
        };
        let previous_name = if previous_backend == FcaeBackend::Aether
            && (previous_protocol == FcaeProtocol::Tor
                || (hop == 1 && matches!(config.tor.mode, FcaeTorMode::Only | FcaeTorMode::Chain))) {
            "Tor".to_string()
        } else if hop == 1 {
            // What the hop above this one is called: the saved config's own name
            // when the route starts from one, so a message names the same thing
            // the protocol list does.
            config.core.selection_name().unwrap_or(backend_label(config.backend)).to_owned()
        } else {
            config.chain[hop - 2].label().to_owned()
        };
        // The hop's own label, kept for messages: `exit` is moved into the start
        // future below, and its Debug form carries a whole profile.
        let exit_name = exit.label().to_string();
        // The hop this one dials through has to carry traffic first. A start
        // that does not wait for that itself (URnetwork returns as soon as its
        // device is up, before a provider is) would otherwise fail this hop.
        await_carrier(handles.as_slice(), &previous_name, cancel).await?;
        let monitored = handles.to_vec();
        let started = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(CoreError::StartFailed("chain cancelled".into())),
            (index, result) = exits_ended(monitored) => {
                let detail = result.err().map(|error| format!(": {error}")).unwrap_or_default();
                Err(CoreError::StartFailed(format!("chain hop {index} dropped while exit {exit_name} was connecting{detail}")))
            }
            result = start_chain_hop(config, exit, final_hop, config.chain.get(hop).is_some_and(|next| hop_needs_udp(config, next)), &previous, &previous_name, sink, cancel) => result,
        };
        match started {
            Ok(handle) => {
                let next = handle.endpoints();
                if (final_hop && config.is_tun() || !final_hop) && next.socks.is_none() {
                    stop_handle(handle.as_ref(), stop_timeout).await;
                    let required = if final_hop { "TUN mode" } else { "the next chain hop" };
                    return Err(CoreError::StartFailed(format!(
                        "chained {exit_name} has no SOCKS5 endpoint; enable SOCKS5 for {required}"
                    )));
                }
                *endpoints = Endpoints { peer_ip: endpoints.peer_ip.clone(), ..next };
                handles.push(handle);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn chain_upstream(previous: &Endpoints, needs_udp: bool, source: &str) -> Result<crate::upstream::UpstreamProxy> {
    let addr = previous.socks.ok_or_else(|| CoreError::InvalidConfig(format!(
        "the next chain hop requires SOCKS5; enable {source} SOCKS5"
    )))?;
    if needs_udp && !previous.udp {
        return Err(CoreError::InvalidConfig(format!(
            "the next chain hop requires UDP; {source} SOCKS5 is not UDP-capable"
        )));
    }
    Ok(crate::upstream::UpstreamProxy::loopback(addr))
}

async fn start_chain_hop(
    config: &SessionConfig,
    exit: ChainHop,
    final_hop: bool,
    next_needs_udp: bool,
    previous: &Endpoints,
    previous_name: &str,
    sink: &TelemetrySink,
    cancel: &CancelToken,
) -> Result<Arc<dyn BackendHandle>> {
    let backend = exit.backend;
    let mut hop = config.clone();
    hop.backend = backend;
    hop.protocol = exit.protocol;
    hop.obfuscation.h2_enabled = exit.h2_enabled;
    // The hop's own saved config, when it named one. Otherwise it keeps the
    // session's profile from the clone above: that is what a single-core
    // session, and every pre-library caller, means.
    if let Some(entry) = &exit.core {
        hop.core.profile = Some(entry.profile.clone());
        hop.core.selection = Some(entry.clone());
    } else {
        // A hop without a saved config of its own is a built-in backend, and
        // inheriting the main protocol's selection would label it with a config
        // it does not run.
        hop.core.selection = None;
    }
    if backend == FcaeBackend::Aether {
        if exit.protocol == FcaeProtocol::Tor {
            hop.tor.mode = FcaeTorMode::Only;
        } else if hop.tor.mode == FcaeTorMode::Only {
            hop.tor.mode = FcaeTorMode::Off;
        }
    }
    hop.chain.clear();
    hop.psiphon.through_tunnel = false;
    hop.mode = if final_hop { config.mode } else { FcaeMode::Proxy };
    hop.lan_sharing = final_hop && config.lan_sharing;
    let upstream = chain_upstream(previous, hop.upstream_requires_udp(), previous_name)?;
    if !final_hop {
        configure_internal_listeners(&mut hop, config)?;
        hop.require_udp_proxy = next_needs_udp;
    }
    let url = upstream.url();
    if backend == FcaeBackend::Psiphon {
        hop.upstream_proxy = None;
        let json = hop.psiphon.config_json.as_deref().unwrap_or("{}");
        hop.psiphon.config_json = Some(crate::config::inject_upstream_proxy_url(json, &url));
    } else {
        hop.upstream_proxy = Some(upstream);
    }
    let budget = if hop.tor.is_enabled() { hop.tor_start_timeout() } else { hop.start_timeout() } + CHAIN_START_GRACE;
    let backend_impl = registry::resolve(backend)?;
    // Owned, because `hop` is moved into the backend context right after.
    let hop_name = hop.core.selection_name().unwrap_or(backend_label(backend)).to_owned();
    sink.set_state(FcaeState::Connecting, format!("Establishing {hop_name} chain hop…"));
    let cx = BackendContext::new(hop, sink.clone(), cancel.clone());
    let handle = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(CoreError::StartFailed("chain cancelled".into())),
        result = tokio::time::timeout(budget, backend_impl.start(cx)) => match result {
            Ok(Ok(handle)) => handle,
            Ok(Err(error)) => {
                log::warn!("[session] {hop_name} could not start through {previous_name} SOCKS5: {error}");
                return Err(error);
            }
            Err(_) => {
                return Err(CoreError::StartFailed(format!(
                    "{hop_name} chain startup timed out via {url}"
                )))
            }
        },
    };
    log::info!("[session] chained {hop_name} via {url}");
    Ok(Arc::from(handle))
}

fn hop_needs_udp(config: &SessionConfig, hop: &ChainHop) -> bool {
    let mut target = config.clone();
    target.backend = hop.backend;
    target.protocol = hop.protocol;
    target.obfuscation.h2_enabled = hop.h2_enabled;
    if hop.backend == FcaeBackend::Aether {
        if hop.protocol == FcaeProtocol::Tor { target.tor.mode = FcaeTorMode::Only; }
        else if target.tor.mode == FcaeTorMode::Only { target.tor.mode = FcaeTorMode::Off; }
    }
    target.upstream_requires_udp()
}

fn allocate_internal_port(held: &mut Vec<std::net::TcpListener>) -> Result<u16> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| CoreError::StartFailed(format!("cannot allocate an internal listener: {e}")))?;
    let port = listener.local_addr().map(|a| a.port())
        .map_err(|e| CoreError::StartFailed(format!("cannot inspect an internal listener: {e}")))?;
    held.push(listener);
    Ok(port)
}

/// The port a hop's own listener binds: the one the user configured for that
/// core when it is free, or `0` for an internal port.
///
/// A hop is one instance of one core with one listener, so it has no reason to
/// be pushed off the port the user picked for it -- the port the exit would use
/// for the same backend is the port the hop uses. It cannot always have it: the
/// session's exit listener already holds that number when the route repeats a
/// core, and anything else on the machine may hold it too, so a port that is not
/// free falls back to the internal one the hop used before.
fn hop_listener_port(want: u16, exit_port: u16) -> u16 {
    if want == 0 || want == exit_port {
        return 0;
    }
    match std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, want)) {
        // Released at once: the core binds it a moment later. Holding it would
        // be the only way to close the window, and it would keep the port from
        // the core that has to listen on it.
        Ok(_) => want,
        Err(error) => {
            log::info!("[session] hop port {want} is not free ({error}); using an internal port");
            0
        }
    }
}

/// Cut a chain hop down to what it needs: no nested chain, a private listener,
/// and the port its own core was configured on when that port is available.
///
/// `exit` is the session the hop belongs to. Its listener ports are the exit's
/// own and are never taken from it.
fn configure_internal_listeners(config: &mut SessionConfig, exit: &SessionConfig) -> Result<()> {
    config.mode = FcaeMode::Proxy;
    config.lan_sharing = false;
    let has_tor = config.backend == FcaeBackend::Aether && config.tor.is_enabled();
    let is_tor = has_tor && matches!(config.tor.mode, FcaeTorMode::Only | FcaeTorMode::Chain);
    let (socks, http) = match &config.listener_policy {
        Some(p) if is_tor => (p.tor_socks, p.tor_http),
        Some(p) if config.backend == FcaeBackend::URnetwork => (p.urnetwork_socks, p.urnetwork_http),
        Some(p) if config.backend == FcaeBackend::Firefox => (p.firefox_socks, p.firefox_http),
        Some(p) if config.backend == FcaeBackend::Aether => (p.aether_socks, p.aether_http),
        Some(p) if config.backend == FcaeBackend::Xray => (p.xray_socks, p.xray_http),
        Some(p) if config.backend == FcaeBackend::SingBox => (p.singbox_socks, p.singbox_http),
        Some(p) if config.backend == FcaeBackend::Mihomo => (p.mihomo_socks, p.mihomo_http),
        _ => (true, false),
    };
    // Tor's own listener is placed by the Tor block below, not by this pair.
    let configured = config
        .listener_policy
        .as_ref()
        .filter(|_| !is_tor)
        .map(|policy| policy.ports(config.backend))
        .unwrap_or((0, 0));
    if config.backend == FcaeBackend::Psiphon {
        let disabled = config.psiphon.config_json.as_deref()
            .and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok())
            .and_then(|json| json.get("DisableLocalSocksProxy").and_then(|v| v.as_bool()))
            .unwrap_or(false);
        if disabled {
            return Err(CoreError::InvalidConfig("the next chain hop requires SOCKS5; enable Psiphon SOCKS5".into()));
        }
    } else if !socks {
        let name = if is_tor { "Tor" } else { backend_label(config.backend) };
        return Err(CoreError::InvalidConfig(format!("the next chain hop requires SOCKS5; enable {name} SOCKS5")));
    }
    if has_tor && config.listener_policy.as_ref().is_some_and(|p| !p.tor_socks) {
        return Err(CoreError::InvalidConfig("Tor currently requires SOCKS5; enable Tor SOCKS5".into()));
    }
    if config.tor.mode == FcaeTorMode::Chain && config.listener_policy.as_ref().is_some_and(|p| !p.aether_socks) {
        return Err(CoreError::InvalidConfig("Tor through Aether requires Aether SOCKS5; enable Aether SOCKS5".into()));
    }
    config.internal_socks = socks;
    config.internal_http = http;
    let mut held = Vec::new();
    if config.backend == FcaeBackend::Psiphon {
        if !cfg!(target_os = "android") {
            config.psiphon.socks_port = 0;
            config.psiphon.http_port = 0;
        }
    } else {
        // A hop takes its core's configured port when it can have it, which is
        // what makes a chained core answer where the user pointed it instead of
        // on a random number nothing can be configured against. Whatever it
        // could not take stays internal, exactly as before.
        config.socks_port = if socks { hop_listener_port(configured.0, exit.socks_port) } else { 0 };
        config.http_port = if http { hop_listener_port(configured.1, exit.http_port) } else { 0 };
        // Only the listeners that are still unplaced are internal ones.
        config.internal_socks = socks && config.socks_port == 0;
        config.internal_http = http && config.http_port == 0;
    }
    if has_tor {
        let port = allocate_internal_port(&mut held)?;
        config.tor.bind = Some(format!("127.0.0.1:{port}"));
        let tor_http = config.listener_policy.as_ref().is_some_and(|p| p.tor_http);
        config.tor.http_port = if tor_http { allocate_internal_port(&mut held)? } else { 0 };
    }
    Ok(())
}

fn route_name(config: &SessionConfig) -> String {
    // A saved config is named by the user, and that name is what they picked
    // out of the protocol list: showing "Xray" instead would leave a route of
    // three saved configs unreadable.
    // Tor with no tunnel under it is read as Tor rather than as the engine
    // running it. Tor inside the tunnel is two names, not one: the carrier is
    // still there, and the route says so.
    let aether_tor = (config.backend == FcaeBackend::Aether)
        .then_some(config.tor.mode)
        .filter(|mode| matches!(mode, FcaeTorMode::Only | FcaeTorMode::Chain));
    let named = config.core.selection_name();
    let carrier = named.unwrap_or_else(|| backend_label(config.backend));
    let mut names: Vec<String> = match aether_tor {
        Some(FcaeTorMode::Only) => vec!["Tor".into()],
        Some(_) => vec![carrier.to_string(), "Tor".into()],
        None => vec![carrier.to_string()],
    };
    if config.chain.is_empty() && !config.psiphon.through_tunnel {
        return names.join(" → ");
    }
    if config.chain.is_empty() && config.psiphon.through_tunnel {
        names.push("Psiphon".into());
    } else {
        names.extend(config.chain.iter().map(|hop| hop.label().to_string()));
    }
    names.join(" → ")
}

fn should_retry(auto: bool, max: u32, attempt: u32, cancel: &CancelToken) -> bool {
    auto && !cancel.is_cancelled() && (max == 0 || attempt < max)
}

/// Exponential backoff capped at 30 s, interruptible by cancellation.
async fn backoff(cancel: &CancelToken, attempt: u32) -> std::ops::ControlFlow<()> {
    let secs = 2u64.saturating_pow(attempt.min(5)).min(30);
    tokio::select! {
        _ = cancel.cancelled() => std::ops::ControlFlow::Break(()),
        _ = tokio::time::sleep(Duration::from_secs(secs)) => std::ops::ControlFlow::Continue(()),
    }
}

/// The handle whose round trip stands in for the session's when the app's own
/// probe cannot run: the deepest hop that measures one.
///
/// The session's ping is measured by the app itself, through the route's final
/// listener ([`LiveHops::probing`]), so this is only the answer for a session
/// that published no local listener for that probe to go through. A chain's
/// latency is its last leg's, because that leg travelled every hop above it --
/// and with two cores, or a core and a host, the number the user watches is
/// the one the path ends on, not the carrier's. A hop that measures nothing of
/// its own (Aether and Psiphon report none) leaves the deepest measuring hop
/// above it as the answer.
fn rtt_handle(
    handles: &[Arc<dyn BackendHandle>],
    config: &SessionConfig,
) -> Option<Arc<dyn BackendHandle>> {
    // handles[0] is the carrier; handles[i] is chain[i - 1].
    (0..handles.len())
        .rev()
        .find(|index| {
            let backend = match index {
                0 => config.backend,
                index => config.chain[index - 1].backend,
            };
            exit_measures_rtt(backend)
        })
        .map(|index| handles[index].clone())
}

/// Whether a backend measures its own round trip.
///
/// The cores and Firefox time their own tunnel; Aether, Tor and Psiphon report
/// none. This only decides which hop answers when the app's own probe cannot
/// run: what the session publishes is the app's generate-204 request through
/// the route's final SOCKS5 or HTTP listener and the wait for its answer, so
/// the ping is the latency of the leg the user is on and never a figure a core
/// reported for itself when it connected.
fn exit_measures_rtt(exit: FcaeBackend) -> bool {
    matches!(
        exit,
        FcaeBackend::Firefox | FcaeBackend::Xray | FcaeBackend::SingBox | FcaeBackend::Mihomo | FcaeBackend::URnetwork
    )
}

/// The handles a running session reads its traffic and latency from.
///
/// A chain is several backends, each metering its own leg, so no fixed hop can
/// answer for the session: the carrier of a chained route may keep a listener
/// nothing dials (its counters stay at zero for a session moving terabytes), and
/// a hop that keeps no counters at all -- Aether, Tor, Psiphon -- reports zeros
/// by construction. Held behind one lock and rebuilt whenever the hop set
/// changes, so a published sample's bytes and round trip always describe the
/// same session.
struct LiveHops {
    /// Every hop, carrier first: the order `handles` has.
    hops: Vec<Arc<dyn BackendHandle>>,
    /// The hop that answers when the app's own probe could not start: the
    /// deepest one that measures a round trip of its own.
    rtt: Option<Arc<dyn BackendHandle>>,
    /// The listener this session can be probed through, kept so a probe that
    /// could not start (or a listener only published later) is retried instead
    /// of leaving the latency blank for the whole session.
    probe: Option<(std::net::SocketAddr, bool)>,
    /// Whether a failed start has already been logged, so a listener that will
    /// never accept a probe does not log every second.
    probe_warned: bool,
    /// The session's own measurement, through its final listener. Dropping it
    /// -- when the hop set is rebuilt, or when the session ends -- stops the
    /// probe.
    app: Option<crate::proxy_cores::AppRtt>,
}

impl LiveHops {
    fn new(handles: &[Arc<dyn BackendHandle>], config: &SessionConfig) -> Self {
        Self {
            hops: handles.to_vec(),
            rtt: rtt_handle(handles, config),
            probe: None,
            probe_warned: false,
            app: None,
        }
    }

    /// Measure the session's round trip the way the app's own route tests do:
    /// the core is already up and connected, one generate-204 request goes
    /// through the session's final listener -- SOCKS5 first, the HTTP proxy
    /// when the route opens no SOCKS5 one -- and the answer is waited for. It
    /// is the same measurement for every backend, so what is published is the
    /// latency of the leg the user is on and never a connect-time figure a
    /// core reported for itself.
    fn probing(mut self, endpoints: &Endpoints) -> Self {
        self.probe = endpoints
            .socks
            .map(|listener| (listener, true))
            .or_else(|| endpoints.http.map(|listener| (listener, false)))
            .and_then(|(listener, socks)| local_listener(listener).map(|listener| (listener, socks)));
        self.start_probe();
        self
    }

    /// Start the probe once a usable listener is known. A session whose first
    /// attempt could not start (no thread, transient resource shortage) or
    /// whose listener only appears as the route settles retries here, so a
    /// working tunnel cannot sit without a latency figure because of one failed
    /// spawn.
    fn start_probe(&mut self) {
        if self.app.is_some() {
            return;
        }
        let Some((listener, socks)) = self.probe else {
            return;
        };
        match crate::proxy_cores::AppRtt::start(listener, socks) {
            Ok(probe) => {
                self.app = Some(probe);
                self.probe_warned = false;
            }
            Err(error) => {
                if !self.probe_warned {
                    self.probe_warned = true;
                    log::warn!("[session] could not start a latency probe through {listener}: {error}");
                }
            }
        }
    }

    /// Whether the session has a round trip to publish before it carries any
    /// traffic at all.
    fn measures(&self) -> bool {
        self.rtt.is_some() || self.app.is_some() || self.probe.is_some()
    }

    /// The session's counters.
    ///
    /// Totals are never summed: the same bytes cross every hop, so a sum would
    /// multiply them by the chain's length. They are never read from a fixed hop
    /// either: the deepest hop that is metering receives the session's traffic
    /// directly, so a hop above it that reports nothing -- an unused listener, a
    /// backend with no counters -- is passed over instead of blanking the
    /// session's numbers.
    fn counters(&mut self) -> Counters {
        // Retry a probe that never started: the listener is known and the
        // tunnel is up, so one failed spawn must not leave the ping blank.
        self.start_probe();
        let mut sampled: Option<(&Arc<dyn BackendHandle>, Counters)> = None;
        for handle in self.hops.iter().rev() {
            let counters = handle.counters();
            let metered = counters.total_rx != 0 || counters.total_tx != 0;
            if sampled.is_none() || metered {
                sampled = Some((handle, counters));
            }
            if metered {
                break;
            }
        }
        let Some((source, counters)) = sampled else {
            return Counters::default();
        };
        let source = source.clone();
        self.latency(&source, counters)
    }

    /// The carrier's outer endpoint, which the TUN's route exclusions were
    /// built for.
    #[cfg(windows)]
    fn carrier_peer(&self) -> Option<String> {
        self.hops
            .first()
            .and_then(|handle| handle.endpoints().peer_ip)
    }

    /// Put the published round trip on a sample taken from `source`.
    ///
    /// The app's own probe answers for the session whenever it could start:
    /// zero until its request comes back, the failure marker while it has not,
    /// and the round trip once it has.
    ///
    /// Only a session that published no local listener falls back to a hop,
    /// and then the hop that measures the session's round trip answers for it
    /// alone, also while it has no answer yet or a failed one. No start waits
    /// for a measurement any more, so a hop above it has usually measured its
    /// own leg first, and the first number published is the one the session
    /// keeps.
    fn latency(&self, source: &Arc<dyn BackendHandle>, mut counters: Counters) -> Counters {
        // The app's own probe answers for the session whenever it could start:
        // zero until its request comes back, the failure marker while it has
        // not, and the round trip once it has -- never a hop's connect-time
        // figure for a different leg, which the first-measured rule would then
        // keep for the whole session.
        if let Some(app) = self.app.as_ref() {
            counters.rtt_ms = app.latency();
            return counters;
        }
        if let Some(measured) = self.rtt.as_ref() {
            // Already this hop's own round trip: sampling it again would only
            // recompute the same read.
            if !Arc::ptr_eq(measured, source) {
                counters.rtt_ms = measured.counters().rtt_ms;
            }
        }
        counters
    }
}

#[allow(clippy::too_many_arguments)]
async fn pump_counters(
    live: &Mutex<LiveHops>,
    sink: &TelemetrySink,
    cfg: &SessionConfig,
    tun: &dyn TunBridge,
    paused: &AtomicBool,
    control: &Mutex<()>,
    settle: &Mutex<Option<std::time::Instant>>,
    carrier_peers: Option<&str>,
) -> Result<()> {
    #[cfg(not(windows))]
    let _ = carrier_peers;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut unhealthy: u32 = 0;
    loop {
        tick.tick().await;
        sink.set_counters(live.lock().counters());
        let Some(_control) = control.try_lock() else { continue; };
        if !cfg.is_tun() {
            continue;
        }
        // Paused and mid-transition are both "device down by request": the
        // backend is fine and must not be re-dialled because of it.
        if paused.load(Ordering::SeqCst) || in_tun_settle(settle) {
            unhealthy = 0;
            continue;
        }
        if let Err(error) = tun.check_health(cfg) {
            unhealthy += 1;
            if !tun.is_running() {
                // The device itself is gone: debounced, then re-dialled.
                if unhealthy >= TUN_HEALTH_FAIL_TICKS {
                    return Err(error);
                }
            } else if unhealthy == TUN_HEALTH_FAIL_TICKS || unhealthy % 60 == 0 {
                // The device is up, so what failed are checks that read the
                // platform routing table, the interface list and the IPv6
                // visibility of the host -- all of which blink at once when
                // the physical network goes away. The carrier re-dials on its
                // own and every check passes again when the network returns,
                // so the session carries on: ending it here is the
                // "disconnects when I turn off my network" flinch.
                log::warn!(
                    "[session] TUN health check failing with the device up ({unhealthy} ticks): {error}"
                );
            }
            continue;
        }
        unhealthy = 0;
        // A pause can land while the (possibly slow) health call runs; the
        // re-check keeps Windows route comparison out of that window too.
        if paused.load(Ordering::SeqCst) {
            continue;
        }
        #[cfg(windows)]
        if live.lock().carrier_peer().as_deref() != carrier_peers {
            return Err(CoreError::Internal("outer endpoint changed; reconnecting TUN with fresh routes".into()));
        }
    }
}

/// True while the TUN data plane is inside its post-transition grace window.
fn in_tun_settle(settle: &Mutex<Option<std::time::Instant>>) -> bool {
    settle
        .lock()
        .is_some_and(|deadline| std::time::Instant::now() < deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Backend, BackendId, Capabilities, Counters};
    use async_trait::async_trait;
    use fcae_abi::FcaeBackend;

    #[test]
    fn test_probe_reads_only_the_final_local_socks_endpoint() {
        let supervisor = Supervisor::new(Arc::new(TelemetryCell::new()), SupervisorConfig::default());
        assert!(supervisor.final_socks_endpoint().is_none());
        let endpoints = Endpoints {
            socks: Some("0.0.0.0:12345".parse().unwrap()), http: None,
            peer_ip: None, udp: false, psiphon_dns: false,
        };
        *supervisor.live_tun.lock() = Some(LiveTun { config: SessionConfig::default(), endpoints, exit: None });
        assert_eq!(supervisor.final_socks_endpoint().unwrap(), "127.0.0.1:12345".parse().unwrap());
        supervisor.live_tun.lock().as_mut().unwrap().endpoints.socks = Some("192.0.2.1:1080".parse().unwrap());
        assert!(supervisor.final_socks_endpoint().is_none());
    }

    #[test]
    fn route_snapshot_marks_provisioning_and_stopping_as_starting() {
        let cell = Arc::new(TelemetryCell::new());
        let supervisor = Supervisor::new(cell.clone(), SupervisorConfig::default());

        // begin_session publishes this state before inserting the worker into
        // `running`; a concurrent exit-IP poll must not see a disconnected route.
        cell.set_state(FcaeState::Provisioning, "Provisioning…".into());
        let provisioning = supervisor.route_snapshot();
        assert!(!provisioning.connected);
        assert!(provisioning.starting);
        assert!(provisioning.listener.is_none());

        cell.set_state(FcaeState::Disconnected, "Disconnected".into());
        supervisor.stopping.store(true, Ordering::SeqCst);
        assert!(supervisor.route_snapshot().starting);
        supervisor.stopping.store(false, Ordering::SeqCst);
        assert!(!supervisor.route_snapshot().starting);

        // Connected without a published listener is still a transition, not a
        // reason to fall back to the device's direct Internet address.
        cell.set_state(FcaeState::Connected, "Connected".into());
        let connecting = supervisor.route_snapshot();
        assert!(connecting.connected);
        assert!(connecting.starting);
    }

    #[test]
    fn route_generation_tracks_publication_removal_and_reset() {
        let supervisor = Supervisor::new(
            Arc::new(TelemetryCell::new()),
            SupervisorConfig::default(),
        );
        let observer = Supervisor::new(
            Arc::new(TelemetryCell::new()),
            SupervisorConfig::default(),
        );
        let initial = supervisor.route_snapshot().generation;
        let observer_generation = observer.route_snapshot().generation;
        let endpoints = Endpoints {
            socks: None,
            http: Some("0.0.0.0:12346".parse().unwrap()),
            peer_ip: None,
            udp: false,
            psiphon_dns: false,
        };
        publish_route(
            &supervisor.live_tun,
            &supervisor.route_generation,
            LiveTun {
                config: SessionConfig::default(),
                endpoints,
                exit: None,
            },
        );
        let published = supervisor.route_snapshot();
        assert!(published.generation > initial);
        assert_eq!(observer.route_snapshot().generation, observer_generation);
        assert_eq!(published.listener, Some(("127.0.0.1:12346".parse().unwrap(), false)));

        clear_route(&supervisor.live_tun, &supervisor.route_generation);
        let cleared = supervisor.route_snapshot();
        assert!(cleared.generation > published.generation);
        assert_eq!(observer.route_snapshot().generation, observer_generation);
        assert!(cleared.listener.is_none());

        reset_route(&supervisor.live_tun, &supervisor.route_generation);
        assert!(supervisor.route_snapshot().generation > cleared.generation);
        assert_eq!(observer.route_snapshot().generation, observer_generation);
    }

    #[test]
    fn route_snapshot_does_not_stay_starting_after_worker_finishes() {
        let cell = Arc::new(TelemetryCell::new());
        cell.set_state(FcaeState::Disconnected, "Disconnected".into());
        let supervisor = Supervisor::new(cell, SupervisorConfig::default());
        let worker = std::thread::spawn(|| {});
        while !worker.is_finished() { std::thread::yield_now(); }
        *supervisor.running.lock() = Some(Running { cancel: CancelToken::new(), thread: worker });

        let snapshot = supervisor.route_snapshot();
        assert!(!snapshot.connected);
        assert!(!snapshot.starting, "a reaped-pending worker is not a starting route");
        assert!(snapshot.listener.is_none());

        let finished = supervisor.running.lock().take().unwrap();
        finished.thread.join().unwrap();
    }

    #[test]
    fn idle_test_reaps_an_already_finished_session() {
        let supervisor = Supervisor::new(Arc::new(TelemetryCell::new()), SupervisorConfig::default());
        let worker = std::thread::spawn(|| {});
        while !worker.is_finished() { std::thread::yield_now(); }
        *supervisor.running.lock() = Some(Running { cancel: CancelToken::new(), thread: worker });
        assert!(!supervisor.is_running());
        assert_eq!(supervisor.with_idle_engines(|| Ok(17)).unwrap(), 17);
        assert!(supervisor.running.lock().is_none());
    }

    #[test]
    fn idle_test_does_not_reap_a_live_session() {
        let supervisor = Supervisor::new(Arc::new(TelemetryCell::new()), SupervisorConfig::default());
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || { let _ = wait.recv(); });
        *supervisor.running.lock() = Some(Running { cancel: CancelToken::new(), thread: worker });
        assert!(supervisor.with_idle_engines(|| Ok(())).is_err());
        release.send(()).unwrap();
        let finished = supervisor.running.lock().take().unwrap();
        finished.thread.join().unwrap();
    }

    #[test]
    fn engine_reservation_is_neither_a_stop_nor_a_starting_route() {
        let cell = Arc::new(TelemetryCell::new());
        cell.set_state(FcaeState::Disconnected, "Disconnected".into());
        let supervisor = Supervisor::new(cell, SupervisorConfig::default());
        supervisor
            .with_idle_engines_best_effort(|| {
                assert!(supervisor.engines_held.load(Ordering::SeqCst));
                // A test batch is not a teardown and not a session: a start
                // must not stall behind it, and the exit-IP cache must keep
                // seeing a disconnected device whose direct lookup is valid.
                assert!(!supervisor.stopping.load(Ordering::SeqCst));
                let route = supervisor.route_snapshot();
                assert!(!route.starting);
                assert!(!route.connected);
                assert!(route.listener.is_none());
                Ok(())
            })
            .unwrap();
        assert!(!supervisor.engines_held.load(Ordering::SeqCst));
    }

    #[test]
    fn nested_idle_operations_keep_the_outer_reservation() {
        let supervisor = Supervisor::new(Arc::new(TelemetryCell::new()), SupervisorConfig::default());
        supervisor
            .with_idle_engines_best_effort(|| {
                supervisor.with_idle_engines_best_effort(|| Ok(())).unwrap();
                assert!(
                    supervisor.engines_held.load(Ordering::SeqCst),
                    "a nested run must not release the hold it borrowed"
                );
                assert!(supervisor.with_idle_engines(|| Ok(())).is_err());
                Ok(())
            })
            .unwrap();
        assert!(!supervisor.engines_held.load(Ordering::SeqCst));
    }

    /// A bridge that reports a platform-supplied fd, like Android's.
    struct PreauthorisedBridge;

    impl TunBridge for PreauthorisedBridge {
        fn start(&self, _cfg: &SessionConfig, _e: &Endpoints) -> Result<()> {
            Ok(())
        }
        fn stop(&self, _timeout: Duration) {}
        fn is_running(&self) -> bool {
            false
        }
        fn preauthorised_fd(&self) -> Option<i32> {
            Some(42)
        }
    }

    #[test]
    fn a_bridge_held_fd_authorises_tun_without_elevation() {
        // Regression: fcae_set_tun_fd() stores the VpnService fd in the BRIDGE,
        // while the config still carries tun_fd = -1. Checking only the config
        // made every Android TUN start fail with "requires administrator/root
        // privileges" even though the JVM had already created the interface.
        assert!(
            PreauthorisedBridge.preauthorised_fd().is_some(),
            "the bridge must surface the platform-supplied fd"
        );
        assert!(
            NullTunBridge.preauthorised_fd().is_none(),
            "a bridge that creates its own device has nothing pre-authorised"
        );
    }

    struct FakeHandle;

    #[async_trait]
    impl BackendHandle for FakeHandle {
        fn endpoints(&self) -> Endpoints {
            Endpoints {
                socks: Some("127.0.0.1:1819".parse().unwrap()),
                http: None,
                peer_ip: Some("203.0.113.7".into()),
                udp: true,
                psiphon_dns: false,
            }
        }
        async fn wait(&self) -> Result<()> {
            // Stay up until cancelled by the supervisor.
            std::future::pending::<()>().await;
            Ok(())
        }
        async fn stop(&self, _t: Duration) -> Result<()> {
            Ok(())
        }
        fn counters(&self) -> Counters {
            Counters::default()
        }
    }

    struct FakeBackend;

    #[async_trait]
    impl Backend for FakeBackend {
        fn id(&self) -> BackendId {
            BackendId::Aether
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities {
                socks: true,
                http_proxy: true,
                gateway_scanning: true,
                routing_rules: true,
                requires_privileges: false,
            }
        }
        async fn start(&self, _cx: BackendContext) -> Result<Box<dyn BackendHandle>> {
            Ok(Box::new(FakeHandle))
        }
    }

    #[test]
    fn routing_label_names_every_engine_in_the_route() {
        let mut cfg = SessionConfig::default();
        assert_eq!(route_name(&cfg), "Aether");
        // Tor inside the tunnel still rides a carrier, and the route says so;
        // Tor with no tunnel under it is the whole route.
        cfg.tor.mode = FcaeTorMode::Chain;
        assert_eq!(route_name(&cfg), "Aether → Tor");
        cfg.tor.mode = FcaeTorMode::Reverse;
        assert_eq!(route_name(&cfg), "Aether");
        cfg.tor.mode = FcaeTorMode::Only;
        assert_eq!(route_name(&cfg), "Tor");
        // Back to a plain Aether route: the rest of the test names the carrier.
        cfg.tor.mode = FcaeTorMode::Off;
        cfg.psiphon.through_tunnel = true;
        assert_eq!(route_name(&cfg), "Aether → Psiphon");
        cfg.psiphon.through_tunnel = false;
        cfg.chain = vec![
            ChainHop::new(FcaeBackend::Psiphon, cfg.protocol, cfg.obfuscation.h2_enabled),
            ChainHop::new(FcaeBackend::Firefox, cfg.protocol, cfg.obfuscation.h2_enabled),
        ];
        assert_eq!(route_name(&cfg), "Aether → Psiphon → Firefox");
    }

    #[test]
    fn routing_label_uses_the_names_the_user_gave_saved_configs() {
        let entry = |name: &str, backend: FcaeBackend| crate::saved_configs::SavedConfig {
            name: name.into(),
            backend,
            profile: crate::proxy_cores::CoreProfile::parse("socks5://127.0.0.1:1080").unwrap(),
        };
        let mut cfg = SessionConfig {
            backend: FcaeBackend::Xray,
            ..Default::default()
        };
        cfg.core.selection = Some(entry("Home", FcaeBackend::Xray));
        assert_eq!(route_name(&cfg), "Home");

        let mut hop = ChainHop::new(FcaeBackend::SingBox, FcaeProtocol::Auto, false);
        hop.core = Some(entry("Backup", FcaeBackend::SingBox));
        cfg.chain = vec![hop];
        assert_eq!(route_name(&cfg), "Home → Backup");

        // Without a selection the generic backend name is still the answer.
        cfg.core.selection = None;
        assert_eq!(route_name(&cfg), "Xray → Backup");
    }

    #[test]
    fn internal_firefox_requires_enabled_socks() {
        let mut cfg = SessionConfig::default();
        cfg.backend = FcaeBackend::Firefox;
        cfg.listener_policy = Some(crate::config::ListenerPolicy {
            aether_socks: true, aether_http: false,
            firefox_socks: false, firefox_http: true,
            tor_socks: true, tor_http: false,
            ..Default::default()
        });
        let exit = cfg.clone();
        assert!(configure_internal_listeners(&mut cfg, &exit).unwrap_err().to_string().contains("Firefox SOCKS5"));
        cfg.listener_policy.as_mut().unwrap().firefox_socks = true;
        configure_internal_listeners(&mut cfg, &exit).unwrap();
        assert!(cfg.internal_socks);
        assert!(cfg.internal_http);
        assert!(!cfg.lan_sharing);
    }

    #[test]
    fn internal_aether_does_not_force_disabled_socks() {
        let mut cfg = SessionConfig::default();
        cfg.listener_policy = Some(crate::config::ListenerPolicy {
            aether_socks: false, aether_http: true,
            firefox_socks: true, firefox_http: true,
            tor_socks: true, tor_http: false,
            ..Default::default()
        });
        let exit = cfg.clone();
        assert!(configure_internal_listeners(&mut cfg, &exit).unwrap_err().to_string().contains("Aether SOCKS5"));
    }

    #[test]
    fn internal_core_hop_opens_the_http_listener_the_user_left_on() {
        for backend in [FcaeBackend::Xray, FcaeBackend::SingBox] {
            let mut cfg = SessionConfig::default();
            cfg.backend = backend;
            cfg.listener_policy = Some(crate::config::ListenerPolicy {
                xray_http: true, singbox_http: true,
                ..Default::default()
            });
            let exit = cfg.clone();
            configure_internal_listeners(&mut cfg, &exit).unwrap();
            // The hop above it dials SOCKS5, and the HTTP listener the user
            // switched on is opened next to it instead of being dropped.
            assert!(cfg.internal_socks, "{backend:?}");
            assert!(cfg.internal_http, "{backend:?}");
            let (socks, http) = crate::proxy_cores::plan_listeners(&cfg).unwrap();
            assert!(socks.is_some(), "{backend:?}");
            assert_eq!(http.expect("http listener").ip(), std::net::Ipv4Addr::LOCALHOST, "{backend:?}");

            // The same switch, off: a hop that cannot serve SOCKS5 cannot
            // serve the hop above it at all, so the start is refused.
            cfg.internal_socks = false;
            cfg.internal_http = false;
            cfg.listener_policy = Some(crate::config::ListenerPolicy {
                xray_socks: false, singbox_socks: false,
                xray_http: true, singbox_http: true,
                ..Default::default()
            });
            let error = configure_internal_listeners(&mut cfg, &exit).unwrap_err().to_string();
            assert!(error.contains("SOCKS5"), "{error}");
            assert!(error.contains(crate::config::backend_label(backend)), "{error}");
        }
    }

    /// A port nothing is listening on right now: the hop has to be able to take
    /// it, and the test must not depend on a number being free on the machine.
    fn free_loopback_port() -> u16 {
        let probe = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        port
    }

    #[test]
    fn hop_uses_the_port_its_core_was_configured_on() {
        let port = free_loopback_port();
        let policy = crate::config::ListenerPolicy {
            singbox_socks_port: port,
            ..Default::default()
        };
        let mut cfg = SessionConfig::default();
        cfg.backend = FcaeBackend::SingBox;
        cfg.listener_policy = Some(policy);
        let exit = SessionConfig::default();
        configure_internal_listeners(&mut cfg, &exit).unwrap();
        // One instance of one core on the port the user gave it, which is what
        // makes it addressable instead of ephemeral.
        assert_eq!(cfg.socks_port, port);
        assert!(!cfg.internal_socks);
        let (socks, _) = crate::proxy_cores::plan_listeners(&cfg).unwrap();
        assert_eq!(socks.unwrap().port(), port);

        // The same port held by something else: the hop stays internal rather
        // than refusing to start, so a port that is not free is not fatal.
        let held = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        let mut blocked = SessionConfig::default();
        blocked.backend = FcaeBackend::SingBox;
        blocked.listener_policy = Some(crate::config::ListenerPolicy {
            singbox_socks_port: port,
            ..Default::default()
        });
        configure_internal_listeners(&mut blocked, &exit).unwrap();
        assert_eq!(blocked.socks_port, 0);
        assert!(blocked.internal_socks);
        drop(held);
    }

    #[test]
    fn hop_never_takes_the_exits_listener_port() {
        let port = free_loopback_port();
        let mut cfg = SessionConfig::default();
        cfg.backend = FcaeBackend::Xray;
        cfg.listener_policy = Some(crate::config::ListenerPolicy {
            xray_http: true,
            xray_socks_port: port,
            xray_http_port: port,
            ..Default::default()
        });
        // The route repeats the core: the exit already answers on that port, so
        // the hop in front of it falls back instead of stealing it.
        let mut exit = SessionConfig::default();
        exit.socks_port = port;
        exit.http_port = port;
        configure_internal_listeners(&mut cfg, &exit).unwrap();
        assert_eq!(cfg.socks_port, 0);
        assert_eq!(cfg.http_port, 0);
        assert!(cfg.internal_socks);
        assert!(cfg.internal_http);
    }

    #[test]
    fn chain_requires_socks_even_when_http_is_available() {
        let mut endpoints = Endpoints {
            socks: None, http: Some("127.0.0.1:8080".parse().unwrap()),
            peer_ip: None, udp: false, psiphon_dns: false,
        };
        assert!(chain_upstream(&endpoints, false, "Firefox").unwrap_err().to_string().contains("Firefox SOCKS5"));
        assert!(chain_upstream(&endpoints, true, "Firefox").is_err());
        endpoints.socks = Some("127.0.0.1:1080".parse().unwrap());
        assert_eq!(chain_upstream(&endpoints, false, "Firefox").unwrap().kind, crate::upstream::ProxyKind::Socks5);
        assert!(chain_upstream(&endpoints, true, "Firefox").is_err());
        endpoints.udp = true;
        assert_eq!(chain_upstream(&endpoints, true, "Firefox").unwrap().kind, crate::upstream::ProxyKind::Socks5);
    }

    #[test]
    fn tun_without_socks_fails_before_starting_the_data_plane() {
        static STOPPED: AtomicBool = AtomicBool::new(false);
        struct HttpOnlyHandle;
        #[async_trait]
        impl BackendHandle for HttpOnlyHandle {
            fn endpoints(&self) -> Endpoints {
                Endpoints { socks: None, http: Some("127.0.0.1:8080".parse().unwrap()),
                    peer_ip: None, udp: false, psiphon_dns: false }
            }
            async fn wait(&self) -> Result<()> { std::future::pending().await }
            async fn stop(&self, _: Duration) -> Result<()> { STOPPED.store(true, Ordering::SeqCst); Ok(()) }
            fn counters(&self) -> Counters { Counters::default() }
        }
        struct HttpOnlyBackend;
        #[async_trait]
        impl Backend for HttpOnlyBackend {
            fn id(&self) -> BackendId { BackendId::Aether }
            fn capabilities(&self) -> Capabilities { FakeBackend.capabilities() }
            async fn start(&self, _: BackendContext) -> Result<Box<dyn BackendHandle>> { Ok(Box::new(HttpOnlyHandle)) }
        }
        struct NoTun;
        impl TunBridge for NoTun {
            fn start(&self, _: &SessionConfig, _: &Endpoints) -> Result<()> { panic!("TUN must not start") }
            fn stop(&self, _: Duration) {}
            fn is_running(&self) -> bool { false }
        }
        STOPPED.store(false, Ordering::SeqCst);
        let mut cfg = SessionConfig::default();
        cfg.mode = FcaeMode::Tun;
        let sink = TelemetrySink::new(Arc::new(TelemetryCell::new()));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let result = rt.block_on(run_session(Arc::new(HttpOnlyBackend), cfg, sink,
            CancelToken::new(), Arc::new(NoTun), Duration::from_millis(10), false, 0,
            Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(())), Arc::new(Mutex::new(None)),
            Arc::new(AtomicU64::new(1)), Arc::new(Mutex::new(None))));
        assert!(result.unwrap_err().to_string().contains("TUN mode requires a SOCKS5 endpoint"));
        assert!(STOPPED.load(Ordering::SeqCst));
    }

    #[test]
    fn psiphon_exits_raise_tun_only_after_connection() {
        static EXIT_READY: AtomicBool = AtomicBool::new(false);
        struct FailedExit;
        #[async_trait]
        impl Backend for FailedExit {
            fn id(&self) -> BackendId { BackendId::Psiphon }
            fn capabilities(&self) -> Capabilities { FakeBackend.capabilities() }
            async fn start(&self, _: BackendContext) -> Result<Box<dyn BackendHandle>> {
                Err(CoreError::StartFailed("exit unavailable".into()))
            }
        }
        struct NoTun;
        impl TunBridge for NoTun {
            fn start(&self, _: &SessionConfig, _: &Endpoints) -> Result<()> {
                panic!("must not route TUN through the carrier after exit failure");
            }
            fn stop(&self, _: Duration) {}
            fn is_running(&self) -> bool { false }
        }
        registry::register(FcaeBackend::Psiphon, || Arc::new(FailedExit));
        let mut cfg = SessionConfig::default();
        cfg.mode = FcaeMode::Tun;
        cfg.psiphon.through_tunnel = true;
        let cell = Arc::new(TelemetryCell::new());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let result = runtime.block_on(run_session(Arc::new(FakeBackend), cfg,
            TelemetrySink::new(cell.clone()), CancelToken::new(), Arc::new(NoTun),
            Duration::from_millis(10), false, 0,
            Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(())), Arc::new(Mutex::new(None)),
            Arc::new(AtomicU64::new(1)), Arc::new(Mutex::new(None))));
        assert!(result.is_err());
        assert_ne!(cell.snapshot().state, FcaeState::Connected);

        // Positive half: the TUN gets the exit SOCKS/DNS policy, never the
        // primary's plain SOCKS, while retaining the carrier route exclusion.
        struct ExitHandle;
        #[async_trait]
        impl BackendHandle for ExitHandle {
            fn endpoints(&self) -> Endpoints {
                Endpoints { socks: Some("127.0.0.1:1080".parse().unwrap()), http: None,
                    peer_ip: None, udp: false, psiphon_dns: true }
            }
            async fn wait(&self) -> Result<()> { std::future::pending().await }
            async fn stop(&self, _: Duration) -> Result<()> { Ok(()) }
            fn counters(&self) -> Counters { Counters::default() }
        }
        struct ReadyExit;
        #[async_trait]
        impl Backend for ReadyExit {
            fn id(&self) -> BackendId { BackendId::Psiphon }
            fn capabilities(&self) -> Capabilities { FakeBackend.capabilities() }
            async fn start(&self, cx: BackendContext) -> Result<Box<dyn BackendHandle>> {
                if let Some(json) = cx.config.psiphon.config_json {
                    assert!(json.contains("socks5://127.0.0.1:"));
                }
                assert!(!EXIT_READY.load(Ordering::SeqCst));
                tokio::task::yield_now().await;
                EXIT_READY.store(true, Ordering::SeqCst);
                Ok(Box::new(ExitHandle))
            }
        }
        struct CheckTun { cancel: CancelToken, checked: Arc<AtomicBool>, chained: bool }
        impl TunBridge for CheckTun {
            fn start(&self, _: &SessionConfig, ep: &Endpoints) -> Result<()> {
                assert!(EXIT_READY.load(Ordering::SeqCst), "TUN started before the exit connected");
                assert_eq!(ep.socks.unwrap().port(), 1080);
                assert!(ep.psiphon_dns);
                assert!(!ep.udp);
                assert_eq!(ep.peer_ip.as_deref(), if self.chained { Some("203.0.113.7") } else { None });
                self.checked.store(true, Ordering::SeqCst);
                self.cancel.cancel();
                Ok(())
            }
            fn stop(&self, _: Duration) {}
            fn is_running(&self) -> bool { false }
        }
        registry::register(FcaeBackend::Psiphon, || Arc::new(ReadyExit));
        for chained in [true, false] {
            EXIT_READY.store(false, Ordering::SeqCst);
            let mut cfg = SessionConfig::default();
            cfg.mode = FcaeMode::Tun;
            cfg.backend = if chained { FcaeBackend::Aether } else { FcaeBackend::Psiphon };
            cfg.psiphon.through_tunnel = chained;
            let backend: Arc<dyn Backend> = if chained {
                Arc::new(FakeBackend)
            } else {
                Arc::new(ReadyExit)
            };
            let cancel = CancelToken::new();
            let checked = Arc::new(AtomicBool::new(false));
            runtime.block_on(run_session(backend, cfg, TelemetrySink::new(cell.clone()),
                cancel.clone(), Arc::new(CheckTun { cancel, checked: checked.clone(), chained }),
                Duration::from_millis(10), false, 0,
                Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(())), Arc::new(Mutex::new(None)),
                Arc::new(AtomicU64::new(1)), Arc::new(Mutex::new(None)))).unwrap();
            assert!(checked.load(Ordering::SeqCst));
        }
    }

    #[test]
    fn deterministic_start_errors_are_not_retried() {
        static TRIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

        struct Fatal;
        #[async_trait]
        impl Backend for Fatal {
            fn id(&self) -> BackendId {
                BackendId::Aether
            }
            fn capabilities(&self) -> Capabilities {
                Capabilities {
                    socks: true,
                    http_proxy: true,
                    gateway_scanning: false,
                    routing_rules: false,
                    requires_privileges: false,
                }
            }
            async fn start(&self, _: BackendContext) -> Result<Box<dyn BackendHandle>> {
                TRIES.fetch_add(1, Ordering::SeqCst);
                Err(CoreError::PermissionDenied("TUN without elevation".into()))
            }
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(run_session(
            Arc::new(Fatal),
            SessionConfig::default(),
            TelemetrySink::new(Arc::new(TelemetryCell::new())),
            CancelToken::new(),
            Arc::new(NullTunBridge),
            Duration::from_millis(10),
            true,  // auto_reconnect on
            0,     // unlimited budget: the error class, not the budget, must stop it
            Arc::new(AtomicBool::new(false)),
            Arc::new(Mutex::new(())),
            Arc::new(Mutex::new(None)),
            Arc::new(AtomicU64::new(1)),
            Arc::new(Mutex::new(None)),
        ));
        assert!(result.is_err());
        assert_eq!(TRIES.load(Ordering::SeqCst), 1);
    }

    fn install_fake() {
        registry::register(FcaeBackend::Aether, || Arc::new(FakeBackend));
    }

    #[test]
    fn start_then_stop_reaches_connected_and_back() {
        install_fake();
        let cell = Arc::new(TelemetryCell::new());
        let sup = Supervisor::new(cell.clone(), SupervisorConfig::default());

        sup.start(SessionConfig::default()).expect("start");

        // Wait for the fake backend to report Connected.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while cell.snapshot().state != FcaeState::Connected {
            assert!(std::time::Instant::now() < deadline, "never connected");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(cell.snapshot().connected_peer, "203.0.113.7");
        assert!(sup.is_running());

        sup.stop().expect("stop");
        assert!(!sup.is_running());
        assert_eq!(cell.snapshot().state, FcaeState::Disconnected);
    }

    #[test]
    fn pause_preserves_session_and_resume_unpauses_only_after_success() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Default)]
        struct CountingBridge {
            starts: AtomicUsize,
            stops: AtomicUsize,
            running: AtomicBool,
            fail_resume: AtomicBool,
            paused: Mutex<Option<Arc<AtomicBool>>>,
        }
        impl TunBridge for CountingBridge {
            fn start(&self, _: &SessionConfig, _: &Endpoints) -> Result<()> {
                if self.starts.fetch_add(1, Ordering::SeqCst) > 0 {
                    assert!(self.paused.lock().as_ref().unwrap().load(Ordering::SeqCst));
                    if self.fail_resume.load(Ordering::SeqCst) {
                        return Err(CoreError::Internal("resume failed".into()));
                    }
                }
                self.running.store(true, Ordering::SeqCst);
                Ok(())
            }
            fn stop(&self, _: Duration) {
                self.stops.fetch_add(1, Ordering::SeqCst);
                self.running.store(false, Ordering::SeqCst);
            }
            fn is_running(&self) -> bool {
                self.running.load(Ordering::SeqCst)
            }
        }

        install_fake();
        let bridge = Arc::new(CountingBridge::default());
        let cell = Arc::new(TelemetryCell::new());
        let sup = Supervisor::new(cell.clone(), SupervisorConfig {
            tun_bridge: bridge.clone(),
            auto_reconnect: false,
            ..Default::default()
        });
        *bridge.paused.lock() = Some(sup.tun_paused.clone());
        let mut cfg = SessionConfig::default();
        cfg.mode = FcaeMode::Tun;
        cfg.tun.fd = Some(3);
        sup.start(cfg).expect("start");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while cell.snapshot().state != FcaeState::Connected {
            assert!(std::time::Instant::now() < deadline, "never connected");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(bridge.starts.load(Ordering::SeqCst), 1);
        assert!(sup.is_running());

        sup.pause_tun();
        sup.pause_tun();
        assert!(sup.tun_is_paused());
        assert_eq!(cell.snapshot().state, FcaeState::Connected);
        assert!(sup.is_running());
        assert_eq!(bridge.stops.load(Ordering::SeqCst), 1);

        bridge.fail_resume.store(true, Ordering::SeqCst);
        assert!(sup.resume_tun().is_err());
        assert!(sup.tun_is_paused());
        assert!(!bridge.is_running());
        assert!(sup.is_running());
        assert_eq!(cell.snapshot().state, FcaeState::Connected);

        bridge.fail_resume.store(false, Ordering::SeqCst);
        sup.resume_tun().expect("resume");
        sup.resume_tun().expect("duplicate resume");
        assert!(!sup.tun_is_paused());
        assert!(bridge.is_running());
        assert_eq!(bridge.starts.load(Ordering::SeqCst), 3);
        assert_eq!(cell.snapshot().state, FcaeState::Connected);

        sup.stop().expect("stop");
    }

    /// A hop that reports whatever counters a test sets, so a chain's published
    /// sample can be read hop by hop.
    struct SamplingHandle {
        counters: Counters,
    }

    #[async_trait]
    impl BackendHandle for SamplingHandle {
        fn endpoints(&self) -> Endpoints {
            Endpoints {
                socks: Some("127.0.0.1:1080".parse().unwrap()),
                http: None,
                peer_ip: Some("203.0.113.9".into()),
                udp: true,
                psiphon_dns: false,
            }
        }
        async fn wait(&self) -> Result<()> { std::future::pending().await }
        async fn stop(&self, _: Duration) -> Result<()> { Ok(()) }
        fn counters(&self) -> Counters { self.counters }
    }

    fn hop(tx: u64, rx: u64, rtt_ms: u32) -> Arc<dyn BackendHandle> {
        Arc::new(SamplingHandle {
            counters: Counters {
                total_tx: tx,
                total_rx: rx,
                rx_bytes_sec: 0,
                tx_bytes_sec: 0,
                rtt_ms,
            },
        })
    }

    #[test]
    fn a_chain_repeating_a_core_publishes_the_hop_that_carries_the_bytes() {
        // direct-reality -> warp-reality: two Xray instances in one process. The
        // carrier's listener is not what the session dials, so it meters nothing
        // while the exit carries every byte; reading the carrier alone is how a
        // two-core chain came to show no traffic at all.
        let mut cfg = SessionConfig::default();
        cfg.backend = FcaeBackend::Xray;
        let exit = ChainHop::new(FcaeBackend::Xray, cfg.protocol, cfg.obfuscation.h2_enabled);
        cfg.chain = vec![exit];

        let hops = [hop(0, 0, 0), hop(1_500, 9_000, 84)];
        let counters = LiveHops::new(&hops, &cfg).counters();
        assert_eq!((counters.total_tx, counters.total_rx), (1_500, 9_000));
        assert_eq!(counters.rtt_ms, 84, "the exit measured the leg the user watches");

        // Both hops metering the same bytes must not add up: every byte crosses
        // each hop, so a sum would read as twice the session.
        let hops = [hop(1_500, 9_000, 40), hop(1_500, 9_000, 84)];
        let counters = LiveHops::new(&hops, &cfg).counters();
        assert_eq!((counters.total_tx, counters.total_rx), (1_500, 9_000));

        // The exit answers for the round trip alone, also while it has none:
        // nothing waits for a measurement before the session is published, so
        // the carrier's own leg is usually measured first, and publishing it
        // would make it the number the session keeps.
        let hops = [hop(700, 4_000, 40), hop(0, 0, 0)];
        let counters = LiveHops::new(&hops, &cfg).counters();
        assert_eq!((counters.total_tx, counters.total_rx), (700, 4_000));
        assert_eq!(counters.rtt_ms, 0);
        // A round trip that was tried and got nothing back is published as that.
        let hops = [hop(700, 4_000, 40), hop(0, 0, crate::backend::RTT_FAILED)];
        let counters = LiveHops::new(&hops, &cfg).counters();
        assert_eq!(counters.rtt_ms, crate::backend::RTT_FAILED);
    }

    /// A local SOCKS5 listener that answers every connection the way a tunnel
    /// that reaches the internet does: `replies` generate-204 answers, then it
    /// hangs up.
    fn answering_socks_listener(replies: usize) -> std::net::SocketAddr {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = (|| -> Option<()> {
                    let mut greeting = [0; 3]; stream.read_exact(&mut greeting).ok()?;
                    stream.write_all(&[5, 0]).ok()?;
                    let mut request = [0; 5]; stream.read_exact(&mut request).ok()?;
                    let mut tail = vec![0; request[4] as usize + 2]; stream.read_exact(&mut tail).ok()?;
                    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80]).ok()?;
                    for _ in 0..replies {
                        let mut header = Vec::new();
                        while !header.ends_with(b"\r\n\r\n") {
                            let mut ch = [0]; stream.read_exact(&mut ch).ok()?; header.push(ch[0]);
                        }
                        stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").ok()?;
                    }
                    Some(())
                })();
            }
        });
        addr
    }

    #[test]
    fn the_sessions_own_probe_is_published_over_a_hops_number() {
        // A route that ends on a backend with no round trip of its own, behind
        // a carrier that reports one: what the session shows is the app's own
        // request through the final listener, not the carrier's figure for a
        // different leg.
        let mut cfg = SessionConfig::default();
        cfg.backend = FcaeBackend::Xray;
        cfg.chain = vec![ChainHop::new(FcaeBackend::Aether, cfg.protocol, cfg.obfuscation.h2_enabled)];
        let hops = [hop(700, 4_000, 40), hop(0, 0, 0)];
        let endpoints = Endpoints {
            socks: Some(answering_socks_listener(2)), http: None,
            peer_ip: None, udp: false, psiphon_dns: false,
        };
        let mut live = LiveHops::new(&hops, &cfg).probing(&endpoints);
        let mut counters = Counters::default();
        for _ in 0..200 {
            counters = live.counters();
            if counters.rtt_ms != 0 { break; }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(crate::backend::rtt_measured(counters.rtt_ms), "the session's own probe never answered: {}", counters.rtt_ms);
        assert_ne!(counters.rtt_ms, 40, "a hop's own number was published instead of the session's");
        assert_eq!((counters.total_tx, counters.total_rx), (700, 4_000));
    }

    #[test]
    fn a_connection_that_carries_one_request_only_still_measures_a_fresh_request() {
        // An exit that closes the connection behind every answer (an HTTP
        // filter sending `Connection: close`, a proxy that hangs up) still
        // carries real traffic. The round trip is timed on a fresh connection
        // through the now-open tunnel instead of reporting nothing forever.
        let cfg = SessionConfig::default();
        let hops = [hop(0, 0, 0)];
        let endpoints = Endpoints {
            socks: Some(answering_socks_listener(1)), http: None,
            peer_ip: None, udp: false, psiphon_dns: false,
        };
        let mut live = LiveHops::new(&hops, &cfg).probing(&endpoints);
        let mut counters = Counters::default();
        for _ in 0..200 {
            counters = live.counters();
            if counters.rtt_ms != 0 { break; }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(crate::backend::rtt_measured(counters.rtt_ms), "a one-request exit was left without a ping: {}", counters.rtt_ms);
        let _ = live;
    }

    #[test]
    fn the_listener_a_test_goes_through_is_socks5_or_the_http_proxy() {
        let supervisor = Supervisor::new(Arc::new(TelemetryCell::new()), SupervisorConfig::default());
        let socks: std::net::SocketAddr = "0.0.0.0:12345".parse().unwrap();
        let http: std::net::SocketAddr = "127.0.0.1:12346".parse().unwrap();
        let mut endpoints = Endpoints {
            socks: Some(socks), http: Some(http),
            peer_ip: None, udp: false, psiphon_dns: false,
        };
        *supervisor.live_tun.lock() = Some(LiveTun { config: SessionConfig::default(), endpoints: endpoints.clone(), exit: None });
        // SOCKS5 first, with an unspecified bind address read as the local one.
        assert_eq!(supervisor.final_listener(), Some(("127.0.0.1:12345".parse().unwrap(), true)));
        // No SOCKS5 listener: the route is exercised through its HTTP proxy.
        endpoints.socks = None;
        supervisor.live_tun.lock().as_mut().unwrap().endpoints = endpoints.clone();
        assert_eq!(supervisor.final_listener(), Some((http, false)));
        // Nothing local to go through is not a listener to probe.
        endpoints.http = Some("192.0.2.1:8080".parse().unwrap());
        supervisor.live_tun.lock().as_mut().unwrap().endpoints = endpoints;
        assert_eq!(supervisor.final_listener(), None);
    }

    /// A hop whose exit comes up some time after its start returned.
    struct LateExit {
        up: AtomicBool,
        ended: AtomicBool,
    }

    #[async_trait]
    impl BackendHandle for LateExit {
        fn endpoints(&self) -> Endpoints { Endpoints::EMPTY }
        async fn wait(&self) -> Result<()> {
            while !self.ended.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(CoreError::StartFailed("device stopped".into()))
        }
        async fn stop(&self, _: Duration) -> Result<()> { Ok(()) }
        fn carrier_up(&self) -> bool { self.up.load(Ordering::SeqCst) }
    }

    #[test]
    fn a_published_listener_is_not_an_exit_that_carries_traffic() {
        let supervisor = Supervisor::new(Arc::new(TelemetryCell::new()), SupervisorConfig::default());
        assert!(!supervisor.exit_up(), "no session has no exit");
        let late = Arc::new(LateExit { up: AtomicBool::new(false), ended: AtomicBool::new(false) });
        let endpoints = Endpoints {
            socks: Some("127.0.0.1:12345".parse().unwrap()), http: None,
            peer_ip: None, udp: false, psiphon_dns: false,
        };
        *supervisor.live_tun.lock() = Some(LiveTun {
            config: SessionConfig::default(), endpoints, exit: Some(late.clone()),
        });
        // The listener a probe would be sent through is up; the exit behind it
        // is not, and a request through it would measure the wait.
        assert!(supervisor.final_listener().is_some());
        assert!(!supervisor.exit_up());
        late.up.store(true, Ordering::SeqCst);
        assert!(supervisor.exit_up());
    }

    #[test]
    fn the_next_hop_waits_for_the_exit_of_the_one_it_dials_through() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        runtime.block_on(async {
            let late = Arc::new(LateExit { up: AtomicBool::new(false), ended: AtomicBool::new(false) });
            let handles: Vec<Arc<dyn BackendHandle>> = vec![late.clone()];
            let cancel = CancelToken::new();

            // Not up yet: the wait is still pending after a moment.
            let waiting = await_carrier(&handles, "URnetwork", &cancel);
            tokio::pin!(waiting);
            assert!(tokio::time::timeout(Duration::from_millis(50), &mut waiting).await.is_err());
            // Its exit comes up: the next hop may start.
            late.up.store(true, Ordering::SeqCst);
            assert!(tokio::time::timeout(Duration::from_secs(5), &mut waiting).await.unwrap().is_ok());

            // A hop that is up when asked costs no wait at all.
            assert!(await_carrier(&handles, "URnetwork", &cancel).await.is_ok());

            // One that ends before it ever had an exit fails the chain with its reason.
            late.up.store(false, Ordering::SeqCst);
            late.ended.store(true, Ordering::SeqCst);
            let error = await_carrier(&handles, "URnetwork", &cancel).await.unwrap_err().to_string();
            assert!(error.contains("before URnetwork had an exit") && error.contains("device stopped"), "{error}");
        });
    }

    #[test]
    fn health_checks_skip_tun_transitions_but_detect_real_failures() {
        // A transition (control held, or the settle window) never blames the
        // data plane; a device that is gone and fails every tick still ends
        // the session, so recovery from a genuinely dead TUN is unchanged --
        // while a device that is up but failing its checks never does.
        use std::sync::atomic::AtomicUsize;

        struct UnhealthyBridge(AtomicUsize);
        impl TunBridge for UnhealthyBridge {
            fn start(&self, _: &SessionConfig, _: &Endpoints) -> Result<()> { Ok(()) }
            fn stop(&self, _: Duration) {}
            fn is_running(&self) -> bool { false }
            fn check_health(&self, _: &SessionConfig) -> Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(CoreError::Internal("TUN is down".into()))
            }
        }

        let bridge = UnhealthyBridge(AtomicUsize::new(0));
        let handle = FakeHandle;
        let endpoints = handle.endpoints();
        let sink = TelemetrySink::new(Arc::new(TelemetryCell::new()));
        let mut cfg = SessionConfig::default();
        cfg.mode = FcaeMode::Tun;
        let any_hop: Arc<dyn BackendHandle> = Arc::new(handle);
        let live = Mutex::new(LiveHops::new(&[any_hop], &cfg));
        let paused = AtomicBool::new(false);
        let control = Mutex::new(());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let settle = Mutex::new(None);
        {
            let _transition = control.lock();
            let result = runtime.block_on(async {
                tokio::time::timeout(Duration::from_millis(10), pump_counters(
                    &live, &sink, &cfg, &bridge, &paused, &control, &settle, endpoints.peer_ip.as_deref(),
                )).await
            });
            assert!(result.is_err());
            assert_eq!(bridge.0.load(Ordering::SeqCst), 0);
        }

        {
            *settle.lock() = Some(std::time::Instant::now() + TUN_SETTLE);
            let result = runtime.block_on(async {
                tokio::time::timeout(Duration::from_millis(300), pump_counters(
                    &live, &sink, &cfg, &bridge, &paused, &control, &settle, endpoints.peer_ip.as_deref(),
                )).await
            });
            assert!(result.is_err(), "settle window must outlast the probe");
            assert_eq!(bridge.0.load(Ordering::SeqCst), 0);
        }

        *settle.lock() = None;
        let result = runtime.block_on(pump_counters(
            &live, &sink, &cfg, &bridge, &paused, &control, &settle, endpoints.peer_ip.as_deref(),
        ));
        assert!(result.is_err());
        assert!(bridge.0.load(Ordering::SeqCst) >= TUN_HEALTH_FAIL_TICKS as usize);

        // A device that is still up but failing its checks is the physical
        // network blinking away: every platform check reads the routing
        // table, and all of them fail at once. The session must carry on --
        // only this test's own timeout ends the pump.
        struct NetworkLostBridge(AtomicUsize);
        impl TunBridge for NetworkLostBridge {
            fn start(&self, _: &SessionConfig, _: &Endpoints) -> Result<()> { Ok(()) }
            fn stop(&self, _: Duration) {}
            fn is_running(&self) -> bool { true }
            fn check_health(&self, _: &SessionConfig) -> Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(CoreError::Internal("outer endpoint route changed; reconnect required".into()))
            }
        }
        let bridge = NetworkLostBridge(AtomicUsize::new(0));
        let result = runtime.block_on(async {
            tokio::time::timeout(Duration::from_millis(3_200), pump_counters(
                &live, &sink, &cfg, &bridge, &paused, &control, &settle, endpoints.peer_ip.as_deref(),
            )).await
        });
        match result {
            Err(_) => {}
            Ok(Ok(())) => panic!("pump_counters ended cleanly while the device was up"),
            Ok(Err(error)) => panic!("pump_counters ended a live session on a failed health check: {error}"),
        }
        assert!(bridge.0.load(Ordering::SeqCst) >= TUN_HEALTH_FAIL_TICKS as usize, "the failing checks were still sampled");
    }

    #[test]
    fn stop_aborts_once_without_running_full_bridge_cleanup_on_caller() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Default)]
        struct RecordingBridge {
            aborts: AtomicUsize,
            stops: AtomicUsize,
        }
        impl TunBridge for RecordingBridge {
            fn start(&self, _: &SessionConfig, _: &Endpoints) -> Result<()> { Ok(()) }
            fn abort(&self) { self.aborts.fetch_add(1, Ordering::SeqCst); }
            fn stop(&self, _: Duration) { self.stops.fetch_add(1, Ordering::SeqCst); }
            fn is_running(&self) -> bool { false }
        }

        for begin_first in [false, true] {
            let bridge = Arc::new(RecordingBridge::default());
            let sup = Supervisor::new(Arc::new(TelemetryCell::new()), SupervisorConfig {
                tun_bridge: bridge.clone(),
                ..Default::default()
            });
            // Hold the worker open independently of scheduler timing. stop()
            // must return without joining it or invoking the slow bridge path.
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let cancel = CancelToken::new();
            *sup.running.lock() = Some(Running {
                cancel: cancel.clone(),
                thread: std::thread::spawn(move || { let _ = wait.recv(); }),
            });
            if begin_first {
                sup.begin_stop();
                sup.begin_stop();
            }
            sup.stop().unwrap();
            sup.stop().unwrap();
            sup.begin_stop();
            assert!(cancel.is_cancelled());
            assert_eq!(bridge.aborts.load(Ordering::SeqCst), 1);
            assert_eq!(bridge.stops.load(Ordering::SeqCst), 0);
            assert!(sup.stopping.load(Ordering::SeqCst), "worker still owns cleanup");
            release.send(()).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while sup.stopping.load(Ordering::SeqCst) {
                assert!(std::time::Instant::now() < deadline, "reaper did not finish");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    #[test]
    fn duplicate_stop_preserves_reaper_barrier() {
        let sup = Supervisor::new(Arc::new(TelemetryCell::new()), SupervisorConfig::default());
        // Model the interval after stop took the worker but before it joined.
        sup.stopping.store(true, Ordering::SeqCst);
        sup.stop().unwrap();
        sup.begin_stop();
        assert!(sup.stopping.load(Ordering::SeqCst));
    }

    #[test]
    fn idle_stop_does_not_block_next_start() {
        let sup = Supervisor::new(Arc::new(TelemetryCell::new()), SupervisorConfig::default());
        sup.begin_stop();
        sup.stop().unwrap();
        // Idle reclamation is asynchronous and keeps the start barrier until
        // process-global engines have been checked and cleaned up.
        assert!(sup.wait_stopped(Duration::from_secs(5)));
        assert!(!sup.stopping.load(Ordering::SeqCst));
    }

    #[test]
    fn double_start_is_rejected() {
        install_fake();
        let cell = Arc::new(TelemetryCell::new());
        let sup = Supervisor::new(cell, SupervisorConfig::default());
        sup.start(SessionConfig::default()).expect("first start");
        let err = sup.start(SessionConfig::default()).unwrap_err();
        assert!(matches!(err, CoreError::AlreadyRunning));
        sup.stop().unwrap();
    }

    #[test]
    fn tun_without_privileges_is_refused_early() {
        install_fake();
        let cell = Arc::new(TelemetryCell::new());
        let sup = Supervisor::new(
            cell,
            SupervisorConfig {
                is_privileged: || false,
                ..Default::default()
            },
        );
        let cfg = SessionConfig {
            mode: FcaeMode::Tun,
            ..Default::default()
        };
        assert!(matches!(
            sup.start(cfg).unwrap_err(),
            CoreError::PermissionDenied(_)
        ));
    }
}
