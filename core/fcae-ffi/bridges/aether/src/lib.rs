#![recursion_limit = "512"]

mod rates;

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Once};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use fcae_abi::{FcaeState, FcaeTorMode};
use fcae_runtime::backend::{
    Backend, BackendContext, BackendHandle, BackendId, Capabilities, Counters, Endpoints,
};
use fcae_runtime::config::{env_compat, SessionConfig};
use fcae_runtime::error::{CoreError, Result};
use fcae_runtime::telemetry::TelemetrySink;
use fcae_runtime::upstream::{Relay, UpstreamProxy};
use parking_lot::{Condvar, Mutex};
use serde_json::Value;

/// Budget of one SOCKS greeting probe. Long enough for a loaded device, short
/// enough that the 100 ms readiness loop stays responsive.
const PROBE_TIMEOUT: Duration = Duration::from_millis(400);
/// How long a listener left behind by a previous session may take to disappear
/// before a start is refused instead of racing it.
const RELEASE_GRACE: Duration = Duration::from_millis(1_500);
/// Hard cap on a job that was cancelled but never acknowledged it.
const TEARDOWN_BUDGET: Duration = Duration::from_secs(5);
/// Upper bound on `drain()`, which the session worker runs before its runtime
/// is destroyed and which must not hold a disconnect open indefinitely.
const DRAIN_BUDGET: Duration = Duration::from_secs(3);
const REAP_INTERVAL: Duration = Duration::from_millis(50);
/// Upper bound on the carrier endpoints handed to the TUN bridge. Each one
/// costs a host route; the engine's own cache keeps eight.
const MAX_BYPASS_PEERS: usize = 12;
/// Failed liveness greetings before the session is told the tunnel dropped.
/// One is a probe racing an engine-side reconnect, not a dead tunnel.
const LIVENESS_MISSES: u32 = 2;
/// A greeting only proves the local listener; a carrier that died without
/// the engine noticing is caught by a CONNECT through the tunnel, issued
/// only after this long without received bytes.
const UPSTREAM_IDLE: Duration = Duration::from_secs(15);
const UPSTREAM_TARGET: [u8; 6] = [1, 1, 1, 1, 0x01, 0xBB];
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(8);
const UPSTREAM_MISSES: u32 = 3;

/// Jobs the engine still owns.
///
/// The engine's runtime is process-global and is never shut down, so a job that
/// is merely cancelled -- or a start that was cancelled before it could return a
/// handle -- keeps running and keeps its SOCKS and HTTP listeners bound. Every
/// job this bridge starts is registered here first, so `drain()` and the
/// teardown reaper can finish what a cancelled start or an impatient caller
/// left behind. The entry is dropped only once the listener is provably gone.
static LIVE_JOBS: LazyLock<Mutex<HashMap<u64, EngineJob>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Every job's counters at the moment it started, so a session can subtract its
/// own baseline from the shared engine (see [`JobBaseline`]).
static BASELINES: LazyLock<Mutex<HashMap<u64, (u64, u64)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// A job the engine owns, and whether its handle has been handed out.
///
/// Only an unclaimed job may be retired by a later start: a claimed one backs a
/// live handle, and cancelling it would take that session's tunnel down behind
/// its back. Two Aether hops in one process is what made that visible -- the
/// second hop's start retired the carrier the first was serving from.
struct EngineJob {
    addr: SocketAddr,
    claimed: bool,
}

/// Retain teardown ownership if a start or stop future is dropped at an await.
struct EngineJobGuard {
    job: u64,
    addr: SocketAddr,
    armed: bool,
}

impl EngineJobGuard {
    fn new(job: u64, addr: SocketAddr) -> Self {
        Self { job, addr, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for EngineJobGuard {
    fn drop(&mut self) {
        if self.armed {
            retire_job(self.job, self.addr);
        }
    }
}

struct PendingTeardown {
    job: u64,
    addr: SocketAddr,
    deadline: Instant,
}

static PENDING: LazyLock<Mutex<Vec<PendingTeardown>>> = LazyLock::new(|| Mutex::new(Vec::new()));
/// Wakes the reaper. The thread has to poll (a listener only proves its release
/// by failing a probe), but it must not tick while there is nothing to reap:
/// the engine runtime outlives every session, so a busy loop here would run for
/// the life of the process.
static WORK: LazyLock<Condvar> = LazyLock::new(Condvar::new);
static REAPER: Once = Once::new();

pub fn register() {
    fcae_runtime::registry::register(fcae_abi::FcaeBackend::Aether, || Arc::new(AetherBackend));
}

pub struct AetherBackend;

#[async_trait]
impl Backend for AetherBackend {
    fn id(&self) -> BackendId { BackendId::Aether }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            socks: true,
            http_proxy: true,
            gateway_scanning: true,
            routing_rules: true,
            requires_privileges: false,
        }
    }

    async fn start(&self, cx: BackendContext) -> Result<Box<dyn BackendHandle>> {
        let mut cfg = cx.config.clone();
        if cfg.tor.is_enabled() && !cfg!(feature = "tor") {
            return Err(CoreError::InvalidConfig(format!(
                "tor mode `{}` was requested but this build has no tor support",
                tor_mode_label(cfg.tor.mode)
            )));
        }
        if let Some(policy) = &cfg.listener_policy {
            if cfg.tor.is_enabled() && !policy.tor_socks {
                return Err(CoreError::InvalidConfig("Tor currently requires SOCKS5; enable Tor SOCKS5".into()));
            }
            if cfg.tor.mode == FcaeTorMode::Chain && !policy.aether_socks {
                return Err(CoreError::InvalidConfig("Tor through Aether requires Aether SOCKS5; enable Aether SOCKS5".into()));
            }
        }
        // The engine always binds a SOCKS listener. Port 0 would hand it an
        // ephemeral port that nothing can name -- not even this bridge -- so
        // the readiness probe below could never succeed; reserve a loopback
        // port and let the engine bind that one.
        if cfg.tor.mode != FcaeTorMode::Only && cfg.socks_port == 0 {
            if !cfg.internal_socks {
                return Err(CoreError::InvalidConfig("Aether currently requires SOCKS5; enable Aether SOCKS5".into()));
            }
            cfg.socks_port = free_loopback_port()?;
        }

        let relay = match cfg.upstream_proxy.take() {
            Some(proxy) if proxy.engine_needs_relay(cfg.tor.mode) => {
                let relay = Relay::start(proxy).await?;
                cfg.upstream_proxy = Some(UpstreamProxy::loopback(relay.addr()));
                Some(relay)
            }
            direct => {
                cfg.upstream_proxy = direct;
                None
            }
        };
        if let Some(proxy) = &cx.config.upstream_proxy {
            let via = if relay.is_some() { " (via a local relay)" } else { "" };
            log::info!("[aether] dialling out through the upstream proxy {proxy}{via}");
        }

        env_compat::apply(&cfg);
        pin_engine_stats_interval();
        cx.report(FcaeState::Scanning, "Establishing tunnel…");

        // Validate every address before the engine is asked to do anything,
        // so a bad configuration cannot leave a running job behind.
        let engine_socks = if cfg.tor.mode == FcaeTorMode::Only {
            local_dial_addr(tor_bind(&cfg)?)?
        } else {
            loopback_socks(cfg.socks_port)?
        };
        let socks_addr = if cfg.tor.mode == FcaeTorMode::Chain {
            local_dial_addr(tor_bind(&cfg)?)?
        } else {
            engine_socks
        };

        // A start that was dropped before it could return a handle -- the
        // supervisor's start budget, a disconnect during the handshake, or the
        // retry after one of those -- leaves a live job behind that nothing
        // else ever cancels, and that job keeps its SOCKS and HTTP listeners
        // bound. Start by retiring everything this bridge opened before: the
        // session worker is the only caller, so nothing in the registry is
        // owned by a live handle at this point.
        retire_outstanding_jobs(socks_addr);
        // A SOCKS answer on this port that outlives the grace belongs to someone
        // else -- a live session sharing this engine, or another program. It is
        // not a reason to fail the route: the engine can start on a port it
        // picks, and the endpoint it reports is the one that gets used.
        wait_for_release(socks_addr, RELEASE_GRACE).await;
        let bound = if socks_listening(socks_addr).await { None } else { Some(socks_addr) };
        if bound.is_none() {
            // Still answering after the grace: a job of ours is holding it and
            // has not let go yet, or something outside this process owns it. The
            // engine picks its own loopback port, so a start that shares the
            // engine with a live session can simply ask for another one instead
            // of failing the whole route.
            log::debug!(
                "[aether] {socks_addr} is still bound after {RELEASE_GRACE:?}; \
                 starting this session on a port the engine picks"
            );
        }

        cx.report(FcaeState::Connecting, "Establishing tunnel…");
        // Taken before the job exists: everything after this point is either
        // this job's traffic or another session's, and the difference is what
        // tells the two apart at teardown.
        let before_start = aether_engine::stats::snapshot();
        let job = ffi_start(bound)?;
        // Registered under the address the engine was given, which is the one a
        // later start on that same port may retire; a job told to pick its own
        // port owns no port of ours to hand out again.
        let owned_addr = bound.unwrap_or(socks_addr);
        LIVE_JOBS.lock().insert(job, EngineJob { addr: owned_addr, claimed: false });
        BASELINES
            .lock()
            .insert(job, (before_start.up, before_start.down));
        let mut job_guard = EngineJobGuard::new(job, owned_addr);

        let timeout = if cfg.tor.is_enabled() { cfg.tor_start_timeout() } else { cfg.start_timeout() };
        let ready = wait_for_socks(socks_addr, timeout, job).await?;
        if !ready {
            return Err(CoreError::StartFailed(format!(
                "Aether did not open its SOCKS listener on {socks_addr} within {timeout:?}"
            )));
        }

        let baseline = aether_engine::stats::snapshot();
        let baseline_rx = baseline.down;
        let baseline_tx = baseline.up;
        let peers = carrier_peers(&cfg);
        if !peers.is_empty() {
            log::debug!(
                "[aether] {} carrier endpoint(s) kept off the tunnel: {:?}",
                peers.len(),
                peers
            );
        }
        claim(job);
        job_guard.disarm();
        Ok(Box::new(AetherHandle {
            rates: Mutex::new(rates::RateMeter::new(baseline)),
            baseline_rx,
            baseline_tx,
            cfg,
            socks_addr,
            sink: cx.telemetry,
            job,
            peers,
            stopped: AtomicBool::new(false),
            carrier_up: AtomicBool::new(true),
            relay: Mutex::new(relay),
        }))
    }

    /// Reached after a cancelled start that never returned a handle, and after
    /// every normal session end. No job may outlive the session: the engine
    /// runtime is never shut down, so a survivor would hold the SOCKS and HTTP
    /// ports for the life of the process and every later connect would fail to
    /// bind them.
    async fn drain(&self) {
        // The engine is process-wide: a route test running beside this session
        // starts its own job on it, and a session that is merely reconnecting
        // still has its previous job registered. Cancelling those took the
        // other session's tunnel down with this one -- the TUN device went away
        // mid-test, and the app reconnected from scratch while the test was
        // still running. Reclaim only what this handle opened; a job nothing
        // claims any more is still retired, because it has no owner left.
        // Which jobs this backend opened is the registry's business; a drain is
        // reached from a cancelled start that may never have had one.
        if other_sessions_carrying() {
            log::debug!(
                "[aether] draining while another session still carries traffic on the \
                 shared engine; reclaiming only this backend's own jobs"
            );
            retire_unowned_jobs();
            return;
        }
        // The session is over, so no handle can still own a job -- including
        // one whose handle was never reached.
        retire_every_job();
        let deadline = tokio::time::Instant::now() + DRAIN_BUDGET;
        while tokio::time::Instant::now() < deadline && !PENDING.lock().is_empty() {
            tokio::time::sleep(REAP_INTERVAL).await;
        }
        report_unreleased();
    }

    /// The same retirement without a runtime, for a teardown that has none left.
    ///
    /// Aether's job is the tunnel: its own goroutines, its QUIC buffers and its
    /// share of a runtime that is never shut down. Cancelling it is the only
    /// thing that gives that back, and the async drain is unreachable when the
    /// worker that owned it is gone.
    fn reclaim_blocking(&self) {
        retire_every_job();
        let deadline = Instant::now() + DRAIN_BUDGET;
        while Instant::now() < deadline && !PENDING.lock().is_empty() {
            std::thread::sleep(REAP_INTERVAL);
        }
        report_unreleased();
    }
}

/// What a drain could not prove was released, said once per session end.
/// Whether the shared engine is carrying traffic for a session this backend is
/// not closing.
///
/// One Aether engine serves the whole process, and its counters are global, so
/// a session cannot tell whose bytes are whose by looking at them. What it can
/// tell apart is the jobs: each records the totals it started from, and a job
/// whose totals have since moved has carried traffic since it began. More than
/// one such job therefore means two sessions are or were traffic-carrying at
/// once -- the case where cancelling everything would take a tunnel down that
/// is not ours to take down. That is exactly what a route test running beside a
/// live session produces: the test's own job plus the session's.
fn other_sessions_carrying() -> bool {
    let baselines: Vec<u64> = BASELINES
        .lock()
        .values()
        .map(|(up, down)| *up ^ down)
        .collect();
    if baselines.is_empty() {
        return false;
    }
    let now = aether_engine::stats::snapshot();
    let carrying = BASELINES
        .lock()
        .iter()
        .filter(|(_, (up, down))| now.up > *up || now.down > *down)
        .count();
    carrying > 1
}

/// Retire only the registered jobs no handle ever claimed.
///
/// A drain that runs while another session is carrying traffic must not cancel
/// a job that session is using; the ones with no owner are still this
/// backend's to clean up, or nothing ever will.
fn retire_unowned_jobs() {
    let unowned: Vec<(u64, SocketAddr)> = {
        let mut live = LIVE_JOBS.lock();
        let ids: Vec<u64> = live
            .iter()
            .filter(|(_, job)| !job.claimed)
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter()
            .filter_map(|id| live.remove(&id).map(|job| (id, job.addr)))
            .collect()
    };
    for (job, addr) in unowned {
        log::debug!("[aether] retiring job {job} left behind by a cancelled start");
        retire_job(job, addr);
    }
}

fn report_unreleased() {
    let remaining = PENDING.lock().len();
    if remaining != 0 {
        log::warn!(
            "[aether] {remaining} engine job(s) had not released their listeners when the session ended"
        );
    }
}

/// Cancels every job this bridge holds, claimed or not.
///
/// Only a session end may call this: while a session is up, a claimed job backs
/// a live hop and cancelling it would take that hop's tunnel down behind its
/// back. Once it is over, "claimed" means nothing -- the handle either stopped
/// its job already or was lost, and a lost handle is exactly what leaves an
/// engine running with nothing left that knows it exists.
fn retire_every_job() {
    let all: Vec<(u64, SocketAddr)> = LIVE_JOBS
        .lock()
        .drain()
        .map(|(id, job)| (id, job.addr))
        .collect();
    for (job, addr) in all {
        log::debug!("[aether] retiring job {job} at session end");
        ffi_cancel(job);
        queue_pending(job, addr);
    }
}

/// Cancels the jobs this bridge opened, never handed to a handle, and that are
/// holding `wanted`.
///
/// Scoped to the address on purpose: a route test running beside a live session
/// opens its own job on the same process-wide engine, and retiring that one took
/// the other session's tunnel down with the test's start.
fn retire_outstanding_jobs(wanted: SocketAddr) {
    let outstanding: Vec<(u64, SocketAddr)> = {
        let mut live = LIVE_JOBS.lock();
        let unclaimed: Vec<u64> = live
            .iter()
            .filter(|(_, job)| !job.claimed && job.addr == wanted)
            .map(|(id, _)| *id)
            .collect();
        unclaimed
            .into_iter()
            .filter_map(|id| live.remove(&id).map(|job| (id, job.addr)))
            .collect()
    };
    for (job, addr) in outstanding {
        log::debug!("[aether] retiring job {job} left behind by a cancelled start");
        retire_job(job, addr);
    }
}

fn tor_bind(cfg: &SessionConfig) -> Result<&str> {
    cfg.tor.bind.as_deref().ok_or_else(|| {
        CoreError::InvalidConfig("tor is enabled but no bind address was provided".into())
    })
}

fn loopback_socks(port: u16) -> Result<SocketAddr> {
    format!("127.0.0.1:{port}")
        .parse()
        .map_err(|e| CoreError::InvalidConfig(format!("bad socks address: {e}")))
}

/// A concrete loopback port for the engine's own listener when the session
/// asked for none. The engine binds one either way; the difference is that
/// this one can be dialled, so readiness stays observable.
fn free_loopback_port() -> Result<u16> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| listener.local_addr())
        .map(|addr| addr.port())
        .map_err(|e| {
            CoreError::StartFailed(format!("no free loopback port for Aether's SOCKS listener: {e}"))
        })
}

/// The engine spawns its own traffic reporter on every core start and its
/// runtime is never torn down, so each reconnect would add another periodic
/// counter line for the life of the process. Statistics stay enabled -- the UI
/// reads them through `counters()` -- but the engine's own reporter is pinned
/// to its maximum interval.
fn pin_engine_stats_interval() {
    if std::env::var_os("AETHER_STATS_SECS").is_none() {
        std::env::set_var("AETHER_STATS_SECS", "86400");
    }
}

/// Carrier endpoints this session's engine may dial, most likely first.
///
/// The TUN bridge installs a bypass route per entry so the engine's own
/// transport never rides the device it carries: an established socket keeps
/// the physical route only until the routing table changes, and a TUN
/// pause/start rewrites it -- which is how stopping the TUN used to take
/// Aether's carrier down with it. Sources, in order: the peer the session
/// pinned, then the engine's `lastconn` sibling file (`peer` plus its
/// `recent` ring). That file is read once the readiness probe has confirmed
/// the SOCKS listener, and the engine records the gateway it dialled *before*
/// it binds that listener -- so even a first session publishes the endpoint it
/// is actually using.
fn carrier_peers(cfg: &SessionConfig) -> Vec<IpAddr> {
    let mut peers = Vec::new();
    if let Some(forced) = cfg.force_peer.as_deref().and_then(parse_peer_ip) {
        peers.push(forced);
    }
    if !cfg.config_path.is_empty() {
        for peer in lastconn_peers(&cfg.config_path) {
            if !peers.contains(&peer) {
                peers.push(peer);
            }
        }
    }
    peers.truncate(MAX_BYPASS_PEERS);
    peers
}

/// `host:port` or a bare address; a host route does not care about the port.
fn parse_peer_ip(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Some(addr.ip());
    }
    text.parse::<IpAddr>().ok()
}

fn lastconn_peers(config_path: &str) -> Vec<IpAddr> {
    let Ok(text) = std::fs::read_to_string(lastconn_path(config_path)) else {
        return Vec::new();
    };
    let mut peers = Vec::new();
    for entry in quoted_strings(&text) {
        if let Some(ip) = parse_peer_ip(&entry) {
            if !peers.contains(&ip) {
                peers.push(ip);
            }
        }
    }
    peers.truncate(MAX_BYPASS_PEERS);
    peers
}

/// The engine stores `peer = "..."` plus a `recent = [ ... ]` ring, so every
/// quoted string is a candidate endpoint and only whole-address strings pass
/// [`parse_peer_ip`]. A stale, truncated or hand-edited file therefore reads as
/// "no known peers" instead of refusing a session.
fn quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else { break };
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    out
}

/// `<stem>-lastconn.<ext>` next to the engine's identity file, matching the
/// engine's own `derive_sibling_path`. Kept local so this crate does not have
/// to depend on the engine's path helper.
fn lastconn_path(config_path: &str) -> String {
    let dir_end = config_path
        .rfind(|c| c == '/' || c == '\\')
        .map(|index| index + 1)
        .unwrap_or(0);
    match config_path[dir_end..].rfind('.') {
        Some(relative) => {
            let dot = dir_end + relative;
            format!("{}-lastconn{}", &config_path[..dot], &config_path[dot..])
        }
        None => format!("{config_path}-lastconn"),
    }
}

fn ffi_reply(raw: *mut std::ffi::c_char) -> std::result::Result<Value, String> {
    if raw.is_null() { return Err("Aether FFI returned a null reply".into()); }
    let text = unsafe { CStr::from_ptr(raw) }.to_string_lossy().into_owned();
    unsafe { aether_engine::ffi::aether_string_free(raw) };
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| format!("Aether FFI returned invalid JSON: {e}"))?;
    if value.get("ok").and_then(Value::as_bool) == Some(false) {
        return Err(value.get("error").and_then(Value::as_str).unwrap_or("unknown Aether error").into());
    }
    Ok(value)
}

/// Start one engine job, pinned to `socks` when this session may bind it.
///
/// The engine owns the whole process, so two sessions run as two jobs on it.
/// Passing the address explicitly is what keeps them apart: a job that is told
/// where to listen cannot take the port a live session is already using.
///
/// The flag is `--bind`, which is what the engine's CLI actually accepts: it is
/// the same variable `fcae-runtime` fills from the session config (see the
/// `AETHER_SOCKS` row in the engine's own help). `--socks` -- the spelling this
/// used to send -- is not an option at all, so the engine printed its usage and
/// exited with a non-zero status, the supervisor retried five times, and each
/// retry tore down the tunnel. That is the `unknown option '--socks'` in the log.
fn ffi_start(socks: Option<SocketAddr>) -> Result<u64> {
    let args_json = match socks {
        Some(addr) => format!("[\"--bind\",\"{addr}\"]"),
        None => "[]".to_string(),
    };
    let args = CString::new(args_json).expect("addresses have no NUL");
    let reply = ffi_reply(unsafe { aether_engine::ffi::aether_core_start(args.as_ptr()) })
        .map_err(CoreError::StartFailed)?;
    reply.get("job").and_then(Value::as_u64)
        .ok_or_else(|| CoreError::StartFailed("Aether FFI did not return a job id".into()))
}

fn ffi_poll(job: u64) -> std::result::Result<Option<std::result::Result<(), String>>, String> {
    let reply = ffi_reply(aether_engine::ffi::aether_job_poll(job))?;
    if reply.get("state").and_then(Value::as_str) != Some("done") { return Ok(None); }
    let result = reply.get("result").ok_or_else(|| "Aether job completed without a result".to_string())?;
    if result.get("ok").and_then(Value::as_bool) == Some(false) {
        Ok(Some(Err(result.get("error").and_then(Value::as_str).unwrap_or("Aether failed").into())))
    } else {
        Ok(Some(Ok(())))
    }
}

fn ffi_cancel(job: u64) { let _ = ffi_reply(aether_engine::ffi::aether_job_cancel(job)); }
fn ffi_free(job: u64) { let _ = ffi_reply(aether_engine::ffi::aether_job_free(job)); }

/// Marks a job as owned by the handle this start is about to return, so no
/// later start retires it.
fn claim(job: u64) {
    if let Some(entry) = LIVE_JOBS.lock().get_mut(&job) {
        entry.claimed = true;
    }
}

/// Cancels a job and hands it to the reaper, which keeps polling until the
/// engine reports it finished and its listener stops answering. Freeing the
/// job instead would drop the engine's registry entry while the task behind it
/// still owns the ports.
fn retire_job(job: u64, addr: SocketAddr) {
    LIVE_JOBS.lock().remove(&job);
    BASELINES.lock().remove(&job);
    ffi_cancel(job);
    queue_pending(job, addr);
}

fn queue_pending(job: u64, addr: SocketAddr) {
    ensure_reaper();
    {
        let mut pending = PENDING.lock();
        if pending.iter().any(|entry| entry.job == job) { return; }
        pending.push(PendingTeardown {
            job,
            addr,
            deadline: Instant::now() + TEARDOWN_BUDGET,
        });
    }
    WORK.notify_one();
}

fn release_pending(job: u64) {
    PENDING.lock().retain(|entry| entry.job != job);
    ffi_free(job);
}

fn ensure_reaper() {
    REAPER.call_once(|| {
        if std::thread::Builder::new()
            .name("fcae-aether-teardown".into())
            .spawn(reap_loop)
            .is_err()
        {
            // No thread: the job is still cancelled, and the next drain or
            // start re-queues it, so nothing is lost -- only delayed.
            log::warn!("[aether] no teardown thread; a cancelled job is freed on the next session");
        }
    });
}

/// Parked until teardown work is queued, then polls it at `REAP_INTERVAL`
/// until every queued job has provably released its listener.
fn reap_loop() {
    loop {
        let mut pending = PENDING.lock();
        while pending.is_empty() {
            WORK.wait(&mut pending);
        }
        drop(pending);
        loop {
            reap_finished_jobs();
            let mut pending = PENDING.lock();
            if pending.is_empty() { break; }
            WORK.wait_for(&mut pending, REAP_INTERVAL);
        }
    }
}

/// Drives every queued job to a proven release. A probe can take
/// `PROBE_TIMEOUT`, so the queue is snapshotted and each entry is finished
/// outside the lock: the session thread queues teardown work here while it is
/// shutting down and must never wait behind a probe.
fn reap_finished_jobs() {
    let now = Instant::now();
    let snapshot: Vec<(u64, SocketAddr, Instant)> = {
        let pending = PENDING.lock();
        pending.iter().map(|entry| (entry.job, entry.addr, entry.deadline)).collect()
    };
    for (job, addr, deadline) in snapshot {
        let stopped = match ffi_poll(job) {
            Ok(Some(_)) => true,
            // The engine's cancel is a watch channel, so the flag stays set and
            // a task that was busy when it was raised observes it on its next
            // poll. One cancel is enough; from here the reaper only has to wait
            // for the listener to stop answering.
            Ok(None) => false,
            Err(_) => {
                release_pending(job);
                continue;
            }
        };
        if stopped && !socks_probe(addr, PROBE_TIMEOUT) {
            log::debug!("[aether] job {job} released {addr}");
            release_pending(job);
            continue;
        }
        if now < deadline { continue; }
        if stopped {
            // The listener outlived its task, or a later session rebound the
            // address before this job was reaped. Either way it is not ours.
            log::debug!("[aether] job {job} ended while {addr} still answers");
        } else {
            log::warn!(
                "[aether] job {job} did not acknowledge the cancel within {:?}; it may still hold {addr}",
                TEARDOWN_BUDGET
            );
        }
        release_pending(job);
    }
}

async fn wait_for_socks(addr: SocketAddr, timeout: Duration, job: u64) -> Result<bool> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(result) = ffi_poll(job).map_err(CoreError::StartFailed)? {
            return result.map(|_| false).map_err(CoreError::StartFailed);
        }
        if socks_listening(addr).await { return Ok(true); }
        if tokio::time::Instant::now() >= deadline { return Ok(false); }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Wait for `addr` to stop answering, up to `budget`.
async fn wait_for_release(addr: SocketAddr, budget: Duration) {
    let deadline = tokio::time::Instant::now() + budget;
    while socks_listening(addr).await {
        if tokio::time::Instant::now() >= deadline { return; }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn socks_probe(addr: SocketAddr, timeout: Duration) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else { return false; };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let mut reply = [0u8; 2];
    stream.write_all(&[0x05, 0x01, 0x00]).is_ok()
        && stream.read_exact(&mut reply).is_ok()
        && reply == [0x05, 0x00]
}

async fn upstream_reachable(socks: SocketAddr) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let probe = async {
        let mut stream = tokio::net::TcpStream::connect(socks).await?;
        let mut reply = [0u8; 2];
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        stream.read_exact(&mut reply).await?;
        if reply != [0x05, 0x00] {
            return Ok(false);
        }
        let mut request = vec![0x05, 0x01, 0x00, 0x01];
        request.extend_from_slice(&UPSTREAM_TARGET);
        stream.write_all(&request).await?;
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await?;
        std::io::Result::Ok(head == [0x05, 0x00])
    };
    matches!(tokio::time::timeout(UPSTREAM_TIMEOUT, probe).await, Ok(Ok(true)))
}

/// Completes a SOCKS5 greeting rather than a bare TCP connect. A socket that is
/// bound but not serving -- a stale listener from a session that has not
/// finished tearing down, or an unrelated process -- is not an endpoint that
/// can carry traffic, and must not be reported as a connected tunnel.
async fn socks_listening(addr: SocketAddr) -> bool {
    tokio::task::spawn_blocking(move || socks_probe(addr, PROBE_TIMEOUT))
        .await
        .unwrap_or(false)
}

fn local_dial_addr(bound: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = bound.parse()
        .map_err(|e| CoreError::InvalidConfig(format!("bad tor socks address: {e}")))?;
    let ip = match addr.ip() {
        std::net::IpAddr::V4(ip) if ip.is_unspecified() => std::net::Ipv4Addr::LOCALHOST.into(),
        std::net::IpAddr::V6(ip) if ip.is_unspecified() => std::net::Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    Ok(SocketAddr::new(ip, addr.port()))
}

struct AetherHandle {
    rates: Mutex<rates::RateMeter>,
    baseline_rx: u64,
    baseline_tx: u64,
    cfg: SessionConfig,
    socks_addr: SocketAddr,
    sink: TelemetrySink,
    job: u64,
    /// Carrier endpoints the engine may dial. Handed to the TUN bridge so it
    /// can bypass them: this traffic is the tunnel's own transport, and a
    /// packet that enters the device it carries never comes out.
    peers: Vec<IpAddr>,
    stopped: AtomicBool,
    /// Link state observed by `wait` across engine-side re-dials.
    carrier_up: AtomicBool,
    /// Loopback bridge to the user's proxy when the engine cannot dial it.
    relay: Mutex<Option<Relay>>,
}

#[async_trait]
impl BackendHandle for AetherHandle {
    fn endpoints(&self) -> Endpoints {
        let http_port = if matches!(self.cfg.tor.mode, FcaeTorMode::Only | FcaeTorMode::Chain) {
            self.cfg.tor.http_port
        } else { self.cfg.http_port };
        Endpoints {
            socks: Some(self.socks_addr),
            http: (http_port != 0).then(|| format!("127.0.0.1:{http_port}").parse().ok()).flatten(),
            peer_ip: (!self.peers.is_empty()).then(|| {
                self.peers.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")
            }),
            // A Tor listener answers UDP ASSOCIATE, but it only ever carries a
            // resolver: the engine rewrites every datagram for :53 into DNS over
            // the TCP stream through the circuit and drops the rest, which is all
            // a TCP-only egress can carry. Saying so is what lets a TUN bridge
            // resolve at all behind Tor, and it promises nothing beyond that --
            // a hop that needs real datagrams is moved onto http/2 rather than
            // handed this.
            udp: true,
            psiphon_dns: false,
        }
    }

    async fn wait(&self) -> Result<()> {
        let mut was_up = true;
        let mut misses = 0u32;
        let mut upstream_misses = 0u32;
        let mut last_rx = aether_engine::stats::snapshot().down;
        let mut next_probe = tokio::time::Instant::now() + UPSTREAM_IDLE;
        loop {
            if self.stopped.load(Ordering::Acquire) { return Ok(()); }
            match ffi_poll(self.job) {
                Ok(Some(result)) => return result.map_err(CoreError::Internal),
                Ok(None) => {}
                // The job is freed as soon as its teardown is proven, so a
                // missing entry after a stop is this handle's own success
                // rather than a tunnel failure to report to the UI.
                Err(error) => {
                    if self.stopped.load(Ordering::Acquire) { return Ok(()); }
                    return Err(CoreError::Internal(error));
                }
            }
            let greeting = socks_listening(self.socks_addr).await;
            let rx = aether_engine::stats::snapshot().down;
            let now = tokio::time::Instant::now();
            if rx != last_rx {
                last_rx = rx;
                next_probe = now + UPSTREAM_IDLE;
                upstream_misses = 0;
            } else if greeting && now >= next_probe {
                if upstream_reachable(self.socks_addr).await {
                    upstream_misses = 0;
                    next_probe = tokio::time::Instant::now() + UPSTREAM_IDLE;
                } else {
                    upstream_misses = upstream_misses.saturating_add(1);
                    next_probe = tokio::time::Instant::now() + Duration::from_secs(5);
                    if upstream_misses == UPSTREAM_MISSES {
                        log::warn!("[aether] {UPSTREAM_MISSES} upstream probes failed; carrier is down");
                    }
                }
            }
            let carrier_dead = upstream_misses >= UPSTREAM_MISSES;
            if carrier_dead {
                misses = misses.max(LIVENESS_MISSES - 1);
            }
            if greeting && !carrier_dead {
                misses = 0;
                if !was_up {
                    was_up = true;
                    self.carrier_up.store(true, Ordering::Release);
                    // A chained Psiphon exit is restarted by the supervisor,
                    // which reports Connected once that exit is back; the
                    // carrier alone is not a working session.
                    if !self.cfg.psiphon.through_tunnel {
                        self.sink
                            .set_state(FcaeState::Connected, "Tunnel reconnected".into());
                    }
                }
            } else {
                misses = misses.saturating_add(1);
                // The engine re-dials its carrier on its own; reporting a drop
                // after a single unanswered greeting would flinch the status
                // line and, on Android, make the host re-dial a live session.
                if was_up && misses >= LIVENESS_MISSES {
                    was_up = false;
                    self.carrier_up.store(false, Ordering::Release);
                    self.sink.set_state(
                        FcaeState::Reconnecting,
                        "Tunnel dropped; reconnecting…".into(),
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    fn carrier_up(&self) -> bool {
        self.carrier_up.load(Ordering::Acquire)
    }

    async fn stop(&self, timeout: Duration) -> Result<()> {
        if self.stopped.swap(true, Ordering::AcqRel) { return Ok(()); }
        let (job, addr) = (self.job, self.socks_addr);
        let mut job_guard = EngineJobGuard::new(job, addr);
        ffi_cancel(job);
        drop(self.relay.lock().take());
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if ffi_poll(job).ok().flatten().is_some() { break; }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if ffi_poll(job).ok().flatten().is_some() && !socks_listening(addr).await {
            LIVE_JOBS.lock().remove(&job);
            ffi_free(job);
            job_guard.disarm();
            return Ok(());
        }
        // The engine has not dropped the task that owns the listeners within
        // the caller's budget. The reaper finishes the job off this thread, so
        // the disconnect stays instant while the ports are still guaranteed to
        // be free before the next connect tries to bind them.
        log::debug!("[aether] {addr} not released within {timeout:?}; finishing in the background");
        drop(job_guard);
        Ok(())
    }

    fn counters(&self) -> Counters {
        let snapshot = aether_engine::stats::snapshot();
        let (rx, tx) = self.rates.lock().sample(&snapshot);
        Counters {
            total_rx: snapshot.down.saturating_sub(self.baseline_rx),
            total_tx: snapshot.up.saturating_sub(self.baseline_tx),
            rx_bytes_sec: rx,
            tx_bytes_sec: tx,
            rtt_ms: 0,
        }
    }
}

/// A start that is dropped before its handle is stopped -- the caller's
/// cancellation landing on the same turn, a panic on the way back -- would
/// otherwise leave a claimed job holding its listeners with nothing left that
/// knows to retire it. Cancelling and queueing the teardown is synchronous, so
/// the reaper can finish it off this thread.
impl Drop for AetherHandle {
    fn drop(&mut self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        drop(self.relay.lock().take());
        retire_job(self.job, self.socks_addr);
    }
}

fn tor_mode_label(mode: FcaeTorMode) -> &'static str {
    match mode {
        FcaeTorMode::Off => "off",
        FcaeTorMode::Chain => "chain",
        FcaeTorMode::Reverse => "reverse",
        FcaeTorMode::Only => "only",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("fcae-lastconn-{tag}-{}.toml", std::process::id()))
    }

    #[test]
    fn a_peer_reads_with_or_without_its_port() {
        assert_eq!(parse_peer_ip("162.159.192.1:443"), Some(IpAddr::from([162, 159, 192, 1])));
        assert_eq!(parse_peer_ip(" 188.114.96.1 "), Some(IpAddr::from([188, 114, 96, 1])));
        assert_eq!(
            parse_peer_ip("[2001:db8::1]:443"),
            Some("2001:db8::1".parse().expect("a literal address"))
        );
        assert_eq!(parse_peer_ip("not-an-address"), None);
        assert_eq!(parse_peer_ip(""), None);
    }

    #[test]
    fn the_ring_is_read_from_the_engines_own_file() {
        let path = scratch("ring");
        std::fs::write(
            &path,
            "peer = \"162.159.192.1:443\"\nprofile = \"gfw\"\ncarrier = \"masque-h3\"\nrecent = [\"188.114.96.1:443\", \"162.159.192.1:443\", \"bogus\"]\n",
        )
        .expect("write the engine's file");
        let peers = lastconn_peers(&path.to_string_lossy());
        assert_eq!(
            peers,
            vec![IpAddr::from([162, 159, 192, 1]), IpAddr::from([188, 114, 96, 1])]
        );
        let _ = std::fs::remove_file(&path);
        assert!(lastconn_peers(&path.to_string_lossy()).is_empty());
    }

    #[test]
    fn the_sibling_path_follows_the_engines_layout() {
        assert_eq!(lastconn_path("aether.toml"), "aether-lastconn.toml");
        assert_eq!(lastconn_path("/var/lib/fcae/warp.json"), "/var/lib/fcae/warp-lastconn.json");
        assert_eq!(lastconn_path("identity"), "identity-lastconn");
    }
}
