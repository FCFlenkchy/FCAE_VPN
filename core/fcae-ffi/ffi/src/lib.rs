//! # fcae-ffi — the C ABI surface
//!
//! The **only** crate in the tree with `#[no_mangle]`. Everything here is a
//! thin, panic-safe translation between C and [`fcae_runtime`]:
//!
//! * marshal pointers → typed Rust values (in `fcae_runtime::config`),
//! * catch panics so a Rust unwind can never cross into C (UB),
//! * map [`CoreError`] → [`FcaeStatus`] and stash the message for
//!   [`fcae_last_error`].
//!
//! Exported surface:
//!
//! * `fcae_*` — the whole API. There is no legacy `aether_*` surface: the old
//!   symbols are gone and every caller moves to this header.

// Backend futures are boxed through this crate; raise the query depth
// limit here too (the attribute is per-crate, not inherited).
#![recursion_limit = "512"]

use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::Arc;

use fcae_abi::*;
use fcae_runtime::config;
use fcae_runtime::error::CoreError;
use fcae_runtime::session::{Supervisor, SupervisorConfig, TunBridge};
#[cfg(any(feature = "xray", feature = "singbox", feature = "mihomo"))]
use fcae_runtime::proxy_cores::CoreListener;
use fcae_runtime::exit_ip;
use fcae_runtime::telemetry::{self, TelemetryCell};
use once_cell::sync::OnceCell;
use parking_lot::Mutex;

mod logger;
mod profile_test_jobs;
#[cfg(target_os="macos")]
mod macos_app_routing;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod crash_log;

/// Process-wide state, created by `fcae_init`.
struct Runtime {
    supervisor: Supervisor,
    telemetry: Arc<TelemetryCell>,
    #[cfg(any(feature = "tun", feature = "zeptun", feature = "hev"))]
    engines: Arc<TunEngines>,
}

/// Both TUN engines, dispatched per session from `SessionConfig::tun.engine`.
///
/// A build may carry tun2socks, zeptun, hev, or any combination; the choice is
/// per-session (the user flips it in Settings), so the supervisor is handed
/// one static `Arc<dyn TunBridge>` here and the decision happens at `start`.
/// The fd setters forward to ALL engines: Android hands the descriptor over
/// before the session parses, and whichever engine later runs must see it.
struct TunEngines {
    #[cfg(any(windows,target_os="linux",target_os="macos",target_os="android",target_os="ios"))]
    proxy_core_tun:fcae_runtime::proxy_core_tun::ProxyCoreTunBridge,
    #[cfg(feature="singbox")]
    destinations:fcae_bridge_singbox::destination_routing::DestinationRouter,
    #[cfg(target_os="macos")]
    macos_ne:macos_app_routing::MacNeBridge,
    #[cfg(all(feature="singbox",any(windows,target_os="linux",target_os="macos")))]
    flow:fcae_bridge_singbox::app_routing::FlowTunBridge,
    #[cfg(feature = "tun")]
    t2s: Arc<fcae_bridge_tun2socks::Tun2SocksBridge>,
    #[cfg(feature = "zeptun")]
    zeptun: Arc<fcae_bridge_zeptun::ZeptunBridge>,
    #[cfg(feature = "hev")]
    hev: Arc<fcae_bridge_hev_socks5_tunnel::HevSocks5TunnelBridge>,
}

static LOGGED_TUN_ENGINE: Mutex<Option<config::TunEngine>> = Mutex::new(None);

impl TunEngines {
    fn set_android_fd(&self, fd: i32) {
        #[cfg(feature = "tun")]
        self.t2s.set_android_fd(fd);
        #[cfg(feature = "zeptun")]
        self.zeptun.set_external_fd(fd);
        #[cfg(feature = "hev")]
        self.hev.set_android_fd(fd);
    }

    fn clear_android_fd(&self) {
        #[cfg(feature = "tun")]
        self.t2s.clear_android_fd();
        #[cfg(feature = "zeptun")]
        self.zeptun.set_external_fd(-1);
        #[cfg(feature = "hev")]
        self.hev.clear_android_fd();
    }

    /// On-demand fd creation is a tun2socks mechanism (its `fd_provider`).
    /// The provider is retained there even when zeptun is the selected
    /// engine: `zeptun_start` borrows it via [`Self::establish_via_provider`]
    /// to hand zeptun the descriptor, since zeptun consumes fds rather than
    /// creating the device.
    #[cfg(feature = "tun")]
    fn set_fd_provider(&self, provider: Option<unsafe extern "C" fn() -> std::ffi::c_int>) {
        self.t2s.set_fd_provider(provider);
    }

    fn t2s_start(
        &self,
        cfg: &config::SessionConfig,
        endpoints: &fcae_runtime::backend::Endpoints,
    ) -> Result<(), CoreError> {
        #[cfg(feature = "tun")]
        {
            self.t2s.start(cfg, endpoints)
        }
        #[cfg(not(feature = "tun"))]
        {
            let _ = (cfg, endpoints);
            Err(CoreError::Internal(
                "the tun2socks TUN engine is not compiled into this build".into(),
            ))
        }
    }

    fn zeptun_start(
        &self,
        cfg: &config::SessionConfig,
        endpoints: &fcae_runtime::backend::Endpoints,
        cancel: Option<&fcae_runtime::backend::CancelToken>,
    ) -> Result<(), CoreError> {
        #[cfg(feature = "zeptun")]
        {
            // Deferred interface creation (Android): the provider is a
            // tun2socks mechanism (see `set_fd_provider`), while zeptun only
            // consumes a descriptor. When the session carries no fd of its
            // own, ask the host for one the same way tun2socks would; on
            // desktop no provider is registered and zeptun creates the
            // device itself.
            if cfg.tun.fd.is_none() && self.zeptun.preauthorised_fd().is_none() {
                if let Some(fd) = self.establish_via_provider()? {
                    self.zeptun.set_external_fd(fd);
                }
            }
            match cancel {
                Some(cancel) => self.zeptun.start_cancellable(cfg, endpoints, cancel),
                None => self.zeptun.start(cfg, endpoints),
            }
        }
        #[cfg(not(feature = "zeptun"))]
        {
            let _ = (cfg, endpoints, cancel);
            Err(CoreError::Internal(
                "the zeptun TUN engine is not compiled into this build (feature `zeptun`)".into(),
            ))
        }
    }

    fn hev_start(
        &self,
        cfg: &config::SessionConfig,
        endpoints: &fcae_runtime::backend::Endpoints,
    ) -> Result<(), CoreError> {
        #[cfg(feature = "hev")]
        {
            // Android: the descriptor belongs to VpnService, so reuse the one
            // the host hands over. Desktop: none exists, and the engine opens
            // the device itself from its config (root, like the other engines).
            if cfg.tun.fd.is_none() && self.hev.preauthorised_fd().is_none() {
                if let Some(fd) = self.establish_via_provider()? {
                    self.hev.set_android_fd(fd);
                }
            }
            self.hev.start(cfg, endpoints)
        }
        #[cfg(not(feature = "hev"))]
        {
            let _ = (cfg, endpoints);
            Err(CoreError::Internal(
                "hev-socks5-tunnel is not compiled into this build".into(),
            ))
        }
    }

    /// Ask the host to build the TUN interface now, if a provider is
    /// registered. `Ok(None)` = no provider (the engine creates the device
    /// itself); `Err` = the host refused, with the reason the user has to act
    /// on.
    #[cfg(all(feature = "tun", any(feature = "zeptun", feature = "hev", all(any(target_os="android",target_os="ios"),any(feature="xray",feature="singbox",feature="mihomo",feature="sing-tun")))))]
    fn establish_via_provider(&self) -> Result<Option<i32>, CoreError> {
        if !self.t2s.has_fd_provider() {
            // Android has no way to open a device of its own: the descriptor
            // belongs to the VpnService that created the interface. Nothing
            // registered means the service is not attached to the engine any
            // more, which a reconnect fixes -- so it is not the same failure as
            // the system refusing, and it must not read like a dead end.
            return if cfg!(any(target_os = "android", target_os = "ios")) {
                Err(CoreError::StartFailed(
                    "the system VPN provider is not attached to the engine; reconnect".into(),
                ))
            } else {
                Ok(None)
            };
        }
        match self.t2s.establish_now() {
            None => Ok(None),
            Some(Ok(fd)) => Ok(Some(fd)),
            Some(Err(code)) => Err(tun_refusal(code)),
        }
    }

    /// The provider is a tun2socks mechanism, so a build that carries only
    /// zeptun or hev has nothing to borrow: those engines take their
    /// descriptor from VpnService (`set_android_fd`) or create the device
    /// themselves.
    #[cfg(all(not(feature = "tun"), any(feature = "zeptun", feature = "hev", all(any(target_os="android",target_os="ios"),any(feature="xray",feature="singbox",feature="mihomo",feature="sing-tun")))))]
    fn establish_via_provider(&self) -> Result<Option<i32>, CoreError> {
        Ok(None)
    }
}

/// What a host refusal of the TUN descriptor means for the user.
///
/// The codes are `fcae_bridge_tun2socks::host_fd`, which mirrors the Java
/// `TUN_FD_*` constants. They are classified, not just described: a slot another
/// VPN still holds is a race that clears on its own, so the session retries it,
/// while a revoked permission is one only the user can answer and ends the
/// session with something to act on. "Could not establish the VPN interface"
/// told them neither.
#[cfg(all(feature = "tun", any(feature = "zeptun", feature = "hev", all(any(target_os="android",target_os="ios"),any(feature="xray",feature="singbox",feature="mihomo",feature="sing-tun")))))]
fn tun_refusal(code: i32) -> CoreError {
    use fcae_bridge_tun2socks::host_fd;
    match code {
        host_fd::STALE => CoreError::StartFailed(
            "the connect was cancelled before the VPN interface was created".into(),
        ),
        host_fd::REVOKED => CoreError::PermissionDenied(
            "Android revoked this app's VPN permission (another VPN took the slot); \
             reconnect to grant it again"
                .into(),
        ),
        host_fd::OCCUPIED => {
            CoreError::StartFailed("another VPN is holding the system VPN slot".into())
        }
        host_fd::NO_SERVICE => {
            CoreError::StartFailed("the VPN service is not attached to the engine; reconnect".into())
        }
        _ => CoreError::StartFailed("the system refused to create the VPN interface".into()),
    }
}

impl TunEngines {
    fn start_inner(
        &self,
        cfg: &config::SessionConfig,
        endpoints: &fcae_runtime::backend::Endpoints,
        cancel: Option<&fcae_runtime::backend::CancelToken>,
    ) -> Result<(), CoreError> {
        #[cfg(feature="singbox")]
        let routed_endpoints=self.destinations.start(cfg,endpoints)?;
        #[cfg(feature="singbox")]
        let endpoints=&routed_endpoints;
        #[cfg(target_os="macos")]
        if cfg.uses_macos_ne(){return match cancel {Some(cancel)=>self.macos_ne.start_cancellable(cfg,endpoints,cancel),None=>self.macos_ne.start(cfg,endpoints)};}
        #[cfg(all(feature="singbox",any(windows,target_os="linux",target_os="macos")))]
        if cfg.tun.engine==config::TunEngine::SingBox {return match cancel {Some(cancel)=>self.flow.start_cancellable(cfg,endpoints,cancel),None=>self.flow.start(cfg,endpoints)};}
        if matches!(cfg.tun.engine,config::TunEngine::SingBox|config::TunEngine::Xray|config::TunEngine::Mihomo|config::TunEngine::MetaSingTun) {
            #[cfg(any(windows,target_os="linux",target_os="macos",target_os="android",target_os="ios"))]
            {
                #[cfg(any(target_os="android",target_os="ios"))]
                let mobile_cfg={
                    let mut mobile_cfg=cfg.clone();
                    #[cfg(feature="tun")]
                    {mobile_cfg.tun.fd=mobile_cfg.tun.fd.or_else(||self.t2s.android_fd());if mobile_cfg.tun.fd.is_none(){mobile_cfg.tun.fd=self.establish_via_provider()?;}}
                    mobile_cfg
                };
                #[cfg(any(target_os="android",target_os="ios"))]
                let cfg=&mobile_cfg;
                let ffi=match cfg.tun.engine {
                    #[cfg(all(feature="singbox",any(target_os="android",target_os="ios")))]
                    config::TunEngine::SingBox=>Some(fcae_bridge_singbox::tun_ffi(cfg.tun.tun_log_level)),
                    #[cfg(feature="xray")]
                    config::TunEngine::Xray=>Some(fcae_bridge_xray::tun_ffi(cfg.tun.tun_log_level)),
                    #[cfg(feature="mihomo")]
                    config::TunEngine::Mihomo=>{fcae_bridge_mihomo::prepare_tun(cfg)?;Some(fcae_bridge_mihomo::tun_ffi(cfg.tun.tun_log_level))},
                    #[cfg(feature="sing-tun")]
                    config::TunEngine::MetaSingTun=>Some(fcae_bridge_sing_tun::tun_ffi()),
                    _=>None,
                };
                if let Some(ffi)=ffi{return self.proxy_core_tun.start_with(cfg,endpoints,cancel,ffi);}
            }
            return Err(CoreError::BackendUnavailable("selected core TUN engine on this platform/build"));
        }
        #[cfg(windows)]
        crash_log::watch_exceptions();
        log::info!("[tun] preparing {:?}", cfg.tun.engine);
        let name = match cfg.tun.engine {
            config::TunEngine::Tun2socks => "tun2socks",
            config::TunEngine::Zeptun => "zeptun",
            config::TunEngine::Hev => "hev",
            config::TunEngine::Mihomo => "mihomo",
            config::TunEngine::MetaSingTun => "metacubex-sing-tun",
            config::TunEngine::Xray => "xray",
            config::TunEngine::SingBox => "sing-box",
        };
        log::info!("[tun:{name}] starting: interface={}, mtu={}, socks={:?}",
            cfg.tun.name, cfg.tun.mtu, endpoints.socks);
        let result = (|| {
            // HEV may still be leaving its previous run after a bounded stop.
            // Do not let another engine reuse its device or routes until cleanup
            // has completed, even when the next engine is not HEV.
            #[cfg(feature = "hev")]
            self.hev.wait_for_cleanup()?;
            if cancel.is_some_and(fcae_runtime::backend::CancelToken::is_cancelled) {
                return Err(CoreError::Internal("TUN start cancelled (session is stopping)".into()));
            }
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            crash_log::record(match cfg.tun.engine {
                config::TunEngine::Tun2socks => "tun2socks: starting\n",
                config::TunEngine::Zeptun => "zeptun: starting\n",
                config::TunEngine::Hev => "hev: starting\n",
                config::TunEngine::Mihomo => "mihomo: starting\n",
                config::TunEngine::MetaSingTun => "metacubex-sing-tun: starting\n",
                config::TunEngine::Xray => "xray: starting\n",
                config::TunEngine::SingBox => "sing-box: starting\n",
            });
            let result = match cfg.tun.engine {
                config::TunEngine::Tun2socks => self.t2s_start(cfg, endpoints),
                config::TunEngine::Zeptun => self.zeptun_start(cfg, endpoints, cancel),
                config::TunEngine::Hev => self.hev_start(cfg, endpoints),
                _=>Err(CoreError::BackendUnavailable("selected core TUN engine")),
            };
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            crash_log::record(match (cfg.tun.engine, result.is_ok()) {
                (config::TunEngine::Tun2socks, true) => "tun2socks: started\n",
                (config::TunEngine::Tun2socks, false) => "tun2socks: start failed\n",
                (config::TunEngine::Zeptun, true) => "zeptun: started\n",
                (config::TunEngine::Zeptun, false) => "zeptun: start failed\n",
                (config::TunEngine::Hev, true) => "hev: started\n",
                (config::TunEngine::Mihomo, true) => "mihomo: started\n",
                (config::TunEngine::MetaSingTun, true) => "metacubex-sing-tun: started\n",
                (config::TunEngine::Xray, true) => "xray: started\n",
                (config::TunEngine::SingBox, true) => "sing-box: started\n",
                (config::TunEngine::Hev, false) => "hev: start failed\n",
                (config::TunEngine::Mihomo, false) => "mihomo: start failed\n",
                (config::TunEngine::MetaSingTun, false) => "metacubex-sing-tun: start failed\n",
                (config::TunEngine::Xray, false) => "xray: start failed\n",
                (config::TunEngine::SingBox, false) => "sing-box: start failed\n",
            });
            result
        })();
        match &result {
            Ok(()) => {
                *LOGGED_TUN_ENGINE.lock() = Some(cfg.tun.engine);
                log::info!("[tun:{name}] started");
            }
            Err(error) => log::error!("[tun:{name}] start failed: {error}"),
        }
        result
    }

}

impl TunBridge for TunEngines {
    fn start(&self, cfg: &config::SessionConfig, endpoints: &fcae_runtime::backend::Endpoints) -> Result<(), CoreError> {
        self.start_inner(cfg, endpoints, None)
    }

    fn start_cancellable(&self, cfg: &config::SessionConfig, endpoints: &fcae_runtime::backend::Endpoints, cancel: &fcae_runtime::backend::CancelToken) -> Result<(), CoreError> {
        self.start_inner(cfg, endpoints, Some(cancel))
    }

    fn stop(&self, timeout: std::time::Duration) {
        #[cfg(target_os="macos")]
        self.macos_ne.stop(timeout);
        #[cfg(all(feature="singbox",any(windows,target_os="linux",target_os="macos")))]
        self.flow.stop(timeout);
        #[cfg(any(windows,target_os="linux",target_os="macos",target_os="android",target_os="ios"))]
        self.proxy_core_tun.stop(timeout);
        let stopping = { LOGGED_TUN_ENGINE.lock().take() };
        if let Some(engine) = stopping {
            let name = match engine {
                config::TunEngine::Tun2socks => "tun2socks",
                config::TunEngine::Zeptun => "zeptun",
                config::TunEngine::Hev => "hev",
            config::TunEngine::Mihomo => "mihomo",
            config::TunEngine::MetaSingTun => "metacubex-sing-tun",
            config::TunEngine::Xray => "xray",
            config::TunEngine::SingBox => "sing-box",
            };
            log::info!("[tun:{name}] stopping");
        }
        #[cfg(feature = "tun")]
        self.t2s.stop(timeout);
        #[cfg(feature = "zeptun")]
        self.zeptun.stop(timeout);
        #[cfg(feature = "hev")]
        self.hev.stop(timeout);
        #[cfg(feature="singbox")]
        self.destinations.stop();
    }

    fn reclaim(&self,timeout:std::time::Duration) {
        self.stop(timeout);
        #[cfg(all(feature="singbox",any(windows,target_os="linux",target_os="macos")))]
        self.flow.reclaim(timeout);
        #[cfg(any(windows,target_os="linux",target_os="macos",target_os="android",target_os="ios"))]
        self.proxy_core_tun.reclaim(timeout);
    }

    fn abort(&self) {
        #[cfg(feature="singbox")]
        self.destinations.stop();
        #[cfg(target_os="macos")]
        self.macos_ne.abort();
        #[cfg(all(feature="singbox",any(windows,target_os="linux",target_os="macos")))]
        self.flow.abort();
        #[cfg(any(windows,target_os="linux",target_os="macos",target_os="android",target_os="ios"))]
        self.proxy_core_tun.abort();
        #[cfg(feature = "tun")]
        self.t2s.abort();
        #[cfg(feature = "zeptun")]
        self.zeptun.abort();
        #[cfg(feature = "hev")]
        self.hev.abort();
    }

    fn check_health(&self, cfg: &config::SessionConfig) -> Result<(), CoreError> {
        #[cfg(feature="singbox")]
        if fcae_runtime::destination_routing::uses_shared_stage(cfg){self.destinations.check_health()?;}
        #[cfg(target_os="macos")]
        if cfg.uses_macos_ne(){return self.macos_ne.check_health(cfg);}
        #[cfg(all(feature="singbox",any(windows,target_os="linux",target_os="macos")))]
        if cfg.tun.engine==config::TunEngine::SingBox {return self.flow.check_health(cfg);}
        #[cfg(any(windows,target_os="linux",target_os="macos"))]
        if matches!(cfg.tun.engine,config::TunEngine::Xray|config::TunEngine::Mihomo|config::TunEngine::MetaSingTun){return self.proxy_core_tun.check_health(cfg);}
        #[cfg(any(target_os="android",target_os="ios"))]
        if matches!(cfg.tun.engine,config::TunEngine::SingBox|config::TunEngine::Xray|config::TunEngine::Mihomo|config::TunEngine::MetaSingTun){return self.proxy_core_tun.check_health(cfg);}
        match cfg.tun.engine {
            #[cfg(feature = "tun")]
            config::TunEngine::Tun2socks => self.t2s.check_health(cfg),
            #[cfg(feature = "zeptun")]
            config::TunEngine::Zeptun => self.zeptun.check_health(cfg),
            #[cfg(feature = "hev")]
            config::TunEngine::Hev => self.hev.check_health(cfg),
            #[allow(unreachable_patterns)]
            _ => Err(CoreError::Internal("selected TUN engine is unavailable".into())),
        }
    }

    fn is_running(&self) -> bool {
        #[cfg(target_os="macos")]
        if self.macos_ne.is_running(){return true;}
        #[cfg(all(feature="singbox",any(windows,target_os="linux",target_os="macos")))]
        if self.flow.is_running(){return true;}
        #[cfg(any(windows,target_os="linux",target_os="macos",target_os="android",target_os="ios"))]
        if self.proxy_core_tun.is_running(){return true;}
        #[cfg(feature = "tun")]
        {
            if self.t2s.is_running() {
                return true;
            }
        }
        #[cfg(feature = "zeptun")]
        {
            if self.zeptun.is_running() {
                return true;
            }
        }
        #[cfg(feature = "hev")]
        {
            if self.hev.is_running() {
                return true;
            }
        }
        false
    }

    fn preauthorised_fd(&self) -> Option<i32> {
        #[cfg(feature = "tun")]
        {
            if let Some(fd) = self.t2s.preauthorised_fd() {
                return Some(fd);
            }
        }
        #[cfg(feature = "zeptun")]
        {
            if let Some(fd) = self.zeptun.preauthorised_fd() {
                return Some(fd);
            }
        }
        #[cfg(feature = "hev")]
        {
            if let Some(fd) = self.hev.preauthorised_fd() {
                return Some(fd);
            }
        }
        None
    }
}

static RUNTIME: OnceCell<Runtime> = OnceCell::new();
static LAST_ERROR: Mutex<Option<CString>> = Mutex::new(None);

thread_local! {
    static TLS_LAST_ERROR: std::cell::RefCell<Option<CString>> = const { std::cell::RefCell::new(None) };
}

fn runtime() -> Result<&'static Runtime, CoreError> {
    RUNTIME.get().ok_or(CoreError::NotInitialized)
}

fn set_last_error(msg: &str) {
    let cs = CString::new(msg).ok();
    *LAST_ERROR.lock() = cs.clone();
    TLS_LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = cs;
    });
}

/// Run `f`, converting errors and panics into an [`FcaeStatus`].
///
/// Catching panics is not optional: unwinding across an `extern "C"` boundary
/// is undefined behaviour, and this library runs inside a GUI process that
/// must survive an engine bug.
fn guard<F>(what: &str, f: F) -> FcaeStatus
where
    F: FnOnce() -> Result<(), CoreError> + std::panic::UnwindSafe,
{
    match std::panic::catch_unwind(f) {
        Ok(Ok(())) => {
            set_last_error("");
            FcaeStatus::Ok
        }
        Ok(Err(e)) => {
            let msg = e.to_string();
            log::error!("[ffi] {what}: {msg}");
            set_last_error(&msg);
            e.status()
        }
        Err(_) => {
            let msg = format!("{what}: panicked");
            log::error!("[ffi] {msg}");
            set_last_error(&msg);
            FcaeStatus::Internal
        }
    }
}

/// [`guard`] for exports that return a value instead of a status: a panic is
/// logged and `fallback` returned.
fn guard_value<T>(what: &str, fallback: T, f: impl FnOnce() -> T + std::panic::UnwindSafe) -> T {
    std::panic::catch_unwind(f).unwrap_or_else(|_| {
        log::error!("[ffi] {what}: panicked");
        fallback
    })
}

/// Copy a Rust string into a fixed C buffer, always NUL-terminating and
/// truncating on a char boundary.
fn fill(buf: &mut [c_char], s: &str) {
    let cap = buf.len().saturating_sub(1);
    let mut end = s.len().min(cap);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    for (slot, b) in buf.iter_mut().zip(s.as_bytes()[..end].iter()) {
        *slot = *b as c_char;
    }
    buf[end] = 0;
}

/// Copy a Rust string into a caller-provided C buffer. The capacity includes
/// the terminating NUL, and a zero capacity is rejected by the entry point.
unsafe fn write_c_string(dst: *mut c_char, capacity: u32, value: &str) {
    let bytes = value.as_bytes();
    let len = bytes.len().min(capacity as usize - 1);
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), len);
    *dst.add(len) = 0;
}


/// Fill `out` with a fully-defaulted, correctly-stamped config.
///
/// Callers should always start from this rather than zeroing a struct, so
/// `struct_size`/`abi_version` are right and new fields get sane defaults.
///
/// # Safety
/// `out` must point to writable storage of at least `sizeof(FcaeConfig)`.
#[no_mangle]
pub unsafe extern "C" fn fcae_config_default(out: *mut FcaeConfig) -> FcaeStatus {
    if out.is_null() {
        return FcaeStatus::NullArgument;
    }
    let d = config::SessionConfig::default();
    out.write(FcaeConfig {
        struct_size: std::mem::size_of::<FcaeConfig>() as u32,
        abi_version: FCAE_ABI_VERSION,
        backend: FcaeBackend::Aether,
        protocol: FcaeProtocol::Masque,
        mode: FcaeMode::Proxy,
        scan_mode: FcaeScanMode::Balanced,
        ip_version: FcaeIpVersion::Dual,
        sys_profile: FcaeSysProfile::Auto,
        lan_sharing: false,
        quick_reconnect: d.quick_reconnect,
        socks_port: d.socks_port,
        http_port: d.http_port,
        force_peer: std::ptr::null(),
        config_path: std::ptr::null(),
        data_dir: std::ptr::null(),
        udp_buf_kb: 0,
        engine_log: FcaeEngineLog::Info,
        obfuscation: FcaeObfuscation {
            noize_profile: std::ptr::null(),
            fragment_enabled: false,
            frag_min_size: 16,
            frag_max_size: 32,
            frag_min_delay_ms: 2,
            frag_max_delay_ms: 10,
            h2_enabled: false,
            ech_enabled: false,
        },
        dns: FcaeDnsConfig {
            server: std::ptr::null(),
            mode: FcaeDnsMode::Udp,
            doh_url: std::ptr::null(),
            ip_prefer: FcaeIpVersion::V4,
            tls_groups: std::ptr::null(),
            sni: std::ptr::null(),
        },
        routing: FcaeRouting {
            rules_file: std::ptr::null(),
            rules_inline: std::ptr::null(),
        },
        zero_trust: FcaeZeroTrust {
            team_name: std::ptr::null(),
            access_token: std::ptr::null(),
            access_email: std::ptr::null(),
        },
        psiphon: FcaePsiphon {
            config_json: std::ptr::null(),
            embedded_server_list: std::ptr::null(),
            egress_region: std::ptr::null(),
            data_root_dir: std::ptr::null(),
            // 0 = let Psiphon pick a free port.
            socks_port: 0,
            http_port: 0,
        },
        tor: FcaeTor {
            mode: FcaeTorMode::Off,
            bridges: FcaeTorBridges::None,
            bind: std::ptr::null(),
            socks_port: config::DEFAULT_TOR_SOCKS_PORT,
            state_dir: std::ptr::null(),
            bridge_lines: std::ptr::null(),
            pt_path: std::ptr::null(),
        },
        tun_name: std::ptr::null(),
        tun_mtu: 0,
        tun_fd: -1,
        tor_http_port: 0,
        _reserved: [0; 1],
        tun_tcp_sndbuf: config::DEFAULT_TCP_BUFFER,
        tun_tcp_rcvbuf: config::DEFAULT_TCP_BUFFER,
        // 0 = follow the app default, which is auto-tuning OFF now.
        tun_tcp_auto_tuning: 0,
        // 0 = app default: selected TUN-engine logs stay quiet except errors.
        tun2socks_log_level: 0,
        // 0 = tun2socks: the long-tested engine stays the default.
        tun_engine: FCAE_TUN_ENGINE_TUN2SOCKS,
        aether: FcaeAether {
            ech_dns: std::ptr::null(),
            ech_domain: std::ptr::null(),
            gool_inner: std::ptr::null(),
            tls_ciphers: std::ptr::null(),
            api_address: std::ptr::null(),
            api_host: std::ptr::null(),
            api_sni: std::ptr::null(),
            exit_loc: std::ptr::null(),
            tls13_ciphers: std::ptr::null(),
            tls_key_shares: std::ptr::null(),
            tls_sigalgs: std::ptr::null(),
            tls_cert_compression: std::ptr::null(),
            tls_alps: std::ptr::null(),
            tls_trust_anchors: std::ptr::null(),
            tls_server_padding: std::ptr::null(),
            tls_verify: false,
            disable_grease: false,
            fragment_sni: false,
            enable_grease_sigalgs: false,
            enable_ech_grease: false,
            disable_ocsp_stapling: false,
            disable_sct: false,
            disable_session_ticket: false,
            disable_extension_permutation: false,
            handshake_via: std::ptr::null(),
            nat64: std::ptr::null(),
            config_dir: std::ptr::null(),
            insecure: false,
        },
        upstream_proxy: std::ptr::null(),
        firefox: FcaeFirefox {
            account_id: std::ptr::null(),
            location: std::ptr::null(),
            server: std::ptr::null(),
            transport: std::ptr::null(),
        },
        chain: FcaeChain {
            exits: [FcaeBackend::Aether; 3],
            count: 0,
            hops: std::ptr::null(),
            hop_count: 0,
        },
        core: FcaeCore {
            profile: std::ptr::null(),
            // 0 = silent. A core at info writes a line per connection, and the
            // console is worth reading only until one of them says something.
            log_level: FcaeEngineLog::Off,
            library: std::ptr::null(),
            config_ref: std::ptr::null(),
        },
    });
    FcaeStatus::Ok
}

/// Initialise the library. Idempotent; subsequent calls are no-ops that
/// return `Ok`.
///
/// # Safety
/// `options` must point to a valid, correctly-stamped [`FcaeInitOptions`].
#[no_mangle]
pub unsafe extern "C" fn fcae_init(options: *const FcaeInitOptions) -> FcaeStatus {
    let opts = options;
    guard("fcae_init", move || {
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        crash_log::init();
        config::check_init_options(opts)?;
        let opts = &*opts;
        exit_ip::reset();

        #[cfg(feature = "urnetwork")]
        fcae_bridge_tun2socks::urnetwork::set_log_callback(Some(fcae_ur_log));

        // Re-arm after a previous fcae_shutdown().
        //
        // RUNTIME is a process-wide OnceCell, so the Runtime itself (and the
        // supervisor inside it) is deliberately built only once. But
        // fcae_shutdown() detaches the log callback and the state hook, and
        // a plain early return here left them detached forever: the second
        // fcae_init() was a no-op, so the UI's state_cb never fired again and
        // the app sat on "Disconnected"/"Establishing" no matter what the
        // session actually did. Re-attach the host's callbacks instead.
        if let Some(rt) = RUNTIME.get() {
            logger::install(opts.log_cb, opts.user_data, opts.max_log_level);
            rt.telemetry.set_state_hook(state_hook(opts));
            return Ok(());
        }

        let telemetry = Arc::new(TelemetryCell::new());

        logger::install(opts.log_cb, opts.user_data, opts.max_log_level);
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        crash_log::announce();

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        fcae_runtime::unix_tun::recover();

        // Forward state transitions to the host callback, so a UI can react
        // on the edge instead of polling telemetry every frame.
        telemetry.set_state_hook(state_hook(opts));

        // Discover the LAN IP off the critical path.
        {
            let t = telemetry.clone();
            std::thread::spawn(move || t.set_lan_ip(telemetry::detect_lan_ip()));
        }

        // Register backends.
        #[cfg(feature = "aether")]
        fcae_bridge_aether::register();
        #[cfg(feature = "psiphon")]
        fcae_bridge_psiphon::register();
        #[cfg(feature = "firefox")]
        fcae_firefox_bridge::register();
        #[cfg(feature = "xray")]
        fcae_bridge_xray::register();
        #[cfg(feature = "singbox")]
        fcae_bridge_singbox::register();
        #[cfg(feature = "mihomo")]
        fcae_bridge_mihomo::register();
        #[cfg(feature = "urnetwork")]
        fcae_bridge_tun2socks::urnetwork::register();

        #[cfg(any(feature = "tun", feature = "zeptun", feature = "hev"))]
        let engines = Arc::new(TunEngines {
            #[cfg(any(windows,target_os="linux",target_os="macos",target_os="android",target_os="ios"))]
            proxy_core_tun:fcae_runtime::proxy_core_tun::ProxyCoreTunBridge::new(),
            #[cfg(feature="singbox")]
            destinations:fcae_bridge_singbox::destination_routing::DestinationRouter::new(),
            #[cfg(target_os="macos")]
            macos_ne:macos_app_routing::MacNeBridge::new(),
            #[cfg(all(feature="singbox",any(windows,target_os="linux",target_os="macos")))]
            flow:fcae_bridge_singbox::app_routing::FlowTunBridge::new(),
            #[cfg(feature = "tun")]
            t2s: Arc::new(fcae_bridge_tun2socks::Tun2SocksBridge::new()),
            #[cfg(feature = "zeptun")]
            zeptun: Arc::new(fcae_bridge_zeptun::ZeptunBridge::new()),
            #[cfg(feature = "hev")]
            hev: Arc::new(fcae_bridge_hev_socks5_tunnel::HevSocks5TunnelBridge::new()),
        });

        #[cfg(any(feature = "tun", feature = "zeptun", feature = "hev"))]
        let tun_bridge: Arc<dyn TunBridge> = engines.clone();
        #[cfg(not(any(feature = "tun", feature = "zeptun", feature = "hev")))]
        let tun_bridge: Arc<dyn TunBridge> = Arc::new(fcae_runtime::session::NullTunBridge);

        let supervisor = Supervisor::new(
            telemetry.clone(),
            SupervisorConfig {
                tun_bridge,
                #[cfg(feature = "tun")]
                is_privileged: fcae_runtime::privilege::is_privileged,
                #[cfg(not(feature = "tun"))]
                is_privileged: || false,
                ..Default::default()
            },
        );

        let _ = RUNTIME.set(Runtime {
            supervisor,
            telemetry,
            #[cfg(any(feature = "tun", feature = "zeptun", feature = "hev"))]
            engines,
        });

        log::info!("[ffi] fcae initialised (abi v{FCAE_ABI_VERSION})");
        Ok(())
    })
}

fn sponsor_proxy_for(config: &config::SessionConfig) -> Option<String> {
    let (scheme, port) = if !config.chain.is_empty() {
        if config.exit_backend() == FcaeBackend::Psiphon {
            ("socks5h", config.psiphon.socks_port)
        } else if config.socks_port != 0 {
            ("socks5h", config.socks_port)
        } else {
            ("http", config.http_port)
        }
    } else if config.backend == FcaeBackend::Psiphon {
        ("socks5h", config.psiphon.socks_port)
    } else if config.tor.is_exit() {
        let port = config
            .tor
            .bind
            .as_deref()
            .and_then(|bind| bind.parse::<std::net::SocketAddr>().ok())
            .map(|address| address.port())
            .unwrap_or(0);
        ("socks5h", port)
    } else if config.socks_port != 0 {
        ("socks5h", config.socks_port)
    } else {
        ("http", config.http_port)
    };

    (port != 0).then(|| format!("{scheme}://127.0.0.1:{port}"))
}

#[no_mangle]
pub extern "C" fn fcae_ui_diagnostic(event: u32, value: u32) {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        // The elevated child can fail before fcae_init installs the logger.
        if event == 8 { crash_log::init(); }
        let message = match event {
            0 => format!("[ui] TUN engine selected: {value}"),
            1 => format!("[ui] connect clicked: mode={} TUN engine={}", value >> 16, value & 0xffff),
            2 => "[ui] requesting administrator elevation".to_string(),
            3 => format!("[ui] elevated process launched: pid={value}; waiting for initialized UI; shared diagnostic log: deps/logs.txt (or per-user log fallback)"),
            4 => format!("[ui] administrator elevation failed: Windows error {value}"),
            5 => "[ui] normal shutdown requested".to_string(),
            6 => format!("[ui] elevated handoff from pid={value}"),
            7 => format!("[ui] elevated handoff wait result=0x{value:08X} (0=parent exited, 0x102=timeout)"),
            8 => format!("[ui] Windows GUI startup: pid={value}"),
            9 => format!("[ui] administrator handoff confirmed: pid={value}; original window will close"),
            10 => format!("[ui] administrator child exited before handoff: exit code 0x{value:08X}"),
            11 => format!("[ui] administrator handoff not confirmed: wait result 0x{value:08X}"),
            12 => format!("[ui] administrator handoff event failed: Windows error {value}"),
            13 => format!("[ui] initialized administrator UI ready: pid={value}"),
            _ => return,
        };
        crash_log::record_log(&message);
        #[cfg(windows)]
        if event == 0 || (event == 1 && value >> 16 == 1) {
            crash_log::watch_exceptions();
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let _ = (event, value);
}

/// Start a session.
///
/// # Safety
/// `config` must point to a valid, correctly-stamped [`FcaeConfig`].
#[no_mangle]
pub unsafe extern "C" fn fcae_start(cfg: *const FcaeConfig) -> FcaeStatus {
    fcae_start_with_app_routing(cfg,std::ptr::null())
}

/// Start with an immutable desktop app-policy JSON snapshot. NULL uses the
/// latest requested draft. The caller owns both input buffers for this call.
/// # Safety
/// cfg must be a readable FcaeConfig; routing must be NULL or NUL-terminated UTF-8.
#[no_mangle]
pub unsafe extern "C" fn fcae_start_with_app_routing(cfg:*const FcaeConfig,routing:*const c_char)->FcaeStatus {
    guard("fcae_start_with_app_routing", move || {
        let parsed = config::parse(cfg)?;
        start_parsed_session(parsed, routing)
    })
}

// Shared by normal starts and retained Auto attempts. `routing` remains valid
// for this synchronous call and is copied before the session worker starts.
unsafe fn start_parsed_session(mut parsed: config::SessionConfig, routing: *const c_char) -> Result<(), CoreError> {
        let rt = runtime()?;
        if parsed.destinations.is_some(){
            if !fcae_destination_routing_available(){return Err(CoreError::BackendUnavailable("destination routing requires embedded sing-box and a packet/flow bridge"));}
            if parsed.mode!=FcaeMode::Tun{return Err(CoreError::InvalidConfig("destination split routing requires VPN/TUN mode".into()));}
        }
        let policy=if routing.is_null(){fcae_runtime::desktop_flow_routing::snapshot()}else{
            let text=CStr::from_ptr(routing).to_str().map_err(|e|CoreError::InvalidConfig(e.to_string()))?;
            if text.len()>65536{return Err(CoreError::InvalidConfig("application policy exceeds 64 KiB".into()));}
            let value=serde_json::from_str(text).map_err(|e|CoreError::InvalidConfig(format!("app routing JSON: {e}")))?;
            fcae_runtime::desktop_flow_routing::parse(&value)?
        };
        if policy.is_some(){
            // Xray finds the owner of a flow on Windows and Linux.
            let splits=matches!(parsed.tun.engine,config::TunEngine::SingBox|config::TunEngine::Mihomo|config::TunEngine::MetaSingTun)||(cfg!(any(windows,target_os="linux"))&&parsed.tun.engine==config::TunEngine::Xray);
            if policy.as_ref().is_some_and(|policy|policy.provider!="macos_ne") && !splits{return Err(CoreError::InvalidConfig(if cfg!(any(windows,target_os="linux")){"Select sing-box, Mihomo, sing-tun or Xray for per-app split tunneling"}else{"Select sing-box, Mihomo or sing-tun for per-app split tunneling"}.into()));}

            let provider_available=if policy.as_ref().is_some_and(|policy|policy.provider=="macos_ne"){fcae_app_routing_macos_ne_available()}else{fcae_app_routing_flow_available()};
            if !provider_available{return Err(CoreError::BackendUnavailable("requested desktop application routing provider"));}
            if parsed.mode!=FcaeMode::Tun{return Err(CoreError::InvalidConfig("desktop per-app routing requires TUN mode, not proxy mode".into()));}
        }
        fcae_runtime::desktop_flow_routing::submitted(policy.as_ref());
        parsed.app_routing=policy;
        log::info!("[session] configuration accepted: backend={:?}, mode={:?}, TUN engine={:?}",
            parsed.backend, parsed.mode, parsed.tun.engine);

        // Hand the Android descriptor to the bridge before the session runs.
        //
        // In proxy mode the TUN bridge must stay completely out of the way, so
        // any descriptor left over from an earlier TUN session is dropped
        // here. Otherwise the stale fd kept the bridge looking "armed": the
        // supervisor saw a pre-authorised fd and a proxy-only run could still
        // reach into tun2socks.
        #[cfg(any(feature = "tun", feature = "zeptun", feature = "hev"))]
        match (parsed.mode, parsed.tun.fd) {
            (fcae_abi::FcaeMode::Tun, Some(fd)) => rt.engines.set_android_fd(fd),
            (fcae_abi::FcaeMode::Tun, None) => {}
            (fcae_abi::FcaeMode::Proxy, _) => rt.engines.clear_android_fd(),
        }

        let sponsor_proxy = sponsor_proxy_for(&parsed);
        exit_ip::reset();
        rt.supervisor.start(parsed)?;
        log::info!("[session] worker started");
        fcae_sponsor::set_proxy(sponsor_proxy);
        fcae_sponsor::set_connected(false);
        Ok(())

}

/// Cancel the session and abort TUN descriptors without waiting for native
/// shutdown or routes/DNS restoration. Full cleanup runs on the session worker;
/// reconnect remains gated until the background reaper joins that worker.
#[no_mangle]
pub extern "C" fn fcae_stop() -> FcaeStatus {
    guard("fcae_stop", || {
        let rt = runtime()?;
        exit_ip::reset();
        let result = rt.supervisor.stop();
        fcae_sponsor::set_connected(false);
        fcae_sponsor::set_proxy(None);
        result
    })
}

/// Cancel and abort owned TUN descriptors without joining the session.
/// The host must also close its own VPN descriptor. Full native and OS cleanup
/// runs on the session worker, not this caller. Follow with `fcae_stop()` to
/// arrange reaping. Idempotent; repeated calls do not repeat descriptor abort.
#[no_mangle]
pub extern "C" fn fcae_stop_begin() -> FcaeStatus {
    guard("fcae_stop_begin", || {
        exit_ip::reset();
        runtime()?.supervisor.begin_stop();
        fcae_sponsor::set_connected(false);
        fcae_sponsor::set_proxy(None);
        Ok(())
    })
}

/// Bring the TUN data plane down without cancelling the session or backend.
#[no_mangle]
pub extern "C" fn fcae_pause_tun() -> FcaeStatus {
    guard("fcae_pause_tun", || {
        runtime()?.supervisor.pause_tun();
        Ok(())
    })
}

/// Re-raise TUN on a live paused session. The host must publish a fresh
/// descriptor first (`fcae_set_tun_fd` or the fd provider).
#[no_mangle]
pub extern "C" fn fcae_resume_tun() -> FcaeStatus {
    guard("fcae_resume_tun", || runtime()?.supervisor.resume_tun())
}

/// True while a session is alive and its TUN data plane is paused.
#[no_mangle]
pub extern "C" fn fcae_tun_paused() -> bool {
    guard_value("fcae_tun_paused", false, || RUNTIME.get().is_some_and(|rt| rt.supervisor.tun_is_paused()))
}

/// True while a session is active.
#[no_mangle]
pub extern "C" fn fcae_is_running() -> bool {
    guard_value("fcae_is_running", false, || RUNTIME.get().is_some_and(|rt| rt.supervisor.is_running()))
}

/// Detect the local IPv4 address selected by the default route without sending traffic.
#[no_mangle]
pub unsafe extern "C" fn fcae_detect_lan_ip(
    out: *mut c_char,
    capacity: u32,
) -> FcaeStatus {
    guard("fcae_detect_lan_ip", move || {
        if out.is_null() || capacity == 0 {
            return Err(CoreError::NullArgument("out"));
        }
        let ip = telemetry::detect_lan_ip();
        let bytes = ip.as_bytes();
        let len = bytes.len().min(capacity as usize - 1);
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out.cast::<u8>(), len);
        *out.add(len) = 0;
        Ok(())
    })
}

/// Fetch the public exit addresses (IPv4 and IPv6) and country for the Home IP card.
///
/// The lookup runs in the core (`fcae_runtime::exit_ip`). This is the blocking
/// compatibility entry point; the shared UI uses `fcae_poll_exit_ip` instead.
/// Blocking for up to five seconds -- never call it from the render thread.
///
/// On `FCAE_OK` `out_ip` holds the IPv4 address (empty when the network has
/// no v4 route), `out_ip6` the IPv6 address (empty when there is no v6 route),
/// and `out_cc` the ISO 3166-1 alpha-2 code (empty when the response carries
/// none); all buffers are NUL-terminated when their capacity is non-zero.
///
/// # Safety
/// `out_ip`, `out_ip6` and `out_cc` must be `ip_cap`, `ip6_cap` and `cc_cap`
/// writable bytes respectively; each capacity must be at least 1.
#[no_mangle]
pub unsafe extern "C" fn fcae_fetch_exit_ip(
    out_ip: *mut c_char,
    ip_cap: u32,
    out_ip6: *mut c_char,
    ip6_cap: u32,
    out_cc: *mut c_char,
    cc_cap: u32,
) -> FcaeStatus {
    guard("fcae_fetch_exit_ip", move || {
        if out_ip.is_null() || ip_cap == 0 {
            return Err(CoreError::NullArgument("out_ip"));
        }
        if out_ip6.is_null() || ip6_cap == 0 {
            return Err(CoreError::NullArgument("out_ip6"));
        }
        if out_cc.is_null() || cc_cap == 0 {
            return Err(CoreError::NullArgument("out_cc"));
        }
        let rt = runtime()?;
        let route = rt.supervisor.route_snapshot();
        let attached = route.connected || route.starting || route.listener.is_some();
        let proxy = if attached {
            let (listener, socks) = route.listener.ok_or_else(|| {
                CoreError::StartFailed(
                    "the session has no final proxy listener yet; wait for it to come up".into(),
                )
            })?;
            Some(exit_ip::ExitIpProxy { listener, socks })
        } else {
            // The legacy blocking entry point retains its explicit direct
            // behavior only when there is genuinely no session attached.
            None
        };
        let info = exit_ip::fetch_blocking_through(proxy)
            .map_err(|e| CoreError::Internal(e.to_string()))?;
        let current = rt.supervisor.route_snapshot();
        if current.generation != route.generation
            || current.listener != route.listener
            || current.connected != route.connected
            || current.starting != route.starting
        {
            return Err(CoreError::StartFailed(
                "the session route changed during the exit-IP lookup".into(),
            ));
        }
        write_c_string(out_ip, ip_cap, &info.ip4);
        write_c_string(out_ip6, ip6_cap, &info.ip6);
        write_c_string(out_cc, cc_cap, &info.country);
        Ok(())
    })
}

/// Poll the one shared exit-IP snapshot without blocking the render thread.
///
/// `show_real` enables the disconnected-real-IP lookup only while there is no
/// session starting or connected. Connected lookups always use the active
/// final listener. The returned state is one of `FCAE_EXIT_IP_*`. Address and
/// country buffers contain the last successful answer for the same route while
/// a lookup is loading or failed; they are empty when there is no such answer
/// or when the disconnected real-IP display is hidden.
///
/// # Safety
/// All output pointers must be writable; each string capacity must be at least
/// one byte. `generation` and `state` must be writable as well.
#[no_mangle]
pub unsafe extern "C" fn fcae_poll_exit_ip(
    generation: *mut u64,
    state: *mut u32,
    show_real: bool,
    out_ip: *mut c_char,
    ip_cap: u32,
    out_ip6: *mut c_char,
    ip6_cap: u32,
    out_cc: *mut c_char,
    cc_cap: u32,
) -> FcaeStatus {
    guard("fcae_poll_exit_ip", move || {
        if generation.is_null() || state.is_null() {
            return Err(CoreError::NullArgument("generation/state"));
        }
        if out_ip.is_null() || ip_cap == 0 || out_ip6.is_null() || ip6_cap == 0
            || out_cc.is_null() || cc_cap == 0
        {
            return Err(CoreError::NullArgument("exit IP output buffer"));
        }
        let rt = runtime()?;
        let poll = exit_ip::poll(&rt.supervisor.route_snapshot(), show_real);
        *generation = poll.generation;
        *state = poll.state;
        // The cache owns route/privacy invalidation. Marshall its snapshot for
        // every query state so a same-route refresh does not blank the last
        // known flag and addresses while the new lookup is in flight.
        let info = poll.info;
        write_c_string(out_ip, ip_cap, &info.ip4);
        write_c_string(out_ip6, ip6_cap, &info.ip6);
        write_c_string(out_cc, cc_cap, &info.country);
        Ok(())
    })
}

/// Request a fresh lookup on the next `fcae_poll_exit_ip` call.
#[no_mangle]
pub extern "C" fn fcae_refresh_exit_ip() -> FcaeStatus {
    guard("fcae_refresh_exit_ip", || {
        runtime()?;
        exit_ip::refresh();
        Ok(())
    })
}

/// Write the current telemetry snapshot into `out`.
///
/// # Safety
/// `out` must point to a valid, correctly-stamped [`FcaeTelemetry`].
#[no_mangle]
pub unsafe extern "C" fn fcae_get_telemetry(out: *mut FcaeTelemetry) -> FcaeStatus {
    guard("fcae_get_telemetry", move || {
        let rt = runtime()?;
        let out = out.as_mut().ok_or(CoreError::NullArgument("out"))?;
        if out.abi_version != FCAE_ABI_VERSION
            || out.struct_size as usize != std::mem::size_of::<FcaeTelemetry>()
        {
            return Err(CoreError::AbiMismatch("FcaeTelemetry".into()));
        }

        let s = rt.telemetry.snapshot();
        out.state = s.state;
        out.backend = s.backend;
        out.active_mode = s.mode;
        out.lan_enabled = s.lan_enabled;
        out.rtt_ms = s.counters.rtt_ms;
        out.rx_bytes_sec = s.counters.rx_bytes_sec;
        out.tx_bytes_sec = s.counters.tx_bytes_sec;
        out.total_rx = s.counters.total_rx;
        out.total_tx = s.counters.total_tx;
        out.uptime_secs = s.uptime_secs;
        out.reconnect_count = s.reconnect_count;
        fill(&mut out.connected_peer, &s.connected_peer);
        fill(&mut out.lan_ip, &s.lan_ip);
        fill(&mut out.status_message, &s.status_message);
        fill(&mut out.last_error, &s.last_error);
        Ok(())
    })
}

/// The listener a live session can be exercised through, if one is up.
///
/// A route test behind a live tunnel does not start an engine of its own and
/// does not raise a TUN: it sends one request through the listener this returns,
/// which is the tunnel the user is already using. That is why nothing in this
/// path can pull a TUN down -- there is no second TUN to pull down, and no
/// second engine whose teardown could retire the live session's job.
///
/// Writes "ip:port" into `out` and answers true when a connected session is
/// publishing a listener. `socks` receives true for a SOCKS5 listener and false
/// for an HTTP CONNECT one, so the caller knows which handshake to speak.
///
/// `starting` separates the two ways there can be no listener, because the caller
/// has to do something different for each:
///
/// * `false` -- nothing is connected. A test may start its own engine and time
///   the candidate, which is the only way to measure a route that is not up.
/// * true -- a session is in the slot but has not published a listener yet. A
///   test must not start anything: the user is connecting, and a second engine
///   beside that session is exactly what the "no TUN for a test" rule forbids.
///   The caller should refuse the press and say the tunnel is still coming up.
///
/// `starting` may be NULL when the caller does not care.
///
/// # Safety
/// `out` must be NULL or `cap` writable bytes; `socks` and `starting` must be
/// NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn fcae_session_listener(
    out: *mut c_char, cap: u32, socks: *mut bool, starting: *mut bool,
) -> bool {
    guard_value("live listener", false, || {
        let rt = match runtime() { Ok(rt) => rt, Err(_) => return false };
        if !starting.is_null() { unsafe { *starting = false; } }
        match live_session_listener(rt) {
            LiveListener::Up { listener, socks: is_socks } => {
                if !out.is_null() && cap != 0 {
                    let text = listener.to_string();
                    let bytes = text.as_bytes();
                    if bytes.len() + 1 > cap as usize { return false; }
                    unsafe {
                        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out as *mut u8, bytes.len());
                        *out.add(bytes.len()) = 0;
                    }
                }
                if !socks.is_null() { unsafe { *socks = is_socks; } }
                true
            }
            LiveListener::Starting => {
                if !starting.is_null() { unsafe { *starting = true; } }
                false
            }
            LiveListener::None => false,
        }
    })
}

/// Supply a host-owned VPN data-plane descriptor.
///
/// On iOS this must come from a public packet-flow adapter; do not extract a
/// private descriptor from NEPacketTunnelFlow. The host owns routes and DNS.
///
/// The library **dups** this descriptor and closes only its own copy, so the
/// JVM's `ParcelFileDescriptor` remains the sole owner — this is what removes
/// the Bionic double-close abort that the subprocess design suffered from.
#[no_mangle]
pub extern "C" fn fcae_set_tun_fd(fd: i32) -> FcaeStatus {
    guard("fcae_set_tun_fd", move || {
        let _rt = runtime()?;
        #[cfg(any(feature = "tun", feature = "zeptun", feature = "hev"))]
        _rt.engines.set_android_fd(fd);
        #[cfg(not(any(feature = "tun", feature = "zeptun", feature = "hev")))]
        let _ = fd;
        Ok(())
    })
}

/// Install a callback that creates the TUN device on demand.
///
/// Without this the host must call `fcae_set_tun_fd` up front, which means
/// `VpnService.Builder.establish()` runs *before* the backend has connected:
/// the system routes are live while the tunnel is still dialling, so the
/// backend's own traffic survives only as long as the protect hook catches
/// every socket, and anything missed loops back into our own tunnel.
///
/// With a provider installed the interface is created only once a backend has
/// reported a live SOCKS endpoint. The callback returns a file descriptor, or
/// a negative value if the interface could not be established. The host keeps
/// ownership of the descriptor; the library dups what it needs. Pass NULL to
/// clear.
#[no_mangle]
pub extern "C" fn fcae_set_tun_fd_provider(
    provider: Option<unsafe extern "C" fn() -> std::ffi::c_int>,
) -> FcaeStatus {
    guard("fcae_set_tun_fd_provider", move || {
        let _rt = runtime()?;
        #[cfg(feature = "tun")]
        _rt.engines.set_fd_provider(provider);
        #[cfg(not(feature = "tun"))]
        let _ = provider;
        Ok(())
    })
}

/// True if the process can create a TUN device (admin/root).
///
/// OR-ed across every TUN bridge linked into this build: a Windows release may
/// carry `zeptun` or `hev` without `tun`, and each of those raises its adapter
/// with the same admin gate. The probe lives in `fcae_runtime::privilege` and
/// answers for the whole build. Consulting one bridge would let the C++ frontend
/// skip its elevation prompt, after which the bridge refuses to create the
/// device and the session fails with no visible cause.
#[no_mangle]
pub extern "C" fn fcae_is_privileged() -> bool {
    guard_value("fcae_is_privileged", false, is_privileged)
}

/// Register an app-owned, signed macOS NetworkExtension host. This must occur
/// before sessions are started. The callback/context must remain valid until
/// all sessions and the runtime have shut down; callbacks run on workers.
/// # Safety
/// The callback must honor the bounded output buffer, be thread-safe, and not
/// unwind across the ABI. Do not replace it while a session/maintenance task runs.
#[no_mangle]
pub unsafe extern "C" fn fcae_app_routing_register_macos_ne(callback:Option<unsafe extern "C" fn(*const c_char,*mut c_char,u32,*mut c_void)->bool>,context:*mut c_void){
    #[cfg(target_os="macos")]
    macos_app_routing::register(callback,context);
    #[cfg(not(target_os="macos"))]
    {let _=(callback,context);}
}
#[no_mangle]
pub extern "C" fn fcae_app_routing_macos_ne_available()->bool{
    #[cfg(all(target_os="macos",any(feature="tun",feature="zeptun",feature="hev")))]
    {macos_app_routing::available()}
    #[cfg(not(all(target_os="macos",any(feature="tun",feature="zeptun",feature="hev"))))]
    {false}
}

/// Whether this build can enforce destination rules on captured VPN traffic.
#[no_mangle]
pub extern "C" fn fcae_destination_routing_available()->bool{
    #[cfg(all(feature="singbox",any(feature="tun",feature="zeptun",feature="hev")))]
    {fcae_bridge_tun2socks::is_supported()}
    #[cfg(not(all(feature="singbox",any(feature="tun",feature="zeptun",feature="hev"))))]
    {false}
}
/// Validate without opening sockets, resolving names, installing routes or logging targets.
/// # Safety
/// text must be NUL-terminated UTF-8; output must have capacity writable bytes.
#[no_mangle]
pub unsafe extern "C" fn fcae_destination_rules_validate(text:*const c_char,output:*mut c_char,capacity:u32)->FcaeStatus{
    guard("fcae_destination_rules_validate",||{
        if text.is_null()||output.is_null()||capacity<256{return Err(CoreError::NullArgument("destination rule buffers"));}
        *output=0;
        let result=CStr::from_ptr(text).to_str().map_err(|error|CoreError::InvalidConfig(error.to_string())).and_then(|text|fcae_runtime::destination_routing::Policy::parse(text).map(|_|()));
        if let Err(error)=&result{let message=error.to_string();let mut length=message.len().min(capacity as usize-1);while !message.is_char_boundary(length){length-=1;}std::ptr::copy_nonoverlapping(message.as_ptr(),output.cast(),length);*output.add(length)=0;}
        result
    })
}

/// Captured-flow library availability, not an enforcement acknowledgement.
#[no_mangle]
pub extern "C" fn fcae_app_routing_flow_available()->bool {
    #[cfg(all(any(feature="singbox",feature="mihomo"),any(windows,target_os="linux",target_os="macos")))]
    {fcae_bridge_tun2socks::is_supported()}
    #[cfg(not(all(any(feature="singbox",feature="mihomo"),any(windows,target_os="linux",target_os="macos"))))]
    {false}
}

/// App-owned userspace routing operation.
/// # Safety
/// request must be NUL terminated; out must have capacity bytes; active, if non-NULL,
/// must point to writable bool storage.
#[no_mangle]
pub unsafe extern "C" fn fcae_app_routing_request(
    request: *const c_char, out: *mut c_char, capacity: u32, active: *mut bool,
) -> FcaeStatus {
    guard("fcae_app_routing_request", || {
        if request.is_null() || out.is_null() { return Err(CoreError::NullArgument("request/out")); }
        if capacity < 4096 { return Err(CoreError::InvalidConfig("routing output buffer needs 4096 bytes".into())); }
        let request = CStr::from_ptr(request).to_str().map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        #[cfg(target_os="macos")]
        let special=serde_json::from_str::<serde_json::Value>(request).ok().and_then(|value|value["action"].as_str().and_then(|action|macos_app_routing::maintenance(action,fcae_is_running())));
        #[cfg(not(target_os="macos"))]
        let special:Option<String>=None;
        let result = special.unwrap_or_else(||fcae_runtime::desktop_app_routing::request(request));
        let value: serde_json::Value = serde_json::from_str(&result).map_err(|e| CoreError::Internal(e.to_string()))?;
        let message = value["message"].as_str().unwrap_or("Routing operation returned no status");
        let mut size = message.len().min(capacity as usize - 1);
        while !message.is_char_boundary(size) { size -= 1; }
        std::ptr::copy_nonoverlapping(message.as_ptr(), out.cast(), size);
        *out.add(size) = 0;
        if !active.is_null() { *active = value["active"].as_bool().unwrap_or(false); }
        if value["ok"].as_bool() != Some(true) { return Err(CoreError::InvalidConfig(message.to_owned())); }
        Ok(())
    })
}

fn is_privileged() -> bool {
    // The shared probe is identical to every bridge's old private copy; one
    // call answers for the whole build.
    #[cfg(any(feature = "tun", feature = "zeptun", feature = "hev"))]
    {
        fcae_runtime::privilege::is_privileged()
    }
    #[cfg(not(any(feature = "tun", feature = "zeptun", feature = "hev")))]
    {
        false
    }
}

/// Message for the most recent failing call on this thread.
///
/// The returned pointer is owned by the library and stays valid until the
/// calling thread issues its next failing call.
#[no_mangle]
pub extern "C" fn fcae_last_error() -> *const c_char {
    static EMPTY: &CStr = c"";
    TLS_LAST_ERROR.with(|cell| {
        let borrow = cell.borrow();
        match borrow.as_ref() {
            Some(s) => s.as_ptr(),
            None => {
                drop(borrow);
                match LAST_ERROR.lock().as_ref() {
                    Some(s) => {
                        let clone = s.clone();
                        let ptr = clone.as_ptr();
                        *cell.borrow_mut() = Some(clone);
                        ptr
                    }
                    None => EMPTY.as_ptr(),
                }
            }
        }
    })
}

/// Safely copy the last error message into caller-provided buffer `buf` of size `buf_len`.
/// Returns the number of bytes copied (including terminating NUL byte) or 0 if empty / invalid.
#[no_mangle]
pub extern "C" fn fcae_last_error_copy(buf: *mut c_char, buf_len: usize) -> usize {
    if buf.is_null() || buf_len == 0 {
        return 0;
    }
    let guard = LAST_ERROR.lock();
    let src_bytes = match guard.as_ref() {
        Some(s) => s.as_bytes_with_nul(),
        None => b"\0",
    };
    let copy_len = std::cmp::min(src_bytes.len(), buf_len);
    unsafe {
        std::ptr::copy_nonoverlapping(src_bytes.as_ptr() as *const c_char, buf, copy_len);
        *buf.add(copy_len - 1) = 0;
    }
    copy_len
}

/// Unix epoch milliseconds of the log record currently being delivered to the
/// host's `FcaeLogCallback` on this thread, or 0 outside a callback.
///
/// The same instant is written into the core's log file, so the UI timestamp
/// column and `logs.txt` show one clock. Lock-free: safe to call from inside
/// the callback.
#[no_mangle]
pub extern "C" fn fcae_log_event_timestamp_ms() -> u64 {
    logger::event_timestamp_ms()
}

/// Copy the core's current log file path into `buf`, NUL-terminated, and
/// return the number of bytes written excluding the terminator. Returns 0
/// when no log file exists on this platform or the buffer is too small.
#[no_mangle]
pub extern "C" fn fcae_log_file_path(buf: *mut c_char, buf_len: usize) -> usize {
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    {
        if buf.is_null() || buf_len == 0 {
            return 0;
        }
        let Some(path) = crash_log::path() else { return 0; };
        let text = path.to_string_lossy();
        let bytes = text.as_bytes();
        if bytes.len() + 1 > buf_len {
            return 0;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, buf, bytes.len());
            *buf.add(bytes.len()) = 0;
        }
        bytes.len()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (buf, buf_len);
        0
    }
}

/// ABI version this library was built with; compare against
/// `FCAE_ABI_VERSION` from the header to detect a stale binary.
#[no_mangle]
pub extern "C" fn fcae_abi_version() -> u32 {
    FCAE_ABI_VERSION
}

/// Which backends are compiled in. Writes up to `max` ids into `out` and
/// returns how many exist.
///
/// # Safety
/// `out` must point to storage for at least `max` `FcaeBackend` values.
#[no_mangle]
pub unsafe extern "C" fn fcae_available_backends(out: *mut FcaeBackend, max: u32) -> u32 {
    guard_value("fcae_available_backends", 0, move || {
        let available = fcae_runtime::registry::available();
        if !out.is_null() {
            for (i, id) in available.iter().take(max as usize).enumerate() {
                out.add(i).write(*id);
            }
        }
        available.len() as u32
    })
}

/// Describe one backend: name, whether it can actually run, and what it
/// supports.
///
/// Pairs with [`fcae_available_backends`], which only yields bare ids. Ids
/// alone cannot express "compiled in but a stub" or "ignores scan modes", so
/// every UI ended up hardcoding that per backend. Iterate
/// [`fcae_backend_count`] and call this for each index.
///
/// Returns `InvalidConfig` if `index` is out of range. Call this *after*
/// [`fcae_init`]: backends register during init, so before that every entry
/// reports unavailable.
///
/// # Safety
/// `out` must point to a valid, correctly-stamped [`FcaeBackendInfo`].
#[no_mangle]
pub unsafe extern "C" fn fcae_backend_info(index: u32, out: *mut FcaeBackendInfo) -> FcaeStatus {
    guard("fcae_backend_info", move || {
        let out = out.as_mut().ok_or(CoreError::NullArgument("out"))?;
        if out.abi_version != FCAE_ABI_VERSION
            || out.struct_size as usize != std::mem::size_of::<FcaeBackendInfo>()
        {
            return Err(CoreError::AbiMismatch("FcaeBackendInfo".into()));
        }

        let id = *fcae_runtime::registry::ALL
            .get(index as usize)
            .ok_or_else(|| {
                CoreError::InvalidConfig(format!(
                    "backend index {index} is out of range (fcae_backend_count() = {})",
                    fcae_runtime::registry::ALL.len()
                ))
            })?;

        let (available, reason, caps) = fcae_runtime::registry::describe(id);

        out.backend = id;
        fill(&mut out.id, backend_id_str(id));
        fill(&mut out.display_name, backend_display_name(id));
        out.available = available;
        fill(&mut out.unavailable_reason, &reason);
        out.supports_socks = caps.socks;
        out.supports_http_proxy = caps.http_proxy;
        out.supports_gateway_scanning = caps.gateway_scanning;
        out.supports_routing_rules = caps.routing_rules;
        out.requires_privileges = caps.requires_privileges;
        Ok(())
    })
}

/// How many TUN engines [`fcae_tun_engine_info`] can describe. Constant
/// across builds: unavailable engines are reported, not hidden, so a UI can
/// say why (not compiled / stub / disabled on this platform).
#[no_mangle]
pub extern "C" fn fcae_tun_engine_count() -> u32 {
    7
}

// Keep capability queries usable in a build that omits the Go bridge.
// `cfg!` alone does not remove references to an optional crate at compile time.
fn tun2socks_available() -> bool {
    #[cfg(feature = "tun")]
    { fcae_bridge_tun2socks::is_supported() }
    #[cfg(not(feature = "tun"))]
    { false }
}

/// Detail of one TUN engine: id, name, and whether selecting it can succeed
/// in this build on this platform.
///
/// Engine 0 is always tun2socks, 1 is zeptun, and 2 is Hev,
/// matching `FCAE_TUN_ENGINE_*` — the `index` order is fixed so a UI can
/// also persist the raw `engine` value across runs.
///
/// Unlike [`fcae_backend_info`] this does not require [`fcae_init`]: engine
/// availability is a compile-/platform-time property, not backend runtime
/// state.
///
/// Returns `InvalidConfig` if `index` is out of range.
///
/// # Safety
/// `out` must point to a valid, correctly-stamped [`FcaeTunEngineInfo`].
#[no_mangle]
pub unsafe extern "C" fn fcae_tun_engine_info(index: u32, out: *mut FcaeTunEngineInfo) -> FcaeStatus {
    guard("fcae_tun_engine_info", move || {
        let out = out.as_mut().ok_or(CoreError::NullArgument("out"))?;
        if out.abi_version != FCAE_ABI_VERSION
            || out.struct_size as usize != std::mem::size_of::<FcaeTunEngineInfo>()
        {
            return Err(CoreError::AbiMismatch("FcaeTunEngineInfo".into()));
        }

        let (engine, id, name, available, reason): (u64, &str, &str, bool, &str) = match index {
            0 => (
                FCAE_TUN_ENGINE_TUN2SOCKS,
                "tun2socks",
                "tun2socks",
                tun2socks_available(),
                if !cfg!(feature = "tun") { "not compiled into this build" }
                else if !tun2socks_available() { "tun2socks bridge is unavailable in this build" }
                else { "" },
            ),
            1 => zeptun_info_fields(),
            2 => hev_info_fields(),
            6 => {
                let compiled=cfg!(feature="sing-tun");
                let supported=cfg!(any(windows,target_os="linux",target_os="macos",target_os="android",target_os="ios")) && tun2socks_available();
                (FCAE_TUN_ENGINE_METACUBEX_SING_TUN,"metacubex-sing-tun","sing-tun",compiled&&supported,if !compiled{"not compiled into this build"}else if !supported{"native sing-tun is unavailable on this target"}else{""})
            },
            3|4|5 => {
                let (id,name,compiled)=match index{3=>("singbox","sing-box",cfg!(feature="singbox")),4=>("xray","Xray",cfg!(feature="xray")),_=>("mihomo","Mihomo",cfg!(feature="mihomo"))};
                let supported=cfg!(any(windows,target_os="linux",target_os="macos",target_os="android",target_os="ios")) && tun2socks_available();
                (index as u64,id,name,compiled&&supported,if !compiled{"not compiled into this build"}else if !supported{"native core TUN is unavailable on this target"}else{""})
            },
            _ => {
                return Err(CoreError::InvalidConfig(format!(
                    "TUN engine index {index} is out of range (fcae_tun_engine_count() = 7)"
                )))
            }
        };

        out.engine = engine;
        fill(&mut out.id, id);
        fill(&mut out.display_name, name);
        out.available = available;
        fill(&mut out.unavailable_reason, reason);
        Ok(())
    })
}

/// (engine, id, display, available, reason) for zeptun: linked vs stub.
#[cfg(feature = "zeptun")]
fn zeptun_info_fields() -> (u64, &'static str, &'static str, bool, &'static str) {
    if fcae_bridge_zeptun::platform_enabled() {
        (FCAE_TUN_ENGINE_ZEPTUN, "zeptun", "zeptun", true, "")
    } else {
        (
            FCAE_TUN_ENGINE_ZEPTUN,
            "zeptun",
            "zeptun",
            false,
            "zeptun engine not linked (stub build)",
        )
    }
}

#[cfg(not(feature = "zeptun"))]
fn zeptun_info_fields() -> (u64, &'static str, &'static str, bool, &'static str) {
    (
        FCAE_TUN_ENGINE_ZEPTUN,
        "zeptun",
        "zeptun",
        false,
        "not compiled into this build (feature `zeptun`)",
    )
}

/// (engine, id, display, available, reason) for Hev: linked vs stub.
#[cfg(feature = "hev")]
fn hev_info_fields() -> (u64, &'static str, &'static str, bool, &'static str) {
    if fcae_bridge_hev_socks5_tunnel::is_supported() {
        (FCAE_TUN_ENGINE_HEV, "hev-socks5-tunnel", "hev-socks5-tunnel", true, "")
    } else {
        let reason = fcae_bridge_hev_socks5_tunnel::unavailable_reason()
            .unwrap_or("hev-socks5-tunnel unavailable");
        (
            FCAE_TUN_ENGINE_HEV,
            "hev-socks5-tunnel",
            "hev-socks5-tunnel",
            false,
            reason,
        )
    }
}

#[cfg(not(feature = "hev"))]
fn hev_info_fields() -> (u64, &'static str, &'static str, bool, &'static str) {
    (
        FCAE_TUN_ENGINE_HEV,
        "hev-socks5-tunnel",
        "hev-socks5-tunnel",
        false,
        "hev-socks5-tunnel not compiled into this build",
    )
}

/// Psiphon egress regions discovered so far, as a comma-separated list of
/// ISO country codes ("GB,DE,US"), written into `out`.
///
/// Empty until the first successful Psiphon connect: the region list arrives
/// in a post-handshake notice, so a UI should offer "Auto" and then refresh
/// from this once connected. Returns the number of bytes that would be
/// written (excluding the NUL), so a caller can detect truncation.
///
/// Safe to call before `fcae_init` — returns an empty string.
///
/// # Safety
/// `out` must point to storage for at least `cap` bytes.
#[no_mangle]
pub unsafe extern "C" fn fcae_psiphon_regions(out: *mut c_char, cap: u32) -> u32 {
    #[cfg(feature = "psiphon")]
    let list = guard_value("fcae_psiphon_regions", Vec::new(), fcae_bridge_psiphon::regions).join(",");
    #[cfg(not(feature = "psiphon"))]
    let list = String::new();

    if !out.is_null() && cap > 0 {
        let buf = std::slice::from_raw_parts_mut(out, cap as usize);
        fill(buf, &list);
    }
    list.len() as u32
}

/// Shared text parser for desktop and Android buffer fields; no runtime needed.
#[no_mangle]
pub unsafe extern "C" fn fcae_parse_tcp_buffer_size(text: *const c_char) -> u32 {
    if text.is_null() { return 0; }
    let text = CStr::from_ptr(text);
    guard_value("fcae_parse_tcp_buffer_size", 0, || {
        text.to_str().ok().and_then(|s| config::parse_tcp_buffer_size(s).ok()).unwrap_or(0)
    })
}

/// Parses an upstream proxy without a runtime; NULL/empty is valid (no proxy).
/// On success writes its canonical URL (empty for none) into `out`, otherwise
/// the reason, and returns whether it parsed.
///
/// # Safety
/// `text` must be NULL or NUL-terminated; `out` NULL or `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn fcae_normalize_upstream_proxy(text: *const c_char, out: *mut c_char, cap: u32) -> bool {
    let parsed = guard_value("fcae_normalize_upstream_proxy", Err("invalid proxy".to_string()), || {
        fcae_runtime::upstream::UpstreamProxy::from_c(text).map(|proxy| proxy.map(|proxy| proxy.url()).unwrap_or_default())
    });
    let parsed = match parsed {
        Ok(url) if !out.is_null() && cap > 0 && url.len() >= cap as usize => Err("proxy URL is too long".to_string()),
        other => other,
    };
    if !out.is_null() && cap > 0 {
        let text = match &parsed { Ok(text) | Err(text) => text };
        fill(std::slice::from_raw_parts_mut(out, cap as usize), text);
    }
    parsed.is_ok()
}

/// Fetch an HTTPS subscription as UTF-8 text. The caller must run this on a
/// worker thread; it can wait for the network. On success `out` receives the
/// body, and on failure it receives a short error message. `cap` must be at
/// least `MAX_BODY_BYTES + 1` so the body and terminating NUL fit.
/// All platforms use this same core FFI fetcher; callers isolate the blocking
/// operation on a worker thread and hand the returned text to the shared UI
/// importer.
///
/// # Safety
/// `url` must be NULL or NUL-terminated; `out` must point to `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn fcae_fetch_subscription(
    url: *const c_char,
    out: *mut c_char,
    cap: u32,
) -> bool {
    fetch_subscription(url, out, cap, (std::ptr::null_mut(), 0), (std::ptr::null_mut(), 0))
}

/// [`fcae_fetch_subscription`], which also writes the names the server gives
/// the feed: its `profile-title` response header, decoded, into `title`, and
/// the file name it sends the document under (`Content-Disposition`, without
/// directory and extension) into `file_name`, falling back to an explicit URL
/// fragment. Each receives "" when unavailable or the fetch failed. The UI names an imported group after them.
///
/// # Safety
/// As [`fcae_fetch_subscription`]; `title` must be NULL or point to `title_cap`
/// writable bytes, and `file_name` must be NULL or point to `file_name_cap`.
#[no_mangle]
pub unsafe extern "C" fn fcae_fetch_subscription_titled(
    url: *const c_char,
    out: *mut c_char,
    cap: u32,
    title: *mut c_char,
    title_cap: u32,
    file_name: *mut c_char,
    file_name_cap: u32,
) -> bool {
    fetch_subscription(url, out, cap, (title, title_cap), (file_name, file_name_cap))
}

/// The one fetch both exports share, so they cannot disagree about limits.
/// `title` and `file_name` are each a buffer and its capacity.
unsafe fn fetch_subscription(
    url: *const c_char,
    out: *mut c_char,
    cap: u32,
    title: (*mut c_char, u32),
    file_name: (*mut c_char, u32),
) -> bool {
    let result = guard_value(
        "fcae_fetch_subscription",
        Err("subscription fetch failed".to_string()),
        || {
            if url.is_null() {
                return Err("subscription URL is required".to_string());
            }
            if out.is_null() || cap as usize <= fcae_runtime::subscription::MAX_BODY_BYTES {
                return Err("subscription output buffer is too small".to_string());
            }
            let url = CStr::from_ptr(url)
                .to_str()
                .map_err(|_| "subscription URL is not valid UTF-8".to_string())?;
            fcae_runtime::subscription::fetch_blocking_titled(url)
        },
    );
    let fits = matches!(result, Ok(ref subscription) if subscription.body.len() < cap as usize);
    if !out.is_null() && cap > 0 {
        let text = match &result {
            Ok(subscription) if fits => subscription.body.as_str(),
            Ok(_) => "subscription output buffer is too small",
            Err(error) => error.as_str(),
        };
        fill(std::slice::from_raw_parts_mut(out, cap as usize), text);
    }
    let names = match &result {
        Ok(subscription) if fits => (subscription.title.as_str(), subscription.file_name.as_str()),
        _ => ("", ""),
    };
    for ((buffer, buffer_cap), text) in [(title, names.0), (file_name, names.1)] {
        if !buffer.is_null() && buffer_cap > 0 {
            fill(
                std::slice::from_raw_parts_mut(buffer, buffer_cap as usize),
                text,
            );
        }
    }
    fits
}

/// Probe an existing IPv4 loopback SOCKS5 endpoint. This does not start a
/// session or reserve its engines; its caller owns the endpoint and must keep
/// it alive throughout the call. A failed HTTP check returns UINT32_MAX.
/// # Safety
/// `out_ms` must point to a writable u32. This blocks and belongs on a worker.
#[no_mangle]
pub unsafe extern "C" fn fcae_probe_loopback_socks(port: u16, out_ms: *mut u32) -> FcaeStatus {
    guard("fcae_probe_loopback_socks", || {
        if out_ms.is_null() { return Err(CoreError::NullArgument("out_ms")); }
        *out_ms = u32::MAX;
        if port == 0 { return Err(CoreError::InvalidConfig("SOCKS port must not be zero".into())); }
        let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        if let Some(ms) = fcae_runtime::proxy_cores::measure_request_rtt(
            address,
            true,
            fcae_runtime::proxy_cores::TEST_PROBE_BUDGET,
        ) {
            *out_ms = ms;
        }
        Ok(())
    })
}

/// How long a connected route may go without publishing a local listener for a
/// test to go through. A chain that is rebuilding its exit passes through that
/// state for a moment; a route that never leaves it has nothing to measure.
const TEST_LISTENER_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a connected route may take to bring its own exit up before the
/// test is sent through it anyway.
///
/// Connected is published as soon as a backend is up, and a backend that
/// finds its exit afterwards -- URnetwork's device has no provider yet --
/// answers nothing until it has one, so a request sent at once measures the
/// wait and not the route. This is the time a chain gives a hop to bring its
/// exit up before it is built on; past it the measurement is taken as it is,
/// and a probe that finds nothing waits for the exit to assert itself and
/// tries again, within the test's overall budget.
const TEST_EXIT_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a probe that found nothing holds the next one back, so a fast
/// failure cannot spin the wait and the exit gets time to assert itself.
const PROBE_RETRY_GAP: std::time::Duration = std::time::Duration::from_secs(10);

/// What a route that came up but never answered says, instead of a bare -1.
const NEVER_ANSWERED: &str = "The route connected, but no request came back through it to measure";

/// One gate per backend: an isolated route test owns its engines exclusively.
///
/// The engines are process-global -- one Aether engine, one Psiphon controller,
/// and per core an instance registry whose reclaim closes every instance of
/// that core -- and a session's teardown reclaims the backends it used, so two
/// tests on one engine would stop each other. Tests on different engines are
/// independent and run side by side; a test that needs an engine another one is
/// using waits for it. One slot per [`FcaeBackend`]: a new backend needs a new
/// slot.
static ENGINE_GATES: [std::sync::OnceLock<Mutex<()>>; 7] = [const { std::sync::OnceLock::new() }; 7];

/// Every backend a route test starts, in a fixed order so two tests that share
/// an engine can never wait on each other.
fn route_engines(candidate: &config::SessionConfig) -> Vec<FcaeBackend> {
    let mut engines = vec![candidate.backend];
    engines.extend(candidate.chain.iter().map(|hop| hop.backend));
    if candidate.chain.is_empty() && candidate.psiphon.through_tunnel && candidate.backend != FcaeBackend::Psiphon {
        engines.push(FcaeBackend::Psiphon);
    }
    engines.sort_by_key(|backend| *backend as u32);
    engines.dedup();
    engines
}

/// The gates a route test holds from its first start until its temporary
/// session has fully stopped -- teardown included, since that is where an
/// engine closes every instance it has.
struct EngineGates { _held: Vec<parking_lot::MutexGuard<'static, ()>> }

impl EngineGates {
    fn hold(candidate: &config::SessionConfig) -> Self {
        Self { _held: route_engines(candidate)
            .into_iter()
            .map(|backend| ENGINE_GATES[backend as usize].get_or_init(|| Mutex::new(())).lock())
            .collect() }
    }
}

/// Start and probe a complete temporary route.
///
/// The caller owns the engine barrier: this takes it for granted and only
/// serializes itself against the other tests of its batch, one per engine. The
/// test is the whole sequence the app's own buttons run: start the route's core,
/// wait for it to connect, then send one generate-204 request through its SOCKS5
/// or HTTP proxy and wait for the answer with a timeout.
fn test_route_config(mut candidate: config::SessionConfig) -> Result<Option<u32>, CoreError> {
    // No TUN/routes are installed by an isolated check. Native core
    // documents may contain other services or fixed listeners, so refuse
    // them rather than pretending they are safe isolated instances.
    let native = |profile: &fcae_runtime::proxy_cores::CoreProfile|
        !matches!(profile, fcae_runtime::proxy_cores::CoreProfile::Link(_));
    if candidate.core.profile.as_ref().is_some_and(native)
        || candidate.chain.iter().any(|hop| hop.core.as_ref().is_some_and(|entry| native(&entry.profile))) {
        return Err(CoreError::InvalidConfig("Testing native core documents safely is not supported yet".into()));
    }
    let base_timeout = candidate.tor_start_timeout().max(candidate.start_timeout()) + std::time::Duration::from_secs(15);
    let mut stop_at = std::time::Instant::now() + base_timeout;
    candidate.mode = FcaeMode::Proxy;
    candidate.lan_sharing = false;
    candidate.http_port = 0;
    // The test never listens where the session does.
    //
    // It used to keep the candidate's own SOCKS port, which is the port the live
    // session is already bound to (the app's default is one fixed number). The
    // isolated start then failed to bind, or bound over the session's listener,
    // and the route was reported as failing while the tunnel it was compared
    // against was working. A test is a core of its own on a port of its own: zero
    // asks the core to pick a free loopback port, and the endpoint it publishes
    // is the one the probe is sent through.
    candidate.socks_port = 0;
    candidate.internal_socks = true;
    // Psiphon binds its own local proxies from the candidate's fixed ports,
    // which are the app's. A test takes ports of its own like every other
    // core here, and the ports its controller announces are the ones its
    // handle and the probe use.
    candidate.psiphon.socks_port = 0;
    candidate.psiphon.http_port = 0;
    // Beside a live tunnel, the test goes through it: the candidate's own
    // connection is dialled through the session's final listener, so testing
    // a new core uses the connection that is already up instead of asking for
    // room beside it -- and the isolated teardown below only ever stops the
    // instances this test started, by handle. A candidate that already
    // carries an upstream of its own (or that *is* the live route, which the
    // caller has already answered through the listener) keeps it untouched.
    if candidate.upstream_proxy.is_none() {
        if let Ok(rt) = runtime() {
            if let LiveListener::Up { listener, socks } = live_session_listener(rt) {
                if !same_route(rt.supervisor.live_config().as_ref(), &candidate) {
                    candidate.upstream_proxy = Some(live_upstream(listener, socks));
                }
            }
        }
    }
    let psiphon_route = route_engines(&candidate).contains(&FcaeBackend::Psiphon);
    if let Ok(rt) = runtime() {
        // A session in the slot that has not published its listener yet
        // cannot answer a probe, and an engine started beside it is how a
        // test once took the live tunnel down with its own teardown. Every
        // single-test caller checks this state before pressing; this is the
        // backstop for the gap between that check and this start -- a batch
        // reads the state once per profile, and a session can come up in
        // between. The numbers stay as they were.
        if matches!(live_session_listener(rt), LiveListener::Starting) {
            return Err(CoreError::StartFailed(
                "the tunnel is still coming up, so there is nothing to test through yet".into(),
            ));
        }
        if psiphon_route {
            // Psiphon is one controller per process, on every platform. Beside
            // the live one a second start is refused by the shim on desktop,
            // and on Android the host answers a new attach by stopping the
            // binding the tunnel is on. Neither is a test's to do: it is
            // refused here, and the tunnel the user is on is left alone. The
            // connected route itself never lands here -- the caller measures
            // it through the live listener, one generate-204 through the
            // tunnel that is already up.
            if rt.supervisor.live_config().is_some_and(|live| route_engines(&live).contains(&FcaeBackend::Psiphon)) {
                return Err(CoreError::StartFailed(
                    "the live tunnel already runs Psiphon, and one process carries one Psiphon tunnel; \
                     the connected route is tested through it, so disconnect to test a different Psiphon route".into(),
                ));
            }
            // On Android the tunnel core is out of this process's reach: it
            // lives in the app's VPN service, whose poll loop runs only while
            // a session is alive and unpaused, and which is what turns an
            // attach request into a tunnel. Outside that window nothing will
            // ever pick the request up, so say so instead of waiting for a
            // port nobody was told to bind. Linked builds (desktop, iOS) hold
            // the controller in this process and start with nothing attached,
            // so there is no such window to guard there.
            if cfg!(target_os = "android") && !(rt.supervisor.is_running() && !rt.supervisor.tun_is_paused()) {
                return Err(CoreError::StartFailed(
                    if rt.supervisor.tun_is_paused() {
                        "the Android VPN service is paused, so nothing picks up a Psiphon attach request; \
                         resume the session, then test this route through the live tunnel"
                    } else {
                        "Psiphon runs inside the Android VPN service, which only a connected session owns; \
                         connect first, then test this route through the live tunnel"
                    }.into(),
                ));
            }
        }
    }
    let _engines = EngineGates::hold(&candidate);
    let telemetry = std::sync::Arc::new(fcae_runtime::telemetry::TelemetryCell::new());
    let mut supervisor_config = fcae_runtime::session::SupervisorConfig::default();
    supervisor_config.auto_reconnect = false;
    // Other tests of the same batch may be measuring through the engines this
    // route does not use, so its teardown must leave those alone.
    supervisor_config.isolated = true;
    let temporary = fcae_runtime::session::Supervisor::new(telemetry.clone(), supervisor_config);
    temporary.start(candidate)?;
    struct TemporaryGuard<'a>(&'a fcae_runtime::session::Supervisor);
    impl Drop for TemporaryGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.stop();
        // The engine gates remain held until cleanup finishes, including
        // during panic unwinding.
        while !self.0.wait_stopped(std::time::Duration::from_secs(1)) {}
    }
    }
    let _cleanup = TemporaryGuard(&temporary);
    let mut connected_at: Option<std::time::Instant> = None;
    // A probe that found nothing does not end the test: the exit can come up
    // long after the backend reports Connected (URnetwork's device has no
    // provider yet), and the first silence is not -1ms. The cooldown holds the
    // next attempt back so a fast failure cannot spin, and the window starts
    // over on a miss or on a drop, so the grace counts time the core has
    // stayed connected rather than time since it first was.
    let mut probe_retry_at: Option<std::time::Instant> = None;
    let mut extended = false;
    let mut saw_connected = false;
    let result = loop {
    let snapshot = telemetry.snapshot();
    if snapshot.state == FcaeState::Connected {
        saw_connected = true;
        // The core is up and answering. What is measured is the request sent
        // through its listener now -- and the wait for the answer.
        let since = *connected_at.get_or_insert_with(std::time::Instant::now);
        match temporary.final_listener() {
            Some((listener, socks)) => {
            let cooled = probe_retry_at.map_or(true, |at| std::time::Instant::now() >= at);
            // The exit behind the listener has to be passing traffic before a
            // request through it means anything: a backend that is up before
            // its exit is answers nothing, and that silence is not a ping.
            if cooled && (temporary.exit_up() || since.elapsed() >= TEST_EXIT_GRACE) {
                if let Some(ms) = fcae_runtime::proxy_cores::measure_request_rtt(listener, socks, fcae_runtime::proxy_cores::TEST_PROBE_BUDGET) {
                    break Ok(Some(ms));
                }
                // Nothing came back. Wait for the core to stay connected and
                // the exit to assert itself instead of taking the first miss
                // as the route's answer. The first miss also grants one extra
                // retry window: a slow exit (a MASQUE/Tor route, a first
                // request that rebuilds a circuit) may need more than the
                // start budget before it carries a request, and a route that
                // is up must not end at -1 because the test clock ran out
                // while it was measuring. One retry is granted, so a dead
                // route still fails promptly instead of hanging the button.
                connected_at = None;
                probe_retry_at = Some(std::time::Instant::now() + PROBE_RETRY_GAP);
                if !extended {
                    extended = true;
                    stop_at = stop_at.max(std::time::Instant::now()
                        + PROBE_RETRY_GAP + std::time::Duration::from_secs(5));
                }
            }
            }
            None if since.elapsed() >= TEST_LISTENER_GRACE => {
            break Err(CoreError::StartFailed("The route opened no local SOCKS5 or HTTP listener to test through".into()));
            }
            // A carrier can report Connected before its downstream chain has
            // published the final endpoint.
            None => {}
        }
    } else {
        // The core left Connected: the stay-connected window starts over, so
        // a route that flaps never accumulates grace it did not stay for.
        connected_at = None;
    }
    if snapshot.state == FcaeState::Error || !temporary.is_running() {
        let message = if snapshot.last_error.is_empty() { "The route failed to start".to_string() } else { snapshot.last_error };
        break Err(CoreError::StartFailed(message));
    }
    if std::time::Instant::now() >= stop_at {
        // Connected but never measurable is not the same as never starting.
        break Err(if saw_connected {
            CoreError::StartFailed(NEVER_ANSWERED.into())
        } else {
            CoreError::Timeout(base_timeout)
        });
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    };
    result
}

/// Run one isolated route test behind the engine barrier, so it cannot race a
/// real session's start or stop.
///
/// A live session answers first, and most of the time it is the whole answer: a
/// session that is already up carries the probe through its own listener, which
/// starts no engine and raises no TUN of its own. That is what the user asked
/// for -- testing must not touch the tunnel they are on -- and it is also the
/// only shape that cannot go wrong the way an isolated start can: no second TUN
/// to bring down, no second job on a shared engine to retire.
///
/// A different route is still tested beside the tunnel, never instead of it:
/// its own core starts on ports of its own, dials out through the live
/// listener, and is stopped by its own handle. The session is not stopped,
/// drained or reclaimed to make room for it.
///
/// # Which tests may take that path
///
/// Only a test of *the route that is already up*. The probe is one plain request
/// through the live listener, so the number it produces describes this tunnel and
/// nothing else -- a candidate that differs cannot be told apart from it by
/// timing the connection that is already carrying traffic. Handing a different
/// candidate's row the live tunnel's number is the one outcome worse than a slow
/// test: a figure that looks like a measurement of that config and is not. That
/// is what [`same_route`] decides, and when it says no, the isolated path below
/// runs and the number means what the row says it means.
///
/// # Pressing a test while the session is still coming up
///
/// A session in the slot that has not published its listener yet cannot answer a
/// probe, and it is not a reason to start a second engine either: the request is
/// refused instead, and `fcae_session_listener` reports that the tunnel is
/// starting. The UI checks that before it presses, so this is the backstop for a
/// press that raced the state change; the numbers stay as they were.
fn idle_route_test(candidate: config::SessionConfig) -> Result<Option<u32>, CoreError> {
    let rt = runtime()?;
    match live_session_listener(rt) {
        LiveListener::Up { listener, socks } => {
            if !same_route(rt.supervisor.live_config().as_ref(), &candidate) {
                // The candidate is some other route: it cannot be timed through a
                // connection it is not part of, so it needs the isolated start.
                return rt.supervisor.with_idle_engines_best_effort(|| test_route_config(candidate));
            }
            return Ok(measure_through_exit(&rt.supervisor, listener, socks));
        }
        LiveListener::Starting => {
            return Err(CoreError::StartFailed(
                "the tunnel is still coming up, so there is nothing to test through yet".into(),
            ))
        }
        LiveListener::None => {}
    }
    // An isolated start is only safe when this process is not running a session.
    //
    // This is the guard the log asked for. A probe that arrives while a session
    // is up but not yet carrying traffic used to fall through to the isolated
    // path, which starts a supervisor of its own on the same process-wide
    // engine; whichever of the two tears down first takes the other's listener
    // with it, and the session's own log showed exactly that -- a second
    // `[core] listening` followed by `[tun:hev] stopping` on the live session.
    // A test is never worth the tunnel, so it is refused instead.
    if rt.supervisor.is_running() {
        return Err(CoreError::StartFailed(
            "a session is running, so a test will not start an engine beside it; \
             press Test again once the tunnel is up"
                .into(),
        ));
    }
    rt.supervisor.with_idle_engines_best_effort(|| test_route_config(candidate))
}

/// Measure through a published listener once the route behind it is passing
/// traffic, or once the wait for that has run out.
///
/// The live tunnel's listener is published as soon as its backend is up, and
/// a backend that finds its exit afterwards carries nothing until it has one.
/// A probe sent in that gap reports a route that is not there.
fn measure_through_exit(
    supervisor: &fcae_runtime::session::Supervisor,
    listener: std::net::SocketAddr,
    socks: bool,
) -> Option<u32> {
    let deadline = std::time::Instant::now() + TEST_EXIT_GRACE;
    while !supervisor.exit_up() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    // One probe is not the answer either: a slow exit (URnetwork's device has
    // no provider yet) can take a while after Connected, and the first miss is
    // not -1ms. Every round waits for the exit to assert itself again and
    // holds off a beat so a fast failure cannot spin; the window closes one
    // grace after the wait above, so a route that never answers still fails.
    let give_up = std::time::Instant::now() + TEST_EXIT_GRACE;
    loop {
        if let Some(ms) = fcae_runtime::proxy_cores::measure_request_rtt(listener, socks, fcae_runtime::proxy_cores::TEST_PROBE_BUDGET) {
            return Some(ms);
        }
        if std::time::Instant::now() >= give_up { return None; }
        while !supervisor.exit_up() && std::time::Instant::now() < give_up {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        let now = std::time::Instant::now();
        if now >= give_up { return None; }
        std::thread::sleep(PROBE_RETRY_GAP.min(give_up - now));
    }
}

/// Whether a candidate route is the route the live session is running.
///
/// A route is identified by the core it runs and the exits it chains, in order:
/// the protocol, the backend of each hop and the saved config each hop runs. Two
/// sessions that differ only in ports, listener policy or logging still carry
/// their traffic through the same exits, which is what a probe measured -- so
/// those are deliberately not compared here.
///
/// A candidate for a bare protocol (no core, or a backend that runs without a
/// profile) has no saved config to compare and is judged on the hop's protocol
/// and backend alone.
fn same_route(live: Option<&config::SessionConfig>, candidate: &config::SessionConfig) -> bool {
    let Some(live) = live else { return false };
    if live.chain.len() != candidate.chain.len() { return false; }
    let hop_matches = |a: &config::ChainHop, b: &config::ChainHop| {
        a.protocol == b.protocol
            && a.backend == b.backend
            && a.core.as_ref().map(|c| (&c.backend, &c.profile)) == b.core.as_ref().map(|c| (&c.backend, &c.profile))
    };
    if !live.chain.iter().zip(&candidate.chain).all(|(a, b)| hop_matches(a, b)) {
        return false;
    }
    match (live.core.selection.as_ref(), candidate.core.selection.as_ref()) {
        (Some(a), Some(b)) => a.backend == b.backend && a.profile == b.profile,
        (None, None) => true,
        _ => false,
    }
}

/// Whether the live session runs this saved config, as its core or as a hop.
///
/// The comparison is the same one [`same_route`] makes for a whole route: the
/// backend and the parsed profile, which is what the traffic actually goes
/// through. A config that appears anywhere in the live route counts, because a
/// probe through that route has travelled over it.
fn live_runs_config(
    live: &config::SessionConfig,
    backend: FcaeBackend,
    profile: &fcae_runtime::proxy_cores::CoreProfile,
) -> bool {
    let matches = |entry: &fcae_runtime::saved_configs::SavedConfig|
        entry.backend == backend && &entry.profile == profile;
    if live.core.selection.as_ref().is_some_and(matches) { return true; }
    live.chain.iter().filter_map(|hop| hop.core.as_ref()).any(matches)
}

fn live_profile_gate(
    rt: &Runtime,
    backend: FcaeBackend,
    profile: &fcae_runtime::proxy_cores::CoreProfile,
) -> Option<Result<Option<u32>, CoreError>> {
    let live_matches = rt
        .supervisor
        .live_config()
        .as_ref()
        .map(|live| live_runs_config(live, backend, profile))
        .unwrap_or(false);
    match live_session_listener(rt) {
        LiveListener::Up { listener, socks } if live_matches => Some(match measure_through_exit(
            &rt.supervisor,
            listener,
            socks,
        ) {
            Some(ms) => Ok(Some(ms)),
            // The live route is this one, so there is nothing else to start:
            // waiting out the window and still hearing nothing says so, rather
            // than a bare -1 with no reason behind it.
            None => Err(CoreError::StartFailed(NEVER_ANSWERED.into())),
        }),
        // Connected, but to something else: no answer from here, so the caller
        // starts a core of the test's own beside the session -- a second
        // instance on ports of its own, dialled through the live listener and
        // stopped by its own handle when the probe is done. The connection
        // that is up is never the thing a test tears down, which is what makes
        // this safe to allow.
        LiveListener::Up { .. } => None,
        LiveListener::Starting => Some(Err(CoreError::StartFailed(
            "the tunnel is still coming up, so there is nothing to test through yet".into(),
        ))),
        LiveListener::None => None,
    }
}

/// The live session's final listener as an upstream proxy: what a test core
/// dials through when it is tested beside the tunnel that is already up.
fn live_upstream(listener: std::net::SocketAddr, socks: bool) -> fcae_runtime::upstream::UpstreamProxy {
    if socks {
        fcae_runtime::upstream::UpstreamProxy::loopback(listener)
    } else {
        fcae_runtime::upstream::UpstreamProxy {
            kind: fcae_runtime::upstream::ProxyKind::Http,
            host: listener.ip().to_string(),
            port: listener.port(),
            user: None,
            password: None,
        }
    }
}

/// What the live session can offer a test right now.
enum LiveListener {
    /// Connected, with a listener a probe can be sent through.
    Up { listener: std::net::SocketAddr, socks: bool },
    /// A session worker is alive but has not published a usable listener yet:
    /// it is still coming up (or tearing down), so there is nothing to test
    /// through and nothing that should be started beside it. A worker that has
    /// already finished is not coming up and must not read as this.
    Starting,
    /// Nothing is connected and nothing is coming up: the isolated path is the
    /// honest thing to do, because a route has to connect before it can be timed.
    None,
}

/// What the live session can offer a test right now. See [`LiveListener`].
fn live_session_listener(rt: &Runtime) -> LiveListener {
    let connected = rt.telemetry.snapshot().state == FcaeState::Connected;
    if let Some((listener, socks)) = rt.supervisor.final_listener() {
        // A published listener is only usable once the state says so: the
        // endpoints can be in place a moment before the state flips.
        if connected {
            return LiveListener::Up { listener, socks };
        }
        return LiveListener::Starting;
    }
    if rt.supervisor.is_running() {
        return LiveListener::Starting;
    }
    LiveListener::None
}

/// Blocking complete-route test. The input storage must stay live for this call.
/// # Safety
/// `cfg` points to a readable FcaeConfig and `out_ms` to a writable u32.
#[no_mangle]
pub unsafe extern "C" fn fcae_test_route(cfg: *const FcaeConfig, out_ms: *mut u32) -> FcaeStatus {
    guard("fcae_test_route", || {
        if out_ms.is_null() { return Err(CoreError::NullArgument("out_ms")); }
        *out_ms = u32::MAX;
        let candidate = config::parse(cfg)?;
        if let Some(ms) = idle_route_test(candidate)? { *out_ms = ms; }
        Ok(())
    })
}

/// Start a prepared real session and retain it only if its final SOCKS proxy
/// answers the check. On failure the session is stopped and fully drained
/// before the next candidate can start. The handle is always consumed.
/// Desktop hosts use this only when they own the actual session lifecycle.
/// # Safety
/// `handle` is a uniquely owned prepared snapshot; `routing` is null or valid
/// UTF-8 JSON; `out_ms` is writable.
#[no_mangle]
pub unsafe extern "C" fn fcae_auto_route_run(
    handle: *mut std::ffi::c_void, routing: *const c_char, out_ms: *mut u32,
) -> FcaeStatus {
    guard("fcae_auto_route_run", || {
        if handle.is_null() { return Err(CoreError::NullArgument("handle")); }
        let mut candidate = *Box::from_raw(handle.cast::<config::SessionConfig>());
        if out_ms.is_null() { return Err(CoreError::NullArgument("out_ms")); }
        *out_ms = u32::MAX;
        if candidate.socks_port == 0 { candidate.internal_socks = true; }
        let timeout = candidate.tor_start_timeout().max(candidate.start_timeout()) + std::time::Duration::from_secs(15);
        let rt = runtime()?;
        start_parsed_session(candidate, routing)?;
        struct FailedAttempt<'a> { rt: &'a Runtime, keep: bool }
        impl Drop for FailedAttempt<'_> {
            fn drop(&mut self) {
                if !self.keep {
                    let _ = self.rt.supervisor.stop();
                    while !self.rt.supervisor.wait_stopped(std::time::Duration::from_secs(1)) {}
                    fcae_sponsor::set_connected(false);
                    fcae_sponsor::set_proxy(None);
                }
            }
        }
        let mut cleanup = FailedAttempt { rt, keep: false };
        let begin = std::time::Instant::now();
        loop {
            let snapshot = rt.telemetry.snapshot();
            if snapshot.state == FcaeState::Connected {
                // The session is up: what decides is one generate-204 request
                // through its final SOCKS5 or HTTP proxy, and the answer
                // waited for. The round trip is the number, never the time the
                // route took to connect.
                if let Some((listener, socks)) = rt.supervisor.final_listener() {
                    if let Some(ms) = fcae_runtime::proxy_cores::measure_request_rtt(listener, socks, fcae_runtime::proxy_cores::TEST_PROBE_BUDGET) {
                        // A stop concurrent with the probe cannot be promoted.
                        if rt.supervisor.is_running() && rt.telemetry.snapshot().state == FcaeState::Connected {
                            *out_ms = ms; cleanup.keep = true;
                        }
                    }
                    return Ok(());
                }
            }
            if snapshot.state == FcaeState::Error || !rt.supervisor.is_running() { return Ok(()); }
            if begin.elapsed() >= timeout { return Ok(()); }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    })
}

/// Parse and own a route snapshot synchronously so it can move to a worker.
/// # Safety
/// `cfg` and its strings must be readable for this call; `out` writable.
#[no_mangle]
pub unsafe extern "C" fn fcae_test_route_prepare(cfg: *const FcaeConfig, out: *mut *mut std::ffi::c_void) -> FcaeStatus {
    guard("fcae_test_route_prepare", || {
        if out.is_null() { return Err(CoreError::NullArgument("out")); }
        *out = std::ptr::null_mut();
        let candidate = config::parse(cfg)?;
        *out = Box::into_raw(Box::new(candidate)).cast();
        Ok(())
    })
}

/// Run and consume a prepared snapshot on a worker, even on failure.
/// # Safety
/// `handle` must be a live, uniquely owned pointer returned by prepare.
#[no_mangle]
pub unsafe extern "C" fn fcae_test_route_run(handle: *mut std::ffi::c_void, out_ms: *mut u32) -> FcaeStatus {
    guard("fcae_test_route_run", || {
        if handle.is_null() { return Err(CoreError::NullArgument("handle")); }
        let candidate = *Box::from_raw(handle.cast::<config::SessionConfig>());
        if out_ms.is_null() { return Err(CoreError::NullArgument("out_ms")); }
        *out_ms = u32::MAX;
        if let Some(ms) = idle_route_test(candidate)? { *out_ms = ms; }
        Ok(())
    })
}

/// Discard an unused snapshot. NULL is accepted.
/// # Safety
/// Non-NULL handle must be a uniquely owned pointer returned by prepare.
#[no_mangle]
pub unsafe extern "C" fn fcae_test_route_discard(handle: *mut std::ffi::c_void) {
    if !handle.is_null() { drop(Box::from_raw(handle.cast::<config::SessionConfig>())); }
}

/// One prepared route test submitted to the background pool.
type FcaeRouteTestCallback = unsafe extern "C" fn(u32, u32, *const c_char, *mut c_void);

/// One route a batch will test, as the C caller wrote it: the FcaeConfig the
/// press described (with its string fields pointing into the caller's storage,
/// read and copied before the call returns) and, for configs from the core
/// library, the saved share-link text and its backend.
///
/// `#[repr(C)]` and identical to `FcaeRouteJob` in fcae.h, field for field. The
/// trailing padding the C struct's alignment implies is why this is read as a
/// slice of this type only -- never constructed, never moved out of.
#[repr(C)]
pub struct FcaeRouteJobRaw {
    config: FcaeConfig,
    text: *const c_char,
    backend: i32,
}

/// The same route, owned: the parsed session and -- for a saved share-link --
/// the config text and backend, which are parsed on the test worker rather than
/// on the caller.
///
/// The caller used to prepare every route before starting the batch, and
/// preparing parsed the whole session config, which the engine refuses while a
/// session is live: a press made while connected failed before the batch
/// existed. Parsing is side-effect free, so it happens on the worker, after the
/// batch has the engine barrier. The press is accepted at any time, and a route
/// that cannot be built still answers `-1` with its reason.
struct PendingRoute { config: config::SessionConfig, profile: Option<(i32, CString)> }

/// Batch tests run beside a live session rather than waiting for it: see
/// [`fcae_runtime::session::Supervisor::with_idle_engines_best_effort`].

/// Run prepared route snapshots on a Rust-owned pool and consume every handle.
///
/// This is what the app's own Test buttons run. Each route starts its core,
/// waits for it to connect, then sends one generate-204 request through its
/// SOCKS5 or HTTP proxy and waits for the answer with a timeout; the number
/// is the round trip itself, never the time the core took to connect. Up to
/// `workers` routes run at a time (0 = one per route, capped); routes that
/// share an engine take turns, routes on different engines run side by side.
///
/// The caller must hold the test lease (`fcae_core_test_try_begin`): the batch
/// takes the engine barrier once for its whole run and releases the lease in
/// the completion callback. On FCAE_OK every handle has been consumed and
/// `callback` will run once per route -- with `ms` = UINT32_MAX and `error`
/// set when the route failed -- and then once with index UINT32_MAX. On any
/// other status nothing was consumed and the lease is still the caller's.
/// `callback` runs on a pool thread -- or, when the pool cannot be started at
/// all, on the calling thread, so the caller must not hold a lock it needs
/// inside the callback.
///
/// # Safety
/// `handles` points to `count` readable slots holding live handles from
/// `fcae_test_route_prepare` (or NULL), each uniquely owned by this call once
/// it returns FCAE_OK. `callback` and `user_data` must stay valid until the
/// final UINT32_MAX callback, which must not unwind across the C ABI.
#[no_mangle]
pub unsafe extern "C" fn fcae_test_routes_async(
    routes: *const FcaeRouteJobRaw, count: u32, workers: u32,
    callback: Option<FcaeRouteTestCallback>, user_data: *mut c_void,
) -> FcaeStatus {
    guard("fcae_test_routes_async", || {
        if routes.is_null() { return Err(CoreError::NullArgument("routes")); }
        if count == 0 || count > 10000 { return Err(CoreError::InvalidConfig("invalid test batch size".into())); }
        let callback = callback.ok_or(CoreError::NullArgument("callback"))?;
        let supervisor = &runtime()?.supervisor;
        // Copied out of the caller's array: the batch owns its routes from here
        // on, and the app may return from the press immediately.
        let mut copied: Vec<PendingRoute> = Vec::with_capacity(count as usize);
        for route in std::slice::from_raw_parts(routes, count as usize) {
            let config = config::parse(&route.config)?;
            let profile = if route.text.is_null() {
                None
            } else {
                Some((route.backend, CStr::from_ptr(route.text).to_owned()))
            };
            copied.push(PendingRoute { config, profile });
        }
        let context = user_data as usize;
        let spawned = profile_test_jobs::spawn(copied, workers,
            |route| {
                // The saved share-link is parsed here, on the worker, not on the
                // caller: parsing is what refused a press made while the app was
                // still connected, and it needs nothing from the caller's state.
                let mut config = route.config.clone();
                if let Some((backend, text)) = &route.profile {
                    let backend = FcaeBackend::try_from(*backend as u32)
                        .map_err(|_| "invalid core backend".to_owned())?;
                    let input = text.to_str().map_err(|_| "config is not UTF-8".to_owned())?;
                    let profile = fcae_runtime::saved_configs::check_config(backend, input)
                        .map_err(|error| error.to_string())?;
                    let gated = match runtime() {
                        Ok(rt) => live_profile_gate(rt, backend, &profile),
                        Err(error) => Some(Err(error)),
                    };
                    config.core.profile = Some(profile);
                    match gated {
                        Some(Ok(ms)) => Ok(ms.unwrap_or(u32::MAX)),
                        Some(Err(error)) => Err(error.to_string()),
                        None => match test_route_config(config) {
                            Ok(Some(ms)) => Ok(ms),
                            Ok(None) => Ok(u32::MAX),
                            Err(error) => Err(error.to_string()),
                        },
                    }
                } else {
                    match idle_route_test(config) {
                        Ok(Some(ms)) => Ok(ms),
                        Ok(None) => Ok(u32::MAX),
                        Err(error) => Err(error.to_string()),
                    }
                }
            },
            move |index, result| {
                let (ms, error)=match result { Ok(ms)=>(ms,String::new()), Err(e)=>(u32::MAX,e) };
                let error=CString::new(error.replace('\0', " ")).unwrap_or_default();
                unsafe { callback(index,ms,error.as_ptr(),context as *mut c_void); }
            },
            move || { profile_test_jobs::finish(); unsafe { callback(u32::MAX,u32::MAX,std::ptr::null(),context as *mut c_void); } },
            // Taken when free, and skipped when a session is live: a Test press
            // runs either way, it is never refused for the connection's sake.
            move |body| supervisor.with_idle_engines_best_effort(|| { body(); Ok(()) })
                .map_err(|error| error.to_string()),
        );
        match spawned {
            Ok(()) => Ok(()),
            Err(e) => {
                // The handles are gone with the pool that never started, so
                // the failure is reported the way every other result is.
                let error = CString::new(format!("cannot start route test worker: {e}")).unwrap_or_default();
                for index in 0..count {
                    unsafe { callback(index, u32::MAX, error.as_ptr(), context as *mut c_void); }
                }
                profile_test_jobs::finish();
                unsafe { callback(u32::MAX, u32::MAX, std::ptr::null(), context as *mut c_void); }
                Ok(())
            }
        }
    })
}

/// One saved-profile test, without the engine barrier: the caller owns it, so a
/// batch can hold it once for all of its workers instead of once per profile.
/// # Safety
/// `text` must be NUL-terminated and `out_ms` writable.
unsafe fn core_test_profile(text: *const c_char, backend: i32, out_ms: *mut u32) -> FcaeStatus {
    guard("fcae_core_test_profile", || {
        if text.is_null() { return Err(CoreError::NullArgument("text")); }
        if out_ms.is_null() { return Err(CoreError::NullArgument("out_ms")); }
        *out_ms = u32::MAX;
        let backend = FcaeBackend::try_from(backend as u32)
            .map_err(|_| CoreError::InvalidConfig("invalid core backend".into()))?;
        let input = CStr::from_ptr(text).to_str()
            .map_err(|_| CoreError::InvalidConfig("config is not UTF-8".into()))?;
        let profile = fcae_runtime::saved_configs::check_config(backend, input)
            .map_err(CoreError::InvalidConfig)?;
        let rt_ref = runtime()?;
        if let Some(measured) = live_profile_gate(rt_ref, backend, &profile) {
            *out_ms = measured?.unwrap_or(u32::MAX);
            return Ok(());
        }
        // Not the live route: the test core starts beside the session, on its
        // own ports and stopped by its own handle, with its connection
        // dialled through the live tunnel's listener. The session itself is
        // never stopped, drained or reclaimed to make room for it.
        #[cfg(any(feature = "xray", feature = "singbox", feature = "mihomo"))]
        let upstream = match live_session_listener(rt_ref) {
            LiveListener::Up { listener, socks } => Some(live_upstream(listener, socks)),
            _ => None,
        };
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()
            .map_err(|e| CoreError::Internal(format!("cannot create test runtime: {e}")))?;
        #[cfg(feature = "mihomo")]
        if backend == FcaeBackend::Mihomo {
            fcae_bridge_mihomo::prepare_tun(&fcae_runtime::config::SessionConfig::default())?;
        }
        let result: Result<Option<u32>, CoreError> = match backend {
            #[cfg(feature = "xray")]
            FcaeBackend::Xray => rt.block_on(fcae_runtime::proxy_cores::test_saved_profile::<fcae_bridge_xray::XrayDialect>(backend, profile, upstream.clone())),
            #[cfg(feature = "singbox")]
            FcaeBackend::SingBox => rt.block_on(fcae_runtime::proxy_cores::test_saved_profile::<fcae_bridge_singbox::SingBoxDialect>(backend, profile, upstream.clone())),
            #[cfg(feature = "mihomo")]
            FcaeBackend::Mihomo => rt.block_on(fcae_runtime::proxy_cores::test_saved_profile::<fcae_bridge_mihomo::MihomoDialect>(backend, profile, upstream)),
            _ => Err(CoreError::BackendUnavailable("selected test core")),
        };
        // The runtime is the test's own and nothing may outlive this call: a
        // stop left running by a bounded halt is abandoned here, where dropping
        // the runtime would block the test thread until it finished.
        rt.shutdown_background();
        if let Some(ms) = result? { *out_ms = ms; }
        Ok(())
    })
}

/// Blocking test of a saved share-link profile. Call from a worker thread.
/// On a successful call UINT32_MAX means the request did not succeed.
#[no_mangle]
pub unsafe extern "C" fn fcae_core_test_profile(
    text: *const c_char, backend: i32, out_ms: *mut u32,
) -> FcaeStatus {
    // The barrier is taken when it is free and skipped beside a live session;
    // the test itself is the inner call, which reports its own status and
    // message.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime().and_then(|rt| rt.supervisor.with_idle_engines_best_effort(|| Ok(core_test_profile(text, backend, out_ms))))
    }));
    match outcome {
        Ok(Ok(status)) => status,
        Ok(Err(error)) => {
            let msg = error.to_string();
            log::error!("[ffi] fcae_core_test_profile: {msg}");
            set_last_error(&msg);
            error.status()
        }
        Err(_) => {
            set_last_error("fcae_core_test_profile: panicked");
            FcaeStatus::Internal
        }
    }
}

// Result/lease access is intentionally independent of the engine lifetime:
// the UI can restore saved results before fcae_init.
#[no_mangle]
pub extern "C" fn fcae_core_test_try_begin() -> bool { guard_value("test lease", false, profile_test_jobs::try_begin) }
#[no_mangle]
pub extern "C" fn fcae_core_test_finish() { guard_value("test lease finish", (), profile_test_jobs::finish) }
#[no_mangle]
pub extern "C" fn fcae_core_test_busy() -> bool { guard_value("test lease busy", true, profile_test_jobs::busy) }
#[no_mangle]
pub extern "C" fn fcae_core_test_results_clear() { guard_value("test results clear", (), profile_test_jobs::clear) }
#[no_mangle]
pub unsafe extern "C" fn fcae_core_test_result_put(backend:i32, config:*const c_char, ms:i64, error:*const c_char) -> bool {
    guard_value("test result put", false, || {
        if config.is_null() { return false; }
        let error=if error.is_null() { String::new() } else { CStr::from_ptr(error).to_string_lossy().into_owned() };
        profile_test_jobs::put(backend,CStr::from_ptr(config),ms,error); true
    })
}
#[no_mangle]
pub unsafe extern "C" fn fcae_core_test_result_get(backend:i32, config:*const c_char, ms:*mut i64, error:*mut c_char, capacity:u32) -> bool {
    guard_value("test result get", false, || {
        if config.is_null() || ms.is_null() || (capacity>0 && error.is_null()) { return false; }
        let Some((value,message))=profile_test_jobs::get(backend,CStr::from_ptr(config)) else { return false; };
        *ms=value;
        if capacity>0 {
            let bytes=message.as_bytes(); let count=bytes.len().min((capacity-1) as usize);
            std::ptr::copy_nonoverlapping(bytes.as_ptr(),error.cast::<u8>(),count); *error.add(count)=0;
        }
        true
    })
}

#[no_mangle]
pub extern "C" fn fcae_route_test_result_put(route:i32, ms:i64) -> bool {
    guard_value("route result put", false, || { if route<0 { return false; } profile_test_jobs::route_put(route,ms); true })
}
#[no_mangle]
pub unsafe extern "C" fn fcae_route_test_result_get(route:i32, ms:*mut i64) -> bool {
    guard_value("route result get", false, || {
        if route<0 || ms.is_null() { return false; }
        let Some(value)=profile_test_jobs::route_get(route) else { return false; }; *ms=value; true
    })
}

/// One saved-profile test submitted to the background worker.
#[repr(C)]
pub struct FcaeCoreTestRequest { config: *const c_char, backend: i32 }
type FcaeCoreTestCallback = unsafe extern "C" fn(u32, u32, *const c_char, *mut c_void);

/// Copy a batch and run it on a Rust-owned pool of `workers` threads (0 = one
/// per profile, capped). The batch takes the engine barrier when it is free;
/// beside a live session it runs anyway, on instances of its own -- the cores
/// are instance based, so profiles of one core run side by side like profiles
/// of several, and a session is never stopped to make room for a test.
///
/// `callback` runs on a pool thread, never the UI thread: once per profile
/// with its index and `ms` (UINT32_MAX on failure), then once with index
/// UINT32_MAX to mark completion and release the test lease.
/// # Safety
/// jobs points to count valid entries and NUL-terminated config strings. The
/// callback and user_data stay valid until the final UINT32_MAX callback. The
/// callback must not unwind across the C ABI.
#[no_mangle]
pub unsafe extern "C" fn fcae_core_test_profiles_async(
    jobs: *const FcaeCoreTestRequest, count: u32, workers: u32,
    callback: Option<FcaeCoreTestCallback>, user_data: *mut c_void,
) -> FcaeStatus {
    guard("fcae_core_test_profiles_async", || {
        if jobs.is_null() { return Err(CoreError::NullArgument("jobs")); }
        let callback = callback.ok_or(CoreError::NullArgument("callback"))?;
        if count == 0 || count > 10000 { return Err(CoreError::InvalidConfig("invalid test batch size".into())); }
        let mut copied = Vec::with_capacity(count as usize);
        for job in std::slice::from_raw_parts(jobs, count as usize) {
            if job.config.is_null() { return Err(CoreError::NullArgument("config")); }
            copied.push(profile_test_jobs::Profile { backend: job.backend, text: CStr::from_ptr(job.config).to_owned() });
        }
        let supervisor = &runtime()?.supervisor;
        let keys = copied.clone();
        if !profile_test_jobs::try_begin() { return Err(CoreError::AlreadyRunning); }
        // Opaque data belongs to the C caller. It must remain valid to completion.
        let context = user_data as usize;
        let spawned = profile_test_jobs::spawn(copied, workers,
            |job| {
                let mut ms=u32::MAX;
                let status=unsafe { core_test_profile(job.text.as_ptr(),job.backend,&mut ms) };
                if matches!(status,FcaeStatus::Ok) { Ok(ms) } else {
                    let p=fcae_last_error();
                    Err(if p.is_null() { "Test failed".to_owned() } else { unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned() })
                }
            },
            move |index, result| {
                let (ms, error)=match result { Ok(ms)=>(ms,String::new()), Err(e)=>(u32::MAX,e) };
                if let Some(key)=keys.get(index as usize) {
                    profile_test_jobs::put(key.backend,&key.text,if ms==u32::MAX {-1} else {i64::from(ms)},error.clone());
                }
                let error=CString::new(error.replace('\0', " ")).unwrap_or_default();
                unsafe { callback(index,ms,error.as_ptr(),context as *mut c_void); }
            },
            move || { profile_test_jobs::finish(); unsafe { callback(u32::MAX,u32::MAX,std::ptr::null(),context as *mut c_void); } },
            // One barrier for the batch: per-profile holds would keep every
            // worker but one waiting on the engines between tests.
            move |body| supervisor.with_idle_engines_best_effort(|| { body(); Ok(()) }).map_err(|error| error.to_string()),
        );
        if let Err(e)=spawned { profile_test_jobs::finish(); return Err(CoreError::Internal(format!("cannot start profile test worker: {e}"))); }
        Ok(())
    })
}

/// Preflights one saved core config without starting a runtime, so the config
/// editor can refuse a bad paste while the user is still in the dialog.
///
/// `backend` is [`fcae_abi::FcaeBackend`] (`3` = Xray, `4` = sing-box, `5` = Mihomo). On
/// success `out` receives the empty string and the return value is true;
/// otherwise `out` receives the reason. An empty config is always rejected:
/// a caller that means "no config" must not call this at all.
///
/// # Safety
/// `config` must be NULL or NUL-terminated; `out` NULL or `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn fcae_core_check_profile(
    config: *const c_char,
    backend: i32,
    out: *mut c_char,
    cap: u32,
) -> bool {
    let checked = guard_value("fcae_core_check_profile", Err("invalid config".to_string()), || {
        let backend = FcaeBackend::try_from(backend as u32)
            .map_err(|_| format!("backend={backend} is invalid"))?;
        if !config::is_core_backend(backend) {
            return Err(format!(
                "backend={} is not Xray, sing-box or Mihomo",
                config::backend_label(backend)
            ));
        }
        let text = if config.is_null() { None } else { CStr::from_ptr(config).to_str().ok() };
        let text = text.ok_or_else(|| "the config is not valid UTF-8".to_string())?;
        // The editor may run before a VPN runtime/backends have been created.
        #[cfg(feature = "xray")]
        fcae_bridge_xray::install_validator();
        #[cfg(feature = "singbox")]
        fcae_bridge_singbox::install_validator();
        #[cfg(feature = "mihomo")]
        fcae_bridge_mihomo::install_validator();
        fcae_runtime::saved_configs::check_config(backend, text)?;
        Ok(String::new())
    });
    if !out.is_null() && cap > 0 {
        let text = match &checked {
            Ok(text) | Err(text) => text,
        };
        fill(std::slice::from_raw_parts_mut(out, cap as usize), text);
    }
    checked.is_ok()
}

/// The name a saved core config gives itself: a share link's `#fragment`, or
/// the name in its payload where it has no fragment (VMess `ps`, SSR
/// `remarks`), or the label a native config carries.
/// Returns true and writes it into `out`; returns false and writes "" when the
/// config names nothing, so the editor can make a name up for an entry the user
/// left unnamed. The config is not validated here.
///
/// # Safety
/// `config` must be NULL or NUL-terminated; `out` must be NULL or point to `cap`
/// writable bytes.
#[no_mangle]
pub unsafe extern "C" fn fcae_core_profile_name(
    config: *const c_char,
    backend: i32,
    out: *mut c_char,
    cap: u32,
) -> bool {
    let name = guard_value("fcae_core_profile_name", None, || {
        let backend = FcaeBackend::try_from(backend as u32).ok()?;
        if !config::is_core_backend(backend) || config.is_null() {
            return None;
        }
        let text = CStr::from_ptr(config).to_str().ok()?;
        fcae_runtime::saved_configs::suggested_name(backend, text)
    });
    if !out.is_null() && cap > 0 {
        fill(
            std::slice::from_raw_parts_mut(out, cap as usize),
            name.as_deref().unwrap_or(""),
        );
    }
    name.is_some()
}

/// What a saved core config lets a session serve, bitwise (`1` = SOCKS5,
/// `2` = HTTP; see `FCAE_CORE_LISTENER_*`), and the ports it pins for those
/// listeners. A pinned port is zero when the config names none — a share link
/// never does, because the engine builds its listeners.
///
/// The config editors use this to offer a switch only where a config can answer
/// and to start a port field where the config put it: a native config with a
/// lone SOCKS5 inbound cannot serve an HTTP proxy, and rewriting a port the
/// config declared is a change the user never asked for.
///
/// # Safety
/// `config` must be NULL or NUL-terminated; the port pointers must be NULL or
/// point at a writable `uint32_t`.
#[no_mangle]
pub unsafe extern "C" fn fcae_core_listeners(
    config: *const c_char,
    backend: i32,
    socks_port: *mut u32,
    http_port: *mut u32,
) -> u32 {
    let listeners = guard_value("fcae_core_listeners", fcae_runtime::saved_configs::Listeners::default(), || {
        let Ok(backend) = FcaeBackend::try_from(backend as u32) else {
            return fcae_runtime::saved_configs::Listeners::default();
        };
        if !config::is_core_backend(backend) || config.is_null() {
            return fcae_runtime::saved_configs::Listeners::default();
        }
        let Ok(text) = CStr::from_ptr(config).to_str() else {
            return fcae_runtime::saved_configs::Listeners::default();
        };
        fcae_runtime::saved_configs::listeners(backend, text)
    });
    let pinned = |port: Option<u16>| port.map_or(0, u32::from);
    if !socks_port.is_null() {
        *socks_port = pinned(listeners.socks_port);
    }
    if !http_port.is_null() {
        *http_port = pinned(listeners.http_port);
    }
    listeners.kinds
}

/// One `core|position|name|protocol|port|scope` record for an inbound a live
/// core reports.
///
/// `name` is what the instance is called — the user's own name for the saved
/// config it runs — and `position` is its place in the route, counted across
/// every core in it: the exit is `1` and each hop above it the next number.
/// `scope` is `any` for an inbound bound to every interface and `local` for a
/// loopback one: a chained hop serves only the hop below it, so offering its
/// port on the LAN address would name an address that refuses the connection.
#[cfg(any(feature = "xray", feature = "singbox", feature = "mihomo"))]
fn core_record(core: &str, position: u64, name: &str, listener: &CoreListener) -> String {
    let scope = if listener.any { "any" } else { "local" };
    format!(
        "{core}|{position}|{name}|{}|{}|{scope}",
        listener.proto, listener.port
    )
}

/// Every inbound of every live instance, in route order, numbered across the
/// cores the route runs.
///
/// The two halves are what neither side knows alone: the shims answer what each
/// instance is listening on, and the live registry answers which route the
/// instance belongs to, where in that route it sits and what the user calls it.
/// Listing by shim instead put every Xray instance above every sing-box one —
/// the order the cores happen to be compiled in, not the order the route runs —
/// and numbered each core's instances from one, so a route of three hops read
/// `#1, #2, #1`.
#[cfg(any(feature = "xray", feature = "singbox", feature = "mihomo"))]
fn listener_records() -> Vec<String> {
    let live = fcae_runtime::proxy_cores::live_instances();
    if live.is_empty() {
        return Vec::new();
    }
    // One shim call per core: the ports of every instance of that core, keyed by
    // the handle the session published the instance under.
    #[cfg(feature = "xray")]
    let xray = fcae_bridge_xray::listeners();
    #[cfg(feature = "singbox")]
    let singbox = fcae_bridge_singbox::listeners();
    #[cfg(feature = "mihomo")]
    let mihomo = fcae_bridge_mihomo::listeners();
    let mut records = Vec::new();
    let mut position = 0;
    for instance in live {
        let reported: &[CoreListener] = match instance.backend {
            #[cfg(feature = "xray")]
            FcaeBackend::Xray => xray.as_slice(),
            #[cfg(feature = "singbox")]
            FcaeBackend::SingBox => singbox.as_slice(),
            #[cfg(feature = "mihomo")]
            FcaeBackend::Mihomo => mihomo.as_slice(),
            _ => &[],
        };
        let inbounds: Vec<&CoreListener> = reported
            .iter()
            .filter(|listener| listener.handle == instance.handle)
            .collect();
        let Some(first) = inbounds.first() else {
            // Nothing to show for it: an instance with no inbound the app can
            // name does not take a number of its own.
            continue;
        };
        let core = fcae_runtime::config::backend_label(instance.backend);
        // A saved config is named by the user; one started without one is shown
        // under the config's own description of itself.
        let name = if !instance.name.is_empty() {
            instance.name
        } else if !first.label.is_empty() {
            first.label.clone()
        } else {
            core.to_string()
        };
        position += 1;
        for listener in inbounds {
            records.push(core_record(core, position, &name, listener));
        }
    }
    records
}

/// No core in this build, so nothing is listening to report.
#[cfg(not(any(feature = "xray", feature = "singbox", feature = "mihomo")))]
fn listener_records() -> Vec<String> {
    Vec::new()
}

/// What the live proxy cores are listening on, one record per inbound:
/// `core|position|name|protocol|port|scope`, records separated by `;`.
///
/// The connection info in the UI reads this instead of the settings: a saved
/// config declares the ports of its own inbounds, a chain runs one instance per
/// hop, and a native config may declare several listeners at once — so the one
/// port in the settings is not the answer to "what is listening", and naming it
/// sent the user to a port the session was not serving from.
///
/// Returns the bytes written without the terminator, or the bytes it needs when
/// `capacity` is too small (nothing is written then).
///
/// # Safety
/// `out` must be NULL or point at `capacity` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn fcae_live_listeners(out: *mut c_char, capacity: u32) -> u32 {
    guard_value("fcae_live_listeners", 0, || {
        let text = listener_records().join(";");
        let needed = text.len() as u32;
        if out.is_null() || capacity == 0 {
            return needed + 1;
        }
        if needed >= capacity {
            return needed + 1;
        }
        fill(
            std::slice::from_raw_parts_mut(out, capacity as usize),
            &text,
        );
        needed
    })
}

/// Psiphon's currently bound SOCKS port, or zero when unavailable.
#[no_mangle]
pub extern "C" fn fcae_psiphon_socks_port() -> u16 {
    #[cfg(feature = "psiphon")]
    { guard_value("fcae_psiphon_socks_port", 0, || fcae_bridge_psiphon::proxy_ports().0) }
    #[cfg(not(feature = "psiphon"))]
    { 0 }
}

/// Psiphon's currently bound HTTP port, or zero when unavailable.
#[no_mangle]
pub extern "C" fn fcae_psiphon_http_port() -> u16 {
    #[cfg(feature = "psiphon")]
    { guard_value("fcae_psiphon_http_port", 0, || fcae_bridge_psiphon::proxy_ports().1) }
    #[cfg(not(feature = "psiphon"))]
    { 0 }
}

/// Android Psiphon service attach request JSON. Returns required bytes excluding NUL.
#[no_mangle]
pub unsafe extern "C" fn fcae_psiphon_attach_request(out: *mut std::ffi::c_char, cap: u32) -> u32 {
    #[cfg(feature = "psiphon")]
    let request = guard_value("fcae_psiphon_attach_request", String::new(), fcae_bridge_psiphon::host_request);
    #[cfg(not(feature = "psiphon"))]
    let request = String::new();
    if !out.is_null() && cap > 0 { fill(std::slice::from_raw_parts_mut(out, cap as usize), &request); }
    request.len() as u32
}

#[no_mangle]
pub extern "C" fn fcae_psiphon_attach_complete(id: u64, socks: u16, http: u16) {
    #[cfg(feature = "psiphon")]
    guard_value("fcae_psiphon_attach_complete", (), || fcae_bridge_psiphon::host_complete(id, socks, http));
    #[cfg(not(feature = "psiphon"))]
    let _ = (id, socks, http);
}

/// Install Android's `VpnService.protect(fd)` for Psiphon's own sockets.
///
/// Psiphon dials out while our TUN is up, so without this its connections are
/// captured by the tunnel and it tries to reach the internet through itself.
/// Desktop never needs it: the routing table already excludes our sockets.
/// Pass NULL to clear.
#[no_mangle]
pub extern "C" fn fcae_set_psiphon_protect(
    cb: Option<unsafe extern "C" fn(std::ffi::c_int) -> std::ffi::c_int>,
) -> FcaeStatus {
    guard("fcae_set_psiphon_protect", || {
        #[cfg(feature = "psiphon")]
        fcae_bridge_psiphon::set_protect_callback(cb);
        #[cfg(not(feature = "psiphon"))]
        let _ = cb;
        Ok(())
    })
}

/// Install Android's `VpnService.protect(fd)` for Firefox carrier sockets.
/// The callback returns 1 on success and 0 on failure, matching Psiphon's ABI.
#[no_mangle]
pub extern "C" fn fcae_set_firefox_protect(
    cb: Option<unsafe extern "C" fn(std::ffi::c_int) -> std::ffi::c_int>,
) -> FcaeStatus {
    guard("fcae_set_firefox_protect", || {
        #[cfg(feature = "firefox")]
        fcae_firefox_bridge::set_protect_callback(cb);
        #[cfg(feature = "urnetwork")]
        fcae_bridge_tun2socks::urnetwork::set_protect(cb);
        #[cfg(not(feature = "firefox"))]
        let _ = cb;
        Ok(())
    })
}

/// Returns the oldest pending visual CAPTCHA request ID, or zero when no human
/// answer is needed. The opaque image is fetched once with `captcha_image`.
#[no_mangle]
pub extern "C" fn fcae_firefox_captcha_pending() -> u64 {
    #[cfg(feature = "firefox")]
    { return fcae_firefox_bridge::accounts::captcha_pending(); }
    #[cfg(not(feature = "firefox"))]
    { 0 }
}

/// Two-call image read: the return value is the required byte count excluding
/// NUL. A second call with capacity required+1 copies the immutable data URL.
#[no_mangle]
pub unsafe extern "C" fn fcae_firefox_captcha_image(id: u64, out: *mut c_char, cap: u32) -> u32 {
    #[cfg(feature = "firefox")]
    let text = guard_value("fcae_firefox_captcha_image", String::new(), || {
        fcae_firefox_bridge::accounts::captcha_image(id).unwrap_or_default()
    });
    #[cfg(not(feature = "firefox"))]
    let text = { let _ = id; String::new() };
    if !out.is_null() && cap > 0 && !text.is_empty() {
        fill(std::slice::from_raw_parts_mut(out, cap as usize), &text);
    }
    text.len() as u32
}

/// Returns the number of RGBA bytes for a pending visual CAPTCHA, or zero.
/// The dimensions are written when available; a buffer of the returned size
/// receives the pixels on a second call.
#[no_mangle]
pub unsafe extern "C" fn fcae_firefox_captcha_rgba(
    id: u64, out: *mut u8, cap: u32, width: *mut u32, height: *mut u32,
) -> u32 {
    #[cfg(feature = "firefox")]
    {
        let image = guard_value("fcae_firefox_captcha_rgba", None, ||
            fcae_firefox_bridge::accounts::captcha_rgba(id));
        let Some((w, h, pixels)) = image else { return 0 };
        if !width.is_null() { *width = w; }
        if !height.is_null() { *height = h; }
        if !out.is_null() && cap as usize >= pixels.len() {
            std::ptr::copy_nonoverlapping(pixels.as_ptr(), out, pixels.len());
        }
        pixels.len() as u32
    }
    #[cfg(not(feature = "firefox"))]
    { let _ = (id, out, cap, width, height); 0 }
}

#[no_mangle]
pub unsafe extern "C" fn fcae_decode_png_rgba(
    png: *const u8, png_len: u32, out: *mut u8, cap: u32, width: *mut u32, height: *mut u32,
) -> u32 {
    if png.is_null() || png_len == 0 { return 0; }
    let bytes = std::slice::from_raw_parts(png, png_len as usize);
    // The caller asks for the pixel size before it allocates the buffer, then
    // asks again to fill it. A null `out` is that first question: reading the
    // header instead of decoding gives the same answer and stops the first
    // frame from decoding the wallpaper twice on the UI thread.
    if out.is_null() {
        use image::ImageDecoder;
        let Ok(reader) = image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format()
        else { return 0; };
        let Ok(decoder) = reader.into_decoder() else { return 0; };
        let (w, h) = decoder.dimensions();
        if w == 0 || h == 0 { return 0; }
        let Some(size) = u64::from(w).checked_mul(u64::from(h) * 4)
            .and_then(|size| u32::try_from(size).ok()) else { return 0; };
        if !width.is_null() { *width = w; }
        if !height.is_null() { *height = h; }
        return size;
    }
    let Ok(img) = image::load_from_memory(bytes) else { return 0 };
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    let pixels = rgba.into_raw();
    if !width.is_null() { *width = w; }
    if !height.is_null() { *height = h; }
    if cap as usize >= pixels.len() {
        std::ptr::copy_nonoverlapping(pixels.as_ptr(), out, pixels.len());
    }
    pixels.len() as u32
}

/// A picture the user chose, as it should be drawn: upright, and no longer
/// than `max_side` on its longer side. Returns the size and, when `decode` is
/// set, the RGBA pixels; the size alone is read from the file's header.
///
/// A photo is stored the way the sensor was held and says in its EXIF block
/// how to turn it, and a phone photo is several times the pixels a window has.
/// The limits are what keeps a file that claims an enormous size from being
/// allocated for.
fn user_image(bytes: &[u8], max_side: u32, decode: bool) -> Option<(u32, u32, Vec<u8>)> {
    use image::metadata::Orientation;
    use image::ImageDecoder;
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(16384);
    limits.max_image_height = Some(16384);
    limits.max_alloc = Some(512 * 1024 * 1024);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().ok()?;
    let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    let (width, height) = decoder.dimensions();
    let (width, height) = match orientation {
        Orientation::Rotate90
        | Orientation::Rotate270
        | Orientation::Rotate90FlipH
        | Orientation::Rotate270FlipH => (height, width),
        _ => (width, height),
    };
    if width == 0 || height == 0 {
        return None;
    }
    let longer = width.max(height);
    let max_side = max_side.max(1);
    let fit = |side: u32| {
        if longer <= max_side {
            side
        } else {
            ((u64::from(side) * u64::from(max_side) + u64::from(longer) / 2) / u64::from(longer))
                .max(1) as u32
        }
    };
    let (width, height) = (fit(width), fit(height));
    if !decode {
        return Some((width, height, Vec::new()));
    }
    let mut picture = image::DynamicImage::from_decoder(decoder).ok()?;
    picture.apply_orientation(orientation);
    if (picture.width(), picture.height()) != (width, height) {
        picture = picture.resize_exact(width, height, image::imageops::FilterType::Triangle);
    }
    Some((width, height, picture.into_rgba8().into_raw()))
}

/// Decodes a PNG, JPEG, WebP, GIF or BMP file to RGBA for the background
/// picture: upright and at most `max_side` on its longer side. Called like
/// `fcae_decode_png_rgba`: it returns the bytes the pixels take and fills `out`
/// when `cap` holds them; with no `out` only the header is read. 0 means the
/// file is not an image this build decodes.
#[no_mangle]
pub unsafe extern "C" fn fcae_decode_image_rgba(
    data: *const u8, len: u32, max_side: u32, out: *mut u8, cap: u32, width: *mut u32, height: *mut u32,
) -> u32 {
    if data.is_null() || len == 0 { return 0; }
    let bytes = std::slice::from_raw_parts(data, len as usize);
    let fill = !out.is_null();
    let Some((w, h, pixels)) = guard_value("fcae_decode_image_rgba", None, || user_image(bytes, max_side, fill)) else {
        return 0;
    };
    let Some(size) = u64::from(w).checked_mul(u64::from(h) * 4).and_then(|size| u32::try_from(size).ok()) else {
        return 0;
    };
    if !width.is_null() { *width = w; }
    if !height.is_null() { *height = h; }
    if fill {
        if pixels.len() != size as usize || cap < size { return 0; }
        std::ptr::copy_nonoverlapping(pixels.as_ptr(), out, pixels.len());
    }
    size
}

/// Submits a trimmed, non-empty human answer. Returns false for an unknown,
/// expired, already answered, or invalid request. Answers never enter snapshots.
#[no_mangle]
pub unsafe extern "C" fn fcae_firefox_captcha_answer(id: u64, answer: *const c_char) -> bool {
    #[cfg(feature = "firefox")]
    {
        return guard_value("fcae_firefox_captcha_answer", false, || {
            if answer.is_null() { return false; }
            let Ok(answer) = CStr::from_ptr(answer).to_str() else { return false };
            fcae_firefox_bridge::accounts::captcha_answer(id, answer)
        });
    }
    #[cfg(not(feature = "firefox"))]
    { let _ = (id, answer); false }
}

/// The relay URL may contain a secret. Never log it or include it in errors.
#[no_mangle]
pub unsafe extern "C" fn fcae_firefox_relay_set(data_dir: *const c_char, url: *const c_char) -> bool {
    #[cfg(feature = "firefox")]
    {
        return guard_value("fcae_firefox_relay_set", false, || {
            if data_dir.is_null() || url.is_null() { return false; }
            let (Ok(dir), Ok(url)) = (CStr::from_ptr(data_dir).to_str(), CStr::from_ptr(url).to_str()) else { return false };
            if dir.is_empty() { return false; }
            fcae_firefox_bridge::set_relay_url(dir, url).is_ok()
        });
    }
    #[cfg(not(feature = "firefox"))]
    { let _ = (data_dir, url); false }
}

/// Returns the required byte length, or UINT32_MAX on failure.
#[no_mangle]
pub unsafe extern "C" fn fcae_firefox_relay_get(data_dir: *const c_char, out: *mut c_char, cap: u32) -> u32 {
    #[cfg(feature = "firefox")]
    {
        return guard_value("fcae_firefox_relay_get", u32::MAX, || {
            if data_dir.is_null() { return u32::MAX; }
            let Ok(dir) = CStr::from_ptr(data_dir).to_str() else { return u32::MAX };
            if dir.is_empty() { return u32::MAX; }
            let Ok(value) = fcae_firefox_bridge::relay_url(dir) else { return u32::MAX };
            if !out.is_null() && cap > 0 {
                fill(std::slice::from_raw_parts_mut(out, cap as usize), &value);
            }
            value.len() as u32
        });
    }
    #[cfg(not(feature = "firefox"))]
    { let _ = (data_dir, out, cap); u32::MAX }
}

/// Set a live backend log gate: backend 2 = Firefox, 6 = URnetwork;
/// level 0 = silent, 1 = error, 2 = warning, 3 = info, 4 = debug.
#[no_mangle]
pub extern "C" fn fcae_backend_set_log_level(backend: u32, level: u32) {
    if !matches!(backend, 2 | 6) || level > 4 { return; }
    logger::set_backend_level(backend, level as u8);
    #[cfg(feature = "urnetwork")]
    if backend == 6 {
        fcae_bridge_tun2socks::urnetwork::set_log_callback(Some(fcae_ur_log));
        fcae_bridge_tun2socks::urnetwork::set_log_level(level);
    }
}

// The Go adapter forwards only bounded, sanitized messages; never retain its pointer.
#[no_mangle]
pub unsafe extern "C" fn fcae_ur_log(level: u32, message: *const c_char) {
    if message.is_null() || !(1..=4).contains(&level) { return; }
    guard_value("fcae_ur_log", (), || {
        let text = CStr::from_ptr(message).to_string_lossy();
        let severity = match level { 1 => log::Level::Error, 2 => log::Level::Warn,
            3 => log::Level::Info, _ => log::Level::Debug };
        log::log!(target: "fcae.urnetwork", severity, "[urnetwork] {}", text);
    });
}

/// Submit a URnetwork account operation JSON request. Returns an opaque job ID,
/// or 0 for an invalid request, a busy queue, or unavailable feature. Secrets are consumed by the
/// account worker and are never returned by `fcae_urnetwork_job_poll`.
#[no_mangle]
pub unsafe extern "C" fn fcae_urnetwork_account_submit(request: *const c_char) -> u64 {
    #[cfg(feature = "urnetwork")]
    {
        return guard_value("fcae_urnetwork_account_submit", 0, || {
            if request.is_null() {
                return 0;
            }
            let Ok(request) = CStr::from_ptr(request).to_str() else { return 0 };
            fcae_bridge_tun2socks::urnetwork::submit(request)
        });
    }
    #[cfg(not(feature = "urnetwork"))]
    {
        let _ = request;
        0
    }
}

/// Read a job snapshot as JSON. Returns bytes excluding NUL; zero means the
/// job does not exist (or URnetwork is not compiled in).
#[no_mangle]
pub unsafe extern "C" fn fcae_urnetwork_job_poll(id: u64, out: *mut c_char, cap: u32) -> u32 {
    #[cfg(feature = "urnetwork")]
    let text = guard_value("fcae_urnetwork_job_poll", String::new(), || {
        fcae_bridge_tun2socks::urnetwork::poll(id)
    });
    #[cfg(not(feature = "urnetwork"))]
    let text = {
        let _ = id;
        String::new()
    };
    if !out.is_null() && cap > 0 && !text.is_empty() {
        fill(std::slice::from_raw_parts_mut(out, cap as usize), &text);
    }
    text.len() as u32
}

#[no_mangle]
pub extern "C" fn fcae_urnetwork_job_release(id: u64) {
    #[cfg(feature = "urnetwork")]
    guard_value("fcae_urnetwork_job_release", (), || fcae_bridge_tun2socks::urnetwork::release(id));
    #[cfg(not(feature = "urnetwork"))]
    let _ = id;
}

/// Submit a Firefox account operation JSON request. Returns an opaque job ID,
/// or 0 for an invalid request, a busy queue, or unavailable feature. Secrets are consumed by the
/// account worker and are never returned by `fcae_firefox_job_poll`.
#[no_mangle]
pub unsafe extern "C" fn fcae_firefox_account_submit(request: *const c_char) -> u64 {
    #[cfg(feature = "firefox")]
    {
        return guard_value("fcae_firefox_account_submit", 0, || {
            if request.is_null() {
                return 0;
            }
            let Ok(request) = CStr::from_ptr(request).to_str() else { return 0 };
            fcae_firefox_bridge::accounts::submit(request)
        });
    }
    #[cfg(not(feature = "firefox"))]
    {
        let _ = request;
        0
    }
}

/// Read a job snapshot as JSON. Returns bytes excluding NUL; zero means the
/// job does not exist (or Firefox is not compiled in).
#[no_mangle]
pub unsafe extern "C" fn fcae_firefox_job_poll(id: u64, out: *mut c_char, cap: u32) -> u32 {
    #[cfg(feature = "firefox")]
    let text = guard_value("fcae_firefox_job_poll", std::sync::Arc::<str>::from(""), || {
        fcae_firefox_bridge::accounts::poll(id).unwrap_or_else(|| std::sync::Arc::<str>::from(""))
    });
    #[cfg(not(feature = "firefox"))]
    let text = {
        let _ = id;
        std::sync::Arc::<str>::from("")
    };
    if !out.is_null() && cap > 0 && !text.is_empty() {
        fill(std::slice::from_raw_parts_mut(out, cap as usize), &text);
    }
    text.len() as u32
}

#[no_mangle]
pub extern "C" fn fcae_firefox_job_release(id: u64) {
    #[cfg(feature = "firefox")]
    guard_value("fcae_firefox_job_release", (), || fcae_firefox_bridge::accounts::release(id));
    #[cfg(not(feature = "firefox"))]
    let _ = id;
}

/// Install the optional host CAPTCHA solver. The callback receives an image
/// data URL and writes a NUL-terminated answer of at most 256 bytes. It
/// returns the answer length, or <=0 when the challenge cannot be solved.
#[no_mangle]
pub extern "C" fn fcae_firefox_set_captcha_callback(
    callback: Option<unsafe extern "C" fn(*const c_char, u32, *mut c_char, u32, *mut c_void) -> std::ffi::c_int>,
    user_data: *mut c_void,
) -> FcaeStatus {
    guard("fcae_firefox_set_captcha_callback", || {
        #[cfg(feature = "firefox")]
        fcae_firefox_bridge::set_captcha_callback(callback, user_data);
        #[cfg(not(feature = "firefox"))]
        let _ = (callback, user_data);
        Ok(())
    })
}

/// Install the host's view of the underlying network for Psiphon.
///
/// `dns` returns a comma-delimited list of the resolvers in use on the
/// underlying network, `connectivity` returns 1 when a usable network exists,
/// and `network_id` returns an identity for the active network. The strings
/// must be `malloc`/`strdup` allocated: ownership passes to the library, which
/// releases them with `free`.
///
/// `dns` is mandatory on Android. Once the protect hook is installed upstream
/// stops using the platform resolver, so without this the tunnel has no DNS
/// servers at all and every dial fails. Pass NULL for any of them to clear.
#[no_mangle]
pub extern "C" fn fcae_set_psiphon_network_callbacks(
    dns: Option<unsafe extern "C" fn() -> *mut c_char>,
    connectivity: Option<unsafe extern "C" fn() -> std::ffi::c_int>,
    network_id: Option<unsafe extern "C" fn() -> *mut c_char>,
) -> FcaeStatus {
    guard("fcae_set_psiphon_network_callbacks", || {
        #[cfg(feature = "psiphon")]
        fcae_bridge_psiphon::set_network_callbacks(dns, connectivity, network_id);
        #[cfg(not(feature = "psiphon"))]
        let _ = (dns, connectivity, network_id);
        Ok(())
    })
}

/// How many backends [`fcae_backend_info`] can describe.
#[no_mangle]
pub extern "C" fn fcae_backend_count() -> u32 {
    fcae_runtime::registry::ALL.len() as u32
}

fn backend_id_str(id: FcaeBackend) -> &'static str {
    match id {
        FcaeBackend::Aether => "aether",
        FcaeBackend::Psiphon => "psiphon",
        FcaeBackend::Firefox => "firefox",
        FcaeBackend::Xray => "xray",
        FcaeBackend::SingBox => "sing-box",
        FcaeBackend::Mihomo => "mihomo",
        FcaeBackend::URnetwork => "urnetwork",
    }
}

fn backend_display_name(id: FcaeBackend) -> &'static str {
    match id {
        FcaeBackend::Aether => "Aether (WARP / MASQUE)",
        FcaeBackend::Psiphon => "Psiphon",
        FcaeBackend::Firefox => "Firefox IP Protection",
        FcaeBackend::Xray => "Xray-core",
        FcaeBackend::SingBox => "sing-box",
        FcaeBackend::Mihomo => "mihomo",
        FcaeBackend::URnetwork => "URnetwork",
    }
}

/// Tear everything down and release resources. After this, `fcae_init` must
/// be called again before any other function.
#[no_mangle]
pub extern "C" fn fcae_shutdown() -> FcaeStatus {
    guard("fcae_shutdown", || {
        #[cfg(target_os="macos")]
        macos_app_routing::shutdown_maintenance();
        let _ = fcae_runtime::desktop_app_routing::request(r#"{"action":"shutdown"}"#);
        fcae_sponsor::set_connected(false);
        fcae_sponsor::set_proxy(None);
        exit_ip::reset();
        if let Some(rt) = RUNTIME.get() {
            let _ = rt.supervisor.stop();
            // stop() is instant for the UI; this call additionally means
            // "the process is about to die", so give the background worker
            // a bounded budget to finish its OS restore (routes/DNS) before
            // the exit. See Supervisor::wait_stopped for why the budget does
            // not need to cover the slow backend-join tail.
            rt.supervisor.wait_stopped(std::time::Duration::from_secs(5));
            rt.telemetry.set_state_hook(None);
            // Drop any Android descriptor from the finished session. It is a
            // small integer that the JVM will recycle onto an unrelated file,
            // so a latched value makes the next start dup a stranger's fd.
            #[cfg(any(feature = "tun", feature = "zeptun", feature = "hev"))]
            rt.engines.clear_android_fd();
        }
        logger::uninstall();
        Ok(())
    })
}

/// Build the telemetry state hook that forwards to the host's `state_cb`.
fn state_hook(opts: &FcaeInitOptions) -> Option<Box<dyn Fn(FcaeState) + Send + Sync>> {
    let cb = opts.state_cb?;
    let ud = opts.user_data as usize;
    Some(Box::new(move |state| {
        // SAFETY: user_data is opaque to us and the host guarantees it
        // outlives the library (documented in fcae.h).
        unsafe { cb(state, ud as *mut c_void) };
    }))
}


/// Start an asynchronous update check. Poll with [`fcae_poll_update`].
///
/// Calling this while a check is already running is a no-op.
///
/// # Safety
/// `current_version` must be NULL or a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn fcae_check_update_async(
    current_version: *const c_char,
    include_prereleases: bool,
) -> FcaeStatus {
    guard("fcae_check_update_async", move || {
        runtime()?;
        let cur = config::cstr_opt(current_version).unwrap_or_else(|| "dev".into());
        fcae_runtime::update::check_async(cur, include_prereleases);
        Ok(())
    })
}

/// Evaluate a version manifest the host fetched itself.
///
/// Android does its HTTP in Kotlin (native threads there hit DNS problems),
/// so it uses this instead of [`fcae_check_update_async`].
///
/// # Safety
/// Both arguments must be NULL or valid NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn fcae_check_update_from_json(
    current_version: *const c_char,
    json: *const c_char,
    include_prereleases: bool,
) -> FcaeStatus {
    guard("fcae_check_update_from_json", move || {
        runtime()?;
        let cur = config::cstr_opt(current_version).unwrap_or_else(|| "dev".into());
        let json = config::cstr_opt(json)
            .ok_or_else(|| CoreError::NullArgument("json"))?;
        if fcae_runtime::update::check_from_json(&cur, &json, include_prereleases) {
            Ok(())
        } else {
            Err(CoreError::Internal(
                fcae_runtime::update::snapshot().status,
            ))
        }
    })
}

/// Read the current update-check state.
///
/// Returns [`FcaeStatus::Ok`] once a check has completed (successfully or
/// not); while one is still running it returns [`FcaeStatus::Timeout`] so the
/// caller can distinguish "no answer yet" from "answered".
///
/// # Safety
/// `out` must point to a valid, correctly-stamped [`FcaeUpdateInfo`].
#[no_mangle]
pub unsafe extern "C" fn fcae_poll_update(out: *mut FcaeUpdateInfo) -> FcaeStatus {
    let out_ptr = out;
    let status = guard("fcae_poll_update", move || {
        let out = out_ptr.as_mut().ok_or(CoreError::NullArgument("out"))?;
        if out.abi_version != FCAE_ABI_VERSION
            || out.struct_size as usize != std::mem::size_of::<FcaeUpdateInfo>()
        {
            return Err(CoreError::AbiMismatch("FcaeUpdateInfo".into()));
        }

        let s = fcae_runtime::update::snapshot();
        out.check_in_progress = s.in_progress;
        out.check_done = s.done;
        out.error_kind = s.error_kind as u32;
        fill(&mut out.status_message, &s.status);
        fill(&mut out.raw_body, &s.raw_body);

        match &s.result {
            Some(r) => {
                out.update_available = r.update_available;
                out.is_prerelease = r.is_prerelease;
                fill(&mut out.latest_version, &r.latest_version);
                fill(&mut out.release_date, &r.release_date);
                fill(&mut out.release_notes, &r.release_notes);
                fill(&mut out.download_url, &r.download_url);
            }
            None => {
                out.update_available = false;
                out.is_prerelease = false;
                fill(&mut out.latest_version, "");
                fill(&mut out.release_date, "");
                fill(&mut out.release_notes, "");
                fill(&mut out.download_url, "");
            }
        }
        Ok(())
    });

    if status != FcaeStatus::Ok {
        return status;
    }
    if fcae_runtime::update::snapshot().done {
        FcaeStatus::Ok
    } else {
        FcaeStatus::Timeout
    }
}

static SPONSOR_FRAME: Mutex<Option<fcae_sponsor::SponsorFrame>> = Mutex::new(None);

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "C" fn fcae_sponsor_initialize_android_context(
    java_vm: *mut c_void,
    context: *mut c_void,
) -> bool {
    guard_value("fcae_sponsor_initialize_android_context", false, move || {
        fcae_sponsor::initialize_android_context(java_vm, context)
    })
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_load_cache() {
    guard_value("fcae_sponsor_load_cache", (), || fcae_sponsor::load_cached_manifest());
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_refresh_manifest_async() {
    guard_value("fcae_sponsor_refresh_manifest_async", (), || fcae_sponsor::refresh_manifest_async());
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_refresh_manifest_now_async() {
    guard_value("fcae_sponsor_refresh_manifest_now_async", (), || fcae_sponsor::refresh_manifest_now_async());
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_manifest_due() -> bool {
    guard_value("fcae_sponsor_manifest_due", false, || fcae_sponsor::manifest_due())
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_manifest_refresh_remaining_secs() -> u64 {
    guard_value("fcae_sponsor_manifest_refresh_remaining_secs", 0, || fcae_sponsor::manifest_refresh_remaining_secs())
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_manifest_check_started() {
    guard_value("fcae_sponsor_manifest_check_started", (), || fcae_sponsor::manifest_check_started());
}

#[no_mangle]
pub unsafe extern "C" fn fcae_sponsor_set_manifest_json(json: *const c_char) -> FcaeStatus {
    guard("fcae_sponsor_set_manifest_json", move || {
        if json.is_null() { return Err(CoreError::NullArgument("json")); }
        let bytes = CStr::from_ptr(json).to_bytes();
        fcae_sponsor::set_manifest_json(bytes).map_err(CoreError::InvalidConfig)
    })
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_set_connected(connected: bool) {
    guard_value("fcae_sponsor_set_connected", (), || fcae_sponsor::set_connected(connected));
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_set_ui_active(active: bool) {
    // Held across the switch so a poll that read its frame before the UI hid
    // cannot store it afterwards.
    guard_value("fcae_sponsor_set_ui_active", (), || {
        let mut frame = SPONSOR_FRAME.lock();
        if !active {
            *frame = None;
        }
        fcae_sponsor::set_ui_active(active);
    });
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_release_media() {
    guard_value("fcae_sponsor_release_media", (), || {
        *SPONSOR_FRAME.lock() = None;
        fcae_sponsor::release_media();
    });
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_set_audio_enabled(enabled: bool) {
    guard_value("fcae_sponsor_set_audio_enabled", (), || fcae_sponsor::set_audio_enabled(enabled));
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_audio_enabled() -> bool {
    guard_value("fcae_sponsor_audio_enabled", false, || fcae_sponsor::audio_enabled())
}

#[no_mangle]
pub extern "C" fn fcae_sponsor_next() {
    guard_value("fcae_sponsor_next", (), || fcae_sponsor::next_campaign());
}

#[no_mangle]
pub unsafe extern "C" fn fcae_sponsor_set_cache_dir(path: *const c_char) -> FcaeStatus {
    guard("fcae_sponsor_set_cache_dir", move || {
        if path.is_null() { return Err(CoreError::NullArgument("path")); }
        let value = CStr::from_ptr(path).to_str()
            .map_err(|_| CoreError::InvalidConfig("sponsor cache path is not UTF-8".into()))?;
        if value.is_empty() { return Err(CoreError::InvalidConfig("sponsor cache path is empty".into())); }
        fcae_sponsor::set_cache_dir(value);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn fcae_sponsor_poll(out: *mut FcaeSponsorInfo) -> FcaeStatus {
    guard("fcae_sponsor_poll", move || {
        let out = out.as_mut().ok_or(CoreError::NullArgument("out"))?;
        if out.abi_version != FCAE_ABI_VERSION
            || out.struct_size as usize != std::mem::size_of::<FcaeSponsorInfo>()
        {
            return Err(CoreError::AbiMismatch("FcaeSponsorInfo".into()));
        }
        let frame = fcae_sponsor::current_frame();
        out.available = frame.is_some();
        if let Some(frame) = frame {
            out.width = frame.width;
            out.height = frame.height;
            out.rgba_size = frame.rgba.len().try_into()
                .map_err(|_| CoreError::Internal("sponsor frame is too large".into()))?;
            out.campaign_count = frame.campaign_count;
            out.animated = frame.animated;
            out.generation = frame.generation;
            fill(&mut out.id, &frame.id);
            fill(&mut out.title, &frame.title);
            fill(&mut out.message, &frame.message);
            fill(&mut out.destination_url, &frame.destination_url);
            out.background_width = frame.background_width;
            out.background_height = frame.background_height;
            out.background_rgba_size = frame.background_rgba.len().try_into()
                .map_err(|_| CoreError::Internal("sponsor background is too large".into()))?;
            out.text_color = frame.title_color;
            out.card_color = frame.card_color;
            out.text_x = frame.title_x;
            out.text_y = frame.title_y;
            out.image_fit = frame.image_fit;
            out.image_scale = 0;
            out.title_color = frame.title_color;
            out.message_color = frame.message_color;
            out.title_x = frame.title_x;
            out.title_y = frame.title_y;
            out.message_x = frame.message_x;
            out.message_y = frame.message_y;
            out.icon_scale = frame.icon_scale;
            out.background_scale = frame.background_scale;
            out.title_scale = frame.title_scale;
            out.message_scale = frame.message_scale;
            out.icon_x = frame.icon_x;
            out.icon_y = frame.icon_y;
            out.duration_seconds = frame.duration_seconds;
            out.icon_opacity = frame.icon_opacity;
            out.background_opacity = frame.background_opacity;
            out.background_color_opacity = frame.background_color_opacity;
            out.title_opacity = frame.title_opacity;
            out.message_opacity = frame.message_opacity;
            let mut slot = SPONSOR_FRAME.lock();
            *slot = fcae_sponsor::ui_active().then_some(frame);
        } else {
            out.width = 0;
            out.height = 0;
            out.rgba_size = 0;
            out.campaign_count = 0;
            out.animated = false;
            out.generation = 0;
            out.background_width = 0;
            out.background_height = 0;
            out.background_rgba_size = 0;
            out.text_color = 0;
            out.card_color = 0;
            out.text_x = 50;
            out.text_y = 50;
            out.image_fit = 0;
            out.image_scale = 0;
            out.title_color = 0;
            out.message_color = 0;
            out.title_x = 50;
            out.title_y = 50;
            out.message_x = 50;
            out.message_y = 72;
            out.icon_scale = 100;
            out.background_scale = 100;
            out.title_scale = 100;
            out.message_scale = 100;
            out.icon_x = 50;
            out.icon_y = 25;
            out.duration_seconds = 10;
            out.icon_opacity = 100;
            out.background_opacity = 42;
            out.background_color_opacity = 100;
            out.title_opacity = 100;
            out.message_opacity = 100;
            fill(&mut out.id, "");
            fill(&mut out.title, "");
            fill(&mut out.message, "");
            fill(&mut out.destination_url, "");
            *SPONSOR_FRAME.lock() = None;
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn fcae_sponsor_copy_rgba(out: *mut u8, capacity: usize) -> FcaeStatus {
    guard("fcae_sponsor_copy_rgba", move || {
        let frame = SPONSOR_FRAME.lock();
        let frame = frame.as_ref().ok_or_else(|| CoreError::Internal("no sponsor frame".into()))?;
        if out.is_null() { return Err(CoreError::NullArgument("out")); }
        if capacity < frame.rgba.len() { return Err(CoreError::InvalidConfig("sponsor frame buffer is too small".into())); }
        std::ptr::copy_nonoverlapping(frame.rgba.as_slice().as_ptr(), out, frame.rgba.len());
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn fcae_sponsor_copy_background_rgba(out: *mut u8, capacity: usize) -> FcaeStatus {
    guard("fcae_sponsor_copy_background_rgba", move || {
        let frame = SPONSOR_FRAME.lock();
        let frame = frame.as_ref().ok_or_else(|| CoreError::Internal("no sponsor frame".into()))?;
        if out.is_null() { return Err(CoreError::NullArgument("out")); }
        if capacity < frame.background_rgba.len() {
            return Err(CoreError::InvalidConfig("sponsor background buffer is too small".into()));
        }
        std::ptr::copy_nonoverlapping(
            frame.background_rgba.as_slice().as_ptr(), out, frame.background_rgba.len());
        Ok(())
    })
}

#[cfg(all(test, feature = "tun", feature = "zeptun", feature = "hev"))]
mod tun_provider_tests {
    use super::*;

    unsafe extern "C" fn provide_fd() -> std::ffi::c_int { 42 }
    unsafe extern "C" fn refuse_fd() -> std::ffi::c_int { -1 }

    #[test]
    fn provider_result_preserves_absence_success_and_failure() {
        let engines = TunEngines {
            #[cfg(any(windows,target_os="linux",target_os="macos",target_os="android",target_os="ios"))]
            proxy_core_tun:fcae_runtime::proxy_core_tun::ProxyCoreTunBridge::new(),
            #[cfg(feature="singbox")]
            destinations:fcae_bridge_singbox::destination_routing::DestinationRouter::new(),
            #[cfg(target_os="macos")]
            macos_ne:macos_app_routing::MacNeBridge::new(),
            #[cfg(all(feature="singbox",any(windows,target_os="linux",target_os="macos")))]
            flow:fcae_bridge_singbox::app_routing::FlowTunBridge::new(),
            t2s: Arc::new(fcae_bridge_tun2socks::Tun2SocksBridge::new()),
            zeptun: Arc::new(fcae_bridge_zeptun::ZeptunBridge::new()),
            hev: Arc::new(fcae_bridge_hev_socks5_tunnel::HevSocks5TunnelBridge::new()),
        };
        assert!(matches!(engines.establish_via_provider(), Ok(None)));
        engines.set_fd_provider(Some(provide_fd));
        assert!(matches!(engines.establish_via_provider(), Ok(Some(42))));
        assert_eq!(engines.t2s.android_fd(), Some(42));
        engines.clear_android_fd();
        engines.set_fd_provider(Some(refuse_fd));
        assert!(matches!(engines.establish_via_provider(), Err(CoreError::Internal(_))));
        assert_eq!(engines.t2s.android_fd(), None);
        engines.set_fd_provider(None);
    }
}

// Internal static-link callback, not part of the public C ABI.
#[cfg(windows)]
#[no_mangle]
pub extern "system" fn fcae_wintun_load_library() -> *mut std::ffi::c_void {
    match fcae_runtime::windows_dll::acquire_wintun_module() {
        Ok(module)=>module.cast(),
        Err(error)=>{log::error!("[tun] shared Wintun loader failed: {error}");std::ptr::null_mut()}
    }
}

#[cfg(test)]
mod loopback_probe_ffi_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::time::Duration;

    #[test]
    fn route_test_rejects_null_arguments() {
        let mut latency = 0;
        assert_eq!(unsafe { fcae_test_route(std::ptr::null(), &mut latency) }, FcaeStatus::NullArgument);
        assert_eq!(latency, u32::MAX);
        assert_eq!(unsafe { fcae_test_route(std::ptr::null(), std::ptr::null_mut()) }, FcaeStatus::NullArgument);
    }

    // Real supervisor and C ABI, with an in-process fake backend/SOCKS peer.
    // This checks ownership and teardown, not a public VPN or TUN device.
    #[cfg(not(feature = "aether"))]
    #[test]
    fn auto_retains_passing_session_and_drains_failure() {
        use async_trait::async_trait;
        use fcae_runtime::backend::{Backend, BackendContext, BackendHandle, BackendId, Capabilities, Endpoints};
        use fcae_runtime::error::Result as RuntimeResult;
        use std::sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}};
        static GOOD: AtomicBool = AtomicBool::new(false);
        static STARTS: AtomicUsize = AtomicUsize::new(0);
        static STOPS: AtomicUsize = AtomicUsize::new(0);
        struct Fixture;
        struct Handle { addr: std::net::SocketAddr }
        #[async_trait]
        impl BackendHandle for Handle {
            fn endpoints(&self) -> Endpoints { Endpoints { socks: Some(self.addr), http: None, peer_ip: None, udp: false, psiphon_dns: false } }
            async fn wait(&self) -> RuntimeResult<()> { std::future::pending().await }
            async fn stop(&self, _: Duration) -> RuntimeResult<()> { STOPS.fetch_add(1, Ordering::SeqCst); Ok(()) }
        }
        #[async_trait]
        impl Backend for Fixture {
            fn id(&self) -> BackendId { BackendId::Aether }
            fn capabilities(&self) -> Capabilities { Capabilities { socks: true, ..Capabilities::NONE } }
            async fn start(&self, _: BackendContext) -> RuntimeResult<Box<dyn BackendHandle>> {
                STARTS.fetch_add(1, Ordering::SeqCst);
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let addr = listener.local_addr().unwrap();
                let good = GOOD.load(Ordering::SeqCst);
                std::thread::spawn(move || {
                    // Every client is served the same way for as long as the
                    // listener lives: the session's own latency probe and the
                    // auto-route check both come through here, in either order,
                    // and a client that gave up between its requests is not
                    // this server's concern.
                    for stream in listener.incoming() {
                        let Ok(mut stream) = stream else { break };
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _served = (|| {
                            let mut greeting = [0;3]; stream.read_exact(&mut greeting).ok()?;
                            stream.write_all(&[5,0]).ok()?;
                            let mut request = [0;5]; stream.read_exact(&mut request).ok()?;
                            let mut tail = vec![0;request[4] as usize+2]; stream.read_exact(&mut tail).ok()?;
                            stream.write_all(&[5,0,0,1,127,0,0,1,0,80]).ok()?;
                            for _ in 0..if good { 2 } else { 1 } {
                                let mut header = Vec::new();
                                while !header.ends_with(b"\r\n\r\n") {
                                    let mut ch=[0]; stream.read_exact(&mut ch).ok()?; header.push(ch[0]);
                                }
                                stream.write_all(if good { b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n" } else { b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n" }).ok()?;
                            }
                            Some(())
                        })();
                    }
                });
                Ok(Box::new(Handle { addr }))
            }
        }
        let options = FcaeInitOptions {
            struct_size: std::mem::size_of::<FcaeInitOptions>() as u32,
            abi_version: fcae_abi::FCAE_ABI_VERSION,
            log_cb: None, state_cb: None, user_data: std::ptr::null_mut(),
            max_log_level: fcae_abi::FcaeLogLevel::Info,
            native_lib_dir: std::ptr::null(), _reserved: [0; 4],
        };
        assert_eq!(unsafe { fcae_init(&options) }, FcaeStatus::Ok);
        fcae_runtime::registry::register(FcaeBackend::Aether, || Arc::new(Fixture));
        let run = || {
            let mut cfg = config::SessionConfig::default(); cfg.mode = FcaeMode::Proxy;
            let handle = Box::into_raw(Box::new(cfg)).cast();
            let mut ms = u32::MAX;
            assert_eq!(unsafe { fcae_auto_route_run(handle, std::ptr::null(), &mut ms) }, FcaeStatus::Ok);
            ms
        };
        assert_eq!(run(), u32::MAX);
        assert!(!runtime().unwrap().supervisor.is_running());
        assert_eq!(STOPS.load(Ordering::SeqCst), 1);
        GOOD.store(true, Ordering::SeqCst);
        assert_ne!(run(), u32::MAX);
        assert!(runtime().unwrap().supervisor.is_running());
        assert_eq!(STARTS.load(Ordering::SeqCst), 2);
        assert_eq!(STOPS.load(Ordering::SeqCst), 1);
        assert_eq!(fcae_stop(), FcaeStatus::Ok);
        assert!(runtime().unwrap().supervisor.wait_stopped(Duration::from_secs(5)));
        assert_eq!(STOPS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn null_and_zero_are_rejected() {
        let mut latency = 42;
        assert_eq!(unsafe { fcae_probe_loopback_socks(0, &mut latency) }, FcaeStatus::InvalidConfig);
        assert_eq!(latency, u32::MAX);
        assert_eq!(unsafe { fcae_probe_loopback_socks(1, std::ptr::null_mut()) }, FcaeStatus::NullArgument);
    }

    #[test]
    fn sends_actual_http_request_via_socks() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut greeting = [0; 3]; stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5,1,0]); stream.write_all(&[5,0]).unwrap();
            let mut request = [0; 5]; stream.read_exact(&mut request).unwrap();
            assert_eq!(&request[..4], &[5,1,0,3]);
            let mut rest = vec![0; request[4] as usize + 2]; stream.read_exact(&mut rest).unwrap();
            stream.write_all(&[5,0,0,1,127,0,0,1,0,80]).unwrap();
            for _ in 0..2 {
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    let mut byte = [0]; stream.read_exact(&mut byte).unwrap(); headers.push(byte[0]);
                    assert!(headers.len() < 4096);
                }
                assert!(headers.starts_with(b"GET /generate_204 HTTP/1.1\r\n"));
                stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
        });
        let mut latency = u32::MAX;
        assert_eq!(unsafe { fcae_probe_loopback_socks(port, &mut latency) }, FcaeStatus::Ok);
        assert_ne!(latency, u32::MAX);
        server.join().unwrap();
    }
}
