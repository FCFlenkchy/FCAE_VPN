//! The backend plugin contract.
//!
//! A *backend* is anything that can establish a censorship-circumventing
//! tunnel and terminate it in a local SOCKS5 endpoint. Aether does this with
//! MASQUE/WireGuard; Psiphon will do it with its own protocol suite. Neither
//! needs to know about TUN, telemetry plumbing, or the C ABI — the supervisor
//! layers those on top of whatever endpoint the backend reports.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;
use fcae_abi::FcaeState;

use crate::config::SessionConfig;
use crate::error::Result;
use crate::telemetry::TelemetrySink;

/// Stable identifier for a backend implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendId {
    Aether,
    Psiphon,
    Firefox,
    Xray,
    SingBox,
    Mihomo,
    URnetwork,
}

impl BackendId {
    pub const fn as_str(self) -> &'static str {
        match self {
            BackendId::Aether => "aether",
            BackendId::Psiphon => "psiphon",
            BackendId::Firefox => "firefox",
            BackendId::Xray => "xray",
            BackendId::SingBox => "sing-box",
            BackendId::Mihomo => "mihomo",
            BackendId::URnetwork => "urnetwork",
        }
    }
}

/// What a backend can do. The supervisor reads this instead of hardcoding
/// per-backend special cases — e.g. Psiphon has no gateway scanner, so the UI
/// should not show scan modes for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// Exposes a local SOCKS5 endpoint (required for the TUN bridge).
    pub socks: bool,
    /// Exposes a local HTTP CONNECT endpoint itself.
    pub http_proxy: bool,
    /// Honours `scan_mode` / gateway probing.
    pub gateway_scanning: bool,
    /// Honours split-tunnel routing rules internally.
    pub routing_rules: bool,
    /// Needs elevation even in proxy mode.
    pub requires_privileges: bool,
}

impl Capabilities {
    pub const NONE: Self = Self {
        socks: false,
        http_proxy: false,
        gateway_scanning: false,
        routing_rules: false,
        requires_privileges: false,
    };
}

/// Cooperative cancellation shared between the supervisor and the backend.
///
/// Deliberately a `tokio::sync::Notify` + flag rather than dropping the
/// future: the old code cancelled by dropping the task, which meant cleanup
/// code after an `.await` simply never ran and the FFI had to compensate with
/// duplicate teardown logic.
#[derive(Clone)]
pub struct CancelToken {
    inner: std::sync::Arc<CancelInner>,
}

struct CancelInner {
    cancelled: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelToken {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(CancelInner {
                cancelled: std::sync::atomic::AtomicBool::new(false),
                notify: tokio::sync::Notify::new(),
            }),
        }
    }

    pub fn cancel(&self) {
        self.inner
            .cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // `notify_waiters` would drop the signal if nobody is waiting yet;
        // `notify_one` stores a permit, so a cancel that races the first
        // `.await` is not lost.
        self.inner.notify.notify_one();
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner
            .cancelled
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Resolves once cancellation is requested. Safe against stale permits:
    /// a leftover permit wakes the loop, the flag is re-checked, and we wait
    /// again if it was spurious.
    pub async fn cancelled(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            self.inner.notify.notified().await;
        }
    }
}

/// Everything a backend is handed at start time.
pub struct BackendContext {
    pub config: SessionConfig,
    pub telemetry: TelemetrySink,
    pub cancel: CancelToken,
}

impl BackendContext {
    pub fn new(config: SessionConfig, telemetry: TelemetrySink, cancel: CancelToken) -> Self {
        Self {
            config,
            telemetry,
            cancel,
        }
    }

    /// Convenience: publish a state transition with a human-readable message.
    pub fn report(&self, state: FcaeState, message: impl Into<String>) {
        self.telemetry.set_state(state, message.into());
    }
}

/// What a backend actually brought up.
#[derive(Debug, Clone)]
pub struct Endpoints {
    /// Local SOCKS5 address the TUN bridge (and apps) should dial.
    pub socks: Option<SocketAddr>,
    pub http: Option<SocketAddr>,
    /// Public IPs of the servers this session may dial, excluded from TUN
    /// routes to avoid a routing loop (see `tun2socks::platform` and
    /// `windows_tun`). A backend whose carrier can move between endpoints --
    /// Aether's gateway scanner -- publishes every candidate as a
    /// comma-separated list; a single-endpoint backend publishes one address.
    pub peer_ip: Option<String>,
    /// Whether the SOCKS endpoint carries UDP (UDP ASSOCIATE). Psiphon's
    /// local SOCKS is CONNECT-only; Aether handles its own Tor/WARP DNS and
    /// exposes the normal SOCKS5 UDP behavior.
    pub udp: bool,
    /// Use the native Psiphon UDP gateway with its transparent DNS flag.
    /// No public DoH provider or direct DNS fallback is attempted.
    pub psiphon_dns: bool,
}

fn routable(ip: IpAddr) -> bool {
    !(ip.is_unspecified() || ip.is_multicast() || ip.is_loopback())
}

/// Addresses a TUN bridge must keep off its own device, parsed from
/// [`Endpoints::peer_ip`].
///
/// The list can come from a file the backend's engine maintains, so entries
/// that are not usable remote unicast addresses are dropped instead of failing
/// the session: a stale endpoint may cost a bypass route, never a connect.
pub fn bypass_peers(peer_ip: Option<&str>) -> Vec<IpAddr> {
    let mut peers: Vec<IpAddr> = Vec::new();
    for entry in peer_ip.unwrap_or_default().split(',') {
        let entry = entry.trim();
        // Engines may report either an address or a socket endpoint. Both
        // must bypass the TUN or carrier traffic can loop into itself.
        let ip = match entry.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => match entry.parse::<std::net::SocketAddr>() {
                Ok(endpoint) => endpoint.ip(),
                Err(_) => continue,
            },
        };
        if !routable(ip) || peers.contains(&ip) {
            continue;
        }
        peers.push(ip);
    }
    peers
}

/// `peer_ip` with `extra` appended. Appended rather than prepended: a
/// pinned carrier endpoint keeps the first position.
pub fn append_bypass(peer_ip: Option<&str>, extra: &[IpAddr]) -> Option<String> {
    let mut list = peer_ip.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
    let mut present = bypass_peers(peer_ip);
    for ip in extra.iter().filter(|ip| routable(**ip)) {
        if present.contains(ip) { continue; }
        present.push(*ip);
        let list = list.get_or_insert_with(String::new);
        if !list.is_empty() {
            list.push(',');
        }
        list.push_str(&ip.to_string());
    }
    list
}

impl Endpoints {
    pub const EMPTY: Self = Self {
        socks: None,
        http: None,
        peer_ip: None,
        udp: true,
        psiphon_dns: false,
    };
}

/// A running backend. Dropping this must not be the teardown mechanism —
/// call [`BackendHandle::stop`] so shutdown is ordered and observable.
#[async_trait]
pub trait BackendHandle: Send + Sync {
    /// Endpoints available once `start` returned.
    fn endpoints(&self) -> Endpoints;

    /// Resolves when the tunnel terminates on its own (error or clean exit).
    /// The supervisor selects on this to drive reconnect.
    async fn wait(&self) -> Result<()>;

    /// Request shutdown and wait (bounded) for the backend to release its
    /// sockets, threads and OS state.
    async fn stop(&self, timeout: Duration) -> Result<()>;

    /// Live counters, polled by the telemetry aggregator.
    fn counters(&self) -> Counters {
        Counters::default()
    }

    /// Whether the carrier currently passes traffic. A backend that re-dials
    /// on its own reports the gap here while `wait` keeps pending.
    fn carrier_up(&self) -> bool {
        true
    }
}

/// What [`Counters::rtt_ms`] holds when the round trip was tried and nothing
/// came back.
///
/// A session is connected as soon as its backend is up; whether its tunnel
/// carries anything is measured behind that, so "tried, no answer" has to be
/// told apart from "not measured yet" (zero). The UI shows this value as a
/// failed latency, and a measurement that lands later replaces it.
pub const RTT_FAILED: u32 = u32::MAX;

/// Whether `rtt_ms` is a round trip that was really measured.
pub fn rtt_measured(rtt_ms: u32) -> bool {
    rtt_ms != 0 && rtt_ms != RTT_FAILED
}

/// Traffic counters sampled from a backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub total_rx: u64,
    pub total_tx: u64,
    pub rx_bytes_sec: u64,
    pub tx_bytes_sec: u64,
    /// Milliseconds; zero while nothing was measured, [`RTT_FAILED`] while the
    /// measurement was tried and nothing answered.
    pub rtt_ms: u32,
}

/// A tunnel implementation.
#[async_trait]
pub trait Backend: Send + Sync {
    fn id(&self) -> BackendId;

    fn capabilities(&self) -> Capabilities;

    /// Bring the tunnel up. Must return only once the endpoints in the
    /// returned handle are actually accepting connections, or an error.
    async fn start(&self, cx: BackendContext) -> Result<Box<dyn BackendHandle>>;

    /// Best-effort global cleanup for state this backend may have left behind
    /// after a crash or a hard kill in a *previous* process lifetime.
    /// Whether a start would actually work, without attempting one.
    ///
    /// A registered backend may still be a compile-time stub; returning the
    /// reason here lets the UI grey the entry out up front instead of after
    /// the user hits Connect.
    fn availability(&self) -> std::result::Result<(), String> {
        Ok(())
    }

    /// Whether a start with this configuration could work, answered without
    /// starting anything.
    ///
    /// Some failures are known before the first packet: an account that is not
    /// signed in, a credential store that holds nothing for this backend. The
    /// supervisor asks here before it spawns a worker, so such a start is
    /// refused on the calling thread with the same error the start would have
    /// ended with -- instead of costing a thread, an async runtime and a
    /// session's worth of state to learn what a file read already knew.
    ///
    /// This is a shortcut, never a gate: an `Ok` here promises nothing, and
    /// [`Self::start`] still decides.
    fn preflight(&self, _config: &SessionConfig) -> Result<()> {
        Ok(())
    }

    /// Drain tasks retained by a cancelled start before destroying their runtime.
    /// Runs on the session worker, never the UI/control thread.
    async fn drain(&self) {}

    /// Release every instance of this backend's engine, synchronously.
    ///
    /// [`Self::drain`] is the teardown's first word and it needs a runtime to
    /// run on; this is its last, and it must not need anything. A session's
    /// worker thread can end before its cleanup does -- a panic inside one
    /// engine's teardown, a cancelled start that never returned a handle, a
    /// process that is being torn down -- and whatever an engine still held
    /// then was resident for the life of the process with nothing left that
    /// knew its name. The supervisor calls this on every path where no session
    /// is running, so the implementations must be idempotent and safe to call
    /// over an already-clean backend: closing nothing costs nothing.
    fn reclaim_blocking(&self) {}

    fn recover_stale_state(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bypass_peers_keeps_usable_remote_addresses_only() {
        let parsed = bypass_peers(Some(
            "162.159.192.1, 188.114.96.1:443, 162.159.192.1, 0.0.0.0, 127.0.0.1, 224.0.0.1, junk",
        ));
        assert_eq!(
            parsed,
            vec![IpAddr::from([162, 159, 192, 1]), IpAddr::from([188, 114, 96, 1])]
        );
        assert!(bypass_peers(None).is_empty());
        assert!(bypass_peers(Some("")).is_empty());
        assert_eq!(bypass_peers(Some("[2001:db8::1]:443,2001:db8::1,127.0.0.1:1")), vec!["2001:db8::1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn appended_bypass_keeps_the_carrier_first_and_skips_duplicates() {
        let proxy = [IpAddr::from([10, 0, 0, 1]), IpAddr::from([162, 159, 192, 1])];
        assert_eq!(
            append_bypass(Some("162.159.192.1,188.114.96.1"), &proxy).as_deref(),
            Some("162.159.192.1,188.114.96.1,10.0.0.1")
        );
        assert_eq!(append_bypass(None, &proxy[..1]).as_deref(), Some("10.0.0.1"));
        assert_eq!(append_bypass(None, &[IpAddr::from([127, 0, 0, 1])]), None);
        assert_eq!(append_bypass(Some(" "), &[]), None);
        assert_eq!(append_bypass(Some("188.114.96.1:443"), &[IpAddr::from([188,114,96,1]),IpAddr::from([192,0,2,1]),IpAddr::from([192,0,2,1])]).as_deref(), Some("188.114.96.1:443,192.0.2.1"));
    }
}
