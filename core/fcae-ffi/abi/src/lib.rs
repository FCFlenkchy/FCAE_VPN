//! # fcae-abi — the C ABI contract
//!
//! Every `#[repr(C)]` type that crosses the FFI boundary is declared here and
//! **only** here. This crate has no dependencies and does no I/O, so it can be
//! compiled by cbindgen, by bindings generators, and by tests without dragging
//! in tokio or a tunnel engine.
//!
//! ## Versioning rules
//!
//! * `FCAE_ABI_VERSION` is bumped on **any** layout change.
//! * Structs passed *in* by the host start with `struct_size: u32` so the
//!   library can accept an older/newer caller instead of reading garbage. This
//!   is what the old `AetherConfig` lacked: adding a field silently broke every
//!   prebuilt UI binary.
//! * Fields are only ever appended, never reordered or removed. Removed fields
//!   become `_reserved`.

#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_void};

/// Bumped on every layout-affecting change to the types in this crate.
pub const FCAE_ABI_VERSION: u32 = 27;

/// States returned by `fcae_poll_exit_ip`; these are query states, not tunnel
/// states. Loading/failed polls may carry the last successful address buffers
/// for the same route; route changes and hidden disconnected states clear them.
pub const FCAE_EXIT_IP_DISCONNECTED: u32 = 0;
pub const FCAE_EXIT_IP_LOADING: u32 = 1;
pub const FCAE_EXIT_IP_READY: u32 = 2;
pub const FCAE_EXIT_IP_FAILED: u32 = 3;
/// Explicitly allow `http_port` to open an HTTP listener in TUN mode.
pub const FCAE_CONFIG_TUN_HTTP: u64 = 0x8000_0000_0000_0000;
/// `_reserved[0]` bit: route private ranges into the TUN device. Unset keeps
/// RFC1918 and carrier-grade NAT off it, which is the default -- a tunnel is
/// for public traffic, and a printer or a NAS on the LAN must keep answering
/// while it is up.
pub const FCAE_CONFIG_TUN_ROUTE_PRIVATE: u64 = 0x4000_0000_0000_0000;
/// `_reserved[0]` bit: on Windows, leave the other interfaces open to other
/// programs while the TUN device is up. Unset, the default, they are refused
/// the internet through any other interface: a socket bound to a real adapter
/// -- WebRTC binds one to each -- otherwise leaves beside the tunnel. Other
/// platforms ignore it.
pub const FCAE_CONFIG_TUN_NO_LEAK_GUARD: u64 = 0x2000_0000_0000_0000;

/// First protocol-list position that names a saved Xray/sing-box config (its
/// position in [`FcaeCore::library`]) instead of one of the built-in
/// transports. Below it, positions follow the built-in transport order. Both
/// UIs and the runtime share this, so a saved config is pickable everywhere a
/// built-in transport is. ABI v25.
pub const FCAE_CORE_TRANSPORT_BASE: u32 = 12;

/// Listener types a saved core config can serve, bitwise. A share link is one
/// outbound and the bridge builds the session's listeners around it, so it
/// serves both; a native config only serves the inbound types it declares.
/// ABI v26.
pub const FCAE_CORE_LISTENER_SOCKS: u32 = 1;
pub const FCAE_CORE_LISTENER_HTTP: u32 = 2;

/// `FcaeConfig::tun_engine` values: which in-process TUN engine converts the
/// backend's SOCKS endpoint into a TUN device.
pub const FCAE_TUN_ENGINE_TUN2SOCKS: u64 = 0;
pub const FCAE_TUN_ENGINE_ZEPTUN: u64 = 1;
pub const FCAE_TUN_ENGINE_HEV: u64 = 2;
pub const FCAE_TUN_ENGINE_SINGBOX: u64 = 3;
pub const FCAE_TUN_ENGINE_XRAY: u64 = 4;
pub const FCAE_TUN_ENGINE_MIHOMO: u64 = 5;
pub const FCAE_TUN_ENGINE_METACUBEX_SING_TUN: u64 = 6;

// Enumerations

/// Tunnel lifecycle state, reported through [`FcaeTelemetry::state`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeState {
    Disconnected = 0,
    Provisioning = 1,
    Scanning = 2,
    Connecting = 3,
    Connected = 4,
    Error = 5,
    /// Tunnel dropped and the supervisor is retrying. Previously the UI was
    /// shown `Scanning` for this, which lost the distinction between a first
    /// connect and a recovery.
    Reconnecting = 6,
}

/// Which tunnel implementation to run. Adding `Psiphon` here (rather than
/// overloading the old `protocol` int) is what makes the second backend a
/// non-breaking change.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeBackend {
    /// Cloudflare WARP / MASQUE engine (`aether` submodule).
    Aether = 0,
    /// Psiphon tunnel core. Reserved; `fcae_start` returns
    /// [`FcaeStatus::BackendUnavailable`] until the backend is compiled in.
    Psiphon = 1,
    /// Firefox Accounts / Mozilla VPN IP Protection over Fastly CONNECT.
    Firefox = 2,
    /// Xray-core (`xray`), built in and driven through [`FcaeCore`].
    Xray = 3,
    /// sing-box (`sing-box`), built in and driven through [`FcaeCore`].
    SingBox = 4,
    Mihomo = 5,
    URnetwork = 6,
}

/// What a backend supports, so the UI can describe it instead of hardcoding
/// per-backend special cases.
///
/// Previously the only backend introspection was
/// [`fcae_available_backends`], which returns bare ids: the UI had no way to
/// tell "Psiphon is compiled in and ready" from "Psiphon is a stub that will
/// fail on start", and no way to know Psiphon ignores scan modes and gateway
/// pinning. Both had to be hardcoded UI-side and silently went stale.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeBackendInfo {
    pub struct_size: u32,
    pub abi_version: u32,

    pub backend: FcaeBackend,
    /// Stable lowercase id, e.g. "aether", "psiphon".
    pub id: [c_char; 32],
    /// Human-readable name for a menu, e.g. "Psiphon".
    pub display_name: [c_char; 64],

    /// Registered AND able to actually start a tunnel.
    pub available: bool,
    /// Why it is unavailable; empty when `available` is true.
    pub unavailable_reason: [c_char; 192],

    /// Exposes a local SOCKS5 endpoint (required for TUN mode).
    pub supports_socks: bool,
    /// Exposes its own HTTP CONNECT endpoint.
    pub supports_http_proxy: bool,
    /// Honours `scan_mode` and `force_peer`; false for Psiphon.
    pub supports_gateway_scanning: bool,
    /// Applies split-tunnel rules internally.
    pub supports_routing_rules: bool,
    /// Needs elevation even in proxy mode.
    pub requires_privileges: bool,

    pub _reserved: [u64; 4],
}

/// What a TUN engine supports, so the UI can offer the selector without
/// hardcoding which engines a build carries.
///
/// Same motivation as [`FcaeBackendInfo`]: the zeptun engine may be absent
/// (built without the `zeptun` feature) or replaced by a stub.
/// `fcae_tun_engine_count`/`fcae_tun_engine_info` describe that instead of
/// the UI guessing.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeTunEngineInfo {
    pub struct_size: u32,
    pub abi_version: u32,

    /// One of `FCAE_TUN_ENGINE_*`; feeds `FcaeConfig::tun_engine`.
    pub engine: u64,
    /// Stable lowercase id, e.g. "tun2socks", "zeptun".
    pub id: [c_char; 32],
    /// Human-readable name for a menu entry.
    pub display_name: [c_char; 64],

    /// Compiled in AND enabled on this platform AND able to start.
    pub available: bool,
    /// Why it is unavailable; empty when `available` is true.
    pub unavailable_reason: [c_char; 192],

    pub _reserved: [u64; 4],
}

/// Transport selected *within* a backend.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeProtocol {
    Masque = 0,
    WireGuard = 1,
    /// WARP-in-WARP: WireGuard carried inside WireGuard (Aether's classic gool).
    Gool = 2,
    /// Backend picks. Psiphon uses this exclusively.
    Auto = 3,
    /// Tor alone, with no WARP tunnel underneath.
    ///
    /// Tor is an egress *inside* the Aether engine rather than a backend, so
    /// this is sugar for `tor.mode = Only`: it belongs in the protocol list
    /// because from the user's point of view it is a peer of MASQUE and
    /// WireGuard ("how do I get out?"), not a modifier layered on one. The
    /// Chain and Reverse modes stay on [`FcaeTor::mode`], where they really
    /// are modifiers.
    Tor = 4,
    /// MASQUE nested inside MASQUE; h2_enabled selects both carriers.
    MasqueInMasque = 5,
    /// WARP-in-MASQUE: a WireGuard WARP identity registered and carried inside
    /// a MASQUE tunnel, for a foreign exit. h2_enabled selects the carrier.
    WarpInMasque = 6,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeMode {
    /// Local SOCKS5 + HTTP CONNECT proxies only.
    Proxy = 0,
    /// Proxies plus a system-wide TUN device fed by the in-process
    /// tun2socks bridge.
    Tun = 1,
}

/// Verbosity of the **Aether engine's** own logging (`AETHER_LOG_LEVEL`).
///
/// This is distinct from [`FcaeLogLevel`], which filters what the FFI passes
/// to the host's log callback. The FFI needs no knob -- it always reports at
/// info -- but the engine is chatty and its level is worth exposing.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeEngineLog {
    /// Engine logging disabled entirely.
    Off = 0,
    Error = 1,
    Warn = 2,
    /// The default.
    Info = 3,
    Debug = 4,
    Trace = 5,
}

impl FcaeEngineLog {
    /// The value `AETHER_LOG_LEVEL` expects.
    pub fn as_str(self) -> &'static str {
        match self {
            FcaeEngineLog::Off => "off",
            FcaeEngineLog::Error => "error",
            FcaeEngineLog::Warn => "warn",
            FcaeEngineLog::Info => "info",
            FcaeEngineLog::Debug => "debug",
            FcaeEngineLog::Trace => "trace",
        }
    }
}

/// Tor egress, mirroring the engine's own `AETHER_TOR` modes.
///
/// Tor is an egress *inside* the Aether engine, not a separate backend: there
/// is no fcae-ffi bridge for it. These values are projected onto `AETHER_TOR`
/// and friends by `env_compat::apply`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeTorMode {
    /// No Tor. The default.
    Off = 0,
    /// Tor reached *through* the tunnel (tunnel -> tor -> internet).
    Chain = 1,
    /// The tunnel carried *over* Tor (tor -> tunnel -> internet).
    Reverse = 2,
    /// Tor alone, with no WARP tunnel at all.
    Only = 3,
}

/// Which built-in bridge family to request when Tor is censored.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeTorBridges {
    /// Connect directly to the Tor network.
    None = 0,
    /// Built-in obfs4 bridges; non-empty `FcaeTor::bridge_lines` override
    /// with user-supplied lines.
    Obfs4 = 1,
    /// Built-in snowflake bridges; non-empty `FcaeTor::bridge_lines` override
    /// with user-supplied lines.
    Snowflake = 2,
    /// Use the lines supplied in `FcaeTor::bridge_lines` (must be non-empty).
    Custom = 3,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeScanMode {
    Turbo = 0,
    Balanced = 1,
    Thorough = 2,
    Stealth = 3,
    Ironclad = 4,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeIpVersion {
    V4 = 4,
    V6 = 6,
    Dual = 10,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeDnsMode {
    /// Classic UDP/53.
    Udp = 0,
    /// DNS-over-HTTPS via [`FcaeConfig::doh_url`].
    Doh = 1,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeSysProfile {
    Auto = 0,
    Low = 1,
    Medium = 2,
    High = 3,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeLogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

/// Return code for every fallible entry point.
///
/// The old ABI returned bare `bool`, so the UI could only say "it failed".
/// These codes let the UI render an actionable message (and let Android
/// distinguish "needs VPN permission" from "config is nonsense").
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FcaeStatus {
    Ok = 0,
    /// `fcae_init` was never called, or `fcae_shutdown` already ran.
    NotInitialized = 1,
    /// A session is already running.
    AlreadyRunning = 2,
    /// A required pointer argument was NULL.
    NullArgument = 3,
    /// `struct_size` / `abi_version` mismatch between caller and library.
    AbiMismatch = 4,
    /// A config field failed validation; details via `fcae_last_error`.
    InvalidConfig = 5,
    /// Backend not compiled into this build (e.g. Psiphon).
    BackendUnavailable = 6,
    /// TUN mode requested without admin/root, or without a VpnService fd.
    PermissionDenied = 7,
    /// Backend started but never reached a usable state.
    StartFailed = 8,
    /// Operation timed out.
    Timeout = 9,
    /// Catch-all; details via `fcae_last_error`.
    Internal = 10,
}

// Configuration

/// Obfuscation / fragmentation knobs, split out of the flat config so a
/// backend that does not support them can ignore one struct.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeObfuscation {
    /// "off" | "light" | "balanced" | "aggressive". NULL = "balanced".
    pub noize_profile: *const c_char,
    /// TLS ClientHello fragmentation on the HTTP/2 fallback path.
    pub fragment_enabled: bool,
    pub frag_min_size: u32,
    pub frag_max_size: u32,
    pub frag_min_delay_ms: u32,
    pub frag_max_delay_ms: u32,
    /// MASQUE over HTTP/2 instead of HTTP/3.
    pub h2_enabled: bool,
    /// Encrypted Client Hello.
    pub ech_enabled: bool,
}

/// DNS + TLS tuning.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeDnsConfig {
    /// e.g. "1.1.1.1:53". NULL = backend default.
    pub server: *const c_char,
    pub mode: FcaeDnsMode,
    /// e.g. "https://cloudflare-dns.com/dns-query".
    pub doh_url: *const c_char,
    /// Address family preference for resolution; `Dual` follows the session.
    pub ip_prefer: FcaeIpVersion,
    /// BoringSSL curve list, e.g. "P-256:X25519:P-384".
    pub tls_groups: *const c_char,
    /// TLS SNI override for MASQUE.
    pub sni: *const c_char,
}

/// Split-tunnel / routing rules.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeRouting {
    /// Path to a rules file.
    pub rules_file: *const c_char,
    /// Inline rules: `[direct]a,b [block]c` — same grammar as the file.
    pub rules_inline: *const c_char,
}

/// Cloudflare Zero Trust enrolment (Aether only).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeZeroTrust {
    pub team_name: *const c_char,
    pub access_token: *const c_char,
    pub access_email: *const c_char,
}

/// Tor egress configuration. Consumed by the Aether backend only.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeTor {
    pub mode: FcaeTorMode,
    pub bridges: FcaeTorBridges,
    /// "ip:port" for the local Tor SOCKS listener. NULL = derive from
    /// `socks_port` below, i.e. 127.0.0.1:<socks_port>.
    ///
    /// Prefer `socks_port`; this exists for binding to a non-loopback
    /// address.
    pub bind: *const c_char,
    /// Local SOCKS5 port for Tor's own listener. 0 = 1821.
    ///
    /// Distinct from the session `socks_port` (the engine's plain tunnel) and
    /// from `psiphon.socks_port`: in Chain mode Tor and the engine both
    /// listen at once, so they must not collide.
    pub socks_port: u16,
    /// State/cache directory for the Arti client. NULL = under `data_dir`.
    pub state_dir: *const c_char,
    /// Newline-separated bridge lines, used when `bridges == Custom`.
    pub bridge_lines: *const c_char,
    /// Path to a pluggable-transport binary (lyrebird/snowflake), or NULL.
    pub pt_path: *const c_char,
}

/// Psiphon-specific inputs. Present in the ABI *now* so that enabling the
/// backend later does not change the struct layout and does not invalidate
/// prebuilt UI binaries.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaePsiphon {
    /// Contents (not path) of the Psiphon `psiphon_config.json`.
    pub config_json: *const c_char,
    /// Embedded server entry list; NULL to rely on remote fetch.
    pub embedded_server_list: *const c_char,
    /// e.g. "GB"; NULL = automatic.
    pub egress_region: *const c_char,
    /// Writable directory for Psiphon's datastore.
    pub data_root_dir: *const c_char,
    /// Local SOCKS5 port for Psiphon's own proxy. 0 = let Psiphon choose.
    ///
    /// Separate from the session `socks_port`, which belongs to whichever
    /// backend is active: when Psiphon is chained behind Aether both are
    /// listening at once and they must not collide.
    pub socks_port: u16,
    /// Local HTTP CONNECT port for Psiphon. 0 = let Psiphon choose.
    pub http_port: u16,
}

/// Firefox IP Protection selection. Secrets deliberately have no ABI field:
/// account credentials live in the native account store and are entered via
/// the asynchronous Firefox account operation API.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeFirefox {
    /// Stable 32-lowercase-hex account identifier returned by the account API.
    pub account_id: *const c_char,
    /// Country/city code or name; NULL/empty selects Mozilla's recommended location.
    pub location: *const c_char,
    /// Explicit proxy host[:port], bypassing Remote Settings selection.
    pub server: *const c_char,
    /// "auto", "h2", "h1" or "h3". H3 is reserved for a future QUIC carrier.
    pub transport: *const c_char,
}

/// Options for the built-in proxy cores (`FcaeBackend::Xray`,
/// `FcaeBackend::SingBox`). ABI v24.
///
/// The cores are built into the app's Go archive: the app hands over the profile,
/// the bridge generates the core's config and drives the core it links. There is
/// no executable to ship, locate or spawn. `profile` is NULL only when no core
/// is in the route.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeCore {
    /// Share link (`vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`,
    /// `http://`) or a complete native config JSON object.
    pub profile: *const c_char,
    /// The core's own log verbosity (`FcaeEngineLog`). Defaults to `Off`: a
    /// core at `Info` writes a line per connection, so silence is the default
    /// and the setting is there for when something needs watching.
    pub log_level: FcaeEngineLog,
    /// The user's saved configs, as a JSON array of
    /// `{"name": …, "backend": "xray"|"sing-box", "config": …}` objects — the
    /// shape `fcae-runtime`'s `saved_configs` module parses and validates.
    /// ABI v25.
    ///
    /// The UI owns this document (it is what the "core configs" editor edits);
    /// it is the only place a saved config can come from, and its positions
    /// are what `config_ref` on this struct and on every [`FcaeChainHop`]
    /// point at.
    pub library: *const c_char,
    /// Which saved config the main backend runs, as a reference into
    /// `library`: `"#<index>"` or the entry's name. NULL/empty keeps
    /// [`FcaeCore::profile`] and the caller's `FcaeConfig::backend`. ABI v25.
    pub config_ref: *const c_char,
}

/// One dynamically supplied exit, including the transport used by an Aether hop.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeChainHop {
    pub backend: FcaeBackend,
    pub protocol: FcaeProtocol,
    pub h2_enabled: bool,
    /// The saved config this hop runs, as a reference into
    /// [`FcaeCore::library`]: `"#<index>"` or the entry's name. NULL keeps a
    /// built-in hop. When set, the referenced entry decides the hop's backend
    /// and profile, so `backend` here is only a fallback. ABI v25.
    pub config_ref: *const c_char,
}

/// Ordered additional exits after the top-level carrier backend. `hops` supports
/// any number of exits and takes precedence over the legacy three-slot `exits`.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeChain {
    pub exits: [FcaeBackend; 3],
    pub count: u32,
    pub hops: *const FcaeChainHop,
    pub hop_count: u32,
}

/// Top-level session configuration.
///
/// **Caller must set `struct_size = sizeof(FcaeConfig)` and
/// `abi_version = FCAE_ABI_VERSION`.** Use [`fcae_config_default`] to get a
/// correctly-stamped, fully-defaulted value and then override fields.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeConfig {
    pub struct_size: u32,
    pub abi_version: u32,

    pub backend: FcaeBackend,
    pub protocol: FcaeProtocol,
    pub mode: FcaeMode,
    pub scan_mode: FcaeScanMode,
    pub ip_version: FcaeIpVersion,
    pub sys_profile: FcaeSysProfile,

    /// Bind proxies to 0.0.0.0 and report the LAN IP.
    pub lan_sharing: bool,
    /// Reuse the last known-good gateway when it still verifies.
    pub quick_reconnect: bool,
    /// 0 disables the listener (TUN mode still spawns an internal one).
    pub socks_port: u16,
    /// 0 disables the HTTP CONNECT listener.
    pub http_port: u16,
    /// "ip:port" to pin a gateway; NULL to scan.
    pub force_peer: *const c_char,
    /// Base config file path, e.g. "aether.toml".
    pub config_path: *const c_char,
    /// Writable directory for caches and extracted assets.
    pub data_dir: *const c_char,
    /// UDP socket buffer in KiB; 0 = default (512).
    pub udp_buf_kb: u32,
    /// Verbosity of the engine's own logging. Defaults to `Info`.
    pub engine_log: FcaeEngineLog,

    pub obfuscation: FcaeObfuscation,
    pub dns: FcaeDnsConfig,
    pub routing: FcaeRouting,
    pub zero_trust: FcaeZeroTrust,
    pub psiphon: FcaePsiphon,
    pub tor: FcaeTor,

    /// TUN device name. NULL = "FCAE_VPN".
    pub tun_name: *const c_char,
    /// TUN MTU; 0 = 1500.
    pub tun_mtu: u32,
    /// Android VpnService descriptor, or -1 on desktop. The bridge dups it
    /// and never closes the original — Android's ParcelFileDescriptor owns it.
    pub tun_fd: i32,

    /// Slot 0: the legacy Psiphon chain flag, [`FCAE_CONFIG_TUN_HTTP`],
    /// [`FCAE_CONFIG_TUN_ROUTE_PRIVATE`] and [`FCAE_CONFIG_TUN_NO_LEAK_GUARD`].
    pub _reserved: [u64; 1],
    /// TUN TCP defaults in bytes. 0 = 256000 bytes; valid range 4096..4194304 bytes.
    /// These two fields occupy former reserved slot 1.
    pub tun_tcp_sndbuf: u32,
    pub tun_tcp_rcvbuf: u32,
    /// Former reserved slot 2: 0 = app default (off), 1 = on, 2 = off.
    pub tun_tcp_auto_tuning: u64,
    /// Independent Tor HTTP listener: 0 disables, otherwise 1..=65535.
    /// Former reserved[3]; preserves size and existing Psiphon reserved[0].
    pub tor_http_port: u64,
    /// Independent TUN data-plane log verbosity: 0 = default (silent),
    /// 1 = silent, 2 = error, 3 = warn, 4 = info, 5 = debug. The historical
    /// `tun2socks_log_level` field name is retained for ABI/source compatibility;
    /// this never changes proxy-core/protocol logging. ABI v7 offset is stable.
    pub tun2socks_log_level: u64,
    /// TUN data-plane engine: one of `FCAE_TUN_ENGINE_*`. Only consumed in
    /// TUN mode. ABI v8: appended after `tun2socks_log_level` so all earlier
    /// offsets hold.
    pub tun_engine: u64,
    /// Aether engine options. Added in ABI v19 and extended in ABI v21.
    pub aether: FcaeAether,
    /// Proxy every outbound connection of the session dials through:
    /// `http://`, `socks5://` or `socks5h://`,
    /// with optional credentials as `user:pass@host:port` or
    /// `host:port@user:pass`; a bare
    /// `host:port` is socks5. NULL or empty dials directly. ABI v20.
    pub upstream_proxy: *const c_char,
    /// Firefox IP Protection options. Appended in ABI v22; older offsets hold.
    pub firefox: FcaeFirefox,
    /// Ordered additional backend exits; count=0 preserves a single-hop session.
    pub chain: FcaeChain,
    /// Xray-core / sing-box options. Appended in ABI v24; earlier offsets hold.
    pub core: FcaeCore,
}

/// Aether engine options without a home in the older sub-structs. Every
/// string is NULL or empty for the engine default.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeAether {
    /// Resolver of the ECH key lookup: `udp://ip[:port]`, `tcp://ip[:port]`
    /// or a DoH `https://` URL. Read only with `obfuscation.ech_enabled`.
    pub ech_dns: *const c_char,
    /// Domain whose HTTPS record carries the key.
    pub ech_domain: *const c_char,
    /// `ip:port` of the WireGuard endpoint WARP-in-MASQUE dials inside the
    /// tunnel; NULL takes the one its registration names.
    pub gool_inner: *const c_char,
    /// OpenSSL-style TLS 1.2 cipher list in place of Chrome's.
    pub tls_ciphers: *const c_char,
    /// Address (IP or domain, optional `:port`) the WARP API calls connect to.
    pub api_address: *const c_char,
    /// HTTP host sent on WARP API calls.
    pub api_host: *const c_char,
    /// ClientHello server name sent on WARP API calls.
    pub api_sni: *const c_char,
    /// Exit-country policy: `DE,SE` accepts only those, `!IR,RU` refuses those.
    pub exit_loc: *const c_char,
    /// TLS 1.3 cipher suites, groups with key shares, and signature algorithms.
    pub tls13_ciphers: *const c_char,
    pub tls_key_shares: *const c_char,
    pub tls_sigalgs: *const c_char,
    /// TLS ClientHello extension options.
    pub tls_cert_compression: *const c_char,
    pub tls_alps: *const c_char,
    pub tls_trust_anchors: *const c_char,
    pub tls_server_padding: *const c_char,
    /// Verify TLS certificates (off by default in the engine).
    pub tls_verify: bool,
    /// Leave GREASE out of the ClientHello.
    pub disable_grease: bool,
    /// Split the ClientHello inside the server name when fragmenting.
    pub fragment_sni: bool,
    /// Offer GREASE signature algorithms and ECH without a real ECH config.
    pub enable_grease_sigalgs: bool,
    pub enable_ech_grease: bool,
    /// Leave the corresponding ClientHello extensions out.
    pub disable_ocsp_stapling: bool,
    pub disable_sct: bool,
    pub disable_session_ticket: bool,
    pub disable_extension_permutation: bool,
    /// aether v2.5.0: region or proxy the outer handshake is dialled through.
    pub handshake_via: *const c_char,
    /// aether v2.5.0: "auto", "off", countries or IPv6 /96 prefixes.
    pub nat64: *const c_char,
    /// aether v2.5.0: folder for the engine's per-run temporary state.
    pub config_dir: *const c_char,
    /// aether v2.5.0: skip certificate and web verification. Off by default.
    pub insecure: bool,
}

// Telemetry

/// Fixed-width snapshot of tunnel state, memcpy'd into caller-owned storage
/// so the UI never has to free anything.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeTelemetry {
    pub struct_size: u32,
    pub abi_version: u32,

    pub state: FcaeState,
    pub backend: FcaeBackend,
    pub active_mode: FcaeMode,
    pub lan_enabled: bool,

    /// Round trip in milliseconds. Zero while nothing was measured, and
    /// `u32::MAX` while the measurement was tried and nothing came back.
    pub rtt_ms: u32,
    pub rx_bytes_sec: u64,
    pub tx_bytes_sec: u64,
    pub total_rx: u64,
    pub total_tx: u64,
    /// Seconds since the session reached `Connected`.
    pub uptime_secs: u64,
    /// Successful reconnects in this session.
    pub reconnect_count: u32,

    pub connected_peer: [c_char; 64],
    pub lan_ip: [c_char; 64],
    pub status_message: [c_char; 128],
    pub last_error: [c_char; 256],

    pub _reserved: [u64; 4],
}

/// Why the last update check failed (`FcaeUpdateInfo::error_kind`). ABI v9.
pub const FCAE_UPDATE_ERROR_NONE: u32 = 0;
pub const FCAE_UPDATE_ERROR_NETWORK: u32 = 1;
pub const FCAE_UPDATE_ERROR_HTTP: u32 = 2;
pub const FCAE_UPDATE_ERROR_DECODE: u32 = 3;
pub const FCAE_UPDATE_ERROR_INVALID: u32 = 4;

/// Result of an update check.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeUpdateInfo {
    pub struct_size: u32,
    pub abi_version: u32,
    pub update_available: bool,
    pub check_in_progress: bool,
    pub check_done: bool,
    pub is_prerelease: bool,
    /// One of `FCAE_UPDATE_ERROR_*`. ABI v9.
    pub error_kind: u32,
    pub latest_version: [c_char; 32],
    pub release_date: [c_char; 32],
    pub release_notes: [c_char; 1024],
    pub download_url: [c_char; 512],
    pub status_message: [c_char; 256],
    /// Server body of a decode failure, else empty. ABI v9.
    pub raw_body: [c_char; 4096],
}

/// Current sponsor card and decoded frame metadata.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeSponsorInfo {
    pub struct_size: u32,
    pub abi_version: u32,
    pub available: bool,
    pub width: u32,
    pub height: u32,
    pub rgba_size: u32,
    pub campaign_count: u32,
    pub animated: bool,
    pub generation: u64,
    pub id: [c_char; 65],
    pub title: [c_char; 97],
    pub message: [c_char; 257],
    pub destination_url: [c_char; 512],
    pub background_width: u32,
    pub background_height: u32,
    pub background_rgba_size: u32,
    /// Legacy combined text color retained in the ABI layout.
    pub text_color: u32,
    /// Packed ARGB color for the sponsor card background.
    pub card_color: u32,
    /// Legacy combined horizontal text position.
    pub text_x: u8,
    /// Legacy combined vertical text position.
    pub text_y: u8,
    /// 0=contain, 1=cover.
    pub image_fit: u8,
    /// Legacy combined image scale slot; native UIs use icon/background scales.
    pub image_scale: u32,
    /// Packed ARGB title color.
    pub title_color: u32,
    /// Packed ARGB message color.
    pub message_color: u32,
    /// Horizontal title position as a percentage of the available card width.
    pub title_x: u8,
    /// Vertical title position as a percentage of the available card height.
    pub title_y: u8,
    /// Horizontal message position as a percentage of the available card width.
    pub message_x: u8,
    /// Vertical message position as a percentage of the available card height.
    pub message_y: u8,
    /// Foreground icon scale percentage, constrained to 50..=160.
    pub icon_scale: u32,
    /// Background image scale percentage, constrained to 50..=160.
    pub background_scale: u32,
    /// Title text scale percentage, constrained to 50..=200.
    pub title_scale: u32,
    /// Message text scale percentage, constrained to 50..=200.
    pub message_scale: u32,
    /// Foreground icon center X percentage of the card, 0..=100.
    pub icon_x: u8,
    /// Foreground icon center Y percentage of the card, 0..=100.
    pub icon_y: u8,
    /// Campaign rotation duration in seconds, constrained to 1..=3600.
    pub duration_seconds: u32,
    /// Foreground icon opacity percent, 0..=100.
    pub icon_opacity: u8,
    /// Background media plane opacity percent, 0..=100.
    pub background_opacity: u8,
    /// Extra opacity percent applied to `card_color`, 0..=100.
    pub background_color_opacity: u8,
    /// Extra opacity percent applied to `title_color`, 0..=100.
    pub title_opacity: u8,
    /// Extra opacity percent applied to `message_color`, 0..=100.
    pub message_opacity: u8,
}

// Callbacks

/// Log sink. Invoked from arbitrary engine threads; `message` is only valid
/// for the duration of the call, so copy it.
pub type FcaeLogCallback =
    Option<unsafe extern "C" fn(level: FcaeLogLevel, message: *const c_char, user_data: *mut c_void)>;

/// Optional state-change notification, so a UI can react immediately instead
/// of polling telemetry at frame rate. Invoked from engine threads.
pub type FcaeStateCallback =
    Option<unsafe extern "C" fn(state: FcaeState, user_data: *mut c_void)>;

/// Everything `fcae_init` needs, as a struct so new hooks can be added
/// without changing the function signature.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FcaeInitOptions {
    pub struct_size: u32,
    pub abi_version: u32,
    pub log_cb: FcaeLogCallback,
    pub state_cb: FcaeStateCallback,
    pub user_data: *mut c_void,
    /// Messages below this level are dropped before reaching `log_cb`.
    pub max_log_level: FcaeLogLevel,
    /// Android: absolute path of the app's native library directory.
    /// Unused now that tun2socks is in-process; kept for asset lookups.
    pub native_lib_dir: *const c_char,
    pub _reserved: [u64; 4],
}

// Const helpers shared by Rust callers.

impl FcaeState {
    /// True while the session is doing work the user should see a spinner for.
    pub const fn is_transitional(self) -> bool {
        matches!(
            self,
            FcaeState::Provisioning
                | FcaeState::Scanning
                | FcaeState::Connecting
                | FcaeState::Reconnecting
        )
    }
}

impl FcaeStatus {
    pub const fn is_ok(self) -> bool {
        matches!(self, FcaeStatus::Ok)
    }
}

macro_rules! impl_try_from_enum {
    ($ty:ident, { $($var:ident = $val:literal),+ $(,)? }) => {
        impl TryFrom<u32> for $ty {
            type Error = ();
            #[inline]
            fn try_from(v: u32) -> Result<Self, ()> {
                match v {
                    $($val => Ok($ty::$var),)+
                    _ => Err(()),
                }
            }
        }
        impl TryFrom<i32> for $ty {
            type Error = ();
            #[inline]
            fn try_from(v: i32) -> Result<Self, ()> {
                if v < 0 {
                    Err(())
                } else {
                    Self::try_from(v as u32)
                }
            }
        }
    };
}

impl_try_from_enum!(FcaeState, {
    Disconnected = 0,
    Provisioning = 1,
    Scanning = 2,
    Connecting = 3,
    Connected = 4,
    Error = 5,
    Reconnecting = 6,
});

impl_try_from_enum!(FcaeBackend, {
    Aether = 0,
    Psiphon = 1,
    Firefox = 2,
    Xray = 3,
    SingBox = 4,
    Mihomo = 5,
    URnetwork = 6,
});

impl_try_from_enum!(FcaeProtocol, {
    Masque = 0,
    WireGuard = 1,
    Gool = 2,
    Auto = 3,
    Tor = 4,
    MasqueInMasque = 5,
    WarpInMasque = 6,
});

impl_try_from_enum!(FcaeMode, {
    Proxy = 0,
    Tun = 1,
});

impl_try_from_enum!(FcaeEngineLog, {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
});

impl_try_from_enum!(FcaeTorMode, {
    Off = 0,
    Chain = 1,
    Reverse = 2,
    Only = 3,
});

impl_try_from_enum!(FcaeTorBridges, {
    None = 0,
    Obfs4 = 1,
    Snowflake = 2,
    Custom = 3,
});

impl_try_from_enum!(FcaeScanMode, {
    Turbo = 0,
    Balanced = 1,
    Thorough = 2,
    Stealth = 3,
    Ironclad = 4,
});

impl_try_from_enum!(FcaeIpVersion, {
    V4 = 4,
    V6 = 6,
    Dual = 10,
});

impl_try_from_enum!(FcaeDnsMode, {
    Udp = 0,
    Doh = 1,
});

impl_try_from_enum!(FcaeSysProfile, {
    Auto = 0,
    Low = 1,
    Medium = 2,
    High = 3,
});

impl_try_from_enum!(FcaeLogLevel, {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
});

impl_try_from_enum!(FcaeStatus, {
    Ok = 0,
    NotInitialized = 1,
    AlreadyRunning = 2,
    NullArgument = 3,
    AbiMismatch = 4,
    InvalidConfig = 5,
    BackendUnavailable = 6,
    PermissionDenied = 7,
    StartFailed = 8,
    Timeout = 9,
    Internal = 10,
});
