use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, MediaConnectStateConnected, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

use crate::config::SessionConfig;
use crate::error::{CoreError, Result};
use crate::windows_dll::Library;

pub fn is_privileged() -> bool {
    use windows_sys::Win32::Security::{
        AllocateAndInitializeSid, CheckTokenMembership, DuplicateToken, FreeSid,
        SecurityIdentification, SECURITY_NT_AUTHORITY, TOKEN_DUPLICATE,
    };
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            log::warn!(
                "[tun] cannot query process privileges: {}",
                std::io::Error::last_os_error()
            );
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut size = 0;
        let elevated = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        ) != 0
            && elevation.TokenIsElevated != 0;
        CloseHandle(token);
        if elevated {
            return true;
        }
        // Non-split administrator tokens (e.g. UAC disabled) must not keep
        // relaunching. Deny-only membership on a filtered token is not enough.
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut token,
        ) == 0
        {
            return false;
        }
        let mut impersonation = ptr::null_mut();
        let mut member = 0;
        if DuplicateToken(token, SecurityIdentification, &mut impersonation) != 0 {
            let mut sid = ptr::null_mut();
            if AllocateAndInitializeSid(
                &SECURITY_NT_AUTHORITY,
                2,
                32,
                544,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut sid,
            ) != 0
            {
                if CheckTokenMembership(impersonation, sid, &mut member) == 0 {
                    member = 0;
                }
                FreeSid(sid);
            }
            CloseHandle(impersonation);
        }
        CloseHandle(token);
        member != 0
    }
}


const ADAPTER_GUID: GUID = GUID::from_u128(crate::config::WINTUN_ADAPTER_GUID_U128);
/// How long the resolver pin check waits for the tunnel adapter to come up.
/// The engine opens the adapter's session on a thread of its own, so the media
/// connect can land just after the guard starts looking; a slower engine costs
/// this bounded wait instead of a failed connect.
const ADAPTER_UP_BUDGET: Duration = Duration::from_secs(3);

fn checked(code: u32, operation: &str) -> Result<()> {
    if code == 0 { return Ok(()); }
    Err(CoreError::Internal(format!("{operation}: {} (Win32 {code})", std::io::Error::from_raw_os_error(code as i32))))
}

fn wide(text: &str) -> Vec<u16> { text.encode_utf16().chain(Some(0)).collect() }

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(ip) => SOCKADDR_INET { Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(ip.octets()) } },
            ..Default::default()
        } },
        IpAddr::V6(ip) => SOCKADDR_INET { Ipv6: SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_addr: IN6_ADDR { u: IN6_ADDR_0 { Byte: ip.octets() } },
            ..Default::default()
        } },
    }
}

fn ip_of(address: &SOCKADDR_INET) -> IpAddr {
    unsafe {
        if address.si_family == AF_INET {
            Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()
        } else {
            Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte).into()
        }
    }
}

fn prefix(text: &str, family: u16) -> Result<(IpAddr, u8)> {
    let parsed = text.split_once('/').and_then(|(ip, bits)| Some((ip.parse::<IpAddr>().ok()?, bits.parse::<u8>().ok()?)));
    match parsed {
        Some((ip, bits)) if (ip.is_ipv4() == (family == AF_INET)) && bits <= if ip.is_ipv4() { 32 } else { 128 }
            && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback() => Ok((ip, bits)),
        _ => Err(CoreError::InvalidConfig(format!("invalid TUN address: {text}"))),
    }
}

fn adapter(name: &str) -> Result<(NET_LUID_LH, u32, GUID)> {adapter_with_preference(name,true)}

fn adapter_with_preference(name: &str, prefer_shared_guid:bool) -> Result<(NET_LUID_LH, u32, GUID)> {
    if name.is_empty() || name.contains('\0') {
        return Err(CoreError::InvalidConfig("invalid TUN adapter name".into()));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    // Every engine pins the Wintun adapter to the shared requested GUID, so
    // the GUID is the stable identity even if display-name duplicates exist.
    // Fall back to the engine-provided adapter name only when the requested
    // GUID was not honoured at creation (best-effort by Wintun).
    let (luid, via_guid) = loop {
        let mut luid = NET_LUID_LH::default();
        let code = if prefer_shared_guid {unsafe { ConvertInterfaceGuidToLuid(&ADAPTER_GUID, &mut luid) }} else {ERROR_NOT_FOUND};
        if code == 0 {
            break (luid, true);
        }
        match crate::windows_dll::wintun_adapter_luid(name) {
            Ok(luid) => break (luid, false),
            Err(error) if Instant::now() >= deadline => {
                return Err(CoreError::Internal(format!(
                    "no TUN adapter with the FCAE GUID (Win32 {code}); adapter named {name} also not found: {error}"
                )))
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let mut guid = GUID::default();
    let mut index = 0;
    unsafe {
        checked(ConvertInterfaceLuidToGuid(&luid, &mut guid), "query TUN GUID")?;
        checked(ConvertInterfaceLuidToIndex(&luid, &mut index), "query TUN index")?;
    }
    if !via_guid {
        if guid.data1 != ADAPTER_GUID.data1 || guid.data2 != ADAPTER_GUID.data2
            || guid.data3 != ADAPTER_GUID.data3 || guid.data4 != ADAPTER_GUID.data4 {
            log::info!("[tun] Wintun returned a different interface GUID for {name}; using its actual identity");
        }
    }
    log::info!("[tun] resolved TUN adapter '{}' (interface index {index},{})", name, if via_guid { " GUID match" } else { " by name" });
    Ok((luid, index, guid))
}

fn ipv6_table_available(code: u32) -> Result<bool> {
    if code == ERROR_NOT_FOUND { return Ok(false); }
    checked(code, "enumerate IPv6 interfaces")?;
    Ok(true)
}

fn non_loopback_ipv6_present() -> Result<bool> {
    let mut table: *mut MIB_IPINTERFACE_TABLE = ptr::null_mut();
    if !ipv6_table_available(unsafe { GetIpInterfaceTable(AF_INET6, &mut table) })? {
        return Ok(false);
    }
    if table.is_null() { return Err(CoreError::Internal("Windows returned an empty IPv6 interface table".into())); }
    let result = (|| -> Result<bool> {
        let count = unsafe { (*table).NumEntries as usize };
        let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
        for row in rows {
            let mut interface = MIB_IF_ROW2::default();
            interface.InterfaceLuid = row.InterfaceLuid;
            checked(unsafe { GetIfEntry2(&mut interface) }, "inspect IPv6 interface")?;
            if interface.Type != IF_TYPE_SOFTWARE_LOOPBACK { return Ok(true); }
        }
        Ok(false)
    })();
    unsafe { FreeMibTable(table.cast()); }
    result
}

fn best_route(peer: IpAddr) -> Result<MIB_IPFORWARD_ROW2> {
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    checked(unsafe { GetBestRoute2(ptr::null(), 0, ptr::null(), &sockaddr(peer), 0, &mut row, &mut source) }, "resolve outer endpoint route")?;
    Ok(row)
}

/// Whether Windows considers a network interface able to carry traffic.
///
/// Not every adapter is up the moment it exists. Wintun's driver tells NDIS the
/// media is connected only when a session opens its rings, so a freshly created
/// adapter reads as `IfOperStatusDown` / `MediaConnectStateDisconnected` while
/// its interface, its addresses and its routes already exist. Adding a row
/// succeeds in that state and the row really is inserted, but an interface
/// that is down loses every comparison route selection makes, so a lookup taken
/// then answers for the physical interface -- and a router that caches that
/// answer keeps using it after the adapter is up.
fn interface_up(luid: NET_LUID_LH) -> Result<bool> {
    let mut row = MIB_IF_ROW2::default();
    row.InterfaceLuid = luid;
    checked(unsafe { GetIfEntry2(&mut row) }, "inspect TUN adapter state")?;
    Ok(row.OperStatus == IfOperStatusUp && row.MediaConnectState == MediaConnectStateConnected)
}

/// Wait up to `budget` for the adapter to be up, so a route lookup answers for
/// the interface the tunnel actually is. A transient read failure is treated as
/// "not up yet": the interface can be missing from the table for a moment while
/// the driver (re)creates it, and that is the state this wait exists for.
fn wait_interface_up(luid: NET_LUID_LH, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        match interface_up(luid) {
            Ok(true) => return true,
            Ok(false) => {}
            Err(error) => log::debug!("[tun] TUN adapter state not readable yet: {error}"),
        }
        if Instant::now() >= deadline { return false; }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The next hop an exclusion row derived from `physical` must use.
///
/// An unspecified next hop means "on-link": Windows resolves the destination's
/// own link-layer address, which is only right for a route no wider than the
/// connected subnet it came from. Reusing it for a wider block turns every
/// address in that block into an ARP on the local wire — answered by nothing
/// beyond the subnet, and dropped — so the block goes to the interface's
/// default gateway instead, the way the Unix path builds the same row. `None`
/// when the interface has no gateway: the row would have no usable next hop.
fn exclusion_gateway(physical: &MIB_IPFORWARD_ROW2, family: u16) -> Option<IpAddr> {
    let on_link = ip_of(&physical.NextHop);
    if !on_link.is_unspecified() {
        return Some(on_link);
    }
    let luid = physical.InterfaceLuid;
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    if unsafe { GetIpForwardTable2(family, &mut table) } != 0 || table.is_null() {
        return None;
    }
    // The interface's default route: the lowest metric wins, the same choice
    // Windows makes between two gateways on one interface.
    let mut gateway: Option<(u32, IpAddr)> = None;
    unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            if row.InterfaceLuid.Value != luid.Value || row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            let next = ip_of(&row.NextHop);
            if next.is_unspecified() {
                continue;
            }
            if gateway.is_none_or(|(metric, _)| row.Metric < metric) {
                gateway = Some((row.Metric, next));
            }
        }
        FreeMibTable(table.cast());
    }
    gateway.map(|(_, next)| next)
}

/// The subnets this machine is directly connected to, with the on-link row
/// that owns each of them.
///
/// These are the LANs of the physical interfaces: the only private space a
/// local gateway can actually reach. Rows of the tunnel interface are skipped,
/// and so are the scopes that are never routed (loopback, link-local,
/// multicast) via [`needs_exclusion_route`].
fn connected_subnets(tun: NET_LUID_LH) -> Vec<(IpAddr, u8, MIB_IPFORWARD_ROW2)> {
    let mut subnets = Vec::new();
    for family in [AF_INET, AF_INET6] {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
        if unsafe { GetIpForwardTable2(family, &mut table) } != 0 || table.is_null() {
            continue;
        }
        unsafe {
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            for row in rows {
                if row.InterfaceLuid.Value == tun.Value
                    || row.DestinationPrefix.PrefixLength == 0
                    || !ip_of(&row.NextHop).is_unspecified()
                {
                    continue;
                }
                let network = ip_of(&row.DestinationPrefix.Prefix);
                if needs_exclusion_route(network) {
                    subnets.push((network, row.DestinationPrefix.PrefixLength as u8, *row));
                }
            }
            FreeMibTable(table.cast());
        }
    }
    subnets
}

/// Whether a private prefix needs a route of its own on Windows.
///
/// Loopback, link-local, multicast and the reserved blocks have an on-link
/// interface route on every Windows install, and every one of them is more
/// specific than the two halves the device installs, so they already stay off
/// the tunnel. `GetBestRoute2` without a zone id answers with whichever
/// interface owns a matching on-link row, which is not the path that traffic
/// takes, so looking them up says nothing about the exclusion. What is left —
/// the RFC 1918 blocks, shared address space, unique local addresses and the
/// deprecated site-local scope — has no interface route and needs the row.
fn needs_exclusion_route(network: IpAddr) -> bool {
    match network {
        IpAddr::V4(network) => {
            let first = network.octets()[0];
            first != 0 && first != 127 && first < 224 && !network.is_link_local()
        }
        IpAddr::V6(network) => {
            let first = network.segments()[0];
            network != Ipv6Addr::LOCALHOST && first & 0xffc0 != 0xfe80 && first & 0xff80 != 0xff00
        }
    }
}

struct InterfaceChange {
    before: MIB_IPINTERFACE_ROW,
    applied: MIB_IPINTERFACE_ROW,
}

pub fn validate_backend(cfg: &SessionConfig, _peer: Option<&str>) -> Result<()> {
    if matches!(cfg.tor.mode, fcae_abi::FcaeTorMode::Only | fcae_abi::FcaeTorMode::Reverse) {
        return Err(CoreError::InvalidConfig(
            "Windows TUN does not support standalone Tor; use proxy mode or Tor as carrier".into()
        ));
    }
    Ok(())
}

/// One carrier endpoint with the physical route it must keep using.
struct PeerBypass {
    peer: IpAddr,
    luid: NET_LUID_LH,
    next_hop: IpAddr,
}

/// What [`TunGuard::keep_binding_effective`] changed and said, so that it is
/// undone once and said once.
#[derive(Default)]
struct BindingState {
    /// Interface LUID, family and name of each interface whose weak host send
    /// was turned off.
    weak_host_send_disabled: Vec<(u64, u16, String)>,
    /// Interface LUID and family of each forwarding warning already logged.
    forwarding_warned: Vec<(u64, u16)>,
    /// When forwarding was last looked at. An interface that forwards without
    /// being an uplink (a virtual switch) costs a read of the route table to
    /// tell apart, so that happens every few seconds, not every tick.
    forwarding_checked: Option<Instant>,
    /// Interface LUID and family of each failure to turn weak host send off
    /// already logged: the tick tries again, quietly.
    weak_host_send_failed: Vec<(u64, u16)>,
}

/// The leak guard, and when its plan was last held against the routing table.
struct LeakWatch {
    guard: crate::windows_leak_guard::LeakGuard,
    compared: Instant,
}

pub struct TunGuard {
    peers: Vec<PeerBypass>,
    routes: Vec<MIB_IPFORWARD_ROW2>,
    addresses: Vec<MIB_UNICASTIPADDRESS_ROW>,
    interfaces: Vec<InterfaceChange>,
    dns: Option<DnsGuard>,
    dns_firewall: Option<crate::windows_dns_firewall::DnsFirewall>,
    /// There unless [`TunConfig::leak_guard`](crate::config::TunConfig) is off.
    leak_guard: std::sync::Mutex<Option<LeakWatch>>,
    ipv6_unavailable: bool,
    /// The device, and the families whose traffic it captures.
    tunnel: u64,
    captured: Vec<u16>,
    binding: std::sync::Mutex<BindingState>,
}

impl std::fmt::Debug for TunGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunGuard").field("owned_routes", &self.routes.len()).field("owned_addresses", &self.addresses.len()).finish()
    }
}

impl TunGuard {
    pub fn configure(cfg: &SessionConfig, peer: Option<&str>) -> Result<Self> {Self::configure_on(cfg,peer,true)}
    pub fn configure_named(cfg:&SessionConfig,peer:Option<&str>)->Result<Self>{Self::configure_on(cfg,peer,false)}
    fn configure_on(cfg:&SessionConfig,peer:Option<&str>,prefer_shared_guid:bool)->Result<Self> {
        validate_backend(cfg, peer)?;
        // Every endpoint the carrier may dial gets a host route through the
        // physical interface: the tunnel's own transport must never be
        // captured by the device it carries. This is what keeps a TUN
        // pause/start -- which rewrites the routing table -- from resetting the
        // carrier's route into the tunnel and killing the session.
        let peers = crate::backend::bypass_peers(peer);

        let address4 = prefix(&cfg.tun.ipv4, AF_INET)?;
        let address6 = cfg.tun.ipv6.as_deref().map(|s| prefix(s, AF_INET6)).transpose()?;
        if cfg.tun.mtu < 1280 || cfg.tun.mtu > 65535 {
            return Err(CoreError::InvalidConfig("Windows TUN MTU must be between 1280 and 65535".into()));
        }
        let mut servers = crate::tun_dns::servers(cfg)?;
        if servers.is_empty() {
            log::info!("[tun] no TUN DNS configured; using the default IPv4 resolvers");
            servers = vec!["1.1.1.1".into(), "1.0.0.1".into()];
        }
        log::info!("[tun] resolving Windows TUN adapter");
        let (luid, index, guid) = adapter_with_preference(&cfg.tun.name,prefer_shared_guid)?;
        log::info!("[tun] adapter found; configuring bypass routes");
        let mut guard = Self { peers: Vec::with_capacity(peers.len()), routes: Vec::with_capacity(5 + peers.len()), addresses: Vec::with_capacity(2), interfaces: Vec::with_capacity(2), dns: None, dns_firewall: None, ipv6_unavailable: false,
            tunnel: unsafe { luid.Value }, captured: Vec::with_capacity(2), binding: Default::default(), leak_guard: Default::default() };
        guard.dns_firewall = Some(crate::windows_dns_firewall::DnsFirewall::install(index, unsafe { luid.Value })?);
        for (position, peer) in peers.into_iter().enumerate() {
            // The endpoint the engine was told to use must be kept off the
            // device or the session flaps, so that one still fails loudly.
            // Candidates from the engine's own cache are advisory: a stale
            // one that this machine cannot route, or that already resolves
            // through our device, is skipped rather than failing the connect.
            let pinned = position == 0 && cfg.force_peer.is_some();
            let physical = match best_route(peer) {
                Ok(physical) => physical,
                Err(error) if pinned => return Err(error),
                Err(error) => {
                    log::debug!("[tun] no physical route for cached outer endpoint {peer}: {error}");
                    continue;
                }
            };
            if unsafe { physical.InterfaceLuid.Value == luid.Value } {
                if pinned {
                    return Err(CoreError::Internal("outer endpoint already routes through FCAE; disconnect the stale tunnel before reconnecting".into()));
                }
                log::warn!("[tun] cached outer endpoint {peer} already routes through FCAE; skipping its bypass");
                continue;
            }
            let mut bypass = MIB_IPFORWARD_ROW2::default();
            unsafe { InitializeIpForwardEntry(&mut bypass); }
            bypass.InterfaceLuid = physical.InterfaceLuid;
            bypass.InterfaceIndex = physical.InterfaceIndex;
            bypass.DestinationPrefix.Prefix = sockaddr(peer);
            bypass.DestinationPrefix.PrefixLength = if peer.is_ipv4() { 32 } else { 128 };
            bypass.NextHop = physical.NextHop;
            bypass.Metric = 0;
            bypass.Protocol = MIB_IPPROTO_NETMGMT;
            guard.add_route(bypass, true)?;
            guard.peers.push(PeerBypass { peer, luid: physical.InterfaceLuid, next_hop: ip_of(&physical.NextHop) });
        }

        // The LAN keeps the interface it has today: these rows are read while
        // the table still describes the physical world, and they are more
        // specific than the /1 halves installed further down, so they stay in
        // force. That is what keeps a printer, a NAS or the router's admin page
        // answering while the device carries everything else.
        if cfg.tun.exclude_private {
            // Every connected subnet already owns a route more specific than
            // anything the device installs -- its /1 halves or a default -- so
            // the LAN itself never needs a row, and programming a whole RFC 1918
            // block would be wrong the other way: private space this machine
            // reaches *through* the tunnel (a corporate network, a provider's
            // internal service) handed to the local gateway is dropped there, so
            // those flows neither work nor reach the counters. What is left is
            // the case this guards: a subnet the engine's own routing already
            // captured gets its connected route back.
            let subnets = connected_subnets(luid);
            let connected = subnets.len();
            let mut restored = 0;
            for (network, bits, on_link) in subnets {
                if best_route(network).is_ok_and(|current| unsafe { current.InterfaceLuid.Value != luid.Value }) {
                    continue;
                }
                let family = if network.is_ipv4() { AF_INET } else { AF_INET6 };
                let Some(gateway) = exclusion_gateway(&on_link, family) else {
                    log::debug!("[tun] {network}/{bits} has no gateway on its interface; leaving its route alone");
                    continue;
                };
                let mut bypass = MIB_IPFORWARD_ROW2::default();
                unsafe { InitializeIpForwardEntry(&mut bypass); }
                bypass.InterfaceLuid = on_link.InterfaceLuid;
                bypass.InterfaceIndex = on_link.InterfaceIndex;
                bypass.DestinationPrefix.Prefix = sockaddr(network);
                bypass.DestinationPrefix.PrefixLength = bits;
                bypass.NextHop = sockaddr(gateway);
                bypass.Metric = 0;
                bypass.Protocol = MIB_IPPROTO_NETMGMT;
                match guard.add_route(bypass, true) {
                    Ok(()) => restored += 1,
                    Err(error) => log::debug!("[tun] {network}/{bits} keeps its existing route: {error}"),
                }
            }
            log::info!(
                "[tun] {} connected subnet(s) keep the physical interface ({restored} restored); \
                 private space the device carries stays on the device",
                connected
            );
        }

        log::info!("[tun] configuring adapter interfaces and addresses");
        guard.configure_interface(luid, AF_INET, cfg.tun.mtu)?;
        let ipv6_available = guard.configure_interface(luid, AF_INET6, cfg.tun.mtu)?;
        guard.ipv6_unavailable = !ipv6_available;
        if !ipv6_available && !servers.is_empty() && servers.iter().all(|server| server.contains(':')) {
            return Err(CoreError::InvalidConfig("IPv6-only TUN DNS cannot be used when IPv6 is unavailable; configure an IPv4 resolver".into()));
        }
        if !ipv6_available { log::warn!("[tun] IPv6 is unavailable system-wide; using IPv4 only"); }
        guard.add_address(luid, address4)?;
        if ipv6_available {
            if let Some(address6) = address6 { guard.add_address(luid, address6)?; }
        }
        // On-link route for the tunnel's own subnet, the way wg-quick pins it,
        // created together with the interface so the tunnel gateway address is
        // reachable through the device instead of falling back to the default.
        {
            let mut local_subnets = vec![address4];
            if ipv6_available {
                if let Some(address6) = address6 { local_subnets.push(address6); }
            }
            for (ip, bits) in local_subnets {
                if bits == 0 { continue; }
                let network = match ip {
                    IpAddr::V4(v4) => {
                        let raw = u32::from_be_bytes(v4.octets());
                        let mask = if bits >= 32 { u32::MAX } else { !0u32 << (32 - bits) };
                        IpAddr::V4(Ipv4Addr::from((raw & mask).to_be_bytes()))
                    }
                    IpAddr::V6(v6) => {
                        let raw = u128::from_be_bytes(v6.octets());
                        let mask = if bits >= 128 { u128::MAX } else { !0u128 << (128 - bits) };
                        IpAddr::V6(Ipv6Addr::from((raw & mask).to_be_bytes()))
                    }
                };
                let mut row = MIB_IPFORWARD_ROW2::default();
                unsafe { InitializeIpForwardEntry(&mut row); }
                row.InterfaceLuid = luid;
                row.InterfaceIndex = index;
                row.DestinationPrefix.Prefix = sockaddr(network);
                row.DestinationPrefix.PrefixLength = bits;
                row.NextHop = sockaddr(if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() });
                row.Metric = 0;
                row.Protocol = MIB_IPPROTO_NETMGMT;
                guard.add_route(row, true)?;
            }
        }

        log::info!("[tun] configuring tunnel routes");
        for ip in [IpAddr::V4(Ipv4Addr::UNSPECIFIED), Ipv4Addr::new(128, 0, 0, 0).into(), IpAddr::V6(Ipv6Addr::UNSPECIFIED), Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0).into()] {
            if ip.is_ipv6() && !ipv6_available { continue; }
            let mut row = MIB_IPFORWARD_ROW2::default();
            unsafe { InitializeIpForwardEntry(&mut row); }
            row.InterfaceLuid = luid;
            row.InterfaceIndex = index;
            row.DestinationPrefix.Prefix = sockaddr(ip);
            row.DestinationPrefix.PrefixLength = 1;
            row.NextHop = sockaddr(if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() });
            row.Metric = 0;
            row.Protocol = MIB_IPPROTO_NETMGMT;
            guard.add_route(row, false)?;
        }
        // Explicit resolver routes beat LAN prefixes and are never allowed to
        // replace a carrier bypass. WFP still blocks a conflicting route.
        //
        // The pins are added first and the lookup comes after them, once the
        // adapter is actually up. A lookup taken while the device is still
        // down answers for the physical interface -- so waiting here is what
        // makes the answer below describe the routing the session will have,
        // and a router that caches that early answer keeps sending the
        // resolver's queries out of the physical interface long after the
        // device is up.
        for server in &servers {
            let ip: IpAddr = server.parse().map_err(|_| CoreError::InvalidConfig(format!("invalid TUN DNS address: {server}")))?;
            if ip.is_ipv6() && !ipv6_available { continue; }
            if guard.peers.iter().any(|bypass| bypass.peer == ip) {
                return Err(CoreError::InvalidConfig(format!("TUN DNS server {ip} is also a carrier endpoint; choose a different resolver")));
            }
            let mut row = MIB_IPFORWARD_ROW2::default();
            unsafe { InitializeIpForwardEntry(&mut row); }
            row.InterfaceLuid = luid;
            row.InterfaceIndex = index;
            row.DestinationPrefix.Prefix = sockaddr(ip);
            row.DestinationPrefix.PrefixLength = if ip.is_ipv4() { 32 } else { 128 };
            row.NextHop = sockaddr(if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() });
            row.Metric = 0;
            row.Protocol = MIB_IPPROTO_NETMGMT;
            guard.add_route(row, true)?;
        }
        if !wait_interface_up(luid, ADAPTER_UP_BUDGET) {
            // The engine never opened a session on the adapter, so nothing can
            // be verified and nothing should be refused: the pins above still
            // hold the resolvers to this device, and a session that cannot run
            // fails where it runs.
            log::debug!("[tun] TUN adapter {index} did not come up before the resolver check; pins stay in place");
        } else {
            // Reading a union field is the unsafe part of a LUID comparison,
            // so it happens exactly twice: once each side, into plain u64s.
            // Everything after this point is ordinary integer work.
            let tunnel_luid = unsafe { luid.Value };
            for server in &servers {
                let Ok(ip) = server.parse::<IpAddr>() else { continue };
                if ip.is_ipv6() && !ipv6_available { continue; }
                let chosen = best_route(ip)?;
                let chosen_luid = unsafe { chosen.InterfaceLuid.Value };
                if chosen_luid != tunnel_luid {
                    let winning = chosen.InterfaceIndex;
                    log::warn!("[tun] TUN DNS server {ip} resolves through interface {winning} instead of the tunnel");
                    return Err(CoreError::Internal(format!(
                        "TUN DNS server {ip} routes outside the tunnel (interface {winning} wins it); remove the conflicting route or choose another resolver"
                    )));
                }
            }
        }
        for bypass in &guard.peers {
            let current = best_route(bypass.peer)?;
            if unsafe { current.InterfaceLuid.Value != bypass.luid.Value } || ip_of(&current.NextHop) != bypass.next_hop {
                return Err(CoreError::Internal("outer endpoint bypass verification failed".into()));
            }
        }
        guard.captured.push(AF_INET);
        if ipv6_available { guard.captured.push(AF_INET6); }
        guard.keep_binding_effective();
        if cfg.tun.leak_guard {
            // Every route of the session is in place by now, so the table
            // says what each other interface is still for.
            let split = cfg.app_routing.as_ref().map(|policy| {
                // The executables under the names the engine resolves them
                // to. One that no longer resolves is the engine's to report.
                let policy = policy.resolve().unwrap_or_else(|_| policy.clone());
                (policy.mode, policy.paths.into_iter().collect::<Vec<_>>())
            });
            let plan = crate::windows_leak_guard::Plan::new(
                guard.tunnel, crate::windows_leak_guard::Guarded::from_split(split), &routing_table()?);
            // It is on unless turned off, so the message says how to connect
            // all the same.
            let installed = crate::windows_leak_guard::LeakGuard::install(plan)
                .map_err(|error| CoreError::Internal(format!("{error}; turn \"Leak guard\" off in TUN settings to connect without it")))?;
            *guard.leak_guard.lock().unwrap_or_else(|e| e.into_inner()) = Some(LeakWatch { guard: installed, compared: Instant::now() });
        }
        log::info!("[tun] configuring adapter DNS");
        guard.dns = Some(DnsGuard::apply_to(guid, &servers, ipv6_available)?);
        // Answers cached from the resolvers this session replaces would stay
        // in use until they expire: an address the network handed out for a
        // name it blocks, or one that is only right from outside the tunnel.
        flush_resolver_cache();
        log::info!(
            "[tun] Windows routing ready: interface {index}, outer endpoint(s) {:?}",
            guard.peers.iter().map(|bypass| bypass.peer).collect::<Vec<_>>()
        );
        Ok(guard)
    }

    pub fn check_health(&self) -> Result<()> {
        // Weak host send comes on without a notification -- Teredo turns it on
        // for every interface when it qualifies -- so the tick looks again.
        self.keep_binding_effective();
        self.keep_leak_guard_current();
        if self.ipv6_unavailable && non_loopback_ipv6_present()? {
            return Err(CoreError::Internal("IPv6 became available outside the tunnel; reconnect required".into()));
        }
        for bypass in &self.peers {
            let current = best_route(bypass.peer)?;
            if unsafe { current.InterfaceLuid.Value != bypass.luid.Value } || ip_of(&current.NextHop) != bypass.next_hop {
                return Err(CoreError::Internal("outer endpoint route changed; reconnect required".into()));
            }
        }
        for owned in &self.routes {
            let mut current = *owned;
            checked(unsafe { GetIpForwardEntry2(&mut current) }, "verify owned TUN route")?;
        }
        Ok(())
    }

    /// Keep interface binding working for connections that leave around the
    /// device.
    ///
    /// A DIRECT connection -- an app excluded from the VPN, a destination
    /// routed outside it, the engine's own traffic -- is a socket the engine
    /// binds to the physical interface with IP_UNICAST_IF / IPV6_UNICAST_IF.
    /// tcpip.sys ignores that binding for unicast destinations when the bound
    /// interface has weak host send or forwarding enabled for the family. The
    /// connection then follows the routing table into the device, reaches the
    /// engine as a flow of its own process, is sent DIRECT again, and never
    /// leaves: the app it was opened for just cannot connect.
    ///
    /// The engines take care of this themselves when they program the routes
    /// (sing-tun's `enforceInterfaceOptions`). Here the routes are this
    /// guard's, so the engines run with auto-route off and skip it, and the
    /// same care is taken here: weak host send is turned off for the captured
    /// families while the device is up, and turned on again when it goes.
    /// Only the running configuration changes; nothing is stored for the next
    /// boot. Forwarding cannot be turned off without breaking what turned it
    /// on (Mobile Hotspot, Internet Connection Sharing), so it is reported.
    fn keep_binding_effective(&self) {
        let mut state = self.binding.lock().unwrap_or_else(|e| e.into_inner());
        let look_at_forwarding = state.forwarding_checked.is_none_or(|at| at.elapsed() >= Duration::from_secs(10));
        if look_at_forwarding { state.forwarding_checked = Some(Instant::now()); }
        for &family in &self.captured {
            let family_name = if family == AF_INET { "IPv4" } else { "IPv6" };
            let mut table: *mut MIB_IPINTERFACE_TABLE = ptr::null_mut();
            let code = unsafe { GetIpInterfaceTable(family, &mut table) };
            if code != 0 || table.is_null() {
                if code != ERROR_NOT_FOUND { log::debug!("[tun] cannot list {family_name} interfaces (Win32 {code})"); }
                continue;
            }
            let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) }.to_vec();
            unsafe { FreeMibTable(table.cast()); }
            // Read only when an interface forwards.
            let mut egress: Option<Vec<u64>> = None;
            for row in rows {
                let luid = unsafe { row.InterfaceLuid.Value };
                if luid == self.tunnel { continue; }
                if look_at_forwarding && row.ForwardingEnabled && !state.forwarding_warned.contains(&(luid, family))
                    && egress.get_or_insert_with(|| default_route_interfaces(family, self.tunnel)).contains(&luid)
                {
                    state.forwarding_warned.push((luid, family));
                    log::warn!(
                        "[tun] {family_name} forwarding is enabled on \"{}\", which makes Windows ignore interface binding: \
                         connections that leave around the VPN (apps excluded from it, DIRECT destinations) are routed back \
                         into the tunnel and cannot connect. If Mobile Hotspot or Internet Connection Sharing enabled it, \
                         share the FCAE adapter instead of that interface, or turn the sharing off",
                        interface_alias(row.InterfaceLuid, row.InterfaceIndex)
                    );
                }
                if !row.WeakHostSend { continue; }
                // Nothing is ever bound to the loopback interface; it keeps
                // whatever it has.
                let mut interface = MIB_IF_ROW2::default();
                interface.InterfaceLuid = row.InterfaceLuid;
                if unsafe { GetIfEntry2(&mut interface) } == 0 && interface.Type == IF_TYPE_SOFTWARE_LOOPBACK { continue; }
                let name = interface_alias(row.InterfaceLuid, row.InterfaceIndex);
                match set_weak_host_send(row.InterfaceLuid, family, false) {
                    Ok(()) => {
                        if !state.weak_host_send_disabled.iter().any(|(l, f, _)| *l == luid && *f == family) {
                            log::info!("[tun] {family_name} weak host send turned off on \"{name}\" while the tunnel is up: it makes Windows ignore interface binding");
                            state.weak_host_send_disabled.push((luid, family, name));
                        }
                    }
                    Err(error) => {
                        if !state.weak_host_send_failed.contains(&(luid, family)) {
                            state.weak_host_send_failed.push((luid, family));
                            log::warn!("[tun] {family_name} weak host send stays on for \"{name}\", so connections bound to it can be routed back into the tunnel: {error}");
                        }
                    }
                }
            }
        }
    }

    /// Have the leak guard follow the routing table.
    ///
    /// What it lets through to another interface is what the table sent there
    /// when it was installed. On another network that is another subnet, and
    /// a session that has no outer endpoint to lose goes on across the
    /// change: the printer of the new network would stay refused.
    fn keep_leak_guard_current(&self) {
        let mut watch = self.leak_guard.lock().unwrap_or_else(|e| e.into_inner());
        let Some(watch) = watch.as_mut() else { return };
        if watch.compared.elapsed() < Duration::from_secs(5) { return; }
        watch.compared = Instant::now();
        // A table that cannot be read is no reason to refuse more.
        let Ok(routes) = routing_table() else { return };
        let plan = watch.guard.plan().rerouted(&routes);
        if plan == *watch.guard.plan() { return; }
        // The new filters are in force before the old ones go.
        match crate::windows_leak_guard::LeakGuard::install(plan) {
            Ok(guard) => {
                watch.guard = guard;
                log::info!("[tun] leak guard follows the changed routing table");
            }
            Err(error) => log::warn!("[tun] leak guard keeps the routes it was installed with: {error}"),
        }
    }

    fn add_route(&mut self, row: MIB_IPFORWARD_ROW2, borrow_existing: bool) -> Result<()> {
        let code = unsafe { CreateIpForwardEntry2(&row) };
        if code == ERROR_OBJECT_ALREADY_EXISTS && borrow_existing {
            let mut existing = row;
            return checked(unsafe { GetIpForwardEntry2(&mut existing) }, "verify existing outer endpoint route");
        }
        checked(code, &format!("add route {}/{} on interface {}", ip_of(&row.DestinationPrefix.Prefix), row.DestinationPrefix.PrefixLength, row.InterfaceIndex))?;
        self.routes.push(row);
        Ok(())
    }

    fn configure_interface(&mut self, luid: NET_LUID_LH, family: u16, mtu: u32) -> Result<bool> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut before = MIB_IPINTERFACE_ROW::default();
        loop {
            unsafe { InitializeIpInterfaceEntry(&mut before); }
            before.InterfaceLuid = luid;
            before.Family = family;
            let code = unsafe { GetIpInterfaceEntry(&mut before) };
            if code == 0 { break; }
            if code != ERROR_NOT_FOUND && code != ERROR_FILE_NOT_FOUND {
                checked(code, if family == AF_INET { "read IPv4 TUN interface settings" } else { "read IPv6 TUN interface settings" })?;
            }
            if Instant::now() >= deadline {
                if family == AF_INET6 && code == ERROR_NOT_FOUND {
                    if !non_loopback_ipv6_present()? { return Ok(false); }
                    return Err(CoreError::Internal("TUN adapter has no IPv6 interface (Win32 1168) but IPv6 is available on another interface; refusing to bypass the VPN. Check the adapter's IPv6 binding".into()));
                }
                checked(code, if family == AF_INET { "wait for IPv4 TUN interface settings" } else { "wait for IPv6 TUN interface settings" })?;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut applied = before;
        applied.NlMtu = mtu;
        applied.UseAutomaticMetric = false;
        applied.Metric = 1;
        applied.DadTransmits = 0;
        if family == AF_INET { applied.SitePrefixLength = 0; }
        checked(unsafe { SetIpInterfaceEntry(&mut applied) }, "configure TUN interface")?;
        self.interfaces.push(InterfaceChange { before, applied });
        Ok(true)
    }

    fn add_address(&mut self, luid: NET_LUID_LH, (ip, bits): (IpAddr, u8)) -> Result<()> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row); }
        row.InterfaceLuid = luid;
        row.Address = sockaddr(ip);
        row.OnLinkPrefixLength = bits;
        row.PrefixOrigin = IpPrefixOriginManual;
        row.SuffixOrigin = IpSuffixOriginManual;
        row.ValidLifetime = u32::MAX;
        row.PreferredLifetime = u32::MAX;
        row.DadState = IpDadStatePreferred;
        let code = unsafe { CreateUnicastIpAddressEntry(&row) };
        if code == ERROR_OBJECT_ALREADY_EXISTS {
            checked(unsafe { GetUnicastIpAddressEntry(&mut row) }, "read existing TUN address")?;
            if row.OnLinkPrefixLength != bits {
                return Err(CoreError::Internal(format!("existing TUN address {ip} has a conflicting prefix")));
            }
        } else {
            checked(code, "add TUN address")?;
            self.addresses.push(row);
        }
        Ok(())
    }
}

fn cleanup(code: u32, operation: &str) {
    if code != 0 && code != ERROR_NOT_FOUND {
        if let Err(error) = checked(code, operation) { log::warn!("{error}"); }
    }
}

impl Drop for TunGuard {
    fn drop(&mut self) {
        drop(self.dns.take());
        for row in self.routes.iter().rev() {
            let mut current = *row;
            let code = unsafe { GetIpForwardEntry2(&mut current) };
            if code == 0 && current.Metric == row.Metric && current.Protocol == row.Protocol {
                cleanup(unsafe { DeleteIpForwardEntry2(row) }, "remove owned TUN route");
            } else { cleanup(code, "read owned TUN route"); }
        }
        for row in self.addresses.iter().rev() {
            let mut current = *row;
            let code = unsafe { GetUnicastIpAddressEntry(&mut current) };
            if code == 0 && current.OnLinkPrefixLength == row.OnLinkPrefixLength {
                cleanup(unsafe { DeleteUnicastIpAddressEntry(row) }, "remove owned TUN address");
            } else { cleanup(code, "read owned TUN address"); }
        }
        for change in self.interfaces.iter().rev() {
            let mut current = change.applied;
            let code = unsafe { GetIpInterfaceEntry(&mut current) };
            if code != 0 { cleanup(code, "read TUN interface for restoration"); continue; }
            if current.NlMtu == change.applied.NlMtu { current.NlMtu = change.before.NlMtu; }
            if current.Metric == change.applied.Metric && current.UseAutomaticMetric == change.applied.UseAutomaticMetric {
                current.Metric = change.before.Metric;
                current.UseAutomaticMetric = change.before.UseAutomaticMetric;
            }
            if current.DadTransmits == change.applied.DadTransmits { current.DadTransmits = change.before.DadTransmits; }
            if current.Family == AF_INET { current.SitePrefixLength = 0; }
            cleanup(unsafe { SetIpInterfaceEntry(&mut current) }, "restore TUN interface settings");
        }
        let state = std::mem::take(&mut *self.binding.lock().unwrap_or_else(|e| e.into_inner()));
        for (luid, family, name) in state.weak_host_send_disabled {
            let luid = NET_LUID_LH { Value: luid };
            // An interface that is gone took its setting with it.
            let mut current = MIB_IPINTERFACE_ROW::default();
            unsafe { InitializeIpInterfaceEntry(&mut current); }
            current.InterfaceLuid = luid;
            current.Family = family;
            if unsafe { GetIpInterfaceEntry(&mut current) } != 0 { continue; }
            if let Err(error) = set_weak_host_send(luid, family, true) {
                log::warn!("[tun] cannot turn weak host send on again for \"{name}\": {error}");
            }
        }
        drop(self.leak_guard.lock().unwrap_or_else(|e| e.into_inner()).take());
        drop(self.dns_firewall.take());
        // What was resolved through the tunnel is not the answer outside it.
        flush_resolver_cache();
    }
}

/// The interfaces other than `tunnel` that carry a default route for `family`:
/// the ones a connection that leaves around the device can be bound to.
fn default_route_interfaces(family: u16, tunnel: u64) -> Vec<u64> {
    let mut interfaces = Vec::new();
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    if unsafe { GetIpForwardTable2(family, &mut table) } != 0 || table.is_null() {
        return interfaces;
    }
    unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            let luid = row.InterfaceLuid.Value;
            if row.DestinationPrefix.PrefixLength == 0 && luid != tunnel && !interfaces.contains(&luid) {
                interfaces.push(luid);
            }
        }
        FreeMibTable(table.cast());
    }
    interfaces
}

/// The routing table: destination, prefix length and interface LUID of every
/// IPv4 and IPv6 route.
fn routing_table() -> Result<Vec<(IpAddr, u8, u64)>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    checked(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) }, "read the routing table")?;
    if table.is_null() { return Err(CoreError::Internal("read the routing table: Windows returned none".into())); }
    let routes = unsafe {
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let routes = rows.iter()
            .filter(|row| matches!(row.DestinationPrefix.Prefix.si_family, AF_INET | AF_INET6))
            .map(|row| (ip_of(&row.DestinationPrefix.Prefix), row.DestinationPrefix.PrefixLength, row.InterfaceLuid.Value))
            .collect();
        FreeMibTable(table.cast());
        routes
    };
    Ok(routes)
}

/// The name Windows shows for an interface, or its index when it has none.
fn interface_alias(luid: NET_LUID_LH, index: u32) -> String {
    let mut alias = [0u16; 257];
    if unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) } != 0 {
        return index.to_string();
    }
    let len = alias.iter().position(|c| *c == 0).unwrap_or(alias.len());
    if len == 0 { index.to_string() } else { String::from_utf16_lossy(&alias[..len]) }
}

/// Change weak host send and nothing else: an initialised row carries, for
/// every other setting, the value SetIpInterfaceEntry leaves alone.
fn set_weak_host_send(luid: NET_LUID_LH, family: u16, enabled: bool) -> Result<()> {
    let mut row = MIB_IPINTERFACE_ROW::default();
    unsafe { InitializeIpInterfaceEntry(&mut row); }
    row.InterfaceLuid = luid;
    row.Family = family;
    row.WeakHostSend = enabled;
    checked(unsafe { SetIpInterfaceEntry(&mut row) }, "set weak host send")
}

/// `ipconfig /flushdns`. The export has no header, so it is looked up; a
/// system without it keeps its cache, which only costs the wait for expiry.
fn flush_resolver_cache() {
    type Flush = unsafe extern "system" fn() -> i32;
    static FLUSH: OnceLock<Option<(Flush, Library)>> = OnceLock::new();
    let flush = FLUSH.get_or_init(|| {
        let library = Library::system("dnsapi.dll").ok()?;
        let flush: Flush = unsafe { library.symbol(c"DnsFlushResolverCache") }.ok()?;
        Some((flush, library))
    });
    match flush {
        Some((flush, _)) => {
            if unsafe { flush() } == 0 { log::debug!("[tun] the DNS resolver cache was not flushed"); }
        }
        None => log::debug!("[tun] DnsFlushResolverCache is unavailable; the DNS resolver cache keeps its entries"),
    }
}


/// The interface a connection that leaves around the tunnel is bound to: the
/// one Windows uses to reach the internet right now.
///
/// It is read before this session's capture routes exist, but the previous
/// device's may still be there: a device is torn down on a worker of its own,
/// and a start that follows a stop directly (a carrier that came back on a new
/// listener) can ask while that worker is still removing routes. The answer is
/// then the tunnel adapter itself, and every DIRECT connection of the new
/// session would be bound to the device it is meant to leave. An answer that
/// names the tunnel is therefore never handed out: its routes get a moment to
/// go, and a tunnel that still wins after that fails the start.
pub fn physical_egress_interface(tunnel: &str) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let alias = best_egress_alias()?;
        if !alias.eq_ignore_ascii_case(tunnel) {
            return Ok(alias);
        }
        if Instant::now() >= deadline {
            return Err(CoreError::Internal(format!(
                "the route to the internet still leads into \"{tunnel}\"; disconnect the stale tunnel before reconnecting"
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn best_egress_alias() -> Result<String> {
    let mut index: u32 = 0;
    let err = unsafe {
        windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface(0x0101_0101, &mut index)
    };
    if err != 0 || index == 0 {
        return Err(CoreError::Internal(format!("GetBestInterface failed: {err}")));
    }
    let mut luid = NET_LUID_LH { Value: 0 };
    let err = unsafe {
        windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid(index, &mut luid)
    };
    if err != 0 {
        return Err(CoreError::Internal(format!("ConvertInterfaceIndexToLuid failed: {err}")));
    }
    let mut buf = [0u16; 257];
    let err = unsafe {
        windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToAlias(
            &luid,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    if err != 0 {
        return Err(CoreError::Internal(format!("ConvertInterfaceLuidToAlias failed: {err}")));
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..len]))
}

pub fn restore_wrapper(guard: TunGuard) {
    drop(guard);
}

type SetDns = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

struct DnsApi {
    set: SetDns,
    _library: Library,
}

impl DnsApi {
    fn get() -> Result<&'static Self> {
        static API: OnceLock<std::result::Result<DnsApi, String>> = OnceLock::new();
        API.get_or_init(|| {
            (|| -> Result<Self> {
                let library = Library::system("iphlpapi.dll")?;
                unsafe {
                    Ok(Self {
                        set: library.symbol(c"SetInterfaceDnsSettings")?,
                        _library: library,
                    })
                }
            })().map_err(|e| e.to_string())
        }).as_ref().map_err(|e| CoreError::Internal(format!("Windows DNS API unavailable: {e}")))
    }

    fn read(&self, guid: GUID, ipv6: bool) -> Result<Vec<u16>> {
        let guid = format!("{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            guid.data1, guid.data2, guid.data3, guid.data4[0], guid.data4[1], guid.data4[2],
            guid.data4[3], guid.data4[4], guid.data4[5], guid.data4[6], guid.data4[7]);
        let service = if ipv6 { "Tcpip6" } else { "Tcpip" };
        let key = wide(&format!(r"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{guid}"));
        let value = wide("NameServer");
        for _ in 0..4 {
            let mut size = 0u32;
            let code = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, ptr::null_mut(), ptr::null_mut(), &mut size) };
            if code == ERROR_FILE_NOT_FOUND { return Ok(vec![0]); }
            checked(code, "read configured adapter DNS")?;
            if size > 65536 || size % 2 != 0 { return Err(CoreError::Internal("invalid adapter DNS registry value".into())); }
            let mut buffer = vec![0u16; size as usize / 2 + 1];
            size = (buffer.len() * 2) as u32;
            let code = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, ptr::null_mut(), buffer.as_mut_ptr().cast(), &mut size) };
            if code == ERROR_MORE_DATA { continue; }
            if code == ERROR_FILE_NOT_FOUND { return Ok(vec![0]); }
            checked(code, "read configured adapter DNS")?;
            let len = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len() - 1);
            buffer.truncate(len + 1);
            return Ok(buffer);
        }
        Err(CoreError::Internal("adapter DNS changed repeatedly during snapshot".into()))
    }

    fn write(&self, guid: GUID, ipv6: bool, servers: &[u16]) -> Result<()> {
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: DNS_SETTING_NAMESERVER as u64 | if ipv6 { DNS_SETTING_IPV6 as u64 } else { 0 },
            NameServer: servers.as_ptr().cast_mut(),
            ..Default::default()
        };
        checked(unsafe { (self.set)(guid, &settings) }, "set adapter DNS servers")
    }
}

struct DnsChange { ipv6: bool, before: Vec<u16>, applied: Vec<u16> }

pub struct DnsGuard {
    guid: GUID,
    api: &'static DnsApi,
    changes: Vec<DnsChange>,
}

impl DnsGuard {
    pub fn apply(cfg: &SessionConfig, name: &str) -> Result<Self> {
        let (_, _, guid) = adapter(name)?;
        Self::apply_to(guid, &crate::tun_dns::servers(cfg)?, true)
    }

    fn apply_to(guid: GUID, servers: &[String], ipv6_available: bool) -> Result<Self> {
        let mut guard = Self { guid, api: DnsApi::get()?, changes: Vec::with_capacity(2) };
        for ipv6 in [false, true] {
            if ipv6 && !ipv6_available { continue; }
            let family_servers: Vec<&str> = servers.iter().filter(|s| s.contains(':') == ipv6).map(String::as_str).collect();
            if family_servers.is_empty() { continue; }
            let before = guard.api.read(guid, ipv6)?;
            let applied = wide(&family_servers.join(","));
            guard.api.write(guid, ipv6, &applied)?;
            guard.changes.push(DnsChange { ipv6, before, applied });
        }
        Ok(guard)
    }
}

fn dns_equivalent(a: &[u16], b: &[u16]) -> bool {
    fn normalized(value: &[u16]) -> Vec<String> {
        String::from_utf16_lossy(value).trim_end_matches('\0').split(|c: char| c == ',' || c.is_whitespace())
            .filter(|s| !s.is_empty()).map(|s| s.parse::<IpAddr>().map(|ip| ip.to_string()).unwrap_or_else(|_| s.to_owned())).collect()
    }
    normalized(a) == normalized(b)
}

impl Drop for DnsGuard {
    fn drop(&mut self) {
        for change in self.changes.iter().rev() {
            match self.api.read(self.guid, change.ipv6) {
                Ok(current) if dns_equivalent(&current, &change.applied) => {
                    if let Err(error) = self.api.write(self.guid, change.ipv6, &change.before) { log::warn!("{error}"); }
                }
                Ok(_) => log::debug!("[tun] DNS changed externally; leaving the new configuration intact"),
                Err(error) => log::warn!("cannot restore adapter DNS: {error}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_ipv6_table_is_empty_but_other_errors_are_not_ignored() {
        assert!(ipv6_table_available(0).unwrap());
        assert!(!ipv6_table_available(ERROR_NOT_FOUND).unwrap());
        assert!(ipv6_table_available(5).is_err());
    }

    #[test]
    fn socket_addresses_preserve_network_byte_order() {
        for text in ["198.18.0.1", "188.114.97.151", "fc00::1", "2606:4700:4700::1111"] {
            let ip: IpAddr = text.parse().unwrap();
            assert_eq!(ip_of(&sockaddr(ip)), ip);
        }
    }

    #[test]
    fn prefixes_validate_family_and_length() {
        assert_eq!(prefix("198.18.0.1/24", AF_INET).unwrap().1, 24);
        assert!(prefix("198.18.0.1/33", AF_INET).is_err());
        assert!(prefix("fc00::1/129", AF_INET6).is_err());
        assert!(prefix("fc00::1/64", AF_INET).is_err());
        assert!(prefix("127.0.0.1/8", AF_INET).is_err());
        assert!(prefix("198.18.0.1", AF_INET).is_err());
    }

    #[test]
    fn a_route_with_a_real_next_hop_keeps_it() {
        let mut physical = MIB_IPFORWARD_ROW2::default();
        physical.NextHop = sockaddr("192.168.1.1".parse().unwrap());
        assert_eq!(
            exclusion_gateway(&physical, AF_INET),
            Some(IpAddr::from([192, 168, 1, 1]))
        );
    }

    #[test]
    fn only_routable_private_prefixes_get_an_exclusion_route() {
        let routed = crate::config::excluded_prefixes()
            .filter(|(network, _)| needs_exclusion_route(*network))
            .map(|(network, bits)| format!("{network}/{bits}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(routed, "10.0.0.0/8 100.64.0.0/10 172.16.0.0/12 192.168.0.0/16 fc00::/7 fec0::/10");
    }

    #[test]
    fn dns_comparison_preserves_order_and_automatic_mode() {
        assert!(dns_equivalent(&wide("1.1.1.1 1.0.0.1"), &wide("1.1.1.1,1.0.0.1")));
        assert!(!dns_equivalent(&wide("1.0.0.1,1.1.1.1"), &wide("1.1.1.1,1.0.0.1")));
        assert!(!dns_equivalent(&wide(""), &wide("1.1.1.1")));
        assert!(dns_equivalent(&wide("fc00:0:0:0:0:0:0:1"), &wide("fc00::1")));
    }
}
