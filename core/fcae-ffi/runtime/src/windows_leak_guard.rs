//! The leak guard: while the tunnel is up, a real adapter is no way to the
//! internet for other programs.
//!
//! A program that binds a socket to the address of a real adapter sends from
//! it through that adapter, whatever the routing table says: Windows looks the
//! route up among those of the interface the source address belongs to, where
//! the device's /1 routes have no say. A browser does exactly that when it
//! gathers WebRTC candidates, once for every adapter, and the request that
//! leaves beside the tunnel shows a STUN server the machine's own address.
//!
//! Nothing in user mode can put such a socket on the device: rebinding it
//! takes a kernel callout. Having Windows route it by destination all the same
//! (weak host send) makes it ignore IP_UNICAST_IF too, and that is what the
//! engines send with whatever has to leave around the device, so
//! `windows_tun::TunGuard` keeps weak host send off. What can be done is to
//! refuse the connection. The program is left with what it sends from the
//! device, and that goes through the tunnel.
//!
//! The filters live in a dynamic session, so they go when the process does,
//! however it ends. An outgoing connection is refused -- a new one, and one
//! that was open before the filters came, which Windows authorises again --
//! unless
//!
//!   * it leaves from an address of the device;
//!   * it is this program's: the tunnel's own transport, and everything the
//!     engines send around the device for others;
//!   * it stays on the machine;
//!   * it goes where the routing table sends traffic through another interface
//!     on purpose -- a connected network, a route somebody added, the tunnel's
//!     server -- or to a multicast, broadcast or link-local address;
//!   * it is DHCP, which keeps the adapter's address, or IPv6 neighbour and
//!     multicast listener discovery, which cannot leave the link;
//!   * the program is one split tunneling sends around the VPN.
//!
//! What is refused, then, is what only the default route of another interface
//! would carry. Connections that come in from outside are not looked at.
//!
//! Xray's own TUN has the same filters for its `autoSystemWfpBlockLeak`
//! (proxy/tun/tun_windows_wfp.go), and the DNS filters beside this file are
//! made the same way.
#![cfg_attr(not(windows), allow(dead_code))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whose connections are held to the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Guarded {
    /// Every program except this one and the listed ones: those split
    /// tunneling sends around the VPN.
    AllBut(Vec<String>),
    /// The listed programs only: those split tunneling sends through the VPN,
    /// where everything else goes around it.
    Only(Vec<String>),
}

impl Guarded {
    /// From the split-tunneling mode and the executables it names: mode 1
    /// sends only those through the VPN, mode 2 sends those around it.
    pub(crate) fn from_split(split: Option<(u8, Vec<String>)>) -> Self {
        match split {
            Some((1, programs)) => Self::Only(programs),
            Some((2, programs)) => Self::AllBut(programs),
            _ => Self::AllBut(Vec::new()),
        }
    }
}

/// Everything the filters are made from: two plans that are equal make the
/// same filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    /// LUID of the device.
    tunnel: u64,
    guarded: Guarded,
    /// Where another interface is rightly used to go: widest prefix first,
    /// none inside another.
    reachable: Vec<(IpAddr, u8)>,
}

impl Plan {
    /// `routes` is the routing table: destination, prefix length and
    /// interface LUID of every route.
    pub(crate) fn new(tunnel: u64, guarded: Guarded, routes: &[(IpAddr, u8, u64)]) -> Self {
        Self { tunnel, guarded, reachable: reachable(routes, tunnel) }
    }

    /// The same plan for a routing table that has changed.
    pub(crate) fn rerouted(&self, routes: &[(IpAddr, u8, u64)]) -> Self {
        Self { reachable: reachable(routes, self.tunnel), ..self.clone() }
    }
}

/// Addresses that never go through a tunnel: link-local, multicast and
/// broadcast ones.
const NEVER_TUNNELLED: [(IpAddr, u8); 5] = [
    (IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(224, 0, 0, 0)), 4),
    (IpAddr::V4(Ipv4Addr::BROADCAST), 32),
    (IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
    (IpAddr::V6(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0)), 8),
];

/// `ip` with everything after its first `bits` bits cleared.
fn network(ip: IpAddr, bits: u8) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - u32::from(bits.min(32))) };
            IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask))
        }
        IpAddr::V6(ip) => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - u32::from(bits.min(128))) };
            IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
        }
    }
}

/// Whether every address of `prefix` is one of `wider`.
fn within((ip, bits): (IpAddr, u8), (wide, wide_bits): (IpAddr, u8)) -> bool {
    ip.is_ipv4() == wide.is_ipv4() && bits >= wide_bits && network(ip, wide_bits) == wide
}

/// Where the routing table sends traffic through an interface other than
/// `tunnel` on purpose.
///
/// A default route says nothing of the kind: it carries whatever nothing else
/// does, and so do the two halves a tunnel splits one into. Every other route
/// names a destination its interface is for.
fn reachable(routes: &[(IpAddr, u8, u64)], tunnel: u64) -> Vec<(IpAddr, u8)> {
    let mut prefixes: Vec<(IpAddr, u8)> = NEVER_TUNNELLED.to_vec();
    for &(ip, bits, interface) in routes {
        let longest = if ip.is_ipv4() { 32 } else { 128 };
        if interface == tunnel || bits <= 1 || bits > longest {
            continue;
        }
        prefixes.push((network(ip, bits), bits));
    }
    // Widest first: a prefix is left out when one before it holds it.
    prefixes.sort_by_key(|&(ip, bits)| (bits, ip));
    let mut kept: Vec<(IpAddr, u8)> = Vec::new();
    for prefix in prefixes {
        if !kept.iter().any(|&wider| within(prefix, wider)) {
            kept.push(prefix);
        }
    }
    kept
}

/// An IPv4 prefix the way FWP_V4_ADDR_AND_MASK holds it: address and mask as
/// numbers, in host byte order.
fn v4_address_and_mask(ip: Ipv4Addr, bits: u8) -> (u32, u32) {
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - u32::from(bits.min(32))) };
    (u32::from(ip) & mask, mask)
}

/// A path without the `\\?\` prefix a canonical one carries: the drive or
/// share path the filtering platform is documented to take.
fn plain_path(path: &str) -> String {
    match path.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => path.strip_prefix(r"\\?\").unwrap_or(path).to_owned(),
    }
}

#[cfg(windows)]
pub(crate) use filters::LeakGuard;

#[cfg(windows)]
mod filters {
    use std::net::IpAddr;
    use std::ptr;

    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
    use windows_sys::Win32::System::Rpc::{UuidCreate, RPC_C_AUTHN_WINNT, RPC_S_UUID_LOCAL_ONLY};

    use super::{plain_path, v4_address_and_mask, Guarded, Plan};
    use crate::error::{CoreError, Result};

    // The heaviest filter that matches decides, so what is let through weighs
    // more than what is refused.
    const PERMIT: u8 = 15;
    const BLOCK: u8 = 0;

    fn checked(code: u32, operation: &str) -> Result<()> {
        if code == 0 { return Ok(()); }
        Err(CoreError::Internal(format!("Windows leak guard: {operation} failed (0x{code:08x})")))
    }

    /// What the filtering platform knows a program by, made from the path of
    /// its executable.
    struct Program(*mut FWP_BYTE_BLOB);

    impl Program {
        fn at(path: &str) -> Result<Self> {
            let path = plain_path(path);
            let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
            let mut id: *mut FWP_BYTE_BLOB = ptr::null_mut();
            checked(unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut id) }, &format!("identify {path}"))?;
            if id.is_null() {
                return Err(CoreError::Internal(format!("Windows leak guard: no identity for {path}")));
            }
            Ok(Self(id))
        }

        fn condition(&self) -> FWPM_FILTER_CONDITION0 {
            let mut condition = equal(FWPM_CONDITION_ALE_APP_ID);
            condition.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            condition.conditionValue.Anonymous.byteBlob = self.0;
            condition
        }
    }

    impl Drop for Program {
        fn drop(&mut self) {
            unsafe { FwpmFreeMemory0((&mut self.0 as *mut *mut FWP_BYTE_BLOB).cast()); }
        }
    }

    fn equal(field: GUID) -> FWPM_FILTER_CONDITION0 {
        let mut condition = FWPM_FILTER_CONDITION0::default();
        condition.fieldKey = field;
        condition.matchType = FWP_MATCH_EQUAL;
        condition
    }

    fn number16(field: GUID, value: u16) -> FWPM_FILTER_CONDITION0 {
        let mut condition = equal(field);
        condition.conditionValue.r#type = FWP_UINT16;
        condition.conditionValue.Anonymous.uint16 = value;
        condition
    }

    fn protocol(number: u8) -> FWPM_FILTER_CONDITION0 {
        let mut condition = equal(FWPM_CONDITION_IP_PROTOCOL);
        condition.conditionValue.r#type = FWP_UINT8;
        condition.conditionValue.Anonymous.uint8 = number;
        condition
    }

    const UDP: u8 = 17;
    const ICMPV6: u8 = 58;
    /// The ICMPv6 messages of neighbour discovery (133-137) and of multicast
    /// listener discovery (130-132, 143).
    const DISCOVERY: [u16; 9] = [130, 131, 132, 133, 134, 135, 136, 137, 143];

    /// The filters of one [`Plan`]. They are owned by a dynamic session and
    /// go when it is closed.
    pub(crate) struct LeakGuard {
        engine: usize,
        plan: Plan,
    }

    impl LeakGuard {
        pub(crate) fn plan(&self) -> &Plan { &self.plan }

        pub(crate) fn install(plan: Plan) -> Result<Self> {
            let own = std::env::current_exe()
                .map_err(|error| CoreError::Internal(format!("Windows leak guard: cannot tell this program's path: {error}")))?;
            let own = Program::at(&own.to_string_lossy())?;
            // A listed program that is not there any more cannot open a
            // connection either.
            let listed: Vec<Program> = match &plan.guarded {
                Guarded::AllBut(programs) | Guarded::Only(programs) => programs,
            }
            .iter()
            .filter_map(|path| match Program::at(path) {
                Ok(program) => Some(program),
                Err(error) => {
                    log::debug!("[tun] leak guard leaves out {path}: {error}");
                    None
                }
            })
            .collect();

            let mut session = FWPM_SESSION0::default();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let mut engine: HANDLE = ptr::null_mut();
            checked(unsafe { FwpmEngineOpen0(ptr::null(), RPC_C_AUTHN_WINNT, ptr::null(), &session, &mut engine) }, "open filtering engine")?;
            let guard = Self { engine: engine as usize, plan };
            let plan = &guard.plan;
            let mut sublayer_key = GUID::default();
            let uuid_status = unsafe { UuidCreate(&mut sublayer_key) };
            if uuid_status != 0 && uuid_status != RPC_S_UUID_LOCAL_ONLY {
                return Err(CoreError::Internal(format!("Windows leak guard: create sublayer ID failed ({uuid_status})")));
            }
            checked(unsafe { FwpmTransactionBegin0(engine, 0) }, "begin filter transaction")?;
            let result = (|| -> Result<()> {
                let mut name: Vec<u16> = "FCAE TUN leak guard".encode_utf16().chain(Some(0)).collect();
                let mut sublayer = FWPM_SUBLAYER0::default();
                sublayer.subLayerKey = sublayer_key;
                sublayer.displayData.name = name.as_mut_ptr();
                sublayer.weight = u16::MAX;
                checked(unsafe { FwpmSubLayerAdd0(engine, &sublayer, ptr::null_mut()) }, "add filter sublayer")?;

                // One filter, built from exactly the conditions given.
                let mut add = |layer: GUID, conditions: &mut [FWPM_FILTER_CONDITION0], action: FWP_ACTION_TYPE, weight: u8, operation: &str| -> Result<()> {
                    let mut filter = FWPM_FILTER0::default();
                    filter.displayData.name = name.as_mut_ptr();
                    filter.layerKey = layer;
                    filter.subLayerKey = sublayer_key;
                    filter.weight.r#type = FWP_UINT8;
                    filter.weight.Anonymous.uint8 = weight;
                    filter.numFilterConditions = conditions.len() as u32;
                    filter.filterCondition = if conditions.is_empty() { ptr::null_mut() } else { conditions.as_mut_ptr() };
                    filter.action.r#type = action;
                    checked(unsafe { FwpmFilterAdd0(engine, &filter, ptr::null_mut(), ptr::null_mut()) }, operation)
                };

                for (layer, v6) in [(FWPM_LAYER_ALE_AUTH_CONNECT_V4, false), (FWPM_LAYER_ALE_AUTH_CONNECT_V6, true)] {
                    // From an address of the device.
                    let mut tunnel = plan.tunnel;
                    let mut through = equal(FWPM_CONDITION_IP_LOCAL_INTERFACE);
                    through.conditionValue.r#type = FWP_UINT64;
                    through.conditionValue.Anonymous.uint64 = &mut tunnel;
                    add(layer, &mut [through], FWP_ACTION_PERMIT, PERMIT, "add tunnel permit filter")?;

                    // On the machine.
                    let mut local = FWPM_FILTER_CONDITION0::default();
                    local.fieldKey = FWPM_CONDITION_FLAGS;
                    local.matchType = FWP_MATCH_FLAGS_ALL_SET;
                    local.conditionValue.r#type = FWP_UINT32;
                    local.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                    add(layer, &mut [local], FWP_ACTION_PERMIT, PERMIT, "add loopback permit filter")?;

                    // This program.
                    add(layer, &mut [own.condition()], FWP_ACTION_PERMIT, PERMIT, "add own permit filter")?;

                    // DHCP, whose server need not be on the connected network.
                    let (client, server) = if v6 { (546, 547) } else { (68, 67) };
                    let mut dhcp = [protocol(UDP), number16(FWPM_CONDITION_IP_LOCAL_PORT, client), number16(FWPM_CONDITION_IP_REMOTE_PORT, server)];
                    add(layer, &mut dhcp, FWP_ACTION_PERMIT, PERMIT, "add DHCP permit filter")?;

                    // What IPv6 needs on the link to work at all, also towards
                    // a neighbour whose address no route here names. For ICMP
                    // the type sits where the local port is and the code
                    // where the remote port is; conditions on one field match
                    // when any of them does.
                    if v6 {
                        let mut discovery = vec![protocol(ICMPV6)];
                        discovery.extend(DISCOVERY.map(|kind| number16(FWPM_CONDITION_IP_LOCAL_PORT, kind)));
                        discovery.push(number16(FWPM_CONDITION_IP_REMOTE_PORT, 0));
                        add(layer, &mut discovery, FWP_ACTION_PERMIT, PERMIT, "add neighbour discovery permit filter")?;
                    }

                    // Where another interface is for.
                    for &(ip, bits) in &plan.reachable {
                        let mut to = equal(FWPM_CONDITION_IP_REMOTE_ADDRESS);
                        match ip {
                            IpAddr::V4(ip) if !v6 => {
                                let (addr, mask) = v4_address_and_mask(ip, bits);
                                let mut prefix = FWP_V4_ADDR_AND_MASK { addr, mask };
                                to.conditionValue.r#type = FWP_V4_ADDR_MASK;
                                to.conditionValue.Anonymous.v4AddrMask = &mut prefix;
                                add(layer, &mut [to], FWP_ACTION_PERMIT, PERMIT, "add destination permit filter")?;
                            }
                            IpAddr::V6(ip) if v6 => {
                                let mut prefix = FWP_V6_ADDR_AND_MASK { addr: ip.octets(), prefixLength: bits };
                                to.conditionValue.r#type = FWP_V6_ADDR_MASK;
                                to.conditionValue.Anonymous.v6AddrMask = &mut prefix;
                                add(layer, &mut [to], FWP_ACTION_PERMIT, PERMIT, "add destination permit filter")?;
                            }
                            _ => {}
                        }
                    }

                    match &plan.guarded {
                        Guarded::AllBut(_) => {
                            for program in &listed {
                                add(layer, &mut [program.condition()], FWP_ACTION_PERMIT, PERMIT, "add program permit filter")?;
                            }
                            add(layer, &mut [], FWP_ACTION_BLOCK, BLOCK, "add block filter")?;
                        }
                        Guarded::Only(_) => {
                            for program in &listed {
                                add(layer, &mut [program.condition()], FWP_ACTION_BLOCK, BLOCK, "add program block filter")?;
                            }
                        }
                    }
                }
                checked(unsafe { FwpmTransactionCommit0(engine) }, "commit leak guard filters")?;
                Ok(())
            })();
            if result.is_err() { unsafe { FwpmTransactionAbort0(engine); } }
            result?;
            let open = plan.reachable.len();
            match &plan.guarded {
                Guarded::AllBut(_) => log::info!(
                    "[tun] leak guard on: other programs reach the internet through the tunnel only ({open} local destination(s) stay open, {} program(s) exempt)",
                    listed.len()
                ),
                Guarded::Only(_) => log::info!(
                    "[tun] leak guard on: the {} program(s) sent through the VPN reach the internet through the tunnel only ({open} local destination(s) stay open)",
                    listed.len()
                ),
            }
            Ok(guard)
        }
    }

    impl Drop for LeakGuard {
        fn drop(&mut self) {
            let code = unsafe { FwpmEngineClose0(self.engine as HANDLE) };
            if code != 0 { log::warn!("[tun] closing the Windows leak guard failed (0x{code:08x})"); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUNNEL: u64 = 7;
    const WIFI: u64 = 3;
    const LOOPBACK: u64 = 1;

    fn v4(text: &str, bits: u8, interface: u64) -> (IpAddr, u8, u64) {
        (IpAddr::V4(text.parse().unwrap()), bits, interface)
    }

    fn v6(text: &str, bits: u8, interface: u64) -> (IpAddr, u8, u64) {
        (IpAddr::V6(text.parse().unwrap()), bits, interface)
    }

    fn prefix(text: &str, bits: u8) -> (IpAddr, u8) {
        (text.parse().unwrap(), bits)
    }

    /// A routing table as Windows has it with the tunnel up on a home network.
    fn home() -> Vec<(IpAddr, u8, u64)> {
        vec![
            v4("0.0.0.0", 0, WIFI),
            v4("0.0.0.0", 1, TUNNEL),
            v4("128.0.0.0", 1, TUNNEL),
            v4("1.1.1.1", 32, TUNNEL),
            v4("127.0.0.0", 8, LOOPBACK),
            v4("192.168.1.0", 24, WIFI),
            v4("192.168.1.50", 32, WIFI),
            v4("192.168.1.255", 32, WIFI),
            v4("198.18.0.0", 24, TUNNEL),
            v4("203.0.113.9", 32, WIFI),
            v4("224.0.0.0", 4, WIFI),
            v4("224.0.0.0", 4, TUNNEL),
            v4("255.255.255.255", 32, WIFI),
            v6("::", 0, WIFI),
            v6("::", 1, TUNNEL),
            v6("8000::", 1, TUNNEL),
            v6("::1", 128, LOOPBACK),
            v6("2001:db8:1::", 64, WIFI),
            v6("2001:db8:1::50", 128, WIFI),
            v6("fe80::", 64, WIFI),
            v6("ff00::", 8, WIFI),
        ]
    }

    #[test]
    fn a_real_adapter_keeps_what_the_routing_table_gives_it_and_no_more() {
        let open = reachable(&home(), TUNNEL);
        assert_eq!(
            open,
            vec![
                prefix("224.0.0.0", 4),
                prefix("127.0.0.0", 8),
                prefix("ff00::", 8),
                prefix("fe80::", 10),
                prefix("169.254.0.0", 16),
                prefix("192.168.1.0", 24),
                // The tunnel's own server: its route leads through the adapter.
                prefix("203.0.113.9", 32),
                prefix("255.255.255.255", 32),
                prefix("2001:db8:1::", 64),
                prefix("::1", 128),
            ]
        );
        // Nothing that would let the internet through: no default route, no
        // half of one, nothing the device carries.
        for (ip, bits) in &open {
            assert!(*bits >= 4, "{ip}/{bits} is too wide to be a local destination");
        }
        assert!(!open.iter().any(|&p| within(prefix("8.8.8.8", 32), p)));
        assert!(!open.iter().any(|&p| within(prefix("1.1.1.1", 32), p)));
        assert!(!open.iter().any(|&p| within(prefix("2606:4700:4700::1111", 128), p)));
        assert!(open.iter().any(|&p| within(prefix("192.168.1.20", 32), p)));
    }

    #[test]
    fn the_halves_of_another_tunnel_open_nothing() {
        let other_vpn = 9;
        let routes = [v4("0.0.0.0", 1, other_vpn), v4("128.0.0.0", 1, other_vpn), v4("0.0.0.0", 0, other_vpn), v4("10.8.0.0", 24, other_vpn)];
        let open = reachable(&routes, TUNNEL);
        assert!(open.contains(&prefix("10.8.0.0", 24)));
        assert!(!open.iter().any(|&p| within(prefix("8.8.8.8", 32), p)));
    }

    #[test]
    fn multicast_broadcast_and_link_local_stay_open_without_a_route() {
        let open = reachable(&[], TUNNEL);
        assert_eq!(open.len(), NEVER_TUNNELLED.len());
        for destination in [prefix("224.0.0.251", 32), prefix("255.255.255.255", 32), prefix("169.254.7.7", 32), prefix("fe80::1", 128), prefix("ff02::1:2", 128)] {
            assert!(open.iter().any(|&p| within(destination, p)), "{destination:?}");
        }
    }

    #[test]
    fn a_route_is_taken_by_its_network_and_a_malformed_one_is_left_out() {
        let routes = [v4("10.1.2.3", 16, WIFI), v4("10.9.0.0", 33, WIFI), v6("2001:db8::1", 129, WIFI)];
        let open = reachable(&routes, TUNNEL);
        assert!(open.contains(&prefix("10.1.0.0", 16)));
        assert!(!open.iter().any(|(ip, _)| *ip == "10.9.0.0".parse::<IpAddr>().unwrap()));
        assert!(!open.iter().any(|(_, bits)| *bits > 128));
    }

    #[test]
    fn a_plan_changes_with_the_routing_table_and_only_with_it() {
        let plan = Plan::new(TUNNEL, Guarded::from_split(None), &home());
        let mut same = home();
        same.reverse();
        same.push(v4("192.168.1.77", 32, WIFI));
        assert_eq!(plan.rerouted(&same), plan, "order and routes inside a kept prefix do not matter");
        let mut moved = home();
        moved.retain(|route| route.0 != "192.168.1.0".parse::<IpAddr>().unwrap());
        moved.push(v4("10.20.0.0", 16, WIFI));
        let after = plan.rerouted(&moved);
        assert_ne!(after, plan);
        assert_eq!((after.tunnel, &after.guarded), (plan.tunnel, &plan.guarded));
    }

    #[test]
    fn split_tunneling_decides_whose_connections_are_held() {
        let apps = vec![r"C:\Program Files\App\app.exe".to_owned()];
        assert_eq!(Guarded::from_split(None), Guarded::AllBut(Vec::new()));
        assert_eq!(Guarded::from_split(Some((0, apps.clone()))), Guarded::AllBut(Vec::new()));
        // Only the selected programs use the VPN: only they are held to it.
        assert_eq!(Guarded::from_split(Some((1, apps.clone()))), Guarded::Only(apps.clone()));
        // The selected programs go around the VPN: they are let through.
        assert_eq!(Guarded::from_split(Some((2, apps.clone()))), Guarded::AllBut(apps));
    }

    #[test]
    fn a_canonical_path_is_given_without_its_prefix() {
        assert_eq!(plain_path(r"\\?\C:\Program Files\App\app.exe"), r"C:\Program Files\App\app.exe");
        assert_eq!(plain_path(r"C:\Program Files\App\app.exe"), r"C:\Program Files\App\app.exe");
        assert_eq!(plain_path(r"\\?\UNC\server\share\app.exe"), r"\\server\share\app.exe");
        assert_eq!(plain_path(r"\\server\share\app.exe"), r"\\server\share\app.exe");
    }

    #[test]
    fn an_ipv4_prefix_is_given_in_host_byte_order() {
        assert_eq!(v4_address_and_mask(Ipv4Addr::new(192, 168, 1, 0), 24), (0xC0A8_0100, 0xFFFF_FF00));
        assert_eq!(v4_address_and_mask(Ipv4Addr::new(192, 168, 1, 77), 24), (0xC0A8_0100, 0xFFFF_FF00));
        assert_eq!(v4_address_and_mask(Ipv4Addr::BROADCAST, 32), (u32::MAX, u32::MAX));
        assert_eq!(v4_address_and_mask(Ipv4Addr::new(224, 0, 0, 0), 4), (0xE000_0000, 0xF000_0000));
        assert_eq!(v4_address_and_mask(Ipv4Addr::new(9, 9, 9, 9), 0), (0, 0));
    }
}
