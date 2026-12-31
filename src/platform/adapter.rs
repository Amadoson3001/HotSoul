use super::network::Result;
use std::{collections::HashMap, mem::offset_of, net::Ipv4Addr, ptr::null_mut};
use windows::core::GUID;
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, SOCKADDR_INET},
};

#[derive(Clone, Debug, PartialEq)]
pub struct Source {
    pub id: GUID,
    pub name: String,
    pub index: u32,
    pub ipv4: Ipv4Addr,
    pub default_gateway: String,
    pub kind: SourceKind,
}

// Picker ordering has no bearing on Windows route selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceKind {
    Warp,
    Vpn,
    Wifi,
    Ethernet,
    Virtual,
}

impl SourceKind {
    pub(super) fn detect(
        name: &str,
        description: &str,
        interface_type: u32,
        hardware: bool,
    ) -> Self {
        let text = format!("{name} {description}").to_ascii_lowercase();
        if text.contains("cloudflarewarp") || text.contains("cloudflare warp") {
            Self::Warp
        } else if matches!(interface_type, 23 | 53 | 131)
            || ["vpn", "wireguard", "wintun", "tailscale", "tunnel"]
                .iter()
                .any(|k| text.contains(k))
        {
            Self::Vpn
        } else if interface_type == 71 {
            Self::Wifi
        } else if interface_type == 6 && hardware {
            Self::Ethernet
        } else {
            Self::Virtual
        }
    }

    pub fn is_vpn(self) -> bool {
        matches!(self, Self::Warp | Self::Vpn)
    }

    fn icon(self) -> &'static str {
        match self {
            Self::Warp => "warp",
            Self::Vpn => "vpn",
            Self::Wifi => "wifi",
            Self::Ethernet => "ethernet",
            Self::Virtual => "virtual",
        }
    }
}

#[test]
fn tunnel_identity_does_not_depend_on_a_default_route_or_alias() {
    use SourceKind::*;
    assert_eq!(SourceKind::detect("CloudflareWARP", "", 53, false), Warp);
    assert_eq!(
        SourceKind::detect("Work", "Cloudflare WARP Interface Tunnel", 53, false),
        Warp
    );
    assert_eq!(SourceKind::detect("VPN", "WireGuard", 6, false), Vpn);
    assert_eq!(SourceKind::detect("Wi-Fi", "", 71, true), Wifi);
    assert_eq!(SourceKind::detect("LAN", "", 6, true), Ethernet);
    assert_eq!(SourceKind::detect("VMnet8", "", 6, false), Virtual);
    assert!(Warp < Wifi && Wifi < Virtual);
    assert!(Warp.is_vpn() && Vpn.is_vpn());
    assert!(!Wifi.is_vpn() && !Ethernet.is_vpn() && !Virtual.is_vpn());
}

fn is_default_or_split_route(prefix_len: u8, dest: Ipv4Addr) -> bool {
    prefix_len == 0
        || (prefix_len == 1 && (dest.is_unspecified() || dest == Ipv4Addr::new(128, 0, 0, 0)))
}

// A VPN can install specific routes (such as 0.0.0.0/1 and 128.0.0.0/1)
// without owning a /0 default route.
fn default_routes() -> Option<HashMap<u32, (u8, u32, Ipv4Addr)>> {
    let mut routes: HashMap<u32, (u8, u32, Ipv4Addr)> = HashMap::new();
    let mut halves = HashMap::<u32, u8>::new();
    unsafe {
        let mut table = null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            if row.ValidLifetime == 0 || row.Loopback {
                continue;
            }
            if row.DestinationPrefix.Prefix.si_family != AF_INET {
                continue;
            }
            let prefix_len = row.DestinationPrefix.PrefixLength;
            let dst = Ipv4Addr::from(
                row.DestinationPrefix
                    .Prefix
                    .Ipv4
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes(),
            );
            if !is_default_or_split_route(prefix_len, dst) {
                continue;
            }
            let hop = if row.NextHop.si_family == AF_INET {
                Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())
            } else {
                Ipv4Addr::UNSPECIFIED
            };
            if prefix_len == 1 {
                *halves.entry(row.InterfaceIndex).or_default() |=
                    if dst.is_unspecified() { 1 } else { 2 };
            }
            let candidate = (prefix_len, row.Metric, hop);
            let best = routes.entry(row.InterfaceIndex).or_insert(candidate);
            *best = candidate.min(*best);
        }
        FreeMibTable(table.cast());
    }
    // A lone /1 cannot carry arbitrary IPv4 traffic. Both halves must use
    // this interface before treating a split tunnel as a default route.
    routes.retain(|index, (prefix, _, _)| *prefix == 0 || halves.get(index) == Some(&3));
    Some(routes)
}

#[link(name = "netapi32")]
unsafe extern "system" {
    fn NetGetJoinInformation(server: *const u16, name: *mut *mut u16, status: *mut i32) -> u32;
    fn NetApiBufferFree(buffer: *mut std::ffi::c_void) -> u32;
}

fn joined_domain() -> Option<String> {
    let mut name = null_mut();
    let mut status = 0i32;
    let code = unsafe { NetGetJoinInformation(null_mut(), &mut name, &mut status) };
    let result = if code == 0 && status == 3 && !name.is_null() {
        let mut length = 0usize;
        unsafe {
            while length < 256 && *name.add(length) != 0 {
                length += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                name, length,
            )))
        }
    } else {
        None
    };
    if !name.is_null() {
        unsafe {
            NetApiBufferFree(name.cast());
        }
    }
    result.filter(|value| !value.trim().is_empty())
}

fn wts_profile_username(units: &[u16]) -> Option<String> {
    let length = units
        .iter()
        .position(|value| *value == 0)
        .unwrap_or(units.len());
    let user = String::from_utf16_lossy(&units[..length]);
    if user.is_empty() || user == "." || user == ".." || user.contains(['\\', '/', ':']) {
        return None;
    }
    Some(user)
}

fn profile_hot_soul_directory(drive: &str, user: &str) -> Option<std::path::PathBuf> {
    if wts_profile_username(&user.encode_utf16().collect::<Vec<_>>())? != user {
        return None;
    }
    let drive = drive.trim().trim_end_matches(['\\', '/']);
    if drive.is_empty() {
        return None;
    }
    Some(std::path::PathBuf::from(format!(
        "{drive}\\Users\\{user}\\AppData\\Local\\HotSoul"
    )))
}

fn format_sid_bytes(sid: &[u8]) -> Option<String> {
    if sid.len() < 8 {
        return None;
    }
    let revision = sid[0];
    let sub_count = sid[1] as usize;
    if sub_count > 15 || sid.len() < 8 + 4 * sub_count {
        return None;
    }
    let mut authority = 0u64;
    for &byte in &sid[2..8] {
        authority = (authority << 8) | byte as u64;
    }
    let mut out = format!("S-{revision}-{authority}");
    for i in 0..sub_count {
        let start = 8 + i * 4;
        let sub = u32::from_le_bytes([sid[start], sid[start + 1], sid[start + 2], sid[start + 3]]);
        out.push('-');
        out.push_str(&sub.to_string());
    }
    Some(out)
}

fn profile_directory_for_account(account: &str) -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    use windows_sys::Win32::{
        Security::LookupAccountNameW,
        System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW},
    };
    let wide_account: Vec<u16> = account.encode_utf16().chain(Some(0)).collect();
    let mut sid_len = 0u32;
    let mut domain_len = 0u32;
    let mut sid_use = 0i32;
    unsafe {
        LookupAccountNameW(
            null_mut(),
            wide_account.as_ptr(),
            null_mut(),
            &mut sid_len,
            null_mut(),
            &mut domain_len,
            &mut sid_use,
        );
    }
    if sid_len == 0 || sid_len > 256 || domain_len > 512 {
        return None;
    }
    let mut sid_buf = vec![0u8; sid_len as usize];
    let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
    let ok = unsafe {
        LookupAccountNameW(
            null_mut(),
            wide_account.as_ptr(),
            sid_buf.as_mut_ptr().cast(),
            &mut sid_len,
            domain_buf.as_mut_ptr(),
            &mut domain_len,
            &mut sid_use,
        )
    };
    if ok == 0 {
        return None;
    }
    let sid_string = format_sid_bytes(&sid_buf[..sid_len as usize])?;
    let key = format!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{sid_string}");
    let key_wide: Vec<u16> = key.encode_utf16().chain(Some(0)).collect();
    let value_wide: Vec<u16> = "ProfileImagePath".encode_utf16().chain(Some(0)).collect();
    let mut path_buf = [0u16; 512];
    let mut bytes = (path_buf.len() * 2) as u32;
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key_wide.as_ptr(),
            value_wide.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            null_mut(),
            path_buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if code != 0 {
        return None;
    }
    let len = path_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(path_buf.len());
    let path = PathBuf::from(String::from_utf16(&path_buf[..len]).ok()?);
    path.is_absolute().then_some(path)
}

/// Normal user's HotSoul data directory for the interactive desktop session.
/// When a standard user launches an elevated helper with different admin
/// credentials, the elevated token's LOCALAPPDATA points at the admin profile;
/// this resolves the logged-on console user's directory so both processes use
/// the same config and rule files.
pub fn interactive_user_data_directory() -> Option<std::path::PathBuf> {
    use std::ffi::c_void;
    const WTS_CURRENT_SESSION: u32 = u32::MAX;
    const WTS_USERNAME: i32 = 5;
    const WTS_DOMAIN_NAME: i32 = 7;
    #[link(name = "wtsapi32")]
    unsafe extern "system" {
        fn WTSQuerySessionInformationW(
            server: *mut c_void,
            session_id: u32,
            info_class: i32,
            buffer: *mut *mut u16,
            bytes: *mut u32,
        ) -> i32;
        fn WTSFreeMemory(memory: *mut c_void);
    }
    let query_wts = |info_class: i32| -> Option<String> {
        let mut buffer: *mut u16 = std::ptr::null_mut();
        let mut bytes = 0u32;
        let ok = unsafe {
            WTSQuerySessionInformationW(
                std::ptr::null_mut(),
                WTS_CURRENT_SESSION,
                info_class,
                &mut buffer,
                &mut bytes,
            )
        };
        if ok == 0 || buffer.is_null() {
            return None;
        }
        let units = unsafe { std::slice::from_raw_parts(buffer, bytes as usize / 2) };
        let text = wts_profile_username(units);
        unsafe { WTSFreeMemory(buffer.cast()) };
        text
    };
    let user = query_wts(WTS_USERNAME)?;
    let profile = match query_wts(WTS_DOMAIN_NAME) {
        Some(domain) => profile_directory_for_account(&format!("{domain}\\{user}")),
        None => profile_directory_for_account(&user),
    };
    if let Some(path) = profile {
        let local = path.join("AppData").join("Local");
        return local.is_dir().then(|| local.join("HotSoul"));
    }
    // Only use a guessed profile path if HotSoul already exists there.
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let directory = profile_hot_soul_directory(&drive, &user)?;
    directory.is_dir().then_some(directory)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorporateSuggestion {
    pub dns: Vec<Ipv4Addr>,
    pub internet_dns: Vec<Ipv4Addr>,
    pub dns_suffix: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub routes: Vec<hotsoul_core::corporate::Ipv4Network>,
}
impl Default for CorporateSuggestion {
    fn default() -> Self {
        Self {
            dns: Vec::new(),
            internet_dns: Vec::new(),
            dns_suffix: String::new(),
            address: Ipv4Addr::UNSPECIFIED,
            prefix: 24,
            routes: Vec::new(),
        }
    }
}

fn valid_dns_address(address: Ipv4Addr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_link_local()
        && !address.is_multicast()
        && !address.is_broadcast()
}

fn parse_dns_servers(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for token in text.split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ';')) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Ok(address) = token.parse::<Ipv4Addr>()
            && valid_dns_address(address)
            && !out.contains(&address)
        {
            out.push(address);
        }
    }
    out
}

fn split_suggested_dns(addresses: Vec<Ipv4Addr>) -> (Vec<Ipv4Addr>, Vec<Ipv4Addr>) {
    let mut corporate = Vec::new();
    let mut public = Vec::new();
    for address in addresses.into_iter().filter(|ip| valid_dns_address(*ip)) {
        let target = if hotsoul_core::corporate::config::is_public_unicast(address) {
            &mut public
        } else {
            &mut corporate
        };
        if !target.contains(&address) {
            target.push(address);
        }
    }
    if corporate.is_empty() {
        corporate = public.clone();
        public.clear();
    }
    (corporate, public)
}

fn registry_dns_servers(id: GUID) -> Vec<Ipv4Addr> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    let key = format!(
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        id.data1,
        id.data2,
        id.data3,
        id.data4[0],
        id.data4[1],
        id.data4[2],
        id.data4[3],
        id.data4[4],
        id.data4[5],
        id.data4[6],
        id.data4[7],
    );
    let key_wide: Vec<u16> = key.encode_utf16().chain(Some(0)).collect();
    for value_name in ["DhcpNameServer", "NameServer"] {
        let value_wide: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
        let mut buffer = [0u16; 512];
        let mut bytes = (buffer.len() * 2) as u32;
        let code = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key_wide.as_ptr(),
                value_wide.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if code != 0 {
            continue;
        }
        let length = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len());
        let parsed = parse_dns_servers(&String::from_utf16_lossy(&buffer[..length]));
        if !parsed.is_empty() {
            return parsed;
        }
    }
    Vec::new()
}

/// Read-only suggestion from the selected adapter's existing configuration.
/// Does not scan the network or change adapter settings.
pub fn suggest_corporate(source: &Source) -> Option<CorporateSuggestion> {
    use windows_sys::Win32::Networking::WinSock::SOCKADDR_IN;
    let mut size = 0u32;
    unsafe {
        GetAdaptersAddresses(
            AF_INET as u32,
            GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
            null_mut(),
            null_mut(),
            &mut size,
        );
    }
    if size == 0 {
        return None;
    }
    let mut data = vec![0u64; (size as usize).div_ceil(8) + 8];
    let mut len = (data.len() * 8) as u32;
    let code = unsafe {
        GetAdaptersAddresses(
            AF_INET as u32,
            GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
            null_mut(),
            data.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if code != 0 {
        return None;
    }
    let mut suggestion = CorporateSuggestion {
        address: source.ipv4,
        prefix: 24,
        ..Default::default()
    };
    let mut found = false;
    unsafe {
        let mut adapter = data.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !adapter.is_null() {
            let item = &*adapter;
            if item.Anonymous1.Anonymous.IfIndex == source.index {
                found = true;
                if !item.DnsSuffix.is_null() {
                    let mut n = 0usize;
                    while n < 260 && *item.DnsSuffix.add(n) != 0 {
                        n += 1;
                    }
                    suggestion.dns_suffix =
                        String::from_utf16_lossy(std::slice::from_raw_parts(item.DnsSuffix, n));
                }
                let mut dns = item.FirstDnsServerAddress;
                while !dns.is_null() && suggestion.dns.len() < 4 {
                    let entry = &*dns;
                    if !entry.Address.lpSockaddr.is_null()
                        && entry.Address.iSockaddrLength as usize >= size_of::<SOCKADDR_IN>()
                    {
                        let addr = &*(entry.Address.lpSockaddr as *const SOCKADDR_IN);
                        if addr.sin_family == AF_INET {
                            let ip = Ipv4Addr::from(addr.sin_addr.S_un.S_addr.to_ne_bytes());
                            if !ip.is_unspecified() && !suggestion.dns.contains(&ip) {
                                suggestion.dns.push(ip);
                            }
                        }
                    }
                    dns = entry.Next;
                }
                let mut unicast = item.FirstUnicastAddress;
                while !unicast.is_null() {
                    let entry = &*unicast;
                    if !entry.Address.lpSockaddr.is_null()
                        && entry.Address.iSockaddrLength as usize >= size_of::<SOCKADDR_IN>()
                    {
                        let addr = &*(entry.Address.lpSockaddr as *const SOCKADDR_IN);
                        if addr.sin_family == AF_INET {
                            let ip = Ipv4Addr::from(addr.sin_addr.S_un.S_addr.to_ne_bytes());
                            if ip == source.ipv4 {
                                suggestion.prefix = entry.OnLinkPrefixLength;
                                break;
                            }
                        }
                    }
                    unicast = entry.Next;
                }
                break;
            }
            adapter = item.Next;
        }
    }
    if !found {
        return None;
    }
    if let Some(domain) = joined_domain() {
        suggestion.dns_suffix = domain;
    }
    // Cloudflare WARP and similar tools can rewrite adapter DNS to loopback
    // proxies. Prefer the DHCP-provided nameserver list from the interface's
    // TCP/IP registry entry when present, then classify internal corporate DNS
    // separately from public internet resolvers.
    let registry_dns = registry_dns_servers(source.id);
    let adapter_dns = suggestion.dns.clone();
    let effective_dns = if registry_dns.iter().any(|ip| !ip.is_loopback()) {
        registry_dns
    } else if adapter_dns.iter().any(|ip| !ip.is_loopback()) {
        adapter_dns
    } else {
        Vec::new()
    };
    let (corporate_dns, internet_dns) = split_suggested_dns(effective_dns);
    suggestion.dns = corporate_dns;
    suggestion.internet_dns = internet_dns;
    if let Some(routes) = routes_for(source.index) {
        suggestion.routes = routes;
    }
    if suggestion.routes.is_empty()
        && let Some(network) =
            hotsoul_core::corporate::Ipv4Network::new(suggestion.address, suggestion.prefix)
    {
        suggestion.routes = filter_suggested_routes([network]);
    }
    Some(suggestion)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteCheck {
    pub selected_route_valid: bool,
    pub primary_route_match: bool,
    pub overlapping_paths: bool,
}

impl RouteCheck {
    /// A PC using WARP and a hotspot pinned to Ethernet intentionally have
    /// different default paths. The Ethernet route must still be usable.
    pub fn warning_for(self, ethernet_with_warp: bool) -> bool {
        if ethernet_with_warp {
            !self.selected_route_valid
        } else {
            self.warning()
        }
    }

    pub fn warning(self) -> bool {
        !self.selected_route_valid || !self.primary_route_match || self.overlapping_paths
    }
}

/// Verify the selected upstream adapter still owns a route to the IPv4
/// internet and report when another adapter (for example WARP or a VPN split
/// tunnel) also has a default path. Socket traffic remains pinned by
/// IP_UNICAST_IF; this check powers diagnostics and startup warnings.
pub fn verify_uplink_route(index: u32, ip: Ipv4Addr) -> RouteCheck {
    if index == 0 || ip.is_unspecified() {
        return RouteCheck::default();
    }
    let routes = default_routes();
    let overlapping_paths = routes.as_ref().is_some_and(|table| table.len() > 1);
    let mut luid = Default::default();
    let luid_ok = unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } == 0;
    let selected_route_valid = luid_ok
        && [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
            .into_iter()
            .all(|probe| unsafe {
                let mut source = SOCKADDR_INET::default();
                source.Ipv4.sin_family = AF_INET;
                source.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
                let mut destination = SOCKADDR_INET::default();
                destination.Ipv4.sin_family = AF_INET;
                destination.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(probe.octets());
                let mut best = MIB_IPFORWARD_ROW2::default();
                let mut best_source = SOCKADDR_INET::default();
                GetBestRoute2(
                    &luid,
                    0,
                    &source,
                    &destination,
                    0,
                    &mut best,
                    &mut best_source,
                ) == 0
                    && best.InterfaceIndex == index
                    && !best.Loopback
            });
    let mut best_index = 0u32;
    let primary_route_match = unsafe {
        GetBestInterface(
            u32::from(Ipv4Addr::new(1, 1, 1, 1)).to_be(),
            &mut best_index,
        ) == 0
    } && best_index == index;
    RouteCheck {
        selected_route_valid,
        primary_route_match,
        overlapping_paths,
    }
}

fn filter_suggested_routes(
    routes: impl IntoIterator<Item = hotsoul_core::corporate::Ipv4Network>,
) -> Vec<hotsoul_core::corporate::Ipv4Network> {
    let mut out = Vec::new();
    for network in routes {
        let address = network.network();
        if !(8..=30).contains(&network.prefix())
            || address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address.is_broadcast()
            || address.is_link_local()
        {
            continue;
        }
        if !out.contains(&network) {
            out.push(network);
            if out.len() >= 16 {
                break;
            }
        }
    }
    out
}

pub fn routes_for(index: u32) -> Option<Vec<hotsoul_core::corporate::Ipv4Network>> {
    let mut table = null_mut();
    let mut routes = Vec::new();
    unsafe {
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            if row.InterfaceIndex != index || row.DestinationPrefix.Prefix.si_family != AF_INET {
                continue;
            }
            let ip = Ipv4Addr::from(
                row.DestinationPrefix
                    .Prefix
                    .Ipv4
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes(),
            );
            if let Some(network) =
                hotsoul_core::corporate::Ipv4Network::new(ip, row.DestinationPrefix.PrefixLength)
            {
                routes.push(network);
            }
        }
        FreeMibTable(table.cast());
    }
    Some(filter_suggested_routes(routes))
}

pub fn best_source(exclude_index: u32) -> Option<Source> {
    let routes = default_routes();
    let list = sources_with_routes(routes.as_ref());
    best_in(&list, routes.as_ref(), exclude_index).cloned()
}

fn best_in<'a>(
    list: &'a [Source],
    routes: Option<&HashMap<u32, (u8, u32, Ipv4Addr)>>,
    exclude_index: u32,
) -> Option<&'a Source> {
    for probe in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
        let mut idx = 0u32;
        if unsafe { GetBestInterface(u32::from(probe).to_be(), &mut idx) } == 0
            && idx != exclude_index
            && let Some(src) = list.iter().find(|s| s.index == idx)
        {
            return Some(src);
        }
    }
    let routes = routes?;
    list.iter()
        .filter(|s| s.index != exclude_index)
        .filter_map(|s| routes.get(&s.index).map(|(_, metric, _)| (*metric, s)))
        .min_by_key(|(metric, s)| (*metric, s.index))
        .map(|(_, s)| s)
}

pub fn lan_details(index: u32, gateway: Option<Ipv4Addr>) -> (String, String, String) {
    let Some((_, ip, prefix)) = addresses()
        .into_iter()
        .find(|&(i, ip, _)| i == index && ip.is_private() && gateway.is_none_or(|g| g == ip))
    else {
        return Default::default();
    };
    let mask = u32::MAX
        .checked_shl(32 - prefix.min(32) as u32)
        .unwrap_or(0);
    (
        ip.to_string(),
        format!("{}/{}", Ipv4Addr::from(u32::from(ip) & mask), prefix),
        Ipv4Addr::from(mask).to_string(),
    )
}

pub fn addresses() -> Vec<(u32, Ipv4Addr, u8)> {
    let mut table = null_mut();
    unsafe {
        if GetUnicastIpAddressTable(AF_INET, &mut table) != 0 || table.is_null() {
            return vec![];
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let result = rows
            .iter()
            .filter(|r| r.DadState == 4)
            .map(|r| {
                (
                    r.InterfaceIndex,
                    Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()),
                    r.OnLinkPrefixLength,
                )
            })
            .collect();
        FreeMibTable(table.cast());
        result
    }
}
pub(crate) fn is_wifi_direct(desc: &[u16]) -> bool {
    // Driver descriptions vary by Windows locale, capitalization and hyphen.
    let desc = desc.split(|c| *c == 0).next().unwrap_or_default();
    [b"wi-fi direct".as_slice(), b"wifi direct"]
        .iter()
        .any(|needle| {
            desc.windows(needle.len()).any(|w| {
                w.iter().zip(*needle).all(|(&c, b)| {
                    if *b == b'-' {
                        matches!(c, 45 | 0x2010 | 0x2011)
                    } else {
                        u8::try_from(c).is_ok_and(|c| c.eq_ignore_ascii_case(b))
                    }
                })
            })
        })
}

pub fn sources() -> Vec<Source> {
    let routes = default_routes();
    sources_with_routes(routes.as_ref())
}

fn sources_with_routes(routes: Option<&HashMap<u32, (u8, u32, Ipv4Addr)>>) -> Vec<Source> {
    let ips = addresses();
    let mut table = null_mut();
    unsafe {
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return vec![];
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let mut list = rows
            .iter()
            .filter_map(|r| {
                if r.OperStatus != 1 || r.Type == 24 || is_wifi_direct(&r.Description) {
                    return None;
                }
                let g = r.InterfaceGuid;
                let ipv4 = ips
                    .iter()
                    .find(|(i, a, _)| {
                        *i == r.InterfaceIndex && !a.is_link_local() && !a.is_loopback()
                    })?
                    .1;
                let default_gateway = match routes {
                    None => "Unavailable".into(),
                    Some(table) => match table.get(&r.InterfaceIndex) {
                        None => "No default route".into(),
                        Some((_, _, ip)) if ip.is_unspecified() => "On-link".into(),
                        Some((_, _, ip)) => ip.to_string(),
                    },
                };
                let alias_len = r
                    .Alias
                    .iter()
                    .position(|&n| n == 0)
                    .unwrap_or(r.Alias.len());
                let name = String::from_utf16_lossy(&r.Alias[..alias_len]);
                let description = String::from_utf16_lossy(
                    r.Description.split(|c| *c == 0).next().unwrap_or_default(),
                );
                let kind = SourceKind::detect(
                    &name,
                    &description,
                    r.Type,
                    r.InterfaceAndOperStatusFlags._bitfield & 1 != 0,
                );
                Some(Source {
                    ipv4,
                    kind,
                    default_gateway,
                    id: GUID::from_values(g.data1, g.data2, g.data3, g.data4),
                    name,
                    index: r.InterfaceIndex,
                })
            })
            .collect::<Vec<_>>();
        FreeMibTable(table.cast());
        list.sort_by_key(|s| s.index);
        list
    }
}

fn picker_snapshot() -> (Vec<Source>, String) {
    let routes = default_routes();
    let mut list = sources_with_routes(routes.as_ref());
    let best = best_in(&list, routes.as_ref(), 0)
        .map(|s| s.name.clone())
        .unwrap_or_default();
    list.sort_by_key(|s| (s.kind, s.index));
    (list, best)
}

fn publish(ui: &crate::Dashboard, list: Vec<Source>, best: String) {
    let profiles = list
        .into_iter()
        .map(|a| {
            let label =
                if a.kind == SourceKind::Warp && a.name.eq_ignore_ascii_case("CloudflareWARP") {
                    "Cloudflare WARP".into()
                } else if let Some(short) = a.name.strip_prefix("VMware Network Adapter ") {
                    format!("VMware {short}").into()
                } else {
                    a.name.as_str().into()
                };
            crate::UplinkInfo {
                name: a.name.into(),
                label,
                kind: a.kind.icon().into(),
                address: a.ipv4.to_string().into(),
                gateway: a.default_gateway.into(),
            }
        })
        .collect();
    crate::set_sources(ui, profiles, &best);
}

// Independent of the WinRT worker: polling must never mark the dashboard
// busy, delay Stop, overwrite a selection, or clear an action's error.
pub fn bind_sources(ui: &crate::Dashboard) {
    use slint::ComponentHandle;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let weak = ui.as_weak();
    ui.on_refresh_sources(move || {
        let _ = tx.try_send(());
    });
    ui.invoke_refresh_sources();
    std::thread::spawn(move || {
        let mut previous = None;
        while rx.recv().is_ok() {
            let snapshot = picker_snapshot();
            if previous.as_ref() == Some(&snapshot) {
                continue;
            }
            previous = Some(snapshot.clone());
            let (list, best) = snapshot;
            if weak
                .upgrade_in_event_loop(move |ui| publish(&ui, list, best))
                .is_err()
            {
                break;
            }
        }
    });
}

fn with_udp_table<R>(f: impl FnOnce(&[MIB_UDPROW]) -> R) -> Result<R> {
    let mut size = 0u32;
    unsafe {
        GetUdpTable(null_mut(), &mut size, 0);
        for _ in 0..3 {
            let mut data = vec![0u32; (size as usize).div_ceil(4) + 32];
            size = (data.len() * 4) as u32;
            let t = data.as_mut_ptr().cast::<MIB_UDPTABLE>();
            let err = GetUdpTable(t, &mut size, 0);
            if err == ERROR_INSUFFICIENT_BUFFER {
                continue;
            }
            if err != 0 {
                return Err("Cannot inspect DHCP listeners".into());
            }
            let cap = (data.len() * 4).saturating_sub(offset_of!(MIB_UDPTABLE, table))
                / size_of::<MIB_UDPROW>();
            let count = ((*t).dwNumEntries as usize).min(cap);
            let rows = std::slice::from_raw_parts((*t).table.as_ptr(), count);
            return Ok(f(rows));
        }
    }
    Err("Cannot inspect DHCP listeners".into())
}

pub fn listeners(port: u16) -> Result<Vec<Ipv4Addr>> {
    with_udp_table(|rows| {
        rows.iter()
            .filter(|r| u16::from_be(r.dwLocalPort as u16) == port)
            .map(|r| Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()))
            .collect()
    })
}
/// IPv4 TCP listeners bound to `port` (state LISTEN). Used together with UDP
/// listeners to detect competing DNS relays before Corporate NAT activation.
pub fn tcp_listeners(port: u16) -> Result<Vec<Ipv4Addr>> {
    unsafe {
        let mut size = 0u32;
        GetTcpTable(null_mut(), &mut size, 0);
        for _ in 0..3 {
            let mut data = vec![0u32; (size as usize).div_ceil(4) + 32];
            size = (data.len() * 4) as u32;
            let table = data.as_mut_ptr().cast::<MIB_TCPTABLE>();
            let err = GetTcpTable(table, &mut size, 0);
            if err == ERROR_INSUFFICIENT_BUFFER {
                continue;
            }
            if err != 0 {
                return Err("Cannot inspect TCP listeners".into());
            }
            let cap = (data.len() * 4).saturating_sub(offset_of!(MIB_TCPTABLE, table))
                / size_of::<MIB_TCPROW_LH>();
            let count = ((*table).dwNumEntries as usize).min(cap);
            let rows = std::slice::from_raw_parts((*table).table.as_ptr(), count);
            return Ok(rows
                .iter()
                .filter(|row| {
                    row.Anonymous.dwState == 2 && u16::from_be(row.dwLocalPort as u16) == port
                })
                .map(|row| Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()))
                .collect());
        }
    }
    Err("Cannot inspect TCP listeners".into())
}

pub fn private_ips(index: u32) -> Vec<Ipv4Addr> {
    addresses()
        .into_iter()
        .filter(|(i, a, _)| *i == index && a.is_private())
        .map(|(_, ip, _)| ip)
        .collect()
}
pub fn status(index: u32) -> String {
    let ips = private_ips(index);
    let Ok((dhcp_bound, dns_hit)) = with_udp_table(|rows| {
        let mut exact_ip = None;
        let mut any_dhcp = false;
        let mut dns_unspecified = false;
        for r in rows {
            let port = u16::from_be(r.dwLocalPort as u16);
            if port == 67 {
                let addr = Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes());
                if addr.is_unspecified() {
                    any_dhcp = true;
                } else if exact_ip.is_none() && ips.contains(&addr) {
                    exact_ip = Some(addr);
                }
            } else if port == 53 && Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).is_unspecified() {
                dns_unspecified = true;
            }
        }
        if let Some(ip) = exact_ip {
            let dns_exact = dns_unspecified
                || rows.iter().any(|r| {
                    u16::from_be(r.dwLocalPort as u16) == 53
                        && Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()) == ip
                });
            (Some(ip), dns_exact)
        } else if any_dhcp {
            (Some(Ipv4Addr::UNSPECIFIED), false)
        } else {
            (None, false)
        }
    }) else {
        return "DHCP status unavailable".into();
    };
    match dhcp_bound {
        Some(ip) if ip.is_unspecified() => "DHCP bound to all interfaces".into(),
        Some(ip) => format!(
            "DHCP  {ip}   ·   DNS {}",
            if dns_hit { "listening" } else { "unverified" }
        ),
        None => "No DHCP listener detected".into(),
    }
}

// NetworkConnections.admx expresses the prohibition with the inverse DWORD.
pub fn restricted() -> bool {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    use windows::Networking::Connectivity::{DomainConnectivityLevel, NetworkInformation};
    use windows_sys::Win32::System::Registry::*;
    let mut value = 1u32;
    let mut bytes = 4;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            windows_sys::w!(r"SOFTWARE\Policies\Microsoft\Windows\Network Connections"),
            windows_sys::w!("NC_ShowSharedAccessUI"),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut value).cast(),
            &mut bytes,
        )
    };
    if status != 0 || value != 0 {
        return false;
    }
    static CACHE: OnceLock<Mutex<Option<(Instant, bool)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some((at, result)) = *guard
        && at.elapsed() < Duration::from_secs(30)
    {
        return result;
    }
    let result = NetworkInformation::GetConnectionProfiles()
        .map(|profiles| {
            profiles.into_iter().any(|p| {
                p.GetDomainConnectivityLevel()
                    .is_ok_and(|level| level == DomainConnectivityLevel::Authenticated)
                    && p.GetNetworkConnectivityLevel().is_ok_and(|v| v.0 != 0)
            })
        })
        .unwrap_or(true);
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), result));
    }
    result
}

#[test]
fn suggested_dns_ignores_loopback_and_separates_corporate_resolvers() {
    assert_eq!(
        parse_dns_servers("10.0.0.1 10.0.0.2, 172.16.0.1 8.8.8.8 127.0.0.1"),
        vec![
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(8, 8, 8, 8),
        ]
    );
    let (corporate, public) =
        split_suggested_dns(parse_dns_servers("10.0.0.1 10.0.0.2 172.16.0.1 8.8.8.8"));
    assert_eq!(
        corporate,
        vec![
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(172, 16, 0, 1),
        ]
    );
    assert_eq!(public, vec![Ipv4Addr::new(8, 8, 8, 8)]);
    let (corporate, public) = split_suggested_dns(vec![Ipv4Addr::new(1, 1, 1, 1)]);
    assert_eq!(corporate, vec![Ipv4Addr::new(1, 1, 1, 1)]);
    assert!(public.is_empty());
}

#[test]
fn route_check_warns_on_invalid_or_overlapping_paths() {
    let split = RouteCheck {
        selected_route_valid: true,
        primary_route_match: false,
        overlapping_paths: true,
    };
    assert!(!split.warning_for(true));
    assert!(split.warning_for(false));
    assert!(RouteCheck::default().warning_for(true));
    assert!(
        !RouteCheck {
            selected_route_valid: true,
            primary_route_match: true,
            overlapping_paths: false,
        }
        .warning()
    );
    assert!(
        RouteCheck {
            selected_route_valid: false,
            primary_route_match: true,
            overlapping_paths: false,
        }
        .warning()
    );
    assert!(
        RouteCheck {
            selected_route_valid: true,
            primary_route_match: true,
            overlapping_paths: true,
        }
        .warning()
    );
}

#[test]
fn filter_suggested_routes_excludes_host_and_split_default_routes() {
    use hotsoul_core::corporate::Ipv4Network;
    let mut raw: Vec<Ipv4Network> = (1..=20)
        .map(|i| format!("10.99.0.{i}/32").parse().unwrap())
        .collect();
    let extra: [Ipv4Network; 9] = [
        "0.0.0.0/0".parse().unwrap(),
        "0.0.0.0/1".parse().unwrap(),
        "128.0.0.0/1".parse().unwrap(),
        "127.0.0.0/8".parse().unwrap(),
        "169.254.0.0/16".parse().unwrap(),
        "224.0.0.0/4".parse().unwrap(),
        "10.10.0.0/16".parse().unwrap(),
        "10.10.0.0/16".parse().unwrap(),
        "172.16.5.0/24".parse().unwrap(),
    ];
    raw.extend(extra);
    let filtered = filter_suggested_routes(raw);
    assert_eq!(
        filtered,
        vec![
            "10.10.0.0/16".parse().unwrap(),
            "172.16.5.0/24".parse().unwrap(),
        ]
    );
}

#[test]
fn format_sid_bytes_validates_and_formats() {
    // S-1-5-21-1000-2000-3000-1001
    let mut sid = vec![1, 5, 0, 0, 0, 0, 0, 5];
    for sub in [21u32, 1000, 2000, 3000, 1001] {
        sid.extend_from_slice(&sub.to_le_bytes());
    }
    assert_eq!(
        format_sid_bytes(&sid).as_deref(),
        Some("S-1-5-21-1000-2000-3000-1001")
    );
    assert!(format_sid_bytes(&[1, 1, 0, 0, 0, 0, 0]).is_none()); // too short
    assert!(format_sid_bytes(&[1, 16, 0, 0, 0, 0, 0, 5]).is_none()); // >15 sub-authorities
    assert!(format_sid_bytes(&[1, 2, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0]).is_none()); // truncated
}

#[test]
fn split_default_routes_are_recognized() {
    assert!(is_default_or_split_route(0, Ipv4Addr::UNSPECIFIED));
    assert!(is_default_or_split_route(1, Ipv4Addr::UNSPECIFIED));
    assert!(is_default_or_split_route(1, Ipv4Addr::new(128, 0, 0, 0)));
    assert!(!is_default_or_split_route(1, Ipv4Addr::new(64, 0, 0, 0)));
    assert!(!is_default_or_split_route(
        24,
        Ipv4Addr::new(192, 168, 1, 0)
    ));
}

#[test]
fn wts_profile_username_and_path_resolution() {
    let units: Vec<u16> = "alice\0ignored".encode_utf16().collect();
    assert_eq!(wts_profile_username(&units).as_deref(), Some("alice"));
    let no_nul: Vec<u16> = "bob".encode_utf16().collect();
    assert_eq!(wts_profile_username(&no_nul).as_deref(), Some("bob"));
    for invalid in [
        "",
        ".",
        "..",
        "CORP\\alice",
        "alice/bob",
        "C:alice",
        "alice\0suffix",
    ] {
        let units: Vec<u16> = invalid.encode_utf16().collect();
        let expected = if invalid == "alice\0suffix" {
            Some("alice")
        } else {
            None
        };
        assert_eq!(
            wts_profile_username(&units).as_deref(),
            expected,
            "{invalid:?}"
        );
    }
    assert_eq!(
        profile_hot_soul_directory("C:", "alice").unwrap(),
        std::path::PathBuf::from(r"C:\Users\alice\AppData\Local\HotSoul")
    );
    assert_eq!(
        profile_hot_soul_directory("D:\\", "bob").unwrap(),
        std::path::PathBuf::from(r"D:\Users\bob\AppData\Local\HotSoul")
    );
    assert!(profile_hot_soul_directory("", "alice").is_none());
    assert!(profile_hot_soul_directory("C:", "..").is_none());
    assert!(profile_hot_soul_directory("C:", "CORP\\alice").is_none());
}

#[test]
fn interactive_wts_data_directory_is_safe_when_available() {
    if let Some(directory) = interactive_user_data_directory() {
        assert!(directory.is_absolute());
        assert_eq!(
            directory.file_name().and_then(|name| name.to_str()),
            Some("HotSoul")
        );
        assert!(directory.parent().unwrap().is_dir());
        assert!(directory.ends_with(r"AppData\Local\HotSoul"));
    }
}

#[test]
fn direct_descriptions_do_not_include_station_adapters() {
    for (name, expected) in [
        ("Microsoft Wi-Fi Direct Virtual Adapter #2", true),
        ("Adaptateur virtuel Wi‑Fi Direct Microsoft", true),
        ("WIFI DIRECT", true),
        ("Intel Wi-Fi 6 AX200", false),
        ("Wi-Fi\0Wi-Fi Direct", false),
    ] {
        assert_eq!(
            is_wifi_direct(&name.encode_utf16().collect::<Vec<_>>()),
            expected
        );
    }
}
