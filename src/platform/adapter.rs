use super::network::Result;
use std::{collections::HashMap, mem::offset_of, net::Ipv4Addr, ptr::null_mut};
use windows::core::GUID;
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER, NetworkManagement::IpHelper::*,
    Networking::WinSock::AF_INET,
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
