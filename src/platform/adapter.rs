use super::network::Result;
use std::{net::Ipv4Addr, ptr::null_mut};
use windows::core::GUID;
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::AF_INET};

#[derive(Clone, Debug, PartialEq)]
pub struct Source {
    pub id: GUID,
    pub name: String,
    pub index: u32,
    pub ipv4: Ipv4Addr,
    pub default_gateway: String,
}

// A VPN can install specific routes without owning a default route.
fn default_routes() -> Option<std::collections::HashMap<u32, (u32, Ipv4Addr)>> {
    let mut routes = std::collections::HashMap::new();
    unsafe {
        let mut table = null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0 || row.ValidLifetime == 0 || row.Loopback {
                continue;
            }
            let hop = Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
            let candidate = (row.Metric, hop);
            let best = routes.entry(row.InterfaceIndex).or_insert(candidate);
            *best = candidate.min(*best);
        }
        FreeMibTable(table.cast());
    }
    Some(routes)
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
    const NEEDLE: [u16; 12] = [
        b'W' as u16,
        b'i' as u16,
        b'-' as u16,
        b'F' as u16,
        b'i' as u16,
        b' ' as u16,
        b'D' as u16,
        b'i' as u16,
        b'r' as u16,
        b'e' as u16,
        b'c' as u16,
        b't' as u16,
    ];
    let len = desc.iter().position(|&c| c == 0).unwrap_or(desc.len());
    desc[..len].windows(NEEDLE.len()).any(|w| w == NEEDLE)
}

pub fn sources() -> Vec<Source> {
    let ips = addresses();
    let routes = default_routes();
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
                let default_gateway = match &routes {
                    None => "Unavailable".into(),
                    Some(table) => match table.get(&r.InterfaceIndex) {
                        None => "No default route".into(),
                        Some((_, ip)) if ip.is_unspecified() => "On-link".into(),
                        Some((_, ip)) => ip.to_string(),
                    },
                };
                Some(Source {
                    ipv4,
                    default_gateway,
                    id: GUID::from_values(g.data1, g.data2, g.data3, g.data4),
                    name: String::from_utf16_lossy(
                        r.Alias.split(|n| *n == 0).next().unwrap_or_default(),
                    ),
                    index: r.InterfaceIndex,
                })
            })
            .collect::<Vec<_>>();
        FreeMibTable(table.cast());
        list.sort_by_key(|s| s.index);
        list
    }
}
pub fn listeners(port: u16) -> Result<Vec<Ipv4Addr>> {
    let mut size = 0;
    unsafe {
        GetUdpTable(null_mut(), &mut size, 0);
        let mut data = vec![0u32; size as usize / 4 + 32];
        size = (data.len() * 4) as u32;
        let t = data.as_mut_ptr().cast::<MIB_UDPTABLE>();
        if GetUdpTable(t, &mut size, 0) != 0 {
            return Err("Cannot inspect DHCP listeners".into());
        }
        let rows = std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
        Ok(rows
            .iter()
            .filter(|r| u16::from_be(r.dwLocalPort as u16) == port)
            .map(|r| Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()))
            .collect())
    }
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
    let Ok(ports) = listeners(67) else {
        return "DHCP status unavailable".into();
    };
    if let Some(ip) = ips.iter().find(|a| ports.contains(a)) {
        let dns = listeners(53).is_ok_and(|p| p.contains(ip) || p.contains(&Ipv4Addr::UNSPECIFIED));
        format!(
            "DHCP  {ip}   ·   DNS {}",
            if dns { "listening" } else { "unverified" }
        )
    } else if ports.contains(&Ipv4Addr::UNSPECIFIED) {
        "DHCP bound to all interfaces".into()
    } else {
        "No DHCP listener detected".into()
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
