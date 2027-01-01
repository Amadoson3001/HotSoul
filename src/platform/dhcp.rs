//! Session owner for the native router. Windows ICS is never activated here.
use super::{
    adapter,
    direct::format_mac,
    network::{Device, Result},
    port::Port,
};
pub use hotsoul_core::lease::Pool;
use hotsoul_core::{
    corporate::{CorporateAccess, CorporateConfig},
    gateway::{GW, Gateway, Limits, Uplink},
};
use std::{
    collections::HashSet,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use windows::core::GUID;
use windows_sys::Win32::{
    Foundation::CloseHandle,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, IpDadStatePreferred, IpDadStateTentative, SOCKADDR_INET},
    System::Threading::{CreateEventW, SetEvent, WaitForSingleObject},
};

struct StopEvent(super::port::Handle);
unsafe impl Send for StopEvent {}
unsafe impl Sync for StopEvent {}
impl StopEvent {
    fn new() -> Option<Self> {
        let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        (!h.is_null()).then_some(Self(h))
    }
    fn signal(&self) {
        unsafe {
            SetEvent(self.0);
        }
    }
    fn wait(&self, delay_ms: u32) {
        unsafe {
            WaitForSingleObject(self.0, delay_ms);
        }
    }
}
impl Drop for StopEvent {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

// Own just the extra address on the Wi-Fi Direct LUID. Never replace Windows addresses.
struct LocalGateway(MIB_UNICASTIPADDRESS_ROW);
impl LocalGateway {
    fn attach(index: u32, gateway: Ipv4Addr) -> Result<Self> {
        let mut entry = MIB_UNICASTIPADDRESS_ROW::default();
        let mut ip_if = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceIndex: index,
            ..Default::default()
        };
        let mut restore_dad = None;
        unsafe {
            InitializeUnicastIpAddressEntry(&mut entry);
            if ConvertInterfaceIndexToLuid(index, &mut entry.InterfaceLuid) != 0 {
                return Err("Hotspot adapter lost.".into());
            }
            if GetIpInterfaceEntry(&mut ip_if) == 0 && ip_if.DadTransmits != 0 {
                let orig = ip_if.DadTransmits;
                ip_if.DadTransmits = 0;
                ip_if.SitePrefixLength = 0;
                if SetIpInterfaceEntry(&mut ip_if) == 0 {
                    restore_dad = Some(orig);
                }
            }
            entry.Address.Ipv4.sin_family = AF_INET;
            entry.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(gateway.octets());
            entry.OnLinkPrefixLength = 24;
            // Allow Windows / WlanSvc to select 192.168.213.1 as the local endpoint IP
            // for Wi-Fi Direct; it has no default gateway so internet traffic won't use it.
            entry.SkipAsSource = false;
            let code = CreateUnicastIpAddressEntry(&entry);
            if let Some(orig) = restore_dad {
                ip_if.DadTransmits = orig;
                ip_if.SitePrefixLength = 0;
                let _ = SetIpInterfaceEntry(&mut ip_if);
            }
            if code != 0 {
                return Err(format!("Cannot add gateway ({code}).").into());
            }
        }
        let mut guard = Self(entry);
        for _ in 0..600 {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            if unsafe { GetUnicastIpAddressEntry(&mut guard.0) } != 0 {
                break;
            }
            if guard.0.DadState == IpDadStatePreferred {
                return Ok(guard);
            } else if guard.0.DadState == IpDadStateTentative {
                thread::sleep(Duration::from_millis(10));
            } else {
                break;
            }
        }
        Err("Hotspot gateway unavailable.".into())
    }
}
impl Drop for LocalGateway {
    fn drop(&mut self) {
        let mut current = self.0;
        unsafe {
            if GetUnicastIpAddressEntry(&mut current) == 0
                && (self.0.CreationTimeStamp == 0
                    || current.CreationTimeStamp == self.0.CreationTimeStamp)
            {
                DeleteUnicastIpAddressEntry(&current);
            }
        }
    }
}
fn eligible_uplink(
    source: &adapter::Source,
    ips: &[(u32, Ipv4Addr, u8)],
    hotspot: u32,
    expected: Option<GUID>,
    vpn_only: bool,
) -> bool {
    source.index != hotspot
        && expected.is_none_or(|id| source.id == id)
        && (!vpn_only
            || (expected.is_some()
                && source.kind.is_vpn()
                && !matches!(
                    source.default_gateway.as_str(),
                    "No default route" | "Unavailable" | ""
                )))
        && ips
            .iter()
            .any(|(i, a, _)| *i == source.index && *a == source.ipv4)
}
// A muted SharedAccess listener can disappear between the ownership check
// and address selection. Reuse the sole AP gateway when that happens.
fn select_gateway(
    ips: &[(u32, Ipv4Addr, u8)],
    index: u32,
    listeners: &[Ipv4Addr],
    windows_dhcp: bool,
    muted: bool,
) -> Result<Option<Ipv4Addr>> {
    let mut candidates = ips.iter().filter_map(|&(idx, addr, prefix)| {
        (idx == index && prefix == 24 && addr.is_private() && addr.octets()[3] == 1).then_some(addr)
    });
    if windows_dhcp || (muted && !listeners.is_empty()) {
        return candidates
            .find(|a| listeners.contains(a))
            .map(Some)
            .ok_or_else(|| "Windows DHCP listener changed.".into());
    }
    let first = candidates.next();
    if candidates.next().is_some() {
        return Err("Multiple hotspot gateways. Restart sharing.".into());
    }
    Ok(first)
}
fn validate_with_ips(
    ips: &[(u32, Ipv4Addr, u8)],
    wan: Option<Uplink>,
    index: u32,
    gateway: Ipv4Addr,
    attached: bool,
    windows_dhcp: bool,
    dhcp_muted: bool,
) -> Result<()> {
    if let Some(wan) = wan
        && !ips.iter().any(|&(i, a, _)| i == wan.index && a == wan.ip)
    {
        return Err("Selected adapter disconnected.".into());
    }
    if attached && !ips.contains(&(index, gateway, 24)) {
        return Err("Hotspot gateway lost.".into());
    }
    for &(i, ip, prefix) in ips {
        if prefix == 0 || prefix > 32 {
            continue;
        }
        if attached && (i, ip, prefix) == (index, gateway, 24) {
            continue;
        }
        let mask = u32::MAX
            .checked_shl(32 - prefix.min(24) as u32)
            .unwrap_or(0);
        if u32::from(ip) & mask == u32::from(gateway) & mask {
            return Err("Hotspot subnet overlaps an adapter.".into());
        }
    }
    if windows_dhcp {
        if !super::shared_access::standalone(index)? || !adapter::listeners(67)?.contains(&gateway)
        {
            return Err("Windows DHCP listener changed.".into());
        }
    } else if dhcp_muted {
        let ports = adapter::listeners(67)?;
        if !ports.is_empty() && !super::shared_access::standalone(index)? {
            return Err("Another DHCP server is active.".into());
        }
    } else if adapter::listeners(67)?
        .iter()
        .any(|a| a.is_unspecified() || ips.iter().any(|(i, ip, _)| *i == index && ip == a))
    {
        return Err("Another DHCP server is active.".into());
    }
    Ok(())
}
pub struct ServerOptions {
    pub index: u32,
    pub id: GUID,
    pub source: GUID,
    pub pool: Pool,
    pub resolved_source: Option<adapter::Source>,
    pub windows_dhcp: bool,
    pub dhcp_muted: bool,
    pub auto_uplink: bool,
    pub corporate: Option<CorporateConfig>,
}
pub struct Server {
    pub direct_ethernet: bool,
    source_name: Arc<Mutex<String>>,
    status: std::sync::mpsc::Receiver<std::result::Result<(), String>>,
    _gateway: Option<LocalGateway>,
    pub gateway: Ipv4Addr,
    pub windows_dhcp: bool,
    run: Arc<AtomicBool>,
    stop_event: Option<Arc<StopEvent>>,
    g: Arc<Mutex<Gateway>>,
    worker: Option<thread::JoinHandle<()>>,
    neighbor_tx: Option<std::sync::mpsc::Sender<std::net::Ipv4Addr>>,
    neighbor_worker: Option<thread::JoinHandle<()>>,
    corporate_domain: Option<String>,
    route_warning: Arc<AtomicBool>,
    _corporate_guard: Option<super::rules::CorporateGuard>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.signal_stop();
        self.neighbor_tx.take();
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
        if let Some(nw) = self.neighbor_worker.take() {
            let _ = nw.join();
        }
    }
}

// Keep blocking orthogonal to bandwidth and quota controls: a blocked device
// must be explicitly unblocked (rate 0, no limits payload) before any new
// limit can be applied, and unblocking retains previously saved limits.
fn resolve_policy(
    current: i32,
    rate: i32,
    limits: Option<Limits>,
    saved: Limits,
) -> std::result::Result<(i32, Limits), &'static str> {
    if current < 0 && (rate > 0 || limits.is_some()) {
        return Err("Unblock the device first.");
    }
    let mut caps = limits.unwrap_or(saved);
    if limits.is_none() && current >= 0 && rate >= 0 {
        caps.up = 0;
        caps.down = 0;
    }
    if !caps.valid() || !(-1..=1000).contains(&rate) {
        return Err("Invalid device limits.");
    }
    Ok((rate, caps))
}
fn access_policy(
    current_rate: i32,
    access: i32,
    saved_limits: Limits,
) -> std::result::Result<(i32, Limits), &'static str> {
    if access == 2 {
        if current_rate < 0 {
            Ok((-1, saved_limits))
        } else {
            resolve_policy(current_rate, -1, None, saved_limits)
        }
    } else if current_rate < 0 {
        // Unblocking preserves previously saved bandwidth caps, schedules and
        // quotas unless the administrator edits them separately.
        resolve_policy(current_rate, 0, None, saved_limits)
    } else {
        Ok((current_rate, saved_limits))
    }
}

fn persist_access_rules(
    access: i32,
    save_rate: impl FnOnce() -> Result<()>,
    mut save_corporate: impl FnMut(bool) -> Result<()>,
) -> Result<()> {
    match access {
        0 => {
            save_corporate(false)?;
            save_rate()
        }
        1 => {
            // A blocked device may already have a saved grant. Remove it
            // before persisting an unblock, then save the requested grant.
            save_corporate(false)?;
            save_rate()?;
            save_corporate(true)
        }
        // Blocking does not change the corporate permission.
        _ => save_rate(),
    }
}

#[test]
fn access_persistence_orders_failures_safely() {
    use std::cell::RefCell;
    for (access, expected) in [
        (0, vec!["corporate"]),
        (1, vec!["corporate"]),
        (2, vec!["rate"]),
    ] {
        let writes = RefCell::new(Vec::new());
        let result = persist_access_rules(
            access,
            || {
                writes.borrow_mut().push("rate");
                Err("rate failed".into())
            },
            |_| {
                writes.borrow_mut().push("corporate");
                Err("corporate failed".into())
            },
        );
        assert!(result.is_err());
        assert_eq!(*writes.borrow(), expected);
    }
    for (access, expected) in [
        (0, vec!["corporate", "rate"]),
        (1, vec!["corporate", "rate", "corporate"]),
    ] {
        let writes = RefCell::new(Vec::new());
        let result = persist_access_rules(
            access,
            || {
                writes.borrow_mut().push("rate");
                if access == 0 {
                    Err("rate failed".into())
                } else {
                    Ok(())
                }
            },
            |grant| {
                writes.borrow_mut().push("corporate");
                if grant {
                    Err("corporate failed".into())
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.is_err());
        assert_eq!(*writes.borrow(), expected);
    }
    let writes = RefCell::new(Vec::new());
    assert!(
        persist_access_rules(
            1,
            || {
                writes.borrow_mut().push("rate");
                Err("rate failed".into())
            },
            |grant| {
                writes
                    .borrow_mut()
                    .push(if grant { "grant" } else { "revoke" });
                Ok(())
            },
        )
        .is_err()
    );
    assert_eq!(*writes.borrow(), vec!["revoke", "rate"]);
}
impl Server {
    pub fn signal_stop(&self) {
        self.run.store(false, Ordering::Release);
        if let Some(ev) = &self.stop_event {
            ev.signal();
        }
    }
    pub fn start(options: ServerOptions) -> Result<(Self, String)> {
        let ServerOptions {
            index,
            id,
            source,
            pool,
            resolved_source,
            windows_dhcp,
            dhcp_muted,
            auto_uplink,
            corporate,
        } = options;
        let src = if auto_uplink {
            resolved_source
                .filter(|a| a.index != index)
                .or_else(|| adapter::best_source(index))
                .or_else(|| {
                    adapter::sources()
                        .into_iter()
                        .find(|a| a.id == source && a.index != index)
                })
        } else {
            resolved_source
                .filter(|a| a.id == source && a.index != index)
                .or_else(|| {
                    adapter::sources()
                        .into_iter()
                        .find(|a| a.id == source && a.index != index)
                })
        }
        .ok_or("Select an active IPv4 source.")?;
        let ips = adapter::addresses();
        let ip = ips
            .iter()
            .find(|&&(i, a, _)| {
                i == src.index && a == src.ipv4 && !a.is_link_local() && !a.is_loopback()
            })
            .ok_or("No upstream IPv4.")?
            .1;
        let wan = Uplink {
            ip,
            index: src.index,
        };
        let target_guid = src.id;
        // Only Corporate NAT with `warp_internet` enabled binds a secondary
        // WARP tunnel alongside the selected corporate adapter. Standard router
        // mode always forwards strictly through the selected upstream adapter.
        let warp_required = corporate.as_ref().is_some_and(|cfg| cfg.warp_internet);
        let direct_ethernet =
            !auto_uplink && !warp_required && src.kind == adapter::SourceKind::Ethernet;
        let warp = if warp_required {
            if src.kind == adapter::SourceKind::Warp {
                return Err(
                    "Select your corporate adapter (not Cloudflare WARP) when WARP internet is enabled."
                        .into(),
                );
            }
            let mut tunnels = adapter::sources().into_iter().filter(|s| {
                s.kind == adapter::SourceKind::Warp && s.id != target_guid && s.index != index
            });
            let tunnel = tunnels.next().ok_or(
                "Connect Cloudflare WARP or turn off WARP internet in Corporate NAT settings.",
            )?;
            if tunnels.next().is_some() {
                return Err(
                    "Multiple WARP adapters are active. Select a single WARP connection.".into(),
                );
            }
            Some(tunnel)
        } else {
            None
        };
        let vpn_only = std::env::args().any(|a| a == "--vpn-only");
        if !eligible_uplink(
            &src,
            &ips,
            index,
            (!auto_uplink).then_some(target_guid),
            vpn_only,
        ) {
            if corporate.is_some() {
                crate::diagnostics::append_log(
                    "corporate.log",
                    "startup blocked: selected upstream adapter or route unavailable",
                );
            }
            return Err("Selected adapter or VPN route unavailable.".into());
        }
        let initial_name = src.name;
        let source_name = Arc::new(Mutex::new(initial_name.clone()));
        let source_name_worker = source_name.clone();
        let match_listener = windows_dhcp || dhcp_muted;
        // Use the private /24 already assigned by Windows to this Wi-Fi Direct NIC.
        // Only own (and later delete) an address we actually created.
        let listeners = if match_listener {
            adapter::listeners(67)?
        } else {
            vec![]
        };
        let existing = select_gateway(&ips, index, &listeners, windows_dhcp, dhcp_muted)?;
        let gateway = existing.unwrap_or(GW);
        validate_with_ips(
            &ips,
            Some(wan),
            index,
            gateway,
            existing.is_some(),
            windows_dhcp,
            dhcp_muted,
        )?;
        if pool.dns.octets()[..3] == gateway.octets()[..3] || pool.dns == ip {
            return Err("Choose external IPv4 DNS.".into());
        }
        if let Some(config) = &corporate {
            if windows_dhcp {
                return Err("Corporate NAT requires HotSoul DHCP.".into());
            }
            if auto_uplink {
                return Err(
                    "Corporate NAT requires an explicitly selected upstream adapter.".into(),
                );
            }
            if let Err(error) = config.validate_for_gateway(gateway) {
                crate::diagnostics::append_log(
                    "corporate.log",
                    &format!("startup rejected configuration for gateway: {error}"),
                );
                return Err(error.into());
            }
            let conflicting = |listeners: Vec<Ipv4Addr>| {
                listeners
                    .iter()
                    .any(|address| address.is_unspecified() || *address == gateway)
            };
            if conflicting(adapter::listeners(53)?) || conflicting(adapter::tcp_listeners(53)?) {
                crate::diagnostics::append_log(
                    "corporate.log",
                    "startup blocked: conflicting DNS listener on hotspot gateway UDP/TCP 53",
                );
                return Err(
                    "Another DNS listener is active on the hotspot gateway (UDP/TCP 53).".into(),
                );
            }
        }

        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: index,
            ..Default::default()
        };
        if unsafe { GetIfEntry2(&mut row) } != 0 || row.PhysicalAddressLength != 6 {
            return Err("Missing Wi-Fi Direct MAC.".into());
        }
        let gateway_address = if existing.is_none() {
            Some(LocalGateway::attach(index, gateway)?)
        } else {
            None
        };
        let gw_luid = unsafe { row.InterfaceLuid.Value };
        let g = Arc::new(Mutex::new(Gateway::on_subnet(
            row.PhysicalAddress[..6].try_into()?,
            wan,
            pool,
            gateway,
        )));
        {
            let mut router = g.lock().unwrap_or_else(|e| e.into_inner());
            let rules = super::policies::Rules::load(true)?;
            router.require_approval(rules.approval);
            for (mac, (rate, limits)) in rules.entries {
                router.restore(mac, rate, limits);
            }
            if let Some(config) = &corporate {
                router
                    .configure_corporate(config.clone())
                    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
                // Missing or corrupted corporate rules never grant access.
                match super::policies::CorporateRules::load(&config.domain) {
                    Ok(rules) => {
                        for (mac, access) in rules.entries {
                            router.restore_access(mac, access);
                        }
                    }
                    Err(_) => crate::diagnostics::append_log(
                        "corporate.log",
                        "saved corporate rules rejected (corrupted or invalid); using internet-only defaults",
                    ),
                }
            }
            router.set_warp(warp.as_ref().map(|s| Uplink {
                ip: s.ipv4,
                index: s.index,
            }));
            if windows_dhcp {
                router.use_windows_dhcp();
            }
            let dns_listener = adapter::listeners(53)?
                .iter()
                .any(|ip| ip.is_unspecified() || *ip == gateway);
            if vpn_only && dns_listener {
                return Err("VPN only requires exclusive gateway DNS.".into());
            }
            if !dns_listener {
                router.forward_gateway_dns();
            }
        }
        let corporate_guard = match &corporate {
            Some(_) => match super::rules::CorporateGuard::install(index) {
                Ok(guard) => Some(guard),
                Err(error) => {
                    crate::diagnostics::append_log(
                        "corporate.log",
                        &format!("startup failed to install WFP corporate guard: {error}"),
                    );
                    return Err(error);
                }
            },
            None => None,
        };
        let corporate_domain = corporate.as_ref().map(|config| config.domain.clone());
        let is_corporate = corporate.is_some();
        let route_warning = Arc::new(AtomicBool::new(
            warp.is_none() && {
                let warp_present = direct_ethernet
                    && adapter::sources()
                        .iter()
                        .any(|s| s.kind == adapter::SourceKind::Warp);
                adapter::verify_uplink_route(src.index, src.ipv4).warning_for(warp_present)
            },
        ));
        if route_warning.load(Ordering::Acquire) {
            crate::diagnostics::append_log(
                if is_corporate {
                    "corporate.log"
                } else {
                    "router.log"
                },
                "startup route warning: multiple or unverified upstream routing paths",
            );
        }
        let worker_route_warning = route_warning.clone();
        let run = Arc::new(AtomicBool::new(true));
        let stop_event = StopEvent::new().map(Arc::new);
        let worker_stop = stop_event.clone();
        let neighbor_stop = stop_event.clone();
        let active = run.clone();
        let neighbor_active = run.clone();
        let (neighbor_tx, neighbor_rx) = std::sync::mpsc::channel::<std::net::Ipv4Addr>();
        let worker_neighbor_tx = neighbor_tx.clone();
        let neighbor_router = g.clone();
        let neighbor_worker = thread::spawn(move || {
            while let Ok(client_ip) = neighbor_rx.recv() {
                if !neighbor_active.load(Ordering::Acquire) {
                    break;
                }
                for delay_ms in [50u32, 200, 500] {
                    if let Some(ev) = &neighbor_stop {
                        ev.wait(delay_ms);
                    } else {
                        thread::sleep(Duration::from_millis(delay_ms as u64));
                    }
                    if !neighbor_active.load(Ordering::Acquire) {
                        return;
                    }
                    let mut net_row = MIB_IPNET_ROW2::default();
                    net_row.InterfaceLuid.Value = gw_luid;
                    net_row.Address.Ipv4.sin_family = AF_INET;
                    net_row.Address.Ipv4.sin_addr.S_un.S_addr =
                        u32::from_ne_bytes(client_ip.octets());
                    let mut src = SOCKADDR_INET::default();
                    src.Ipv4.sin_family = AF_INET;
                    src.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(gateway.octets());
                    if unsafe { ResolveIpNetEntry2(&mut net_row, &src) } == 0 {
                        if windows_dhcp
                            && net_row.PhysicalAddressLength == 6
                            && let Ok(mac) = net_row.PhysicalAddress[..6].try_into()
                        {
                            neighbor_router
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .observe_neighbor(mac, client_ip);
                        }
                        break;
                    }
                }
            }
        });
        let router_state = g.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let work = || -> Result<()> {
                let stop_handle = worker_stop.as_ref().map_or(std::ptr::null_mut(), |e| e.0);
                let mut port = Port::open(id, stop_handle)?;
                tx.send(Ok(()))?;
                let mut log = std::env::args()
                    .any(|a| a == "--router-stats")
                    .then(|| crate::diagnostics::new_log("router.log"))
                    .flatten();
                let mut next_neighbors = Instant::now();
                let mut previous = None;
                let start = Instant::now();
                let mut next_check = start + Duration::from_millis(500);
                let mut early_checks = 0u8;
                let mut packets = Vec::with_capacity(32);
                let mut recovered = None;
                let mut current_wan = wan;
                let mut ethernet = super::ethernet::EthernetCheck::default();
                let mut logged_adapter_loss = false;
                let mut logged_route_warning = worker_route_warning.load(Ordering::Acquire);
                while active.load(Ordering::Acquire) {
                    let now = Instant::now();
                    if windows_dhcp && now >= next_neighbors {
                        let neighbors = super::direct::Direct::neighbors(index, windows_dhcp);
                        let mut router = router_state.lock().unwrap_or_else(|e| e.into_inner());
                        for (mac, ip) in neighbors {
                            router.observe_neighbor(mac, ip);
                        }
                        next_neighbors = now + Duration::from_millis(500);
                    }
                    if now >= next_check {
                        if !active.load(Ordering::Acquire) {
                            break;
                        }
                        let mut ips = adapter::addresses();
                        // Explicit sources stay pinned to the original adapter GUID.
                        let sources = if auto_uplink {
                            Vec::new()
                        } else {
                            adapter::sources()
                        };
                        let candidate = if auto_uplink {
                            adapter::best_source(index)
                        } else {
                            sources
                                .iter()
                                .find(|s| s.index != index && s.id == target_guid)
                                .cloned()
                        };
                        let candidate = candidate.filter(|s| {
                            eligible_uplink(
                                s,
                                &ips,
                                index,
                                (!auto_uplink).then_some(target_guid),
                                vpn_only,
                            )
                        });
                        if vpn_only || is_corporate {
                            let conflicting = |listeners: Vec<Ipv4Addr>| {
                                listeners
                                    .iter()
                                    .any(|ip| ip.is_unspecified() || *ip == gateway)
                            };
                            let udp_conflict = conflicting(adapter::listeners(53)?);
                            let tcp_conflict =
                                is_corporate && conflicting(adapter::tcp_listeners(53)?);
                            if udp_conflict || tcp_conflict {
                                return Err(if is_corporate {
                                    "Conflicting DNS listener detected on hotspot gateway (UDP/TCP 53)."
                                } else {
                                    "Gateway DNS changed during VPN sharing."
                                }
                                .into());
                            }
                        }
                        let next = if let Some(cand) = candidate {
                            if let Ok(mut name) = source_name_worker.lock() {
                                *name = cand.name;
                            }
                            Uplink {
                                ip: cand.ipv4,
                                index: cand.index,
                            }
                        } else {
                            Uplink {
                                ip: Ipv4Addr::UNSPECIFIED,
                                index: 0,
                            }
                        };
                        if current_wan.ip != next.ip || current_wan.index != next.index {
                            current_wan = next;
                            router_state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .set_uplink(next);
                        }
                        let active_warp = sources
                            .iter()
                            .find(|s| {
                                s.kind == adapter::SourceKind::Warp
                                    && s.index != index
                                    && s.index != next.index
                                    && warp.as_ref().is_none_or(|pinned| s.id == pinned.id)
                            })
                            .map(|s| Uplink {
                                ip: s.ipv4,
                                index: s.index,
                            });
                        if direct_ethernet {
                            ethernet.poll(now, next, active_warp, &router_state);
                        }
                        // Observing a tunnel for rechecks never makes it a forwarding path.
                        let tunnel = active_warp.filter(|_| warp_required);
                        router_state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .set_warp(tunnel);
                        let online = !next.ip.is_unspecified() && next.index != 0;
                        if !online && !logged_adapter_loss {
                            logged_adapter_loss = true;
                            crate::diagnostics::append_log(
                                if is_corporate {
                                    "corporate.log"
                                } else {
                                    "router.log"
                                },
                                "upstream adapter lost; waiting for the selected adapter route",
                            );
                        } else if online && logged_adapter_loss {
                            logged_adapter_loss = false;
                            crate::diagnostics::append_log(
                                if is_corporate {
                                    "corporate.log"
                                } else {
                                    "router.log"
                                },
                                "upstream adapter restored",
                            );
                        }
                        let route_warn = online
                            && tunnel.is_none()
                            && adapter::verify_uplink_route(next.index, next.ip)
                                .warning_for(direct_ethernet && active_warp.is_some());
                        if route_warn != logged_route_warning {
                            logged_route_warning = route_warn;
                            crate::diagnostics::append_log(
                                if is_corporate {
                                    "corporate.log"
                                } else {
                                    "router.log"
                                },
                                if route_warn {
                                    "upstream route warning: overlapping or unverified routing paths detected"
                                } else {
                                    "upstream route warning cleared"
                                },
                            );
                        }
                        worker_route_warning.store(route_warn, Ordering::Release);
                        if !windows_dhcp && !ips.contains(&(index, gateway, 24)) {
                            // Drop the old owner before attaching a replacement at the same address.
                            drop(recovered.take());
                            recovered = Some(LocalGateway::attach(index, gateway)?);
                            ips = adapter::addresses();
                        }
                        validate_with_ips(
                            &ips,
                            None,
                            index,
                            gateway,
                            true,
                            windows_dhcp,
                            dhcp_muted,
                        )?;
                        if let Some(f) = log.as_mut() {
                            use std::io::Write;
                            let router = router_state.lock().unwrap_or_else(|e| e.into_inner());
                            let snapshot = (
                                router.stats,
                                router.clients().count(),
                                router.clients().filter(|c| c.2 > 0).count(),
                                port.bytes,
                            );
                            drop(router);
                            if previous != Some(snapshot) {
                                let _ = writeln!(
                                    f,
                                    "{}s GW={gateway} leases={} limited={} tx_bytes={} batches={} single_frames={} {:?}",
                                    start.elapsed().as_secs(),
                                    snapshot.1,
                                    snapshot.2,
                                    port.bytes,
                                    port.batches,
                                    port.singles,
                                    snapshot.0
                                );
                                previous = Some(snapshot);
                            }
                            if start.elapsed().as_secs() >= 900 {
                                log = None;
                            }
                        }
                        let after_check = Instant::now();
                        next_check = if vpn_only || is_corporate {
                            after_check + Duration::from_millis(500)
                        } else if early_checks == 0 {
                            early_checks = 1;
                            after_check + Duration::from_secs(1)
                        } else {
                            after_check + Duration::from_secs(3)
                        };
                    }
                    let mut router = router_state.lock().unwrap_or_else(|e| e.into_inner());
                    router.recycle(&mut packets);
                    let batch_now = Instant::now();
                    let mut count = 0;
                    while count < 128 {
                        let Some(packet) = port.read()? else { break };
                        router.input_at(packet, batch_now);
                        count += 1
                    }
                    router.tick_into(&mut packets);
                    let requests = router.take_neighbor_requests();
                    let delay = router.idle_delay(count, packets.len());
                    drop(router);
                    port.write_frames(&packets)?;
                    for (_, client_ip) in requests {
                        let _ = worker_neighbor_tx.send(client_ip);
                    }
                    if !active.load(Ordering::Acquire) {
                        break;
                    }
                    if let Some(delay) = delay {
                        port.wait(delay)
                    }
                }
                Ok(())
            };
            if let Err(e) = work() {
                if is_corporate {
                    router_state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .fail_closed_corporate();
                }
                let _ = tx.send(Err(e.to_string()));
            }
            active.store(false, Ordering::Release);
        });
        let server = Self {
            direct_ethernet,
            status: rx,
            source_name,
            _gateway: gateway_address,
            windows_dhcp,
            gateway,
            stop_event,
            worker: Some(worker),
            neighbor_tx: Some(neighbor_tx),
            neighbor_worker: Some(neighbor_worker),
            g,
            run,
            corporate_domain,
            route_warning,
            _corporate_guard: corporate_guard,
        };
        server.status.recv_timeout(Duration::from_secs(8))??;
        Ok((server, initial_name))
    }
    pub fn stats(&self) -> hotsoul_core::gateway::Stats {
        self.g.lock().unwrap_or_else(|e| e.into_inner()).stats
    }
    pub fn offline(&self) -> bool {
        self.g.lock().unwrap_or_else(|e| e.into_inner()).offline()
    }
    pub fn egress_blocked(&self) -> bool {
        self.g
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .egress_blocked()
    }
    pub fn source_name(&self) -> String {
        self.source_name
            .lock()
            .map(|n| n.clone())
            .unwrap_or_default()
    }
    pub fn failure(&self) -> Option<String> {
        if self.running() {
            return None;
        }
        Some(
            self.status
                .try_recv()
                .ok()
                .and_then(|r| r.err())
                .unwrap_or_else(|| "Router worker stopped.".to_string()),
        )
    }
    pub fn running(&self) -> bool {
        self.run.load(Ordering::Acquire)
    }
    pub fn update_endpoints(&self, ips: Vec<Ipv4Addr>) {
        let missing = self
            .g
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .update_endpoints(ips);
        if let Some(tx) = &self.neighbor_tx {
            for ip in missing {
                let _ = tx.send(ip);
            }
        }
    }
    pub fn devices(&self) -> Vec<Device> {
        let router = self.g.lock().unwrap_or_else(|e| e.into_inner());
        router
            .client_info()
            .map(|(m, ip, rate, name, rx_bps, tx_bps, access)| {
                let mbps = (rx_bps as f64 + tx_bps as f64) * 0.000008;
                let speed = if mbps >= 1.0 {
                    format!("{mbps:.1} Mbps")
                } else if mbps >= 0.001 {
                    format!("{:.0} Kbps", mbps * 1000.0)
                } else {
                    String::new()
                };
                let ([up, down], limits, paused) = router.usage(ip).unwrap_or_default();
                Device {
                    usage: format!(
                        "{}\u{2193} {:.1} MB   \u{2191} {:.1} MB",
                        if paused { "Paused   " } else { "" },
                        down as f64 / 1e6,
                        up as f64 / 1e6
                    ),
                    limits,
                    mac: format_mac(m),
                    ip: ip.to_string(),
                    rate,
                    access: if rate < 0 {
                        2
                    } else if access == CorporateAccess::Corporate {
                        1
                    } else {
                        0
                    },
                    name: name.to_string(),
                    speed,
                }
            })
            .collect()
    }
    pub fn is_corporate(&self) -> bool {
        self.corporate_domain.is_some()
    }
    pub fn corporate_running(&self) -> bool {
        self.corporate_domain.is_some()
            && self.running()
            && self
                .g
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .corporate_configured()
    }
    pub fn corporate_enforced(&self) -> bool {
        self.corporate_running() && self._corporate_guard.is_some()
    }
    pub fn warp_status(&self) -> Option<bool> {
        self.g
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .warp_status()
    }
    pub fn corporate_counts(&self) -> (usize, usize, usize) {
        self.g
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .corporate_counts()
    }
    pub fn route_warning(&self) -> bool {
        self.route_warning.load(Ordering::Acquire)
    }
    /// Remove saved policy for one offline MAC. Rejects online devices so the
    /// active lease is never altered behind the administrator's back.
    pub fn forget_device(&self, mac: &str) -> Result<()> {
        let id = super::policies::mac(mac).ok_or("Invalid MAC.")?;
        let mut g = self.g.lock().unwrap_or_else(|e| e.into_inner());
        if g.clients().any(|(m, _, _)| m == id) {
            return Err("Device is online. Change its access instead.".into());
        }
        super::policies::forget_saved_mac(id)?;
        g.remove_saved_access(id);
        Ok(())
    }
    pub fn set_device_access(&self, mac: String, ip: String, access: i32) -> Result<()> {
        let id = super::policies::mac(&mac).ok_or("Invalid MAC.")?;
        let addr = ip.parse::<Ipv4Addr>()?;
        if !(0..=2).contains(&access) {
            return Err("Invalid access level.".into());
        }
        let domain = self
            .corporate_domain
            .as_deref()
            .ok_or("Corporate access requires Corporate NAT.")?;
        let mut rate_rules = super::policies::Rules::load(true)?;
        let mut corp_rules = super::policies::CorporateRules::load(domain)?;
        let mut g = self.g.lock().unwrap_or_else(|e| e.into_inner());
        if access == 1 && !g.corporate_configured() {
            return Err("Corporate configuration is not active.".into());
        }
        let current = g
            .clients()
            .find(|(m, i, _)| *m == id && *i == addr)
            .ok_or("Lease changed. Refresh devices?")?;
        let current_rate = current.2;
        let live_limits = g
            .usage(addr)
            .map(|(_, limits, _)| limits)
            .unwrap_or_default();
        let saved_limits = rate_rules
            .entries
            .get(&id)
            .map(|entry| entry.1)
            .unwrap_or(live_limits);
        let (target_rate, caps) = access_policy(current_rate, access, saved_limits)?;
        let original_rates = rate_rules.clone();
        rate_rules.entries.insert(id, (target_rate, caps));
        // Revocations must reach disk before an unblock, while a grant must
        // be the last write. A failed second write can then never introduce
        // a corporate permission the caller was told had failed.
        let mut rate_saved = false;
        let mut revoked = false;
        let result = persist_access_rules(
            access,
            || {
                rate_rules.save(true)?;
                rate_saved = true;
                Ok(())
            },
            |grant| {
                corp_rules.set(
                    id,
                    if grant {
                        CorporateAccess::Corporate
                    } else {
                        CorporateAccess::InternetOnly
                    },
                );
                corp_rules.save()?;
                revoked = !grant;
                Ok(())
            },
        );
        if let Err(error) = result {
            if revoked {
                // Hold the gateway lock through all writes. Never leave a live
                // corporate flow after committing the safe intermediate state.
                g.set_access(id, addr, CorporateAccess::InternetOnly);
                if rate_saved && original_rates.save(true).is_err() {
                    g.restore(id, target_rate, caps);
                    g.policy(id, addr, target_rate);
                    return Err(format!(
                        "Grant failed and rate rollback failed. Device is internet-only: {error}"
                    )
                    .into());
                }
                return Err(format!("Save failed. Corporate access was removed: {error}").into());
            }
            return Err(error);
        }
        g.restore(id, target_rate, caps);
        if !g.policy(id, addr, target_rate) {
            return Err("Rule saved but could not apply to active lease.".into());
        }
        if access == 0 || access == 1 {
            let access = if access == 1 {
                CorporateAccess::Corporate
            } else {
                CorporateAccess::InternetOnly
            };
            if !g.set_access(id, addr, access) {
                return Err("Rule saved but could not apply access level.".into());
            }
        }
        Ok(())
    }
    pub fn forget_offline_corporate(&self) -> Result<usize> {
        let domain = self
            .corporate_domain
            .as_deref()
            .ok_or("Corporate access requires Corporate NAT.")?;
        let mut g = self.g.lock().unwrap_or_else(|e| e.into_inner());
        let removed = g.forget_offline_access();
        let online: HashSet<_> = g.clients().map(|(mac, _, _)| mac).collect();
        // A corrupted permission file cannot grant access; clearing offline
        // permissions is allowed to replace it with an empty valid profile.
        let mut rules = super::policies::CorporateRules::load(domain).unwrap_or_else(|_| {
            super::policies::CorporateRules {
                profile: domain.to_string(),
                entries: Default::default(),
            }
        });
        let mut offline = rules.forget_offline(&online);
        for mac in removed {
            if !offline.contains(&mac) {
                offline.push(mac);
            }
        }
        rules.save()?;
        drop(g);
        Ok(offline.len())
    }
    pub fn policy(
        &self,
        mac: String,
        ip: String,
        rate: i32,
        limits: Option<hotsoul_core::gateway::Limits>,
    ) -> Result<()> {
        let id = super::policies::mac(&mac).ok_or("Invalid MAC.")?;
        let addr = ip.parse::<Ipv4Addr>()?;
        let mut saved = super::policies::Rules::load(true)?;
        let current = self
            .g
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clients()
            .find(|(m, i, _)| *m == id && *i == addr)
            .ok_or("Lease changed. Refresh devices.")?
            .2;
        let saved_limits = saved
            .entries
            .get(&id)
            .map(|entry| entry.1)
            .unwrap_or_default();
        let (rate, caps) = resolve_policy(current, rate, limits, saved_limits)?;
        saved.entries.insert(id, (rate, caps));
        saved.save(true)?;
        let mut g = self.g.lock().unwrap_or_else(|e| e.into_inner());
        g.restore(id, rate, caps);
        // The disk write may outlive an address renewal. Keep the rule on
        // this MAC, never on a replacement client using its former address.
        let live = g.clients().find(|(m, _, _)| *m == id).map(|(_, ip, _)| ip);
        if let Some(ip) = live
            && !g.policy(id, ip, rate)
        {
            return Err("Rule saved but could not apply to active lease.".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn muted_listener_loss_reuses_only_the_hotspot_gateway() {
        let ap = Ipv4Addr::new(192, 168, 137, 1);
        let other = Ipv4Addr::new(192, 168, 5, 1);
        let ips = [(1, other, 24), (4, ap, 24)];
        assert_eq!(select_gateway(&ips, 4, &[], false, true).unwrap(), Some(ap));
        assert!(select_gateway(&ips, 4, &[], true, false).is_err());
        assert!(select_gateway(&ips, 4, &[other], false, true).is_err());
        assert_eq!(
            select_gateway(&ips, 4, &[ap], true, false).unwrap(),
            Some(ap)
        );
        assert!(select_gateway(&[(4, ap, 24), (4, other, 24)], 4, &[], false, true).is_err());
        assert_eq!(select_gateway(&ips, 5, &[], false, false).unwrap(), None);
    }
    #[test]
    fn gateway_validation_rejects_overlap_and_lost_interfaces_before_listener_checks() {
        let ap = Ipv4Addr::new(192, 168, 137, 1);
        let ips = [(4, ap, 24), (6, Ipv4Addr::new(192, 168, 137, 42), 24)];
        assert!(
            validate_with_ips(&ips, None, 4, ap, true, false, false)
                .unwrap_err()
                .to_string()
                .contains("overlaps")
        );
        assert!(
            validate_with_ips(&[], None, 4, ap, true, false, false)
                .unwrap_err()
                .to_string()
                .contains("lost")
        );
    }
    #[test]
    fn pinned_vpn_requires_original_adapter_route_and_address() {
        let id = GUID::from_u128(1);
        let mut source = adapter::Source {
            id,
            name: "Work".into(),
            index: 4,
            ipv4: Ipv4Addr::new(10, 0, 0, 2),
            default_gateway: "On-link".into(),
            kind: adapter::SourceKind::Vpn,
        };
        let ips = [(4, source.ipv4, 24)];
        assert!(eligible_uplink(&source, &ips, 8, Some(id), true));
        assert!(!eligible_uplink(&source, &ips, 4, Some(id), true));
        assert!(!eligible_uplink(&source, &[], 8, Some(id), true));
        assert!(!eligible_uplink(&source, &ips, 8, None, true));
        source.id = GUID::from_u128(2);
        assert!(!eligible_uplink(&source, &ips, 8, Some(id), true));
        source.id = id;
        source.default_gateway = "No default route".into();
        assert!(!eligible_uplink(&source, &ips, 8, Some(id), true));
        source.default_gateway = "On-link".into();
        source.kind = adapter::SourceKind::Ethernet;
        assert!(!eligible_uplink(&source, &ips, 8, Some(id), true));
        assert!(eligible_uplink(&source, &ips, 8, Some(id), false));
    }

    #[test]
    fn blocked_device_keeps_block_until_explicit_unblock() {
        let custom = Limits {
            up: 5,
            down: 10,
            quota_mb: 500,
            from_utc: 22,
            until_utc: 6,
        };
        for (rate, limits) in [(5, None), (0, Some(custom)), (-1, Some(custom))] {
            assert_eq!(
                resolve_policy(-1, rate, limits, custom),
                Err("Unblock the device first.")
            );
        }
        assert_eq!(resolve_policy(-1, -1, None, custom), Ok((-1, custom)));
        assert_eq!(resolve_policy(-1, 0, None, custom), Ok((0, custom)));
    }

    #[test]
    fn access_changes_preserve_bandwidth_limits_quotas_and_schedules() {
        let custom = Limits {
            up: 5,
            down: 10,
            quota_mb: 500,
            from_utc: 22,
            until_utc: 6,
        };
        // Internet only <-> Corporate never alters saved caps or rate.
        assert_eq!(access_policy(25, 0, custom), Ok((25, custom)));
        assert_eq!(access_policy(25, 1, custom), Ok((25, custom)));
        assert_eq!(access_policy(-1, 1, custom), Ok((0, custom)));
        assert_eq!(access_policy(-1, 0, custom), Ok((0, custom)));
        assert_eq!(access_policy(25, 2, custom), Ok((-1, custom)));
        assert_eq!(access_policy(-1, 2, custom), Ok((-1, custom)));
    }

    #[test]
    fn allowed_device_limit_changes_are_validated() {
        let custom = Limits {
            up: 5,
            down: 10,
            quota_mb: 500,
            from_utc: 22,
            until_utc: 6,
        };
        assert_eq!(
            resolve_policy(0, 0, Some(custom), Limits::default()),
            Ok((0, custom))
        );
        // Preset-only changes clear the separate bandwidth caps but keep quota/schedule.
        assert_eq!(
            resolve_policy(0, 10, None, custom),
            Ok((
                10,
                Limits {
                    up: 0,
                    down: 0,
                    ..custom
                }
            ))
        );
        assert_eq!(
            resolve_policy(0, 1001, None, Limits::default()),
            Err("Invalid device limits.")
        );
        let invalid = Limits {
            from_utc: 24,
            ..custom
        };
        assert_eq!(
            resolve_policy(0, 0, Some(invalid), Limits::default()),
            Err("Invalid device limits.")
        );
    }
}
