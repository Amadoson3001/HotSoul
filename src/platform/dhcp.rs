//! Session owner for the native router. Windows ICS is never activated here.
use super::{
    adapter,
    network::{Device, Result},
    port::Port,
};
use hotsoul_core::gateway::{GW, Gateway, Mac, Uplink};
pub use hotsoul_core::lease::Pool;
use std::{
    net::Ipv4Addr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use windows::core::GUID;
fn label(mac: Mac) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}
use windows_sys::Win32::{
    Foundation::CloseHandle,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, IpDadStatePreferred, IpDadStateTentative, SOCKADDR_INET},
    System::Threading::{CreateEventW, SetEvent},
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
    fn attach(index: u32) -> Result<Self> {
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
            entry.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(GW.octets());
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
fn validate(
    wan: Uplink,
    index: u32,
    gateway: Ipv4Addr,
    attached: bool,
    windows_dhcp: bool,
) -> Result<()> {
    let ips = adapter::addresses();
    if !ips.iter().any(|&(i, a, _)| i == wan.index && a == wan.ip) {
        return Err("Selected adapter disconnected.".into());
    }
    if attached && !ips.contains(&(index, gateway, 24)) {
        return Err("Hotspot gateway lost.".into());
    }
    for &(i, ip, prefix) in &ips {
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
    } else if adapter::listeners(67)?
        .iter()
        .any(|a| a.is_unspecified() || ips.iter().any(|(i, ip, _)| *i == index && ip == a))
    {
        return Err("Another DHCP server is active.".into());
    }
    Ok(())
}
pub struct Server {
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
impl Server {
    pub fn signal_stop(&self) {
        self.run.store(false, Ordering::Release);
        if let Some(ev) = &self.stop_event {
            ev.signal();
        }
    }
    pub fn start(
        index: u32,
        id: GUID,
        source: GUID,
        pool: Pool,
        resolved_source: Option<adapter::Source>,
        windows_dhcp: bool,
    ) -> Result<(Self, String)> {
        let src = resolved_source
            .filter(|a| a.id == source && a.index != index)
            .or_else(|| {
                adapter::sources()
                    .into_iter()
                    .find(|a| a.id == source && a.index != index)
            })
            .ok_or("Select an active IPv4 source.")?;
        let ip = adapter::addresses()
            .into_iter()
            .find(|(i, a, _)| *i == src.index && !a.is_link_local() && !a.is_loopback())
            .ok_or("No upstream IPv4.")?
            .1;
        let wan = Uplink {
            ip,
            index: src.index,
        };
        // Use the private /24 already assigned by Windows to this Wi-Fi Direct NIC.
        // Only own (and later delete) an address we actually created.
        let listeners = if windows_dhcp {
            adapter::listeners(67)?
        } else {
            vec![]
        };
        let existing = adapter::addresses()
            .into_iter()
            .find_map(|(idx, addr, prefix)| {
                (idx == index
                    && prefix == 24
                    && addr.is_private()
                    && addr.octets()[3] == 1
                    && (!windows_dhcp || listeners.contains(&addr)))
                .then_some(addr)
            });
        let gateway = existing.unwrap_or(GW);
        validate(wan, index, gateway, existing.is_some(), windows_dhcp)?;
        if pool.dns.octets()[..3] == gateway.octets()[..3] || pool.dns == ip {
            return Err("Choose external IPv4 DNS.".into());
        }

        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: index,
            ..Default::default()
        };
        if unsafe { GetIfEntry2(&mut row) } != 0 || row.PhysicalAddressLength != 6 {
            return Err("Missing Wi-Fi Direct MAC.".into());
        }
        let gateway_address = if existing.is_none() {
            Some(LocalGateway::attach(index)?)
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
        if windows_dhcp {
            let mut router = g.lock().unwrap();
            router.use_windows_dhcp();
            if !adapter::listeners(53)?
                .iter()
                .any(|ip| ip.is_unspecified() || *ip == gateway)
            {
                router.forward_gateway_dns();
            }
        }
        let run = Arc::new(AtomicBool::new(true));
        let stop_event = StopEvent::new().map(Arc::new);
        let worker_stop = stop_event.clone();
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
                for delay_ms in [50u64, 200, 500] {
                    thread::sleep(Duration::from_millis(delay_ms));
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
                        if windows_dhcp && net_row.PhysicalAddressLength == 6 {
                            neighbor_router.lock().unwrap().observe_neighbor(
                                net_row.PhysicalAddress[..6].try_into().unwrap(),
                                client_ip,
                            );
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
                while active.load(Ordering::Acquire) {
                    if windows_dhcp && Instant::now() >= next_neighbors {
                        let neighbors = super::direct::Direct::neighbors(index, windows_dhcp);
                        let mut router = router_state.lock().unwrap();
                        for (mac, ip) in neighbors {
                            router.observe_neighbor(mac, ip);
                        }
                        next_neighbors = Instant::now() + Duration::from_millis(500);
                    }
                    if Instant::now() >= next_check {
                        if !active.load(Ordering::Acquire) {
                            break;
                        }
                        validate(wan, index, gateway, true, windows_dhcp)?;
                        if let Some(f) = log.as_mut() {
                            use std::io::Write;
                            let router = router_state.lock().unwrap();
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
                        next_check = if early_checks == 0 {
                            early_checks = 1;
                            Instant::now() + Duration::from_secs(1)
                        } else {
                            Instant::now() + Duration::from_secs(3)
                        };
                    }
                    let mut router = router_state.lock().unwrap();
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
                let _ = tx.send(Err(e.to_string()));
            }
            active.store(false, Ordering::Release);
        });
        let server = Self {
            status: rx,
            _gateway: gateway_address,
            windows_dhcp,
            gateway,
            stop_event,
            worker: Some(worker),
            neighbor_tx: Some(neighbor_tx),
            neighbor_worker: Some(neighbor_worker),
            g,
            run,
        };
        server.status.recv_timeout(Duration::from_secs(5))??;
        Ok((server, src.name))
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
        let missing = self.g.lock().unwrap().update_endpoints(ips);
        if let Some(tx) = &self.neighbor_tx {
            for ip in missing {
                let _ = tx.send(ip);
            }
        }
    }
    pub fn devices(&self) -> Vec<Device> {
        self.g
            .lock()
            .unwrap()
            .client_info()
            .map(|(m, ip, rate, name, rx_bps, tx_bps)| {
                let mbps = (rx_bps as f32 + tx_bps as f32) * 0.000008;
                let speed = if mbps >= 1.0 {
                    format!("{mbps:.1} Mbps")
                } else if mbps >= 0.001 {
                    format!("{:.0} Kbps", mbps * 1000.0)
                } else {
                    String::new()
                };
                Device {
                    mac: label(m),
                    ip: ip.to_string(),
                    rate,
                    name: name.to_string(),
                    speed,
                }
            })
            .collect()
    }
    pub fn policy(&self, mac: String, ip: String, rate: i32) -> Result<()> {
        let mut g = self.g.lock().unwrap();
        let pair = g
            .clients()
            .find(|(m, i, _)| label(*m) == mac && i.to_string() == ip);
        if let Some((m, i, _)) = pair
            && g.policy(m, i, rate)
        {
            return Ok(());
        }
        Err("Lease changed. Refresh devices.".into())
    }
}
