//! Session owner for the native router. Windows ICS is never activated here.
use super::{
    adapter,
    network::{Device, Result},
    port::Port,
};
use hotsoul_core::gateway::{GW, Gateway, Mac, Uplink};
pub use hotsoul_core::lease::Pool;
use std::{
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
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, IpDadStatePreferred, IpDadStateTentative},
};
// Own just the extra address on the Wi-Fi Direct LUID. Never replace Windows addresses.
struct LocalGateway(MIB_UNICASTIPADDRESS_ROW);
impl LocalGateway {
    fn attach(index: u32) -> Result<Self> {
        let mut entry = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe {
            InitializeUnicastIpAddressEntry(&mut entry);
            if ConvertInterfaceIndexToLuid(index, &mut entry.InterfaceLuid) != 0 {
                return Err("Hotspot adapter lost.".into());
            }
            entry.Address.Ipv4.sin_family = AF_INET;
            entry.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(GW.octets());
            entry.OnLinkPrefixLength = 24;
            entry.SkipAsSource = true;
            let code = CreateUnicastIpAddressEntry(&entry);
            if code != 0 {
                return Err(format!("Cannot add gateway ({code}).").into());
            }
        }
        let mut guard = Self(entry);
        for _ in 0..60 {
            if unsafe { GetUnicastIpAddressEntry(&mut guard.0) } != 0 {
                break;
            }
            match guard.0.DadState {
                IpDadStatePreferred => return Ok(guard),
                IpDadStateTentative => thread::sleep(Duration::from_millis(100)),
                _ => break,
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
fn validate(wan: Uplink, index: u32, attached: bool) -> Result<()> {
    let ips = adapter::addresses();
    if !ips.iter().any(|&(i, a, _)| i == wan.index && a == wan.ip) {
        return Err("Selected adapter disconnected.".into());
    }
    if attached && !ips.contains(&(index, GW, 24)) {
        return Err("Hotspot gateway lost.".into());
    }
    for &(i, ip, prefix) in &ips {
        if attached && (i, ip, prefix) == (index, GW, 24) {
            continue;
        }
        let mask = u32::MAX
            .checked_shl(32 - prefix.min(24) as u32)
            .unwrap_or(0);
        if u32::from(ip) & mask == u32::from(GW) & mask {
            return Err("192.168.213.0/24 overlaps an adapter.".into());
        }
    }
    if adapter::listeners(67)?
        .iter()
        .any(|a| a.is_unspecified() || ips.iter().any(|(i, ip, _)| *i == index && ip == a))
    {
        return Err("Another DHCP server is active.".into());
    }
    Ok(())
}
pub struct Server {
    status: std::sync::mpsc::Receiver<std::result::Result<(), String>>,
    _gateway: LocalGateway,
    run: Arc<AtomicBool>,
    g: Arc<Mutex<Gateway>>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.run.store(false, Ordering::Release);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}
impl Server {
    pub fn start(index: u32, id: GUID, source: GUID, pool: Pool) -> Result<(Self, String)> {
        let src = adapter::sources()
            .into_iter()
            .find(|a| a.id == source && a.index != index)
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
        validate(wan, index, false)?;
        if pool.dns.octets()[..3] == GW.octets()[..3] || pool.dns == ip {
            return Err("Choose external IPv4 DNS.".into());
        }

        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: index,
            ..Default::default()
        };
        if unsafe { GetIfEntry2(&mut row) } != 0 || row.PhysicalAddressLength != 6 {
            return Err("Missing Wi-Fi Direct MAC.".into());
        }
        let gateway_address = LocalGateway::attach(index)?;
        let g = Arc::new(Mutex::new(Gateway::new(
            row.PhysicalAddress[..6].try_into()?,
            wan,
            pool,
        )));
        let run = Arc::new(AtomicBool::new(true));
        let active = run.clone();
        let gateway = g.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let work = || -> Result<()> {
                let mut port = Port::open(id)?;
                tx.send(Ok(()))?;
                let mut last = Instant::now();
                let mut log = std::env::args()
                    .any(|a| a == "--router-stats")
                    .then(|| crate::diagnostics::new_log("router.log"))
                    .flatten();
                let mut previous = None;
                let start = Instant::now();
                let mut packets = Vec::with_capacity(32);
                while active.load(Ordering::Acquire) {
                    if last.elapsed() > Duration::from_secs(3) {
                        validate(wan, index, true)?;
                        if let Some(f) = log.as_mut() {
                            use std::io::Write;
                            let router = gateway.lock().unwrap();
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
                                    "{}s GW={GW} leases={} limited={} tx_bytes={} batches={} single_frames={} {:?}",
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
                        last = Instant::now()
                    }
                    let mut router = gateway.lock().unwrap();
                    router.recycle(&mut packets);
                    let batch_now = Instant::now();
                    let mut count = 0;
                    while count < 128 {
                        let Some(packet) = port.read()? else { break };
                        router.input_at(packet, batch_now);
                        count += 1
                    }
                    router.tick_into(&mut packets);
                    let delay = router.idle_delay(count, packets.len());
                    drop(router);
                    port.write_frames(&packets)?;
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
            worker: Some(worker),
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
