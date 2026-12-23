//! Session owner for the native router. Windows ICS is never activated here.
use crate::{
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
    mac.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
fn validate(wan: Uplink, index: u32) -> Result<()> {
    let ips = adapter::addresses();
    if !ips.iter().any(|&(i, a, _)| i == wan.index && a == wan.ip) {
        return Err("Selected adapter disconnected.".into());
    }
    for &(_, ip, prefix) in &ips {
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
        validate(wan, index)?;
        if pool.dns.octets()[..3] == GW.octets()[..3] || pool.dns == ip {
            return Err("Choose external IPv4 DNS.".into());
        }
        use windows_sys::Win32::NetworkManagement::IpHelper::*;
        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: index,
            ..Default::default()
        };
        if unsafe { GetIfEntry2(&mut row) } != 0 || row.PhysicalAddressLength != 6 {
            return Err("Missing Wi-Fi Direct MAC.".into());
        }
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
                while active.load(Ordering::Acquire) {
                    if last.elapsed() > Duration::from_secs(1) {
                        validate(wan, index)?;
                        last = Instant::now()
                    }
                    let mut router = gateway.lock().unwrap();
                    let mut count = 0;
                    while count < 64 {
                        let Some(packet) = port.read()? else { break };
                        router.input(packet);
                        count += 1
                    }
                    let packets = router.tick();
                    let busy = router.busy();
                    drop(router);
                    for b in packets {
                        port.write(&b)?
                    }
                    if count < 64 {
                        thread::sleep(Duration::from_millis(if busy { 1 } else { 15 }))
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
            worker: Some(worker),
            g,
            run,
        };
        rx.recv_timeout(Duration::from_secs(5))??;
        Ok((server, src.name))
    }
    pub fn running(&self) -> bool {
        self.run.load(Ordering::Acquire)
    }
    pub fn devices(&self) -> Vec<Device> {
        self.g
            .lock()
            .unwrap()
            .clients()
            .map(|(m, ip, rate)| Device {
                mac: label(m),
                ip: ip.to_string(),
                rate,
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
