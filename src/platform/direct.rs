//! Wi-Fi Direct legacy access point plus native ICS, for Windows Mobile Hotspot failures.
use super::network::{Device, Result};
use std::{net::Ipv4Addr, thread::sleep, time::Duration};
use windows::{
    Devices::WiFiDirect::{
        WiFiDirectAdvertisementPublisher as Publisher,
        WiFiDirectAdvertisementPublisherStatus as Status,
    },
    Security::Credentials::PasswordCredential,
    Win32::{
        NetworkManagement::WindowsFirewall::*,
        System::{
            Com::{CLSCTX_INPROC_SERVER, CoCreateInstance},
            Ole::IEnumVARIANT,
            Variant::VARIANT,
        },
    },
    core::{GUID, HSTRING, IUnknown, Interface},
};
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::AF_INET};

fn enable(cfg: &INetSharingConfiguration, role: SHARINGCONNECTIONTYPE, label: &str) -> Result<()> {
    unsafe {
        for n in 0..3 {
            let result = cfg.EnableSharing(role);
            for poll in 0..=13 {
                if cfg.SharingEnabled()?.as_bool() && cfg.SharingConnectionType()? == role {
                    return Ok(());
                }
                if poll < 13 {
                    sleep(Duration::from_millis(if poll < 8 { 20 } else { 50 }));
                }
            }
            if let Err(error) = result {
                if n == 2 || error.code().0 as u32 != 0x80040201 {
                    return Err(format!("ICS {label} failed {:#x}", error.code().0 as u32).into());
                }
            }
        }
        Err(format!("ICS {label} inactive").into())
    }
}
fn direct_adapter() -> Option<(GUID, u32)> {
    unsafe {
        let mut table = std::ptr::null_mut();
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return None;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let result = rows.iter().find_map(|r| {
            if r.OperStatus != 1 || !super::adapter::is_wifi_direct(&r.Description) {
                return None;
            }
            let g = r.InterfaceGuid;
            // NDIS filter rows can share the physical adapter description. Only
            // accept a record with an IPv4 binding, as required by ICS.
            let mut ipv4 = MIB_IPINTERFACE_ROW {
                Family: AF_INET,
                InterfaceIndex: r.InterfaceIndex,
                ..Default::default()
            };
            (GetIpInterfaceEntry(&mut ipv4) == 0).then_some((
                GUID::from_values(g.data1, g.data2, g.data3, g.data4),
                r.InterfaceIndex,
            ))
        });
        FreeMibTable(table.cast());
        result
    }
}

pub fn active_radio() -> Option<String> {
    direct_adapter().map(|(_, index)| super::radio::describe(index))
}

pub struct Direct {
    publisher: Publisher,
    pub ssid: HSTRING,
    pub passphrase: HSTRING,
    pause: Option<super::shared_access::Pause>,
    pub band_lease: Option<super::radio::BandLease>,
    public: Option<INetSharingConfiguration>,
    private: Option<INetSharingConfiguration>,
    pub source: String,
    pub server: Option<super::dhcp::Server>,
    restore: Option<INetSharingConfiguration>,
    owns_public: bool,
    owns_private: bool,
    pub index: u32,
}
impl Drop for Direct {
    fn drop(&mut self) {
        self.server.take();
        unsafe {
            for (slot, role, owned) in [
                (&self.private, ICSSHARINGTYPE_PRIVATE, self.owns_private),
                (&self.public, ICSSHARINGTYPE_PUBLIC, self.owns_public),
            ] {
                if owned
                    && let Some(cfg) = slot
                    && cfg.SharingConnectionType().ok() == Some(role)
                {
                    let _ = cfg.DisableSharing();
                }
            }
            if let Some(cfg) = self.restore.take() {
                if cfg.EnableSharing(ICSSHARINGTYPE_PUBLIC).is_ok()
                    && let Some(p) = &self.private
                    && !self.owns_private
                    && !p.SharingEnabled().is_ok_and(|v| v.as_bool())
                {
                    let _ = p.EnableSharing(ICSSHARINGTYPE_PRIVATE);
                }
            }
        }
        if self.publisher.Stop().is_ok() {
            if let Some(guard) = self.band_lease.as_mut() {
                guard.begin_restore();
            }
            if self
                .publisher
                .Status()
                .is_ok_and(|s| s == Status::Stopped || s == Status::Aborted)
            {
                super::network::progress("Restoring Windows settings…", true);
            }
        }
    }
}
impl Direct {
    pub fn start(source: GUID, name: HSTRING, password: HSTRING, explicit: bool) -> Result<Self> {
        // A driver may alternate between two Wi-Fi Direct virtual interfaces.
        for attempt in 0..3 {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            match Self::publish(source, &name, &password, explicit, None) {
                Err(e) if attempt < 2 && e.to_string().starts_with("ICS target:") => {
                    sleep(Duration::from_millis(1300))
                }
                result => return result,
            }
        }
        unreachable!()
    }
    pub fn publish(
        source: GUID,
        name: &HSTRING,
        password: &HSTRING,
        explicit: bool,
        pool: Option<super::dhcp::Pool>,
    ) -> Result<Self> {
        if pool.is_some() && !super::port::installed() {
            return Err("Rust router requires Npcap.".into());
        }
        let (ap, id) = Self::advertise(name, password)?;
        ap.attach(id, source, explicit, pool)
    }
    // Probe before starting DHCP or ICS. Windows chooses the channel on each
    // publication. Only the final publisher may take ownership of sharing.
    pub fn compatible(
        source: GUID,
        name: &HSTRING,
        password: &HSTRING,
        explicit: bool,
        pool: Option<super::dhcp::Pool>,
    ) -> Result<Self> {
        use super::radio::{BandLease, low_five};
        use std::io::Write;
        if pool.is_some() && !super::port::installed() {
            return Err("Rust router requires Npcap.".into());
        }
        let mut log = std::env::args()
            .any(|a| a == "--share-test")
            .then(|| crate::diagnostics::new_log("channels.log"))
            .flatten();
        let mut guard = BandLease::acquire(2)?.ok_or("Radio unavailable.")?;
        for band in [2, 1] {
            super::network::progress(
                if band == 2 {
                    "Checking 5 GHz channels…"
                } else {
                    "Switching to 2.4 GHz…"
                },
                false,
            );
            if band == 1 {
                for _ in 0..50 {
                    if direct_adapter().is_none() {
                        break;
                    }
                    sleep(Duration::from_millis(100));
                }
                guard.fallback_to_24()?;
            }
            for _ in 0..4 {
                let probe = Self::advertise(name, password);
                let selected = probe.and_then(|(ap, id)| {
                    let ch = guard.verify(ap.index, band)?;
                    if let Some(f) = log.as_mut() {
                        let _ = writeln!(f, "channel {ch}");
                    }
                    Ok((ap, id, ch))
                });
                match selected {
                    Ok((mut ap, id, ch)) if band == 1 || low_five(ch) => {
                        ap.band_lease = Some(guard);
                        let ap = ap.attach(id, source, explicit, pool)?;
                        let current = ap.band_lease.as_ref().unwrap().verify(ap.index, band)?;
                        if band == 2 && !low_five(current) {
                            return Err("Channel changed. Try 2.4 GHz.".into());
                        }
                        return Ok(ap);
                    }
                    Ok((ap, _, _)) => drop(ap),
                    Err(e) if band == 2 => {
                        if let Some(f) = log.as_mut() {
                            let _ = writeln!(f, "5 GHz unavailable: {e}");
                        }
                        break;
                    }
                    Err(e) => return Err(e),
                }
                for _ in 0..25 {
                    sleep(Duration::from_millis(200));
                    if direct_adapter().is_none() {
                        break;
                    }
                }
                sleep(Duration::from_millis(200));
            }
        }
        Err("Could not start a compatible channel.".into())
    }
    fn advertise(name: &HSTRING, password: &HSTRING) -> Result<(Self, GUID)> {
        // Windows can expose the physical NIC before the Wi-Fi Direct service
        // has recovered from a band switch. Retry only an aborted publisher,
        // keeping the driver lease and never repeating a DHCP or ICS action.
        for attempt in 0..3 {
            if attempt != 0 {
                super::network::progress("Waiting for the Wi-Fi radio…", false);
                sleep(Duration::from_millis(350 * attempt));
            }
            if let Some(active) = Self::try_advertise(name, password)? {
                return Ok(active);
            }
        }
        Err("Windows aborted Wi-Fi Direct. Try Auto.".into())
    }
    fn try_advertise(name: &HSTRING, password: &HSTRING) -> Result<Option<(Self, GUID)>> {
        if direct_adapter().is_some() {
            return Err("Wi-Fi Direct is already in use.".into());
        }
        super::network::progress("Starting Wi-Fi Direct…", false);
        let publisher = Publisher::new()?;
        let ad = publisher.Advertisement()?;
        ad.SetIsAutonomousGroupOwnerEnabled(true)?;
        let legacy = ad.LegacySettings()?;
        legacy.SetIsEnabled(true)?;
        legacy.SetSsid(name)?;
        let cred = PasswordCredential::new()?;
        cred.SetPassword(password)?;
        legacy.SetPassphrase(&cred)?;
        let mut ap = Self {
            publisher,
            ssid: name.clone(),
            passphrase: password.clone(),
            band_lease: None,
            pause: None,
            public: None,
            private: None,
            source: String::new(),
            server: None,
            restore: None,
            owns_public: false,
            owns_private: false,
            index: 0,
        };
        ap.publisher.Start()?;
        let mut poll_idx = 0u32;
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            let state = ap.publisher.Status()?;
            if state == Status::Aborted {
                return Ok(None);
            }
            if state == Status::Started
                && let Some((id, index)) = direct_adapter()
            {
                ap.index = index;
                return Ok(Some((ap, id)));
            }
            sleep(Duration::from_millis(if poll_idx < 10 { 15 } else { 40 }));
            poll_idx += 1;
        }
        Err("No active Wi-Fi Direct interface.".into())
    }
    fn attach(
        mut self,
        id: GUID,
        source: GUID,
        explicit: bool,
        pool: Option<super::dhcp::Pool>,
    ) -> Result<Self> {
        if let Some(pool) = pool {
            super::network::progress("Checking DHCP on the hotspot…", false);
            // SharedAccess may bind after the virtual NIC appears. Keep the full
            // grace period if there is no matching listener. Recheck in Server.
            let deadline = std::time::Instant::now() + Duration::from_millis(2600);
            while std::time::Instant::now() < deadline {
                if super::network::cancelled() {
                    return Err("Startup cancelled.".into());
                }
                let ports = super::adapter::listeners(67)?;
                if !ports.is_empty()
                    && super::adapter::private_ips(self.index)
                        .iter()
                        .any(|ip| ports.contains(ip))
                {
                    break;
                }
                sleep(Duration::from_millis(75));
            }
            self.pause = super::shared_access::Pause::offer(self.index)?;
            super::network::progress("Starting gateway and Rust DHCP…", false);
            let (server, name) = super::dhcp::Server::start(self.index, id, source, pool)?;
            self.source = name;
            self.server = Some(server);
        } else {
            super::network::progress("Connecting Windows ICS…", false);
            self.share(source, id, explicit)?;
        }
        Ok(self)
    }
    fn share(&mut self, source: GUID, dest: GUID, explicit: bool) -> Result<()> {
        unsafe {
            let mgr: INetSharingManager =
                CoCreateInstance(&NetSharingManager, None, CLSCTX_INPROC_SERVER)?;
            let iter: IEnumVARIANT = mgr.EnumEveryConnection()?._NewEnum()?.cast()?;
            let (mut outside, mut inside) = (None, None);
            let mut assigned = None;
            let mut actual = String::new();
            let mut row = MIB_IF_ROW2 {
                InterfaceIndex: self.index,
                ..Default::default()
            };
            if GetIfEntry2(&mut row) != 0 {
                return Err("Cannot identify Wi-Fi Direct adapter.".into());
            }
            let alias =
                String::from_utf16_lossy(row.Alias.split(|v| *v == 0).next().unwrap_or_default());
            let mut upstream = windows_sys::core::GUID {
                data1: source.data1,
                data2: source.data2,
                data3: source.data3,
                data4: source.data4,
            };
            let mut wan = MIB_IF_ROW2::default();
            let wan_name = if ConvertInterfaceGuidToLuid(&mut upstream, &mut wan.InterfaceLuid) == 0
                && GetIfEntry2(&mut wan) == 0
            {
                String::from_utf16_lossy(wan.Alias.split(|v| *v == 0).next().unwrap_or_default())
            } else {
                String::new()
            };
            let source_key = format!("{source:?}");
            let dest_key = format!("{dest:?}");
            loop {
                let mut values = [VARIANT::default()];
                let mut count = 0;
                iter.Next(&mut values, &mut count).ok()?;
                if count == 0 {
                    break;
                }
                let conn: INetConnection = match IUnknown::try_from(&values[0]) {
                    Ok(u) => u.cast()?,
                    Err(_) => {
                        windows::Win32::System::Com::IDispatch::try_from(&values[0])?.cast()?
                    }
                };
                let props = mgr.get_NetConnectionProps(&conn)?;
                let id = props.Guid()?.to_string();
                let cfg = mgr.get_INetSharingConfigurationForINetConnection(&conn)?;
                let key = id.trim_matches(['{', '}', '\0', ' ']);
                let name = props.Name()?.to_string();
                let upstream = (!wan_name.is_empty() && name == wan_name)
                    || key.eq_ignore_ascii_case(&source_key);
                let downstream =
                    (!alias.is_empty() && name == alias) || key.eq_ignore_ascii_case(&dest_key);
                if cfg.SharingEnabled()?.as_bool() {
                    let public = cfg.SharingConnectionType()? == ICSSHARINGTYPE_PUBLIC;
                    if public {
                        assigned = Some(cfg.clone());
                        actual = name.clone();
                    } else if !downstream {
                        return Err(format!("ICS target: {name}").into());
                    }
                }
                if upstream {
                    outside = Some(cfg);
                } else if downstream {
                    inside = Some(cfg);
                }
            }
            let private = inside.ok_or("ICS cannot find Wi-Fi Direct.")?;
            self.source = wan_name;
            let public = outside.ok_or("Source not available to Windows ICS.")?;
            if assigned.is_none()
                && private.SharingEnabled()?.as_bool()
                && private.SharingConnectionType()? == ICSSHARINGTYPE_PRIVATE
            {
                // Standalone Wi-Fi Direct DHCP can predate the full ICS pair.
                // Only detach the private role of the interface just started.
                private
                    .DisableSharing()
                    .map_err(|e| format!("Private reset {:#x}", e.code().0 as u32))?;
                for _ in 0..18 {
                    if !private.SharingEnabled()?.as_bool() {
                        break;
                    }
                    sleep(Duration::from_millis(50));
                }
            }
            if let Some(old) = assigned {
                if !public.SharingEnabled()?.as_bool() {
                    if !explicit {
                        return Err(format!("ICS uses {actual}. Select a source.").into());
                    }
                    if !private.SharingEnabled()?.as_bool()
                        || private.SharingConnectionType()? != ICSSHARINGTYPE_PRIVATE
                    {
                        return Err("Unrelated sharing is already in use.".into());
                    }
                    self.private = Some(private.clone());
                    old.DisableSharing()?;
                    self.restore = Some(old);
                } else {
                    self.source = actual;
                }
            }
            if !public.SharingEnabled()?.as_bool() {
                self.public = Some(public.clone());
                self.owns_public = true;
                enable(&public, ICSSHARINGTYPE_PUBLIC, "source")?;
            }
            self.public = Some(public);
            if !private.SharingEnabled()?.as_bool() {
                self.private = Some(private.clone());
                self.owns_private = self.restore.is_none();
                enable(&private, ICSSHARINGTYPE_PRIVATE, "target")?;
            }
            self.private = Some(private);
            Ok(())
        }
    }
    pub fn active(&self) -> bool {
        self.publisher.Status().ok() == Some(Status::Started)
            && self.server.as_ref().map_or_else(
                || {
                    [
                        (&self.private, ICSSHARINGTYPE_PRIVATE),
                        (&self.public, ICSSHARINGTYPE_PUBLIC),
                    ]
                    .into_iter()
                    .all(|(cfg, role)| {
                        cfg.as_ref().is_some_and(|c| unsafe {
                            c.SharingEnabled().is_ok_and(|v| v.as_bool())
                                && c.SharingConnectionType().ok() == Some(role)
                        })
                    })
                },
                |server| server.running(),
            )
    }
    pub fn devices(&self) -> Vec<Device> {
        if let Some(s) = &self.server {
            return s.devices();
        }
        Self::list(self.index)
    }
    pub fn current_clients() -> Vec<Device> {
        direct_adapter()
            .map(|(_, idx)| Self::list(idx))
            .unwrap_or_default()
    }
    fn list(index: u32) -> Vec<Device> {
        unsafe {
            let mut table = std::ptr::null_mut();
            if GetIpNetTable2(AF_INET, &mut table) != 0 || table.is_null() {
                return vec![];
            }
            let rows =
                std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            let result = rows
                .iter()
                .filter(|r| {
                    r.InterfaceIndex == index
                        && r.PhysicalAddressLength == 6
                        && (2..=5).contains(&r.State)
                })
                .filter_map(|r| {
                    let ip = Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                    let p = &r.PhysicalAddress;
                    let mac = format!(
                        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                        p[0], p[1], p[2], p[3], p[4], p[5]
                    );
                    ip.is_private().then(|| Device {
                        mac,
                        ip: ip.to_string(),
                        rate: 0,
                        name: String::new(),
                        speed: String::new(),
                    })
                })
                .collect();
            FreeMibTable(table.cast());
            result
        }
    }
}
