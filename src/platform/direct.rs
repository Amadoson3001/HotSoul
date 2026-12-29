//! Wi-Fi Direct legacy access point plus native ICS, for Windows Mobile Hotspot failures.
use super::network::{Device, Result};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::{net::Ipv4Addr, thread::sleep, time::Duration};
use windows::{
    Devices::WiFiDirect::{
        WiFiDirectAdvertisementPublisher as Publisher,
        WiFiDirectAdvertisementPublisherStatus as Status,
        WiFiDirectAdvertisementPublisherStatusChangedEventArgs as StatusChangedArgs,
        WiFiDirectConnectionListener as Listener, WiFiDirectConnectionRequest as ConnectionRequest,
        WiFiDirectConnectionRequestedEventArgs as RequestArgs,
        WiFiDirectConnectionStatus as ClientStatus, WiFiDirectDevice as Client, WiFiDirectError,
    },
    Foundation::TypedEventHandler,
    Security::Credentials::PasswordCredential,
    Win32::{
        NetworkManagement::WindowsFirewall::*,
        System::{
            Com::{CLSCTX_INPROC_SERVER, CoCreateInstance},
            Ole::IEnumVARIANT,
            Variant::VARIANT,
        },
    },
    core::{GUID, HSTRING, IInspectable, IUnknown, Interface},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::*,
    Networking::WinSock::AF_INET,
    System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING},
};

fn enable(cfg: &INetSharingConfiguration, role: SHARINGCONNECTIONTYPE, label: &str) -> Result<()> {
    unsafe {
        for n in 0..3 {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            let result = cfg.EnableSharing(role);
            if let Err(error) = &result {
                if n == 2 || error.code().0 as u32 != 0x80040201 {
                    return Err(format!("ICS {label} failed {:#x}", error.code().0 as u32).into());
                }
                sleep(Duration::from_millis(20));
                continue;
            }
            for poll in 0..=40 {
                if super::network::cancelled() {
                    return Err("Startup cancelled.".into());
                }
                if cfg.SharingEnabled()?.as_bool() && cfg.SharingConnectionType()? == role {
                    return Ok(());
                }
                if poll < 40 {
                    sleep(Duration::from_millis(10));
                }
            }
        }
        Err(format!("ICS {label} inactive").into())
    }
}
pub(super) fn direct_adapter() -> Option<(GUID, u32)> {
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

#[test]
#[ignore = "Briefly publishes a password-protected test network and opens Npcap"]
fn live_direct_capture() -> Result<()> {
    super::network::init()?;
    let password = HSTRING::from(format!("{:?}", GUID::new()?));
    let (ap, id) = Direct::advertise(&HSTRING::from("HotSoul-check"), &password)?;
    let _port = super::port::Port::open(id, std::ptr::null_mut())?;
    sleep(Duration::from_secs(2));
    assert_eq!(ap.publisher.Status()?, Status::Started);
    Ok(())
}

fn wfd_log(line: &str) {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*ENABLED.get_or_init(|| std::env::args().any(|a| a == "--wfd-log")) {
        return;
    }
    use std::io::Write;
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let elapsed = START.get_or_init(std::time::Instant::now).elapsed();
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(crate::diagnostics::path("wfd.log"))
    {
        let _ = writeln!(f, "[{:>8}ms] {line}", elapsed.as_millis());
    }
}

pub(super) fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn wait_for_direct_clear(timeout: Duration, poll: Duration) -> Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if super::network::cancelled() {
            return Err("Startup cancelled.".into());
        }
        if direct_adapter().is_none() {
            break;
        }
        sleep(poll);
    }
    Ok(())
}

type ClientEntry = (u64, Option<HSTRING>, Client, Option<i64>);

// Drop without Close() during an active session to avoid actively
// deauthenticating a reconnecting peer in WlanSvc.
fn release_client((_, _, client, tok): ClientEntry) {
    if let Some(t) = tok {
        let _ = client.RemoveConnectionStatusChanged(t);
    }
    drop(client);
}

struct SendOp<T>(T);
unsafe impl<T> Send for SendOp<T> {}

struct SessionState {
    next_id: u64,
    pending: Vec<(u64, Box<dyn std::any::Any + Send>, ConnectionRequest)>,
    clients: Vec<ClientEntry>,
}

// Advertising alone lets legacy clients associate, but Windows can expire an
// unclaimed connection after two minutes. Keep each accepted device and its
// in-flight async operation alive until Windows reports disconnect or stop.
// When HotSoul serves custom DHCP alongside a WFP-muted SharedAccess listener,
// disarm the listener if FromIdAsync ever times out so WlanSvc cannot enter a
// 30-second deauthentication loop.
struct ClientSessions {
    listener: Mutex<Option<(Listener, i64)>>,
    disarm: Arc<AtomicBool>,
    state: Arc<Mutex<SessionState>>,
}

impl ClientSessions {
    fn listen(custom_dhcp: bool) -> windows::core::Result<Self> {
        wfd_log(&format!(
            "--- Wi-Fi Direct session started (custom_dhcp={custom_dhcp}) ---"
        ));
        let listener = Listener::new()?;
        let disarm = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(SessionState {
            next_id: 1,
            pending: Vec::new(),
            clients: Vec::new(),
        }));
        let weak = Arc::downgrade(&state);
        let disarm_req = disarm.clone();
        let handler = TypedEventHandler::<Listener, RequestArgs>::new(move |_, args| {
            if disarm_req.load(Ordering::Acquire) {
                return Ok(());
            }
            let request = args.ok()?.GetConnectionRequest()?;
            let id = request.DeviceInformation()?.Id()?;
            let started = std::time::Instant::now();
            wfd_log(&format!("ConnectionRequested id={id}"));
            let op = match Client::FromIdAsync(&id) {
                Ok(op) => op,
                Err(e) => {
                    wfd_log(&format!(
                        "FromIdAsync launch err code={:#x} msg={}",
                        e.code().0 as u32,
                        e.message()
                    ));
                    // Do not call request.Close() here; in WinRT it rejects the peer
                    // and triggers a tight reconnect loop in WlanSvc.
                    drop(request);
                    return Ok(());
                }
            };
            let req_id = {
                let Some(active) = weak.upgrade() else {
                    drop(request);
                    return Ok(());
                };
                let mut st = active.lock().unwrap_or_else(|e| e.into_inner());
                let rid = st.next_id;
                st.next_id = st.next_id.wrapping_add(1);
                st.pending
                    .push((rid, Box::new(SendOp(op.clone())), request));
                rid
            };
            let sessions = weak.clone();
            let sessions_err = weak.clone();
            let disarm_cb = disarm_req.clone();
            let id_log = id.to_string();
            let res = op.when(move |result| {
                let elapsed_ms = started.elapsed().as_millis();
                // Extract the pending request & op handle after completion and release
                // by dropping rather than calling req.Close().
                let pending_item = sessions.upgrade().and_then(|active| {
                    let mut st = active.lock().unwrap_or_else(|e| e.into_inner());
                    st.pending
                        .iter()
                        .position(|(rid, _, _)| *rid == req_id)
                        .map(|pos| st.pending.remove(pos))
                });
                match result {
                    Ok(client) => {
                        let status = client.ConnectionStatus().ok();
                        wfd_log(&format!(
                            "FromIdAsync ok ({elapsed_ms}ms) id={id_log} status={status:?}"
                        ));
                        if status == Some(ClientStatus::Disconnected) {
                            drop(client);
                        } else if let Some(active) = sessions.upgrade() {
                            let dev_id = client.DeviceId().ok();
                            let session_id = {
                                let mut guard = active.lock().unwrap_or_else(|e| e.into_inner());
                                let sid = guard.next_id;
                                guard.next_id = guard.next_id.wrapping_add(1);
                                sid
                            };
                            let weak_status = Arc::downgrade(&active);
                            let dev_id_log = dev_id.clone();
                            let cb =
                                TypedEventHandler::<Client, IInspectable>::new(move |sender, _| {
                                    let Some(dev) = sender.as_ref() else {
                                        return Ok(());
                                    };
                                    let st = dev.ConnectionStatus().ok();
                                    wfd_log(&format!(
                                        "ConnectionStatusChanged id={dev_id_log:?} session={session_id} status={st:?}"
                                    ));
                                    if st == Some(ClientStatus::Disconnected)
                                        && let Some(active) = weak_status.upgrade()
                                    {
                                        let removed = {
                                            let mut guard =
                                                active.lock().unwrap_or_else(|e| e.into_inner());
                                            guard
                                                .clients
                                                .iter()
                                                .position(|(sid, _, _, _)| *sid == session_id)
                                                .map(|pos| guard.clients.remove(pos))
                                        };
                                        if let Some(entry) = removed {
                                            release_client(entry);
                                        }
                                    }
                                    Ok(())
                                });
                            let status_token = client.ConnectionStatusChanged(&cb).ok();
                            let mut stale = Vec::new();
                            {
                                let mut guard = active.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(ref did) = dev_id {
                                    let mut i = 0;
                                    while i < guard.clients.len() {
                                        if guard.clients[i].1.as_ref() == Some(did) {
                                            stale.push(guard.clients.remove(i));
                                        } else {
                                            i += 1;
                                        }
                                    }
                                }
                                guard.clients.push((
                                    session_id,
                                    dev_id,
                                    client.clone(),
                                    status_token,
                                ));
                            }
                            for entry in stale {
                                release_client(entry);
                            }
                            if client.ConnectionStatus().ok() == Some(ClientStatus::Disconnected) {
                                let removed = {
                                    let mut guard =
                                        active.lock().unwrap_or_else(|e| e.into_inner());
                                    guard
                                        .clients
                                        .iter()
                                        .position(|(sid, _, _, _)| *sid == session_id)
                                        .map(|pos| guard.clients.remove(pos))
                                };
                                if let Some(entry) = removed {
                                    release_client(entry);
                                }
                            }
                        } else {
                            drop(client);
                        }
                    }
                    Err(e) => {
                        wfd_log(&format!(
                            "FromIdAsync err ({elapsed_ms}ms) id={id_log} code={:#x} msg={}",
                            e.code().0 as u32,
                            e.message()
                        ));
                        if custom_dhcp && elapsed_ms >= 15_000 {
                            disarm_cb.store(true, Ordering::Release);
                            wfd_log(
                                "Custom DHCP: disarming WFD listener after timeout to avoid 30s reconnect loop",
                            );
                        }
                    }
                }
                drop(pending_item);
            });
            if let Err(e) = res {
                wfd_log(&format!(
                    "FromIdAsync .when() err code={:#x} msg={}",
                    e.code().0 as u32,
                    e.message()
                ));
                if let Some(active) = sessions_err.upgrade() {
                    let removed = {
                        let mut st = active.lock().unwrap_or_else(|e| e.into_inner());
                        st.pending
                            .iter()
                            .position(|(rid, _, _)| *rid == req_id)
                            .map(|pos| st.pending.remove(pos))
                    };
                    drop(removed);
                }
                return Err(e);
            }
            Ok(())
        });
        let token = listener.ConnectionRequested(&handler)?;
        Ok(Self {
            listener: Mutex::new(Some((listener, token))),
            disarm,
            state,
        })
    }

    fn endpoints(&self) -> Vec<Ipv4Addr> {
        let clients = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clients
            .iter()
            .map(|(_, _, client, _)| client.clone())
            .collect::<Vec<_>>();
        let mut ips = vec![];
        for client in clients {
            if let Ok(pairs) = client.GetConnectionEndpointPairs() {
                for pair in pairs {
                    if let Ok(host) = pair.RemoteHostName().and_then(|h| h.RawName())
                        && let Ok(ip) = host.to_string().parse::<Ipv4Addr>()
                        && ip.is_private()
                        && !ips.contains(&ip)
                    {
                        ips.push(ip);
                    }
                }
            }
        }
        ips
    }

    fn prune(&self) {
        if self.disarm.load(Ordering::Acquire) {
            let detached = self
                .listener
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some((listener, token)) = detached {
                let _ = listener.RemoveConnectionRequested(token);
            }
        }
        let mut disconnected = Vec::new();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut i = 0;
            while i < st.clients.len() {
                if st.clients[i].2.ConnectionStatus().ok() == Some(ClientStatus::Disconnected) {
                    disconnected.push(st.clients.remove(i));
                } else {
                    i += 1;
                }
            }
        }
        for entry in disconnected {
            release_client(entry);
        }
    }
}

impl Drop for ClientSessions {
    fn drop(&mut self) {
        if let Some((listener, token)) = self
            .listener
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = listener.RemoveConnectionRequested(token);
        }
        let (pending, clients) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                std::mem::take(&mut st.pending),
                std::mem::take(&mut st.clients),
            )
        };
        for (_, _op, req) in pending {
            let _ = req.Close();
        }
        for (_, _, client, tok) in clients {
            if let Some(t) = tok {
                let _ = client.RemoveConnectionStatusChanged(t);
            }
            let _ = client.Close();
        }
        wfd_log("--- Wi-Fi Direct session stopped ---");
    }
}

pub struct Direct {
    sessions: Option<ClientSessions>,
    publisher: Publisher,
    pub ssid: HSTRING,
    pub passphrase: HSTRING,
    dhcp_mute: Option<super::rules::DhcpMute>,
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
        if let Some(server) = &self.server {
            server.signal_stop();
        }
        self.sessions.take();
        self.server.take();
        self.dhcp_mute.take();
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
            if let Some(cfg) = self.restore.take()
                && cfg.EnableSharing(ICSSHARINGTYPE_PUBLIC).is_ok()
                && let Some(p) = &self.private
                && !self.owns_private
                && !p.SharingEnabled().is_ok_and(|v| v.as_bool())
            {
                let _ = p.EnableSharing(ICSSHARINGTYPE_PRIVATE);
            }
        }
        let _ = self.publisher.Stop();
        if self.band_lease.is_some() {
            super::network::progress("Restoring Windows settings…", true);
        }
        drop(self.band_lease.take());
    }
}
impl Direct {
    pub fn start(
        source: GUID,
        name: HSTRING,
        password: HSTRING,
        explicit: bool,
        resolved_source: Option<super::adapter::Source>,
    ) -> Result<Self> {
        // A driver may alternate between two Wi-Fi Direct virtual interfaces.
        for attempt in 0..3 {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            match Self::publish(
                source,
                &name,
                &password,
                explicit,
                None,
                false,
                resolved_source.clone(),
                None,
            ) {
                Err(e) if attempt < 2 && e.to_string().starts_with("ICS target:") => {
                    wait_for_direct_clear(Duration::from_millis(1500), Duration::from_millis(20))?;
                }
                result => return result,
            }
        }
        unreachable!()
    }
    #[allow(clippy::too_many_arguments)]
    pub fn publish(
        source: GUID,
        name: &HSTRING,
        password: &HSTRING,
        explicit: bool,
        pool: Option<super::dhcp::Pool>,
        windows_dhcp: bool,
        resolved_source: Option<super::adapter::Source>,
        corporate: Option<hotsoul_core::corporate::CorporateConfig>,
    ) -> Result<Self> {
        if pool.is_some() && !super::port::installed() {
            return Err("Rust router requires Npcap.".into());
        }
        let (ap, id) = Self::advertise(name, password)?;
        ap.attach(
            id,
            source,
            explicit,
            pool,
            windows_dhcp,
            resolved_source,
            corporate,
        )
    }
    // Probe before starting DHCP or ICS. Windows chooses the channel on each
    // publication. Only the final publisher may take ownership of sharing.
    #[allow(clippy::too_many_arguments)]
    pub fn compatible(
        source: GUID,
        name: &HSTRING,
        password: &HSTRING,
        explicit: bool,
        pool: Option<super::dhcp::Pool>,
        windows_dhcp: bool,
        resolved_source: Option<super::adapter::Source>,
        corporate: Option<hotsoul_core::corporate::CorporateConfig>,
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
        if super::radio::wifi_connected() {
            return if pool.is_some() {
                Self::publish(
                    source,
                    name,
                    password,
                    explicit,
                    pool,
                    windows_dhcp,
                    resolved_source,
                    corporate,
                )
            } else {
                Self::start(
                    source,
                    name.clone(),
                    password.clone(),
                    explicit,
                    resolved_source,
                )
            };
        }
        let mut guard = BandLease::acquire(2)?.ok_or("Radio unavailable.")?;
        for band in [2, 1] {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            super::network::progress(
                if band == 2 {
                    "Checking 5 GHz channels…"
                } else {
                    "Switching to 2.4 GHz…"
                },
                false,
            );
            if band == 1 {
                wait_for_direct_clear(Duration::from_secs(5), Duration::from_millis(15))?;
                guard.fallback_to_24()?;
            }
            for _ in 0..4 {
                if super::network::cancelled() {
                    return Err("Startup cancelled.".into());
                }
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
                        let ap = ap.attach(
                            id,
                            source,
                            explicit,
                            pool,
                            windows_dhcp,
                            resolved_source,
                            corporate,
                        )?;
                        let Some(lease) = ap.band_lease.as_ref() else {
                            return Err("Radio unavailable.".into());
                        };
                        let current = lease.verify(ap.index, band)?;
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
                wait_for_direct_clear(Duration::from_secs(5), Duration::from_millis(15))?;
            }
        }
        Err("Could not start a compatible channel.".into())
    }
    fn advertise(name: &HSTRING, password: &HSTRING) -> Result<(Self, GUID)> {
        // Windows can expose the physical NIC before the Wi-Fi Direct service
        // has recovered from a band switch. Retry only an aborted publisher,
        // keeping the driver lease and never repeating a DHCP or ICS action.
        let mut reason = WiFiDirectError::Success;
        for attempt in 0..4 {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            if attempt != 0 {
                super::network::progress("Waiting for the Wi-Fi radio…", false);
                for _ in 0..(5 << (attempt - 1)) {
                    if super::network::cancelled() {
                        return Err("Startup cancelled.".into());
                    }
                    sleep(Duration::from_millis(50));
                }
                if super::network::cancelled() {
                    return Err("Startup cancelled.".into());
                }
            }
            if let Some(active) = Self::try_advertise(name, password, &mut reason)? {
                return Ok(active);
            }
        }
        Err(match reason {
            WiFiDirectError::RadioNotAvailable => {
                "Wi-Fi radio unavailable. Check Wi-Fi or try Auto."
            }
            WiFiDirectError::ResourceInUse => "Wi-Fi busy. Check Mobile Hotspot or casting.",
            _ => "Windows aborted Wi-Fi Direct. Try Auto.",
        }
        .into())
    }
    fn try_advertise(
        name: &HSTRING,
        password: &HSTRING,
        reason: &mut WiFiDirectError,
    ) -> Result<Option<(Self, GUID)>> {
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
        let signal = Arc::new((
            Mutex::new(None::<(Status, WiFiDirectError)>),
            Condvar::new(),
        ));
        let signal_cb = signal.clone();
        let status_handler =
            TypedEventHandler::<Publisher, StatusChangedArgs>::new(move |_, args| {
                if let Some(args) = args.as_ref()
                    && let Ok(st) = args.Status()
                {
                    let (lock, cvar) = &*signal_cb;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some((st, args.Error().unwrap_or(WiFiDirectError::Success)));
                    cvar.notify_all();
                }
                Ok(())
            });
        let status_token = publisher.StatusChanged(&status_handler).ok();
        struct StatusGuard<'a>(&'a Publisher, Option<i64>);
        impl Drop for StatusGuard<'_> {
            fn drop(&mut self) {
                if let Some(token) = self.1.take() {
                    let _ = self.0.RemoveStatusChanged(token);
                }
            }
        }
        let mut ap = Self {
            sessions: None,
            publisher,
            ssid: name.clone(),
            passphrase: password.clone(),
            band_lease: None,
            dhcp_mute: None,
            public: None,
            private: None,
            source: String::new(),
            server: None,
            restore: None,
            owns_public: false,
            owns_private: false,
            index: 0,
        };
        let _status_guard = StatusGuard(&ap.publisher, status_token);
        ap.publisher.Start()?;
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        let (lock, cvar) = &*signal;
        loop {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let state = ap.publisher.Status()?;
            if state == Status::Aborted {
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                let (event, _) = cvar
                    .wait_timeout_while(guard, Duration::from_millis(100), |v| {
                        !matches!(v, Some((Status::Aborted, _)))
                    })
                    .unwrap_or_else(|e| e.into_inner());
                if let Some((Status::Aborted, code)) = *event {
                    *reason = code;
                    wfd_log(&format!("Publisher aborted: WiFiDirectError={}", code.0));
                }
                return Ok(None);
            }
            if state == Status::Started {
                if let Some((id, index)) = direct_adapter() {
                    drop(_status_guard);
                    ap.index = index;
                    return Ok(Some((ap, id)));
                }
                sleep(Duration::from_millis(5));
                continue;
            }
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let _ = cvar.wait_timeout(guard, remaining.min(Duration::from_millis(25)));
        }
        Err("No active Wi-Fi Direct interface.".into())
    }
    #[allow(clippy::too_many_arguments)]
    fn attach(
        mut self,
        id: GUID,
        source: GUID,
        explicit: bool,
        pool: Option<super::dhcp::Pool>,
        windows_dhcp: bool,
        resolved_source: Option<super::adapter::Source>,
        corporate: Option<hotsoul_core::corporate::CorporateConfig>,
    ) -> Result<Self> {
        if let Some(pool) = pool {
            super::network::progress("Checking DHCP on the hotspot…", false);
            let matching_listener = |idx: u32| -> Result<bool> {
                let ports = super::adapter::listeners(67)?;
                if ports.is_empty() {
                    return Ok(false);
                }
                Ok(super::adapter::private_ips(idx)
                    .iter()
                    .any(|ip| ports.contains(ip)))
            };
            if !matching_listener(self.index)? {
                let deadline = std::time::Instant::now() + Duration::from_millis(1500);
                let mut waited_for_start = 0u32;
                while std::time::Instant::now() < deadline {
                    if super::network::cancelled() {
                        return Err("Startup cancelled.".into());
                    }
                    if matching_listener(self.index)? {
                        break;
                    }
                    let running = matches!(
                        super::shared_access::service_state(),
                        Some(SERVICE_START_PENDING | SERVICE_RUNNING)
                    );
                    if !running {
                        // Allow a brief grace window for WlanSvc to launch SharedAccess.
                        if waited_for_start >= 150 {
                            break;
                        }
                        waited_for_start += 15;
                    }
                    sleep(Duration::from_millis(15));
                }
            }
            let has_win_dhcp = super::shared_access::standalone(self.index)?;
            let dhcp_muted = if windows_dhcp {
                if !has_win_dhcp {
                    return Err(
                        "Windows DHCP is unavailable. Switch to HotSoul DHCP in Network → Settings."
                            .into(),
                    );
                }
                self.sessions = Some(ClientSessions::listen(false)?);
                false
            } else if has_win_dhcp {
                // Keep SharedAccess running so WlanSvc still receives lease reports,
                // while muting its outbound UDP 67->68 packets strictly on this adapter
                // so clients only receive HotSoul's custom DHCP settings.
                self.dhcp_mute =
                    Some(super::rules::DhcpMute::install(self.index).map_err(|e| {
                        crate::diagnostics::append_log(
                            "corporate.log",
                            &format!("WFP DHCP mute install failed: {e}"),
                        );
                        e
                    })?);
                self.sessions = Some(ClientSessions::listen(true)?);
                true
            } else {
                // Without SharedAccess running, calling WiFiDirectDevice::FromIdAsync
                // always times out after 30s and triggers WlanSvc deauthentication.
                false
            };
            super::network::progress("Starting Rust router…", false);
            let (server, name) = super::dhcp::Server::start(super::dhcp::ServerOptions {
                index: self.index,
                id,
                source,
                pool,
                resolved_source,
                windows_dhcp,
                dhcp_muted,
                auto_uplink: !explicit,
                corporate,
            })?;
            self.source = name;
            self.server = Some(server);
        } else {
            self.sessions = Some(ClientSessions::listen(false)?);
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
            let upstream = windows_sys::core::GUID {
                data1: source.data1,
                data2: source.data2,
                data3: source.data3,
                data4: source.data4,
            };
            let mut wan = MIB_IF_ROW2::default();
            let wan_name = if ConvertInterfaceGuidToLuid(&upstream, &mut wan.InterfaceLuid) == 0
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
            let public =
                outside.ok_or("Source not available to Windows ICS. Use Rust router for VPNs.")?;
            if assigned.is_none()
                && private.SharingEnabled()?.as_bool()
                && private.SharingConnectionType()? == ICSSHARINGTYPE_PRIVATE
            {
                // Standalone Wi-Fi Direct DHCP can predate the full ICS pair.
                // Only detach the private role of the interface just started.
                private
                    .DisableSharing()
                    .map_err(|e| format!("Private reset {:#x}", e.code().0 as u32))?;
                for _ in 0..90 {
                    if !private.SharingEnabled()?.as_bool() {
                        break;
                    }
                    sleep(Duration::from_millis(10));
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
        if let Some(sessions) = &self.sessions {
            sessions.prune();
        }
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
            if s.windows_dhcp
                && let Some(sessions) = &self.sessions
            {
                s.update_endpoints(sessions.endpoints());
            }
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
        Self::neighbors(index, false)
            .into_iter()
            .map(|(p, ip)| Device {
                mac: format_mac(p),
                ip: ip.to_string(),
                rate: 0,
                access: 0,
                name: String::new(),
                speed: String::new(),
                usage: Default::default(),
                limits: Default::default(),
            })
            .collect()
    }
    pub(super) fn neighbors(index: u32, windows_dhcp: bool) -> Vec<([u8; 6], Ipv4Addr)> {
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
                        && client_neighbor(r.State, windows_dhcp)
                })
                .filter_map(|r| {
                    let ip = Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                    if !ip.is_private() {
                        return None;
                    }
                    r.PhysicalAddress[..6].try_into().ok().map(|mac| (mac, ip))
                })
                .collect();
            FreeMibTable(table.cast());
            result
        }
    }
}

fn client_neighbor(state: i32, windows_dhcp: bool) -> bool {
    use windows_sys::Win32::Networking::WinSock::{NlnsPermanent, NlnsProbe, NlnsReachable};
    // SharedAccess installs permanent entries for Wi-Fi Direct DHCP peers.
    // The gateway separately enforces its /24 and unicast MAC checks.
    (NlnsProbe..=NlnsReachable).contains(&state) || (windows_dhcp && state == NlnsPermanent)
}

#[test]
fn shared_access_permanent_peer_is_eligible() {
    assert!(client_neighbor(6, true));
    assert!(!client_neighbor(6, false));
    assert!(client_neighbor(5, true));
    assert!(!client_neighbor(0, true));
    assert!(!client_neighbor(1, true));
}
