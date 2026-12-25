use super::rules::Rule;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::{collections::HashMap, net::Ipv4Addr, time::Duration};
use windows::{
    Networking::{
        Connectivity::NetworkInformation,
        NetworkOperators::{
            NetworkOperatorTetheringManager as Manager, TetheringOperationStatus as Status,
            TetheringOperationalState as State, TetheringWiFiBand as Band,
        },
    },
    Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize},
    core::{GUID, HSTRING},
};

pub static CANCEL_START: AtomicBool = AtomicBool::new(false);
pub static HOTSPOT_INDEX: AtomicU32 = AtomicU32::new(0);

#[inline]
pub(super) fn cancelled() -> bool {
    CANCEL_START.load(Ordering::Acquire)
}

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
// Per-worker progress keeps WinRT objects on their original thread.
thread_local! {
    static DASHBOARD: std::cell::OnceCell<slint::Weak<crate::Dashboard>> = const {std::cell::OnceCell::new()};
    static STOPPING: std::cell::Cell<bool> = const {std::cell::Cell::new(false)};
    static TIMING: std::cell::RefCell<Option<(std::time::Instant,std::fs::File)>> = const {std::cell::RefCell::new(None)};
}
pub(super) fn progress(message: &'static str, released: bool) {
    if released && !STOPPING.get() {
        return;
    }
    timing(message);
    DASHBOARD.with(|d| {
        if let Some(w) = d.get() {
            let _ = w.upgrade_in_event_loop(move |ui| {
                if !ui.get_busy() {
                    return;
                }
                if released {
                    ui.set_sharing(false);
                    ui.set_restoring(true);
                    ui.set_clients(Default::default());
                }
                ui.set_note(message.into());
            });
        }
    });
}
fn timing(stage: &str) {
    use std::io::Write;
    TIMING.with_borrow_mut(|state| {
        if let Some((start, file)) = state {
            let _ = writeln!(file, "{} ms  {stage}", start.elapsed().as_millis());
        }
    });
}
pub fn init() -> Result<()> {
    unsafe {
        RoInitialize(RO_INIT_MULTITHREADED)?;
    }
    Ok(())
}
fn mobile_band(request: i32) -> Result<Band> {
    match request {
        0 => Ok(Band::Auto),
        1 => Ok(Band::TwoPointFourGigahertz),
        2 => Ok(Band::FiveGigahertz),
        _ => Err("Compat requires Wi-Fi Direct.".into()),
    }
}
#[test]
fn mobile_only_accepts_supported_band_choices() {
    for i in 0..=2 {
        assert_eq!(mobile_band(i).unwrap().0, i);
    }
    assert!(mobile_band(3).is_err());
}
fn mobile_error(status: Status) -> String {
    match status {
        Status::WiFiDeviceOff => "Turn Wi-Fi on in Windows first.",
        Status::OperationInProgress => "Windows sharing is busy. Retry shortly.",
        Status::NetworkLimitedConnectivity => "Check the selected internet source.",
        Status::RadioRestriction => "Windows restricts this radio.",
        Status::BandInterference => "Band conflict. Try Auto.",
        Status::Unknown => "Windows could not start. Try Wi-Fi Direct.",
        _ => return format!("Mobile Hotspot error {}.", status.0),
    }
    .into()
}
pub enum Command {
    Quit,
    Start(String, Option<super::dhcp::Pool>, i32, bool),
    Power(bool),
    Save(String, String, i32, bool, bool),
    StopHoldingBand(i32),
    Policy(String, String, i32),
}
#[derive(Clone, PartialEq, Debug)]
pub struct Device {
    pub mac: String,
    pub ip: String,
    pub rate: i32,
    pub name: String,
    pub speed: String,
}
pub struct Snapshot {
    lan: (String, String, String),
    dhcp: &'static str,
    pub radio: String,
    pub details: String,
    pub source: String,
    pub direct: bool,
    pub on: bool,
    pub ready: bool,
    pub name: String,
    pub pass: String,
    pub band: i32,
    pub devices: Vec<Device>,
}
pub struct Engine {
    manager: Manager,
    mobile_source: Option<String>,
    mobile_source_id: Option<GUID>,
    cached_ap: Option<(String, String, i32)>,
    held: Option<(i32, super::radio::BandLease)>,
    direct: Option<super::direct::Direct>,
    rules: HashMap<String, (Ipv4Addr, i32, Rule)>,
}
impl Engine {
    pub fn connect() -> Result<Self> {
        let profile = NetworkInformation::GetInternetConnectionProfile()
            .or_else(|_| {
                NetworkInformation::GetConnectionProfiles()?
                    .into_iter()
                    .find(|p| p.GetNetworkConnectivityLevel().is_ok_and(|v| v.0 != 0))
                    .ok_or_else(|| windows::core::Error::from_hresult(windows::core::HRESULT(-1)))
            })
            .map_err(|_| "No internet profile. Check your connection.")?;
        let manager = Manager::CreateFromConnectionProfile(&profile)?;
        Ok(Self {
            manager,
            mobile_source: None,
            mobile_source_id: None,
            cached_ap: None,
            held: None,
            direct: None,
            rules: HashMap::new(),
        })
    }
    pub fn read(&mut self) -> Result<Snapshot> {
        self.read_inner(false)
    }
    fn read_after_direct_stop(&mut self) -> Result<Snapshot> {
        self.read_inner(self.direct.is_none() && self.cached_ap.is_some())
    }
    fn read_inner(&mut self, use_cached_ap: bool) -> Result<Snapshot> {
        let m = &self.manager;
        if let Some(ap) = &self.direct
            && !ap.active()
        {
            let reason = ap
                .server
                .as_ref()
                .and_then(|s| s.failure())
                .unwrap_or_else(|| "Wi-Fi Direct stopped. Restart sharing.".to_string());
            self.direct.take();
            return Err(reason.into());
        }
        // Mobile Hotspot is independent of the running Wi-Fi Direct publisher.
        // A failed Windows profile query must not drop the publisher or DHCP.
        let (status, name, pass, band) = if let Some(ap) = &self.direct {
            (
                State::On,
                ap.ssid.to_string(),
                ap.passphrase.to_string(),
                Band::Auto.0,
            )
        } else if use_cached_ap && let Some((ssid, pass, band)) = &self.cached_ap {
            (State::Off, ssid.clone(), pass.clone(), *band)
        } else {
            let c = m.GetCurrentAccessPointConfiguration()?;
            let ssid = c.Ssid()?.to_string();
            let pass = c.Passphrase()?.to_string();
            let band = c.Band().unwrap_or(Band::Auto).0;
            self.cached_ap = Some((ssid.clone(), pass.clone(), band));
            (m.TetheringOperationalState()?, ssid, pass, band)
        };
        let direct = self.direct.is_some();
        let on = direct || status == State::On;
        if !on {
            self.mobile_source = None;
            self.rules.clear();
        }
        let mut devices = vec![];
        if let Some(ap) = &self.direct {
            devices = ap.devices();
            for d in &mut devices {
                if let Some((ip, rate, _)) = self.rules.get(&d.mac)
                    && ip.to_string() == d.ip
                {
                    d.rate = *rate;
                }
            }
        } else if on {
            for client in m.GetTetheringClients()? {
                let mac = client.MacAddress()?.to_string();
                let mut addr = None;
                let mut host_name = String::new();
                for host in client.HostNames()? {
                    let raw = host.RawName()?.to_string();
                    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
                        if ip.is_private() && addr.is_none() {
                            addr = Some(ip);
                        }
                    } else if host_name.is_empty() && !raw.contains(':') && raw.len() <= 32 {
                        host_name = raw;
                    }
                }
                if addr.is_none() {
                    addr = super::rules::neighbor(&mac);
                }
                let rate = self
                    .rules
                    .get(&mac)
                    .filter(|r| Some(r.0) == addr)
                    .map_or(0, |r| r.1);
                devices.push(Device {
                    mac,
                    ip: addr.map(|x| x.to_string()).unwrap_or_default(),
                    rate,
                    name: host_name,
                    speed: String::new(),
                });
            }
        }
        devices.sort_by(|a, b| a.mac.cmp(&b.mac));
        self.rules.retain(|mac, (ip, _, _)| {
            devices
                .iter()
                .any(|d| &d.mac == mac && d.ip == ip.to_string())
        });
        let (source, details) = self
            .direct
            .as_ref()
            .map(|d| {
                (
                    d.source.clone(),
                    if let Some(server) = &d.server {
                        if server.running() {
                            if server.windows_dhcp {
                                format!("Windows DHCP · {}", server.gateway)
                            } else {
                                format!("GW {}", server.gateway)
                            }
                        } else {
                            "DHCP stopped. Restart hotspot.".to_owned()
                        }
                    } else {
                        super::adapter::status(d.index)
                    },
                )
            })
            .unwrap_or_else(|| {
                (
                    self.mobile_source.clone().unwrap_or_default(),
                    if on {
                        "Windows ICS".into()
                    } else {
                        String::new()
                    },
                )
            });
        let radio = self
            .direct
            .as_ref()
            .map(|d| {
                HOTSPOT_INDEX.store(d.index, Ordering::Release);
                super::radio::describe(d.index)
            })
            .unwrap_or_else(|| {
                HOTSPOT_INDEX.store(0, Ordering::Release);
                String::new()
            });
        let server = self.direct.as_ref().and_then(|d| d.server.as_ref());
        let lan = if on {
            self.direct
                .as_ref()
                .map(|d| d.index)
                .or_else(|| super::direct::direct_adapter().map(|(_, i)| i))
                .map(|i| super::adapter::lan_details(i, server.map(|s| s.gateway)))
                .unwrap_or_default()
        } else {
            Default::default()
        };
        Ok(Snapshot {
            lan,
            dhcp: if !on {
                ""
            } else if server.is_some_and(|s| !s.windows_dhcp) {
                "HotSoul"
            } else {
                "Windows"
            },
            radio,
            source,
            details,
            direct,
            on,
            ready: on || status == State::Off,
            name,
            pass,
            band,
            devices,
        })
    }
    pub fn apply(&mut self, cmd: Command) -> Result<()> {
        let m = &self.manager;
        if matches!(cmd, Command::Start(_, None, _, _) | Command::Power(true))
            && super::adapter::restricted()
        {
            return Err("Windows ICS restricted by policy.".into());
        }
        match cmd {
            Command::Quit => return Ok(()),
            Command::Start(choice, pool, requested, mobile) => {
                if self.direct.is_some() {
                    return Err("Turn off sharing first.".into());
                }
                if (self.mobile_source.is_some() || self.cached_ap.is_none() || mobile)
                    && m.TetheringOperationalState()? != State::Off
                {
                    return Err("Turn off sharing first.".into());
                }
                if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() == 0 } {
                    return Err("Open Network for admin access.".into());
                }
                let explicit = !choice.is_empty() && choice != "Automatic";
                let all_sources = if explicit {
                    super::adapter::sources()
                } else {
                    Vec::new()
                };
                let (source, resolved_source) = if explicit {
                    let s = all_sources
                        .into_iter()
                        .find(|s| s.name == choice)
                        .ok_or("Selected adapter disconnected.")?;
                    (s.id, Some(s))
                } else {
                    let id = NetworkInformation::GetInternetConnectionProfile()?
                        .NetworkAdapter()?
                        .NetworkAdapterId()?;
                    let s = super::adapter::sources().into_iter().find(|s| s.id == id);
                    (id, s)
                };
                let (ssid_h, pass_h) = if !mobile && let Some((ssid, pass, _)) = &self.cached_ap {
                    (HSTRING::from(ssid.as_str()), HSTRING::from(pass.as_str()))
                } else {
                    let c = m.GetCurrentAccessPointConfiguration()?;
                    let ssid = c.Ssid()?;
                    let pass = c.Passphrase()?;
                    self.cached_ap = Some((
                        ssid.to_string(),
                        pass.to_string(),
                        c.Band().unwrap_or(Band::Auto).0,
                    ));
                    (ssid, pass)
                };
                if mobile {
                    if pool.is_some() {
                        return Err("Mobile Hotspot requires Windows ICS.".into());
                    }
                    let band = mobile_band(requested)?;
                    let lookup_manager = || -> Result<Manager> {
                        let profile = NetworkInformation::GetConnectionProfiles()?
                            .into_iter()
                            .find(|p| {
                                p.NetworkAdapter().and_then(|a| a.NetworkAdapterId()).ok()
                                    == Some(source)
                                    && p.GetNetworkConnectivityLevel().is_ok_and(|v| v.0 != 0)
                            })
                            .ok_or("No Windows profile for this source.")?;
                        Ok(Manager::CreateFromConnectionProfile(&profile)?)
                    };
                    let manager = if self.mobile_source_id == Some(source)
                        && self.manager.TetheringOperationalState().is_ok()
                    {
                        self.manager.clone()
                    } else {
                        lookup_manager()?
                    };
                    if manager.TetheringOperationalState()? != State::Off {
                        return Err("Windows sharing is already active.".into());
                    }
                    let config = manager.GetCurrentAccessPointConfiguration()?;
                    let changed_band = config.Band().unwrap_or(Band::Auto) != band;
                    if changed_band {
                        if band != Band::Auto && !config.IsBandSupported(band)? {
                            return Err("Band unavailable. Try Auto.".into());
                        }
                        config.SetBand(band)?;
                    }
                    if changed_band || config.Ssid()? != ssid_h || config.Passphrase()? != pass_h {
                        config.SetSsid(&ssid_h)?;
                        config.SetPassphrase(&pass_h)?;
                        manager.ConfigureAccessPointAsync(&config)?.join()?;
                    }
                    let result = manager.StartTetheringAsync()?.join()?;
                    let status = result.Status()?;
                    if status != Status::Success {
                        return Err(mobile_error(status).into());
                    }
                    self.mobile_source = Some(resolved_source.map(|s| s.name).unwrap_or(choice));
                    self.mobile_source_id = Some(source);
                    self.manager = manager;
                    return Ok(());
                }
                if requested == 3 {
                    let ap = super::direct::Direct::compatible(
                        source,
                        &ssid_h,
                        &pass_h,
                        explicit,
                        pool,
                        resolved_source,
                    )?;
                    if !ap.active() {
                        return Err("Windows did not enable sharing.".into());
                    }
                    self.direct = Some(ap);
                    return Ok(());
                }
                let lease = match self.held.take() {
                    Some((band, mut guard)) if band == requested => {
                        progress("Checking the prepared Wi-Fi adapter…", false);
                        guard.check_prepared()?;
                        Some(guard)
                    }
                    old => {
                        drop(old);
                        super::radio::BandLease::acquire(requested)?
                    }
                };
                let mut ap = if pool.is_some() {
                    super::direct::Direct::publish(
                        source,
                        &ssid_h,
                        &pass_h,
                        explicit,
                        pool,
                        resolved_source,
                    )?
                } else {
                    super::direct::Direct::start(source, ssid_h, pass_h, explicit, resolved_source)?
                };
                if !ap.active() {
                    return Err("Windows did not enable sharing.".into());
                }
                if let Some(guard) = lease.as_ref() {
                    guard.verify(ap.index, requested)?;
                }
                ap.band_lease = lease;
                self.direct = Some(ap);
            }
            Command::StopHoldingBand(band) => {
                if let Some(ap) = self.direct.as_mut()
                    && matches!(band, 1 | 2)
                {
                    self.held = ap.band_lease.take().map(|guard| (band, guard));
                }
                return self.apply(Command::Power(false));
            }
            Command::Power(on) => {
                if self.direct.is_some() {
                    if !on {
                        self.rules.clear();
                        self.direct = None;
                    }
                    return Ok(());
                }
                let state = m.TetheringOperationalState()?;
                if !on && state == State::Off {
                    self.mobile_source = None;
                    self.rules.clear();
                }
                if (on && state == State::On) || (!on && state == State::Off) {
                    return Ok(());
                }
                if !matches!(state, State::On | State::Off) {
                    return Err("Windows is switching modes. Retry shortly.".into());
                }
                if on && std::env::args().any(|a| a == "--direct") {
                    let c = m.GetCurrentAccessPointConfiguration()?;
                    let src = NetworkInformation::GetInternetConnectionProfile()?
                        .NetworkAdapter()?
                        .NetworkAdapterId()?;
                    self.direct = Some(super::direct::Direct::start(
                        src,
                        c.Ssid()?,
                        c.Passphrase()?,
                        false,
                        None,
                    )?);
                    return Ok(());
                }
                let op = if on {
                    m.StartTetheringAsync()?
                } else {
                    m.StopTetheringAsync()?
                };
                let result = op.join()?;
                let status = result.Status()?;
                if status == Status::Unknown
                    && on
                    && unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
                    && m.TetheringOperationalState()? == State::Off
                {
                    let c = m.GetCurrentAccessPointConfiguration()?;
                    let src = NetworkInformation::GetInternetConnectionProfile()?
                        .NetworkAdapter()?
                        .NetworkAdapterId()?;
                    self.direct = Some(super::direct::Direct::start(
                        src,
                        c.Ssid()?,
                        c.Passphrase()?,
                        false,
                        None,
                    )?);
                    return Ok(());
                }
                if status != Status::Success {
                    return Err(match status.0 {
                        1 => "Start/stop failed. Try Admin in Advanced.".into(),
                        3 => "Turn Wi-Fi on in Windows first.".into(),
                        6 => "Windows is busy. Retry shortly.".into(),
                        8 => "Internet access is limited.".into(),
                        11 => "Band conflict. Try Auto.".into(),
                        n => format!("Hotspot error {n}. Check Windows sharing.").into(),
                    });
                }
                if !on {
                    self.mobile_source = None;
                    self.rules.clear();
                }
            }
            Command::Save(name, pass, band, mobile, keep) => {
                if mobile {
                    mobile_band(band)?;
                }
                if self.direct.is_some() || m.TetheringOperationalState()? != State::Off {
                    return Err("Turn off sharing before editing.".into());
                }
                if self
                    .held
                    .as_ref()
                    .is_some_and(|(held, _)| !keep || mobile || *held != band)
                {
                    progress("Releasing the Wi-Fi adapter…", false);
                    self.held.take();
                }
                if name.trim().is_empty()
                    || name.len() > 32
                    || !(8..=63).contains(&pass.len())
                    || !pass.bytes().all(|b| (32..127).contains(&b))
                    || !(0..=3).contains(&band)
                {
                    return Err("Invalid hotspot settings.".into());
                }
                let c = m.GetCurrentAccessPointConfiguration()?;
                if c.Ssid()?.to_string() == name && c.Passphrase()?.to_string() == pass {
                    return Ok(());
                }
                c.SetSsid(&HSTRING::from(name.as_str()))?;
                c.SetPassphrase(&HSTRING::from(pass.as_str()))?;
                m.ConfigureAccessPointAsync(&c)?.join()?;
                self.cached_ap = None;
            }
            Command::Policy(mac, ip, rate) => {
                if let Some(server) = self.direct.as_ref().and_then(|ap| ap.server.as_ref()) {
                    return server.policy(mac, ip, rate);
                }
                if rate == 0 {
                    self.rules.remove(&mac);
                    return Ok(());
                }
                let addr = ip.parse::<Ipv4Addr>()?;
                let current = self.read()?;
                if !current.devices.iter().any(|d| d.mac == mac && d.ip == ip)
                    || !addr.is_private()
                    || super::rules::neighbor(&mac) != Some(addr)
                {
                    return Err("Waiting for a verified IPv4 lease.".into());
                }
                let rule = Rule::install(addr, rate)?;
                self.rules.insert(mac, (addr, rate, rule));
            }
        }
        Ok(())
    }
}
pub fn probe(cycle: bool) -> Result<()> {
    init()?;
    let mut engine = Engine::connect()?;
    let before = engine.read()?;
    let mut report = format!(
        "ready={} sharing={} clients={} band={}\n",
        before.ready,
        before.on,
        before.devices.len(),
        before.band
    );
    report.push_str(&format!(
        "domain_policy={} sources={:?}\n",
        super::adapter::restricted(),
        super::adapter::sources()
            .iter()
            .map(|a| a.name.as_str())
            .collect::<Vec<_>>()
    ));
    report.push_str(&format!(
        "npcap_installed={} dhcp_listeners={:?}\n",
        super::port::installed(),
        super::adapter::listeners(67)?
    ));
    report.push_str(&format!(
        "direct_radio={:?}\n",
        super::direct::active_radio()
    ));
    if cycle {
        if !before.ready || before.on {
            return Err("Already active or busy; skipped".into());
        }
        engine.apply(Command::Power(true))?;
        std::thread::sleep(Duration::from_secs(4));
        let active = engine.read();
        let stop = engine.apply(Command::Power(false));
        stop?;
        report.push_str(&format!(
            "started={} stopped={}\n",
            active?.on,
            !engine.read()?.on
        ));
    }
    std::fs::write(crate::diagnostics::path("network-check.log"), report)?;
    Ok(())
}

pub fn bind(
    ui: &crate::Dashboard,
) -> (
    std::sync::mpsc::Sender<Command>,
    std::thread::JoinHandle<()>,
) {
    use slint::{ComponentHandle, ModelRc};
    use std::sync::mpsc::{RecvTimeoutError, channel};
    ui.set_admin(unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 });
    let w = ui.as_weak();
    ui.on_elevate(move |start| {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null, null_mut};
        if let Ok(path) = std::env::current_exe() {
            let file: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let u = w.unwrap();
            u.invoke_save_prefs();
            let mut args = format!(" --direct-band={}", u.get_target_band());
            if start {
                args.push_str(" --start-after-elevation");
            }
            if u.get_keep_band() {
                args.push_str(" --keep-band");
            }
            if u.get_mobile() {
                args.push_str(" --mobile");
            }
            if u.get_choice() != "Automatic" {
                let Some(source) = super::adapter::sources()
                    .into_iter()
                    .find(|a| a.name == u.get_choice().as_str())
                else {
                    u.set_note("Selected adapter disconnected.".into());
                    return;
                };
                args.push_str(&format!(" --source-id={:?}", source.id));
            }
            if u.get_custom() {
                let Ok(pool) = super::dhcp::Pool::parse(
                    &u.get_first(),
                    &u.get_last(),
                    &u.get_hours(),
                    &u.get_dns(),
                ) else {
                    u.set_note("Check pool and DNS values.".into());
                    return;
                };
                args.push_str(&format!(
                    " --pool={},{},{},{}",
                    pool.start, pool.end, pool.hours, pool.dns
                ));
            }
            let params: Vec<u16> = args.trim().encode_utf16().chain(Some(0)).collect();
            let result = unsafe {
                windows_sys::Win32::UI::Shell::ShellExecuteW(
                    null_mut(),
                    windows_sys::w!("runas"),
                    file.as_ptr(),
                    params.as_ptr(),
                    null(),
                    1,
                )
            };
            if result as usize > 32 {
                let _ = slint::quit_event_loop();
            } else {
                w.unwrap()
                    .set_note("Administrator launch cancelled.".into());
            }
        }
    });
    let mut source_missing = false;
    for arg in std::env::args().skip(1) {
        if arg == "--keep-band" {
            ui.set_keep_band(true);
        }
        if arg == "--mobile" {
            ui.set_mobile(true);
        }
        if let Some(n) = arg
            .strip_prefix("--direct-band=")
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|x| (0..=3).contains(x))
        {
            ui.set_target_band(n);
        }
        if let Some(id) = arg.strip_prefix("--source-id=") {
            if let Some(name) = super::adapter::sources()
                .into_iter()
                .find(|s| format!("{:?}", s.id) == id)
                .map(|s| s.name)
            {
                ui.set_choice(name.into());
            } else {
                source_missing = true;
                ui.set_choice("Automatic".into());
                ui.set_note("Previously selected adapter disconnected.".into());
            }
        }
        if let Some(raw) = arg.strip_prefix("--pool=") {
            let parts = raw.split(',').collect::<Vec<_>>();
            if let [a, b, h, d] = parts.as_slice()
                && super::dhcp::Pool::parse(a, b, h, d).is_ok()
            {
                ui.set_custom(true);
                ui.set_mobile(false);
                ui.set_first((*a).into());
                ui.set_last((*b).into());
                ui.set_hours((*h).into());
                ui.set_dns((*d).into());
            }
        }
    }
    let (send, rx) = channel::<Command>();
    let handler = || {
        let weak = ui.as_weak();
        let tx = send.clone();
        move |cmd| {
            let ui = weak.unwrap();
            if ui.get_busy() {
                return;
            }
            if matches!(cmd, Command::Policy(..)) && !ui.get_admin() {
                ui.set_note("Use Run as administrator for rules.".into());
                return;
            }
            let (pending_action, note) = match &cmd {
                Command::Power(false) | Command::StopHoldingBand(_) => (2, "Stopping hotspot…"),
                Command::Start(_, _, _, true) => (1, "Starting Mobile Hotspot…"),
                Command::Start(_, _, 3, _) => (1, "Checking compatible channels…"),
                Command::Start(_, _, 0, _) => (1, "Starting Wi-Fi Direct…"),
                Command::Start(..) => (1, "Preparing the Wi-Fi adapter…"),
                Command::Save(..) => (0, "Saving hotspot settings…"),
                _ => (0, "Applying device policy…"),
            };
            if tx.send(cmd).is_ok() {
                CANCEL_START.store(false, Ordering::Release);
                ui.set_pending_action(pending_action);
                ui.set_busy(true);
                ui.set_note(note.into());
            } else {
                ui.set_note("Network worker unavailable.".into());
            }
        }
    };
    let power = handler();
    let window = ui.as_weak();
    ui.on_power(move |on| {
        let u = window.unwrap();
        if !on {
            let band = u.get_target_band();
            if u.get_direct() && u.get_keep_band() && matches!(band, 1 | 2) {
                power(Command::StopHoldingBand(band));
            } else {
                power(Command::Power(false));
            }
            return;
        }
        let pool = if u.get_custom() {
            match super::dhcp::Pool::parse(
                &u.get_first(),
                &u.get_last(),
                &u.get_hours(),
                &u.get_dns(),
            ) {
                Ok(v) => Some(v),
                Err(e) => {
                    u.set_pending_action(0);
                    u.set_note(e.to_string().into());
                    return;
                }
            }
        } else {
            None
        };
        power(Command::Start(
            u.get_choice().to_string(),
            pool,
            u.get_target_band(),
            u.get_mobile(),
        ))
    });
    let save = handler();
    ui.on_save(move |name, pass, band, mobile, keep| {
        save(Command::Save(
            name.to_string(),
            pass.to_string(),
            band,
            mobile,
            keep,
        ))
    });
    let policy = handler();
    ui.on_policy(move |mac, ip, rate| {
        policy(Command::Policy(mac.to_string(), ip.to_string(), rate))
    });
    let weak = ui.as_weak();
    let startup = std::env::args()
        .any(|a| {
            a == "--share-test"
                || (a == "--start-after-elevation" && ui.get_admin() && !source_missing)
        })
        .then(|| {
            let pool = if ui.get_custom() {
                Some(
                    super::dhcp::Pool::parse(
                        &ui.get_first(),
                        &ui.get_last(),
                        &ui.get_hours(),
                        &ui.get_dns(),
                    )
                    .ok()?,
                )
            } else {
                None
            };
            Some(Command::Start(
                ui.get_choice().to_string(),
                pool,
                ui.get_target_band(),
                ui.get_mobile(),
            ))
        })
        .flatten();
    if startup.is_some() {
        ui.set_pending_action(1);
        ui.set_busy(true);
        ui.set_note("Starting hotspot…".into());
    }
    let thread = std::thread::spawn(move || {
        DASHBOARD.with(|d| {
            let _ = d.set(weak.clone());
        });
        if std::env::args().any(|a| a == "--timings") {
            TIMING.set(
                std::fs::File::create(crate::diagnostics::path("timings.log"))
                    .ok()
                    .map(|f| (std::time::Instant::now(), f)),
            );
        }
        let initialized = init().is_ok();
        if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 } {
            super::radio::recover_orphaned();
        }
        let mut engine = None;
        let mut command = startup;
        let mut sources = vec![];
        let mut last_failure_logged = false;
        let mut idle_ticks: u64 = 0;
        let mut env_pending = false;
        let mut npcap_cached = false;
        let mut restricted_cached = false;
        #[derive(Default, PartialEq)]
        struct LastUiState {
            lan: (String, String, String),
            dhcp: &'static str,
            held: bool,
            restricted: bool,
            npcap: bool,
            direct: bool,
            radio: String,
            live_source: String,
            info: String,
            sharing: bool,
            ssid: String,
            password: String,
            band: i32,
            ready: bool,
            clients: Vec<Device>,
        }
        let mut last_ui: Option<LastUiState> = None;
        let mut session_log = std::env::args()
            .any(|a| a == "--share-test")
            .then(|| crate::diagnostics::new_log("session.log"))
            .flatten();
        loop {
            let action = command.is_some();
            let first_tick = last_ui.is_none();
            let defer_env = first_tick && !action;
            let check_env = env_pending || action || (!defer_env && idle_ticks % 3 == 0);
            env_pending = false;
            let starting = matches!(command, Some(Command::Start(..)));
            STOPPING.set(matches!(
                command,
                Some(Command::Power(false) | Command::StopHoldingBand(_))
            ));
            if action {
                timing(if STOPPING.get() {
                    "Stop requested"
                } else {
                    "Action requested"
                });
            }
            // Start and Stop have no UI-side prerequisite discovery here: run
            // them first so Windows profile/adapter enumeration cannot delay them.
            let mut update = None;
            if !defer_env
                && !STOPPING.get()
                && !starting
                && (engine.is_none()
                    || check_env
                    || engine.as_ref().is_some_and(|e: &Engine| e.held.is_some()))
            {
                let adapters = super::adapter::sources();
                if adapters != sources || sources.is_empty() {
                    sources = adapters;
                    update = Some(sources.clone());
                }
            }
            let saved_band = match command.as_ref() {
                Some(Command::Save(_, _, n, mobile, keep)) => Some((*n, *mobile, *keep)),
                _ => None,
            };
            let pending = command.take();
            let result = (|| -> Result<_> {
                if !initialized {
                    return Err("Windows Runtime unavailable.".into());
                }
                if engine.is_none() {
                    engine = Some(Engine::connect()?);
                }
                let e = engine.as_mut().unwrap();
                let was_direct = e.direct.is_some();
                let error = pending.and_then(|c| e.apply(c).err().map(|x| x.to_string()));
                let snap = if STOPPING.get() && was_direct && e.direct.is_none() && error.is_none()
                {
                    e.read_after_direct_stop()?
                } else {
                    e.read()?
                };
                Ok((snap, error))
            })();
            let (state, problem) = match result {
                Ok((s, msg)) => (Some(s), msg),
                Err(e) => {
                    // Keep the profile for our running Mobile Hotspot through a
                    // transient API read failure so Stop still targets that profile.
                    if !engine.as_ref().is_some_and(|e| e.mobile_source.is_some()) {
                        engine = None;
                    }
                    (None, Some(e.to_string()))
                }
            };
            let mobile_pending =
                state.is_none() && engine.as_ref().is_some_and(|e| e.mobile_source.is_some());
            let active = mobile_pending || state.as_ref().is_some_and(|s| s.on);
            if action {
                timing(if let Some(error) = problem.as_ref() {
                    timing(error);
                    "Action failed"
                } else if active {
                    "Sharing active"
                } else {
                    "Idle"
                });
            }
            let was_stopping = STOPPING.get();
            STOPPING.set(false);
            if !defer_env && !was_stopping && (!npcap_cached || action) {
                npcap_cached = super::port::installed();
            }
            let npcap = npcap_cached;
            if !defer_env && !was_stopping && check_env {
                restricted_cached = initialized && super::adapter::restricted();
            }
            let restricted = restricted_cached;
            let held = engine.as_ref().is_some_and(|e| e.held.is_some());
            let devices = state
                .as_ref()
                .map(|s| s.devices.clone())
                .unwrap_or_default();
            let next_ui = if mobile_pending {
                LastUiState {
                    lan: Default::default(),
                    dhcp: "",
                    held,
                    restricted,
                    npcap,
                    direct: false,
                    radio: last_ui
                        .as_ref()
                        .map(|u| u.radio.clone())
                        .unwrap_or_default(),
                    live_source: last_ui
                        .as_ref()
                        .map(|u| u.live_source.clone())
                        .unwrap_or_default(),
                    info: last_ui.as_ref().map(|u| u.info.clone()).unwrap_or_default(),
                    sharing: true,
                    ssid: last_ui.as_ref().map(|u| u.ssid.clone()).unwrap_or_default(),
                    password: last_ui
                        .as_ref()
                        .map(|u| u.password.clone())
                        .unwrap_or_default(),
                    band: last_ui.as_ref().map(|u| u.band).unwrap_or(0),
                    ready: true,
                    clients: devices,
                }
            } else if let Some(s) = &state {
                LastUiState {
                    lan: s.lan.clone(),
                    dhcp: s.dhcp,
                    held,
                    restricted,
                    npcap,
                    direct: s.direct,
                    radio: s.radio.clone(),
                    live_source: s.source.clone(),
                    info: s.details.clone(),
                    sharing: s.on,
                    ssid: s.name.clone(),
                    password: s.pass.clone(),
                    band: if (0..=2).contains(&s.band) { s.band } else { 0 },
                    ready: s.ready,
                    clients: devices,
                }
            } else {
                LastUiState {
                    lan: Default::default(),
                    dhcp: "",
                    held,
                    restricted,
                    npcap,
                    direct: last_ui.as_ref().is_some_and(|u| u.direct),
                    radio: last_ui
                        .as_ref()
                        .map(|u| u.radio.clone())
                        .unwrap_or_default(),
                    live_source: last_ui
                        .as_ref()
                        .map(|u| u.live_source.clone())
                        .unwrap_or_default(),
                    info: last_ui.as_ref().map(|u| u.info.clone()).unwrap_or_default(),
                    sharing: false,
                    ssid: "Unavailable".into(),
                    password: String::new(),
                    band: last_ui.as_ref().map(|u| u.band).unwrap_or(0),
                    ready: false,
                    clients: devices,
                }
            };
            let ui_differs = last_ui.as_ref() != Some(&next_ui);
            let should_push =
                first_tick || action || problem.is_some() || update.is_some() || ui_differs;
            if (action || problem.is_some() && !last_failure_logged)
                && let Some(f) = session_log.as_mut()
            {
                use std::io::Write;
                let _ = writeln!(f, "active={active} error={problem:?}");
                if let Some(snapshot) = &state {
                    let _ = writeln!(f, "source={} {}", snapshot.source, snapshot.details);
                }
                for a in &sources {
                    let _ = writeln!(f, "adapter {} {}", a.index, a.name);
                }
            }
            last_failure_logged = problem.is_some();
            if should_push {
                let prev_held = last_ui.as_ref().map(|u| u.held);
                let prev_restricted = last_ui.as_ref().map(|u| u.restricted);
                let prev_npcap = last_ui.as_ref().map(|u| u.npcap);
                let prev_direct = last_ui.as_ref().map(|u| u.direct);
                let prev_radio = last_ui.as_ref().map(|u| u.radio.clone());
                let prev_live_source = last_ui.as_ref().map(|u| u.live_source.clone());
                let prev_info = last_ui.as_ref().map(|u| u.info.clone());
                let prev_sharing = last_ui.as_ref().map(|u| u.sharing);
                let prev_ssid = last_ui.as_ref().map(|u| u.ssid.clone());
                let prev_password = last_ui.as_ref().map(|u| u.password.clone());
                let prev_band = last_ui.as_ref().map(|u| u.band);
                let prev_ready = last_ui.as_ref().map(|u| u.ready);
                let clients_changed = last_ui
                    .as_ref()
                    .is_none_or(|u| u.clients != next_ui.clients);
                let push_held = prev_held != Some(next_ui.held);
                let push_restricted = prev_restricted != Some(next_ui.restricted);
                let push_npcap = prev_npcap != Some(next_ui.npcap);
                let push_direct = prev_direct != Some(next_ui.direct);
                let push_radio = prev_radio.as_deref() != Some(next_ui.radio.as_str());
                let push_live_source =
                    prev_live_source.as_deref() != Some(next_ui.live_source.as_str());
                let push_info = prev_info.as_deref() != Some(next_ui.info.as_str());
                let push_sharing = prev_sharing != Some(next_ui.sharing);
                let push_ssid = prev_ssid.as_deref() != Some(next_ui.ssid.as_str());
                let push_password = prev_password.as_deref() != Some(next_ui.password.as_str());
                let push_band = prev_band != Some(next_ui.band);
                let push_ready = prev_ready != Some(next_ui.ready);

                let held_v = next_ui.held;
                let restricted_v = next_ui.restricted;
                let npcap_v = next_ui.npcap;
                let direct_v = next_ui.direct;
                let radio_v = next_ui.radio.clone();
                let live_source_v = next_ui.live_source.clone();
                let info_v = next_ui.info.clone();
                let sharing_v = next_ui.sharing;
                let ssid_v = next_ui.ssid.clone();
                let password_v = next_ui.password.clone();
                let band_v = next_ui.band;
                let ready_v = next_ui.ready;
                let clients_v = if clients_changed {
                    Some(next_ui.clients.clone())
                } else {
                    None
                };
                let ok = problem.is_none();
                let set_note_status = action || prev_sharing != Some(sharing_v) || first_tick;

                let lan = next_ui.lan.clone();
                let dhcp = next_ui.dhcp;
                last_ui = Some(next_ui);
                if weak
                    .upgrade_in_event_loop(move |ui| {
                        if push_held {
                            ui.set_held(held_v);
                        }
                        if push_restricted {
                            ui.set_restricted(restricted_v);
                        }
                        if push_npcap {
                            ui.set_npcap(npcap_v);
                        }
                        ui.set_lan_address(lan.0.into());
                        ui.set_lan_network(lan.1.into());
                        ui.set_lan_mask(lan.2.into());
                        ui.set_dhcp_provider(dhcp.into());
                        if let Some(names) = update {
                            let mut list = vec![slint::SharedString::from("Automatic")];
                            let mut profiles = vec![];
                            for a in names {
                                list.push(a.name.clone().into());
                                profiles.push(crate::UplinkInfo {
                                    name: a.name.into(),
                                    address: a.ipv4.to_string().into(),
                                    gateway: a.default_gateway.into(),
                                });
                            }
                            ui.set_uplinks(ModelRc::from(profiles.as_slice()));
                            ui.set_sources(ModelRc::from(list.as_slice()));
                        }
                        if action {
                            ui.set_restoring(false);
                            ui.set_busy(false);
                        }
                        if let Some(error) = problem {
                            ui.set_note(error.into());
                            if !active && !ui.window().is_visible() {
                                let _ = ui.show();
                            }
                        } else if set_note_status {
                            let msg = if saved_band.is_some() && ok {
                                "Settings saved"
                            } else if active {
                                "Sharing enabled"
                            } else {
                                "Ready"
                            };
                            ui.set_note(msg.into());
                        }
                        if let Some(devices) = clients_v {
                            let list: Vec<crate::Client> = devices
                                .iter()
                                .map(|d| crate::Client {
                                    ip: d.ip.as_str().into(),
                                    mac: d.mac.as_str().into(),
                                    rate: d.rate,
                                    name: d.name.as_str().into(),
                                    speed: d.speed.as_str().into(),
                                })
                                .collect();
                            if !list.iter().any(|d| d.mac == ui.get_selected()) {
                                ui.set_selected("".into());
                            }
                            ui.set_clients(ModelRc::from(list.as_slice()));
                        }
                        if mobile_pending {
                            if push_sharing {
                                ui.set_sharing(true);
                            }
                            if push_direct {
                                ui.set_direct(false);
                            }
                            if push_ready {
                                ui.set_ready(true);
                            }
                            return;
                        }
                        if push_ready {
                            ui.set_ready(ready_v);
                        }
                        if push_sharing {
                            ui.set_sharing(sharing_v);
                        }
                        if push_ssid {
                            ui.set_ssid(ssid_v.into());
                            if state.is_some() {
                                ui.invoke_save_prefs();
                            }
                        }
                        if push_password {
                            ui.set_password(password_v.into());
                        }
                        if state.is_some() {
                            if push_direct {
                                ui.set_direct(direct_v);
                            }
                            if push_radio {
                                ui.set_radio(radio_v.into());
                            }
                            if push_live_source {
                                ui.set_live_source(live_source_v.into());
                            }
                            if push_info {
                                ui.set_info(info_v.into());
                            }
                            if push_band {
                                ui.set_band(band_v);
                            }
                            if let Some((n, mobile, keep)) = saved_band
                                && ok
                            {
                                ui.set_target_band(n);
                                ui.set_mobile(mobile);
                                ui.set_keep_band(keep);
                                if mobile {
                                    ui.set_custom(false);
                                }
                                ui.invoke_save_prefs();
                                if ui.get_page() == 2 {
                                    ui.invoke_open(0);
                                }
                            }
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
            if !action {
                idle_ticks = idle_ticks.wrapping_add(1);
            }
            if defer_env {
                env_pending = true;
                command = match rx.try_recv() {
                    Ok(Command::Quit) => {
                        timing("Exit requested");
                        break;
                    }
                    Ok(c) => Some(c),
                    Err(std::sync::mpsc::TryRecvError::Empty) => None,
                    Err(_) => break,
                };
            } else {
                command = match rx.recv_timeout(Duration::from_secs(if active { 2 } else { 15 })) {
                    Ok(Command::Quit) => {
                        timing("Exit requested");
                        break;
                    }
                    Ok(c) => Some(c),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(_) => break,
                };
            }
        }
        if let Some(e) = engine.as_mut()
            && e.mobile_source.is_some()
        {
            if let Err(error) = e.apply(Command::Power(false)) {
                timing(&format!("Stop failed: {error}"));
                unsafe {
                    use windows_sys::{Win32::UI::WindowsAndMessaging::*, w};
                    MessageBoxW(
                        std::ptr::null_mut(),
                        w!("Could not confirm Mobile Hotspot stopped. Check Windows Settings."),
                        w!("HotSoul"),
                        MB_OK | MB_ICONWARNING,
                    );
                }
            }
        }
        drop(engine);
        timing("Shutdown complete");
    });
    (send, thread)
}
