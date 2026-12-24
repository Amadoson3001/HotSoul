use super::rules::Rule;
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
    core::HSTRING,
};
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
}
pub struct Snapshot {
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
    held: Option<(i32, super::radio::BandLease)>,
    direct: Option<super::direct::Direct>,
    rules: HashMap<String, (Ipv4Addr, i32, Rule)>,
}
impl Engine {
    pub fn connect() -> Result<Self> {
        let profile = NetworkInformation::GetInternetConnectionProfile()
            .map_err(|_| "No internet profile. Check your connection.")?;
        let manager = Manager::CreateFromConnectionProfile(&profile)?;
        Ok(Self {
            manager,
            mobile_source: None,
            held: None,
            direct: None,
            rules: HashMap::new(),
        })
    }
    pub fn read(&mut self) -> Result<Snapshot> {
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
        } else {
            let c = m.GetCurrentAccessPointConfiguration()?;
            (
                m.TetheringOperationalState()?,
                c.Ssid()?.to_string(),
                c.Passphrase()?.to_string(),
                c.Band().unwrap_or(Band::Auto).0,
            )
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
                for host in client.HostNames()? {
                    if let Ok(ip) = host.RawName()?.to_string().parse::<Ipv4Addr>() {
                        if ip.is_private() {
                            addr = Some(ip);
                            break;
                        }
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
                            "GW 192.168.213.1".to_owned()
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
            .map(|d| super::radio::describe(d.index))
            .unwrap_or_default();
        Ok(Snapshot {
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
                if self.direct.is_some() || m.TetheringOperationalState()? != State::Off {
                    return Err("Turn off sharing first.".into());
                }
                if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() == 0 } {
                    return Err("Open Internet & DHCP for admin access.".into());
                }
                let explicit = !choice.is_empty() && choice != "Automatic";
                let source = if explicit {
                    super::adapter::sources()
                        .into_iter()
                        .find(|s| s.name == choice)
                        .ok_or("Selected adapter disconnected.")?
                        .id
                } else {
                    NetworkInformation::GetInternetConnectionProfile()?
                        .NetworkAdapter()?
                        .NetworkAdapterId()?
                };
                let c = m.GetCurrentAccessPointConfiguration()?;
                if mobile {
                    if pool.is_some() {
                        return Err("Mobile Hotspot requires Windows ICS.".into());
                    }
                    let band = mobile_band(requested)?;
                    let profile = NetworkInformation::GetConnectionProfiles()?
                        .into_iter()
                        .find(|p| {
                            p.NetworkAdapter().and_then(|a| a.NetworkAdapterId()).ok()
                                == Some(source)
                                && p.GetNetworkConnectivityLevel().is_ok_and(|v| v.0 != 0)
                        })
                        .ok_or("No Windows profile for this source.")?;
                    let manager = Manager::CreateFromConnectionProfile(&profile)?;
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
                    if changed_band
                        || config.Ssid()? != c.Ssid()?
                        || config.Passphrase()? != c.Passphrase()?
                    {
                        config.SetSsid(&c.Ssid()?)?;
                        config.SetPassphrase(&c.Passphrase()?)?;
                        manager.ConfigureAccessPointAsync(&config)?.join()?;
                    }
                    let result = manager.StartTetheringAsync()?.join()?;
                    let status = result.Status()?;
                    if status != Status::Success {
                        return Err(mobile_error(status).into());
                    }
                    self.mobile_source = Some(
                        super::adapter::sources()
                            .into_iter()
                            .find(|s| s.id == source)
                            .map(|s| s.name)
                            .unwrap_or(choice),
                    );
                    self.manager = manager;
                    return Ok(());
                }
                if requested == 3 {
                    let ap = super::direct::Direct::compatible(
                        source,
                        &c.Ssid()?,
                        &c.Passphrase()?,
                        explicit,
                        pool,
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
                        &c.Ssid()?,
                        &c.Passphrase()?,
                        explicit,
                        pool,
                    )?
                } else {
                    super::direct::Direct::start(source, c.Ssid()?, c.Passphrase()?, explicit)?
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
                c.SetSsid(&HSTRING::from(name))?;
                c.SetPassphrase(&HSTRING::from(pass))?;
                m.ConfigureAccessPointAsync(&c)?.join()?;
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
    ui.on_elevate(move || {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null, null_mut};
        if let Ok(path) = std::env::current_exe() {
            let file: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let u = w.unwrap();
            let mut args = format!(" --direct-band={}", u.get_target_band());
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
            let name = super::adapter::sources()
                .into_iter()
                .find(|s| format!("{:?}", s.id) == id)
                .map(|s| s.name)
                .unwrap_or_else(|| "Disconnected".to_string());
            ui.set_choice(name.into());
        }
        if let Some(raw) = arg.strip_prefix("--pool=") {
            let parts = raw.split(',').collect::<Vec<_>>();
            if let [a, b, h, d] = parts.as_slice()
                && super::dhcp::Pool::parse(a, b, h, d).is_ok()
            {
                ui.set_custom(true);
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
            let note = match &cmd {
                Command::Power(false) | Command::StopHoldingBand(_) => "Stopping hotspot…",
                Command::Start(_, _, _, true) => "Starting Mobile Hotspot…",
                Command::Start(_, _, 3, _) => "Checking compatible channels…",
                Command::Start(_, _, 0, _) => "Starting Wi-Fi Direct…",
                Command::Start(..) => "Preparing the Wi-Fi adapter…",
                Command::Save(..) => "Saving hotspot settings…",
                _ => "Applying device policy…",
            };
            if tx.send(cmd).is_ok() {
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
        .any(|a| a == "--share-test")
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
        let mut engine = None;
        let mut command = startup;
        let mut sources = vec![];
        let mut previous = vec![];
        let mut last_failure_logged = false;
        let mut session_log = std::env::args()
            .any(|a| a == "--share-test")
            .then(|| crate::diagnostics::new_log("session.log"))
            .flatten();
        loop {
            let action = command.is_some();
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
            // Stop has no policy or driver prerequisites. Read these after
            // releasing the session so Windows profile discovery cannot delay it.
            let mut update = None;
            if engine.is_none()
                || !STOPPING.get()
                    && (action || engine.as_ref().is_some_and(|e: &Engine| e.held.is_some()))
            {
                let adapters = super::adapter::sources();
                if adapters != sources || sources.is_empty() {
                    sources = adapters;
                    update = Some(sources.iter().map(|a| a.name.clone()).collect::<Vec<_>>());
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
                let error = pending.and_then(|c| e.apply(c).err().map(|x| x.to_string()));
                Ok((e.read()?, error))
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
            STOPPING.set(false);
            let npcap = super::port::installed();
            let restricted = initialized && super::adapter::restricted();
            let devices = state
                .as_ref()
                .map(|s| s.devices.clone())
                .unwrap_or_default();
            let changed = previous != devices;
            previous = devices;
            let held = engine.as_ref().is_some_and(|e| e.held.is_some());
            if !active && !action && !held {
                engine = None;
            }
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
            if weak
                .upgrade_in_event_loop(move |ui| {
                    ui.set_held(held);
                    ui.set_restricted(restricted);
                    ui.set_npcap(npcap);
                    if let Some(names) = update {
                        let mut list = vec![slint::SharedString::from("Automatic")];
                        list.extend(names.into_iter().map(slint::SharedString::from));
                        ui.set_sources(ModelRc::from(list.as_slice()));
                    }
                    if action {
                        ui.set_restoring(false);
                        ui.set_busy(false);
                    }
                    let ok = problem.is_none();
                    if let Some(error) = problem {
                        ui.set_note(error.into());
                        if !active && !ui.window().is_visible() {
                            let _ = ui.show();
                        }
                    } else if action
                        || active != ui.get_sharing()
                        || ui.get_note().starts_with("Reading")
                    {
                        ui.set_note(if active { "Sharing enabled" } else { "Ready" }.into());
                    }
                    if changed {
                        let list: Vec<crate::Client> = state
                            .as_ref()
                            .into_iter()
                            .flat_map(|s| s.devices.iter())
                            .map(|d| crate::Client {
                                ip: d.ip.as_str().into(),
                                mac: d.mac.as_str().into(),
                                rate: d.rate,
                            })
                            .collect();
                        if !list.iter().any(|d| d.mac == ui.get_selected()) {
                            ui.set_selected("".into());
                        }
                        ui.set_clients(ModelRc::from(list.as_slice()));
                    }
                    if mobile_pending {
                        ui.set_sharing(true);
                        ui.set_direct(false);
                        ui.set_ready(true);
                        return;
                    }
                    if state.is_none() {
                        ui.set_sharing(false);
                        ui.set_password("".into());
                        ui.set_ssid("Unavailable".into());
                    }
                    ui.set_ready(state.as_ref().is_some_and(|s| s.ready));
                    if let Some(s) = state {
                        ui.set_direct(s.direct);
                        ui.set_radio(s.radio.into());
                        ui.set_live_source(s.source.into());
                        ui.set_info(s.details.into());
                        ui.set_sharing(s.on);
                        ui.set_ssid(s.name.into());
                        ui.set_password(s.pass.into());
                        ui.set_band(if (0..=2).contains(&s.band) { s.band } else { 0 });
                        if let Some((n, mobile, keep)) = saved_band
                            && ok
                        {
                            ui.set_target_band(n);
                            ui.set_mobile(mobile);
                            ui.set_keep_band(keep);
                            if mobile {
                                ui.set_custom(false);
                            }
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
            command = match rx.recv_timeout(Duration::from_secs(if active { 2 } else { 5 })) {
                Ok(Command::Quit) => {
                    timing("Exit requested");
                    break;
                }
                Ok(c) => Some(c),
                Err(RecvTimeoutError::Timeout) => None,
                Err(_) => break,
            };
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
