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
#[test]
fn elevation_passes_quoted_data_directory_argument() {
    let path = std::path::Path::new(r"C:\Users\Test User\AppData\Local\HotSoul");
    assert_eq!(
        elevation_data_directory_arg(path),
        r#" --data-dir="C:\Users\Test User\AppData\Local\HotSoul""#
    );
    // The launcher/parser pair preserves spaces and strips the wrapping quotes.
    let arg = elevation_data_directory_arg(path);
    let raw = arg.trim().strip_prefix("--data-dir=").unwrap();
    assert_eq!(raw.trim_matches('"'), path.to_string_lossy());
}

#[test]
fn health_labels_distinguish_degraded_and_vpn_loss() {
    assert_eq!(health_label(3, false), "Connected");
    assert_eq!(health_label(3, true), "Connected");
    assert_eq!(health_label(2, false), "Degraded");
    assert_eq!(health_label(2, true), "Degraded");
    assert_eq!(health_label(1, false), "No internet");
    assert_eq!(health_label(0, false), "No internet");
    assert_eq!(health_label(1, true), "VPN off");
    assert_eq!(health_label(0, true), "VPN off");
    assert_eq!(health_label(-1, false), "Checking");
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
#[derive(Clone)]
pub enum Command {
    Repair,
    Approval(bool),
    Quit,
    Refresh,
    Start(String, Option<super::dhcp::Pool>, i32, bool, bool, bool),
    Power(bool),
    Save(String, String, i32, bool, bool),
    StopHoldingBand(i32),
    Policy(String, String, i32, Option<hotsoul_core::gateway::Limits>),
    Access(String, String, i32),
    ForgetOffline,
    ForgetDevice(String),
    TestCorporate(
        String,
        Option<Box<hotsoul_core::corporate::CorporateConfig>>,
    ),
}
#[derive(Clone, PartialEq, Debug)]
pub struct Device {
    pub mac: String,
    pub ip: String,
    pub rate: i32,
    pub access: i32,
    pub name: String,
    pub speed: String,
    pub usage: String,
    pub limits: hotsoul_core::gateway::Limits,
}
#[derive(Clone, PartialEq, Debug)]
pub struct OfflineRule {
    pub mac: String,
    pub label: String,
}

fn collect_offline_rules(online: &[Device]) -> Vec<OfflineRule> {
    use hotsoul_core::corporate::CorporateAccess;
    use std::collections::{BTreeMap, HashSet};
    let online_ids: HashSet<_> = online
        .iter()
        .filter_map(|d| super::policies::mac(&d.mac))
        .collect();
    let mut rates: BTreeMap<_, _> = BTreeMap::new();
    for router in [false, true] {
        if let Ok(rules) = super::policies::Rules::load(router) {
            for (id, entry) in rules.entries {
                rates.insert(id, entry);
            }
        }
    }
    let corp = hotsoul_core::corporate::CorporateConfig::load()
        .ok()
        .and_then(|config| super::policies::CorporateRules::load(&config.domain).ok())
        .map(|rules| rules.entries)
        .unwrap_or_default();
    let mut ids: BTreeMap<_, ()> = rates.keys().map(|id| (*id, ())).collect();
    for id in corp.keys() {
        ids.insert(*id, ());
    }
    let mut out = Vec::new();
    for id in ids.into_keys() {
        if online_ids.contains(&id) {
            continue;
        }
        let rate_entry = rates.get(&id).copied();
        let access = corp.get(&id).copied();
        let has_limits = rate_entry.is_some_and(|(rate, limits)| {
            rate != 0
                || limits.up > 0
                || limits.down > 0
                || limits.quota_mb > 0
                || limits.from_utc != limits.until_utc
        });
        if !has_limits && access.is_none() {
            continue;
        }
        let mut parts = Vec::new();
        if let Some((rate, limits)) = rate_entry {
            if rate < 0 {
                parts.push("Blocked".to_string());
            } else {
                if rate > 0 {
                    parts.push(format!("{rate} Mbps cap"));
                } else if limits.up > 0 || limits.down > 0 {
                    parts.push("Custom limits".to_string());
                }
                if limits.quota_mb > 0 {
                    parts.push(format!("{} MB quota", limits.quota_mb));
                }
                if limits.from_utc != limits.until_utc {
                    parts.push("Schedule".to_string());
                }
            }
        }
        match access {
            Some(CorporateAccess::Corporate) => parts.push("Corporate".to_string()),
            Some(CorporateAccess::InternetOnly) if parts.is_empty() => {
                parts.push("Internet only".to_string());
            }
            _ => {}
        }
        if parts.is_empty() {
            parts.push("Saved rule".to_string());
        }
        out.push(OfflineRule {
            mac: super::direct::format_mac(id),
            label: parts.join(" \u{00b7} "),
        });
    }
    out
}

fn corporate_rules_rejected() -> bool {
    hotsoul_core::corporate::CorporateConfig::load()
        .is_ok_and(|config| super::policies::CorporateRules::load(&config.domain).is_err())
}
fn health_label(level: i32, vpn: bool) -> &'static str {
    match level {
        3 => "Connected",
        2 => "Degraded",
        1 | 0 if vpn => "VPN off",
        1 | 0 => "No internet",
        _ => "Checking",
    }
}

fn connectivity(name: &str) -> &'static str {
    let vpn = super::adapter::SourceKind::detect(name, "", 6, false).is_vpn();
    let Some(source) = super::adapter::sources()
        .into_iter()
        .find(|s| s.name == name)
    else {
        return health_label(0, vpn);
    };
    let vpn = vpn || source.kind.is_vpn();
    let Ok(profiles) = NetworkInformation::GetConnectionProfiles() else {
        return health_label(-1, vpn);
    };
    for profile in profiles {
        if profile
            .NetworkAdapter()
            .and_then(|a| a.NetworkAdapterId())
            .ok()
            == Some(source.id)
        {
            return match profile.GetNetworkConnectivityLevel().map(|n| n.0) {
                Ok(level) => health_label(level, vpn),
                Err(_) => health_label(-1, vpn),
            };
        }
    }
    health_label(0, vpn)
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
    pub warp_status: Option<bool>,
    pub corporate_running: bool,
    pub corporate_enforced: bool,
    pub corporate_counts: (usize, usize, usize),
    pub corporate_diag: Option<hotsoul_core::corporate::CorporateDiagnosticReport>,
    pub saved_devices: Vec<OfflineRule>,
    pub corporate_rules_rejected: bool,
    pub route_warning: bool,
    pub egress_blocked: bool,
    pub direct_ethernet: bool,
}
pub struct Engine {
    manager: Manager,
    mobile_source: Option<String>,
    mobile_source_id: Option<GUID>,
    cached_ap: Option<(String, String, i32)>,
    held: Option<(i32, super::radio::BandLease)>,
    direct: Option<super::direct::Direct>,
    saved_ics: Option<super::policies::Rules>,
    rules: HashMap<String, (Ipv4Addr, i32, Rule)>,
    last_corporate_diag: Option<hotsoul_core::corporate::CorporateDiagnosticReport>,
}
impl Engine {
    pub fn connect() -> Result<Self> {
        // Some VPN profiles have connectivity but cannot create a tethering manager.
        // Fall back only for profile discovery. Explicit uplinks stay pinned at start.
        let manager_for = |p: windows::Networking::Connectivity::ConnectionProfile| {
            let manager = Manager::CreateFromConnectionProfile(&p).ok()?;
            manager.GetCurrentAccessPointConfiguration().ok()?;
            Some(manager)
        };
        let manager = NetworkInformation::GetInternetConnectionProfile()
            .ok()
            .and_then(manager_for)
            .or_else(|| {
                NetworkInformation::GetConnectionProfiles()
                    .ok()?
                    .into_iter()
                    .filter(|p| p.GetNetworkConnectivityLevel().is_ok_and(|v| v.0 != 0))
                    .find_map(manager_for)
            })
            .ok_or("No hotspot profile. Check Wi-Fi and internet access.")?;
        Ok(Self {
            manager,
            mobile_source: None,
            mobile_source_id: None,
            cached_ap: None,
            held: None,
            direct: None,
            saved_ics: None,
            rules: HashMap::new(),
            last_corporate_diag: None,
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
            if ap.server.as_ref().is_some_and(|s| s.is_corporate()) {
                crate::diagnostics::append_log(
                    "corporate.log",
                    &format!("hotspot adapter or router session lost: {reason}"),
                );
            }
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
                    && d.ip.parse::<Ipv4Addr>().ok() == Some(*ip)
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
                    access: if rate < 0 { 2 } else { 0 },
                    name: host_name,
                    speed: String::new(),
                    usage: Default::default(),
                    limits: Default::default(),
                });
            }
        }
        devices.sort_by(|a, b| a.mac.cmp(&b.mac));
        self.rules.retain(|mac, (ip, _, _)| {
            devices
                .iter()
                .any(|d| &d.mac == mac && d.ip.parse::<Ipv4Addr>().ok() == Some(*ip))
        });
        let mut pending_rule = false;
        if (self.mobile_source.is_some()
            || self.direct.as_ref().is_some_and(|d| d.server.is_none()))
            && !devices.is_empty()
        {
            if self.saved_ics.is_none() {
                self.saved_ics = super::policies::Rules::load(false).ok();
            }
            if let Some(saved) = &self.saved_ics {
                for d in &mut devices {
                    if d.rate != 0 {
                        continue;
                    }
                    let Some((rate, _)) =
                        super::policies::mac(&d.mac).and_then(|id| saved.entries.get(&id))
                    else {
                        continue;
                    };
                    if *rate == 0 {
                        continue;
                    }
                    if let Ok(ip) = d.ip.parse::<Ipv4Addr>()
                        && ip.is_private()
                        && super::rules::neighbor(&d.mac) == Some(ip)
                        && let Ok(rule) = Rule::install(ip, *rate)
                    {
                        self.rules.insert(d.mac.clone(), (ip, *rate, rule));
                        d.rate = *rate;
                    } else {
                        pending_rule = true;
                        d.usage = "Rule pending - verify IPv4 lease".into();
                    }
                }
            } else {
                pending_rule = true;
            }
        }
        let (source, mut details) = self
            .direct
            .as_ref()
            .map(|d| {
                (
                    d.server
                        .as_ref()
                        .map(|s| s.source_name())
                        .unwrap_or_else(|| d.source.clone()),
                    if let Some(server) = &d.server {
                        if server.offline() {
                            "Waiting for internet source".to_owned()
                        } else if server.running() {
                            if server.windows_dhcp {
                                format!("Windows DHCP · {}", server.gateway)
                            } else {
                                format!("GW {}", server.gateway)
                            }
                        } else if server.is_corporate() {
                            "Corporate NAT stopped. Restart hotspot.".to_owned()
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
        if pending_rule {
            details = "Device rule pending".into();
        }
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
        let (corporate_running, corporate_enforced, corporate_counts) = server
            .map(|s| {
                (
                    s.corporate_running(),
                    s.corporate_enforced(),
                    s.corporate_counts(),
                )
            })
            .unwrap_or((false, false, (0, 0, 0)));
        let saved_devices = collect_offline_rules(&devices);
        let corporate_rules_rejected = corporate_rules_rejected();
        let route_warning = self
            .direct
            .as_ref()
            .and_then(|d| d.server.as_ref())
            .is_some_and(|s| s.route_warning());
        let egress_blocked = server.is_some_and(|s| s.egress_blocked());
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
            warp_status: server.and_then(|s| s.warp_status()),
            corporate_running,
            corporate_enforced,
            corporate_counts,
            corporate_diag: self.last_corporate_diag.clone(),
            saved_devices,
            corporate_rules_rejected,
            route_warning,
            egress_blocked,
            direct_ethernet: server.is_some_and(|s| s.direct_ethernet),
        })
    }
    pub fn apply(&mut self, cmd: Command) -> Result<()> {
        self.apply_pinned(cmd, None)
    }
    fn apply_pinned(&mut self, cmd: Command, expected: Option<GUID>) -> Result<()> {
        if matches!(
            cmd,
            Command::Start(..)
                | Command::Power(_)
                | Command::StopHoldingBand(_)
                | Command::TestCorporate(..)
        ) {
            self.last_corporate_diag = None;
        }
        let m = &self.manager;
        if matches!(
            cmd,
            Command::Start(_, None, _, _, _, _) | Command::Power(true)
        ) && super::adapter::restricted()
        {
            return Err("Windows ICS restricted by policy.".into());
        }
        match cmd {
            Command::Approval(enabled) => {
                if self.direct.is_some() || m.TetheringOperationalState()? != State::Off {
                    return Err("Stop sharing before changing approval.".into());
                }
                let mut rules = super::policies::Rules::load(true)?;
                rules.approval = enabled;
                rules.save(true)?;
            }
            Command::Repair => return Err("No active Wi-Fi Direct session.".into()),
            Command::Quit | Command::Refresh => return Ok(()),
            Command::Start(choice, pool, requested, mobile, windows_dhcp, corporate_requested) => {
                if self.direct.is_some() {
                    return Err("Turn off sharing first.".into());
                }
                if cancelled() {
                    return Err("Startup cancelled.".into());
                }
                if m.TetheringOperationalState()? != State::Off {
                    return Err("Turn off sharing first.".into());
                }
                if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() == 0 } {
                    return Err("Open Network for admin access.".into());
                }
                let explicit = !choice.is_empty() && choice != "Automatic";
                let corporate_config = if corporate_requested {
                    if mobile {
                        return Err("Corporate NAT requires Wi-Fi Direct.".into());
                    }
                    if pool.is_none() {
                        return Err("Corporate NAT requires HotSoul router.".into());
                    }
                    if windows_dhcp {
                        return Err("Corporate NAT requires HotSoul DHCP.".into());
                    }
                    if !explicit {
                        return Err(
                            "Corporate NAT requires an explicitly selected upstream adapter."
                                .into(),
                        );
                    }
                    if !super::port::installed() {
                        return Err("Corporate NAT requires Npcap.".into());
                    }
                    let config = hotsoul_core::corporate::CorporateConfig::load().map_err(
                        |error| -> Box<dyn std::error::Error> {
                            crate::diagnostics::append_log(
                                "corporate.log",
                                &format!("startup rejected corporate configuration: {error}"),
                            );
                            format!("Corporate configuration invalid: {error}").into()
                        },
                    )?;
                    config
                        .validate()
                        .map_err(|error| -> Box<dyn std::error::Error> {
                            crate::diagnostics::append_log(
                                "corporate.log",
                                &format!(
                                    "startup rejected invalid corporate configuration: {error}"
                                ),
                            );
                            format!("Corporate configuration invalid: {error}").into()
                        })?;
                    Some(config)
                } else {
                    None
                };
                let vpn_only = std::env::args().any(|a| a == "--vpn-only");
                if vpn_only && (!explicit || mobile || pool.is_none()) {
                    return Err("VPN only requires HotSoul router and a specific VPN.".into());
                }
                let (source, resolved_source) = if explicit {
                    let s = super::adapter::sources()
                        .into_iter()
                        .find(|s| s.name == choice)
                        .ok_or_else(|| -> Box<dyn std::error::Error> {
                            if corporate_requested {
                                crate::diagnostics::append_log(
                                    "corporate.log",
                                    "startup blocked: selected upstream adapter disconnected",
                                );
                            }
                            "Selected adapter disconnected.".into()
                        })?;
                    if expected.is_some_and(|id| id != s.id) {
                        if corporate_requested {
                            crate::diagnostics::append_log(
                                "corporate.log",
                                "startup blocked: original upstream adapter unavailable",
                            );
                        }
                        return Err("Original adapter unavailable.".into());
                    }
                    if vpn_only && windows_dhcp {
                        return Err("VPN only requires HotSoul DHCP.".into());
                    }
                    if vpn_only
                        && !matches!(
                            s.kind,
                            super::adapter::SourceKind::Vpn | super::adapter::SourceKind::Warp
                        )
                    {
                        return Err("Select a recognized VPN adapter.".into());
                    }
                    (s.id, Some(s))
                } else if !mobile
                    && pool.is_some()
                    && let Some(s) = super::adapter::best_source(0)
                {
                    (s.id, Some(s))
                } else if let Ok(id) = NetworkInformation::GetInternetConnectionProfile()
                    .and_then(|p| p.NetworkAdapter())
                    .and_then(|a| a.NetworkAdapterId())
                {
                    let s = super::adapter::sources().into_iter().find(|s| s.id == id);
                    if s.is_none()
                        && let Some(best) = super::adapter::best_source(0)
                    {
                        (best.id, Some(best))
                    } else {
                        (id, s)
                    }
                } else if let Some(best) = super::adapter::best_source(0) {
                    (best.id, Some(best))
                } else {
                    return Err("No active internet source found.".into());
                };
                // Windows settings may have changed since the last idle poll.
                let c = m.GetCurrentAccessPointConfiguration()?;
                let ssid_h = c.Ssid()?;
                let pass_h = c.Passphrase()?;
                self.cached_ap = Some((
                    ssid_h.to_string(),
                    pass_h.to_string(),
                    c.Band().unwrap_or(Band::Auto).0,
                ));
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
                            .ok_or("Use Wi-Fi Direct + Rust router for this source.")?;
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
                    if cancelled() {
                        return Err("Startup cancelled.".into());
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
                    let ap = if super::radio::wifi_connected() {
                        progress("Sharing on current Wi-Fi band…", false);
                        if pool.is_some() {
                            super::direct::Direct::publish(
                                source,
                                &ssid_h,
                                &pass_h,
                                explicit,
                                pool,
                                windows_dhcp,
                                resolved_source,
                                corporate_config.clone(),
                            )?
                        } else {
                            super::direct::Direct::start(
                                source,
                                ssid_h,
                                pass_h,
                                explicit,
                                resolved_source,
                            )?
                        }
                    } else {
                        super::direct::Direct::compatible(
                            source,
                            &ssid_h,
                            &pass_h,
                            explicit,
                            pool,
                            windows_dhcp,
                            resolved_source,
                            corporate_config.clone(),
                        )?
                    };
                    if !ap.active() {
                        return Err("Windows did not enable sharing.".into());
                    }
                    self.direct = Some(ap);
                    return Ok(());
                }
                let lease = if super::radio::wifi_connected() {
                    // Keep the active Wi-Fi uplink up; share on its current channel.
                    self.held.take();
                    if matches!(requested, 1 | 2) {
                        progress("Sharing on current Wi-Fi band…", false);
                    }
                    None
                } else {
                    match self.held.take() {
                        Some((band, mut guard)) if band == requested => {
                            progress("Checking the prepared Wi-Fi adapter…", false);
                            guard.check_prepared()?;
                            Some(guard)
                        }
                        old => {
                            drop(old);
                            super::radio::BandLease::acquire(requested)?
                        }
                    }
                };
                let mut ap = if pool.is_some() {
                    super::direct::Direct::publish(
                        source,
                        &ssid_h,
                        &pass_h,
                        explicit,
                        pool,
                        windows_dhcp,
                        resolved_source,
                        corporate_config.clone(),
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
                if !crate::validate_credentials(&name, &pass).is_empty() || !(0..=3).contains(&band)
                {
                    return Err("Invalid hotspot settings.".into());
                }
                let c = m.GetCurrentAccessPointConfiguration()?;
                let ssid_h = HSTRING::from(name.as_str());
                let pass_h = HSTRING::from(pass.as_str());
                if c.Ssid()? == ssid_h && c.Passphrase()? == pass_h {
                    return Ok(());
                }
                c.SetSsid(&ssid_h)?;
                c.SetPassphrase(&pass_h)?;
                m.ConfigureAccessPointAsync(&c)?.join()?;
                self.cached_ap = None;
            }
            Command::Policy(mac, ip, rate, limits) => {
                if let Some(server) = self.direct.as_ref().and_then(|ap| ap.server.as_ref()) {
                    return server.policy(mac, ip, rate, limits);
                }
                if limits.is_some() {
                    return Err("Advanced limits require HotSoul router.".into());
                }
                let id = super::policies::mac(&mac).ok_or("Invalid MAC.")?;
                let mut saved = super::policies::Rules::load(false)?;
                if rate == 0 {
                    saved.entries.remove(&id);
                    saved.save(false)?;
                    self.saved_ics = Some(saved);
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
                if rate > 0
                    && (saved.entries.get(&id).is_some_and(|r| r.0 < 0)
                        || self.rules.get(&mac).is_some_and(|r| r.1 < 0))
                {
                    return Err("Unblock the device first.".into());
                }
                let rule = Rule::install(addr, rate)?;
                saved.entries.insert(id, (rate, Default::default()));
                saved.save(false)?;
                self.saved_ics = Some(saved);
                self.rules.insert(mac, (addr, rate, rule));
            }
            Command::Access(mac, ip, access) => {
                if let Some(server) = self.direct.as_ref().and_then(|ap| ap.server.as_ref()) {
                    return server.set_device_access(mac, ip, access);
                }
                if access == 1 {
                    return Err("Corporate access requires Corporate NAT.".into());
                }
                let rate = if access == 2 { -1 } else { 0 };
                return self.apply(Command::Policy(mac, ip, rate, None));
            }
            Command::ForgetOffline => {
                if let Some(server) = self.direct.as_ref().and_then(|ap| ap.server.as_ref()) {
                    server.forget_offline_corporate()?;
                } else {
                    let config = hotsoul_core::corporate::CorporateConfig::load()
                        .map_err(|error| -> Box<dyn std::error::Error> { error.into() })?;
                    let mut rules = super::policies::CorporateRules::load(&config.domain)
                        .unwrap_or_else(|_| super::policies::CorporateRules {
                            profile: config.domain.clone(),
                            entries: Default::default(),
                        });
                    rules.forget_offline(&std::collections::HashSet::new());
                    rules.save()?;
                }
            }
            Command::ForgetDevice(mac) => {
                if let Some(server) = self.direct.as_ref().and_then(|ap| ap.server.as_ref()) {
                    server.forget_device(&mac)?;
                } else {
                    let id = super::policies::mac(&mac).ok_or("Invalid MAC.")?;
                    super::policies::forget_saved_mac(id)?;
                    self.saved_ics = None;
                    self.rules.remove(&mac);
                }
            }
            Command::TestCorporate(choice, draft_config) => {
                let config = match draft_config {
                    Some(config) => *config,
                    None => hotsoul_core::corporate::CorporateConfig::load()
                        .map_err(|error| -> Box<dyn std::error::Error> { error.into() })?,
                };
                config
                    .validate()
                    .map_err(|error| -> Box<dyn std::error::Error> { error.into() })?;
                let source = super::adapter::sources()
                    .into_iter()
                    .find(|source| {
                        source.name == choice && !choice.is_empty() && choice != "Automatic"
                    })
                    .ok_or("Select an available upstream adapter before testing Corporate NAT.")?;
                let (gateway, active, enforced, counts) =
                    match self.direct.as_ref().and_then(|ap| ap.server.as_ref()) {
                        Some(server) => (
                            Some(server.gateway),
                            server.corporate_running(),
                            server.corporate_enforced(),
                            server.corporate_counts(),
                        ),
                        None => (None, false, false, (0, 0, 0)),
                    };
                let report = super::corporate_diag::check(
                    &config, &source, gateway, active, enforced, counts,
                );
                self.last_corporate_diag = Some(report);
            }
        }
        Ok(())
    }
}
/// Bounded, explicit hardware check. The engine owns and drops only the
/// publisher it creates. No saved preferences or network credentials are logged.
pub fn router_check(warp: bool) -> Result<()> {
    use std::io::Write;
    let mut log = std::fs::File::create(crate::diagnostics::path(if warp {
        "warp-check.log"
    } else {
        "wifi-check.log"
    }))?;
    let mut check = || -> Result<()> {
        init()?;
        let mut engine = Engine::connect()?;
        let state = engine.read()?;
        if state.on || !state.ready || super::direct::direct_adapter().is_some() {
            return Err("Hotspot already active or busy.".into());
        }
        if unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() == 0 } {
            return Err("Administrator access required.".into());
        }
        if !super::port::installed() {
            return Err("Npcap not detected.".into());
        }
        let kind = if warp {
            super::adapter::SourceKind::Warp
        } else {
            super::adapter::SourceKind::Wifi
        };
        let source = super::adapter::sources()
            .into_iter()
            .find(|s| s.kind == kind)
            .ok_or("Requested adapter offline.")?;
        let cfg = crate::config::Config::load();
        let pool = super::dhcp::Pool::parse(&cfg.first, &cfg.last, &cfg.hours, &cfg.dns)?;
        writeln!(log, "starting kind={kind:?} source_index={}", source.index)?;
        engine.apply_pinned(
            Command::Start(source.name.clone(), Some(pool), 0, false, false, false),
            Some(source.id),
        )?;
        let mut outcome = Ok(());
        for tick in 0..=45 {
            if tick > 0 {
                std::thread::sleep(Duration::from_secs(1));
            }
            let snap = engine.read()?;
            let server = engine
                .direct
                .as_ref()
                .and_then(|d| d.server.as_ref())
                .ok_or("Router stopped.")?;
            let stats = server.stats();
            if tick % 5 == 0 {
                writeln!(
                    log,
                    "t={tick} active={} pinned={} dhcp={} clients={} offers={} acks={} udp_replies={} tcp_reply_bytes={}",
                    snap.direct && snap.on,
                    !server.offline() && snap.source == source.name,
                    snap.dhcp,
                    snap.devices.len(),
                    stats.offers,
                    stats.acks,
                    stats.udp_replies,
                    stats.tcp_reply_bytes
                )?;
            }
            if !snap.direct
                || !snap.on
                || server.offline()
                || snap.source != source.name
                || snap.dhcp != "HotSoul"
            {
                outcome = Err("Hotspot or selected upstream unavailable.".into());
                break;
            }
        }
        engine.apply(Command::Power(false))?;
        writeln!(log, "stopped={}", engine.direct.is_none())?;
        outcome
    };
    let result = check();
    if let Err(e) = &result {
        writeln!(log, "error={e}")?;
    }
    result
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

fn elevation_data_directory_arg(directory: &std::path::Path) -> String {
    format!(" --data-dir=\"{}\"", directory.display())
}

pub fn bind(
    ui: &crate::Dashboard,
) -> (
    std::sync::mpsc::Sender<Command>,
    std::thread::JoinHandle<()>,
) {
    use slint::{ComponentHandle, ModelRc};
    use std::sync::mpsc::{RecvTimeoutError, channel};
    super::adapter::bind_sources(ui);
    ui.set_admin(unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 });
    let w = ui.as_weak();
    ui.on_elevate(move |start| {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null, null_mut};
        if let Ok(path) = std::env::current_exe() {
            let file: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let Some(u) = w.upgrade() else {
                return;
            };
            u.invoke_save_prefs();
            let mut args = format!(" --direct-band={}", u.get_target_band());
            for flag in std::env::args().filter(|a| {
                matches!(a.as_str(), "--vpn-only" | "--recover" | "--history")
                    || ["--idle-minutes=", "--hours-utc="].iter().any(|p| {
                        a.strip_prefix(p)
                            .is_some_and(|v| v.bytes().all(|c| c.is_ascii_digit() || c == b'-'))
                    })
            }) {
                args.push(' ');
                args.push_str(&flag);
            }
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
                if let Some(source) = super::adapter::sources()
                    .into_iter()
                    .find(|a| a.name == u.get_choice().as_str())
                {
                    args.push_str(&format!(" --source-id={:?}", source.id));
                } else if start {
                    u.set_note("Selected adapter disconnected.".into());
                    return;
                }
            }
            if u.get_custom() || u.get_corporate() {
                let win_dhcp = u.get_windows_dhcp() && !u.get_corporate();
                let parsed = if win_dhcp {
                    super::dhcp::Pool::parse("100", "180", "12", &u.get_dns())
                } else {
                    super::dhcp::Pool::parse(
                        &u.get_first(),
                        &u.get_last(),
                        &u.get_hours(),
                        &u.get_dns(),
                    )
                };
                let Ok(pool) = parsed else {
                    u.set_note("Check pool and DNS values.".into());
                    return;
                };
                args.push_str(&format!(
                    " --pool={},{},{},{}",
                    pool.start, pool.end, pool.hours, pool.dns
                ));
                if win_dhcp {
                    args.push_str(" --windows-dhcp");
                }
            }
            if u.get_corporate() {
                args.push_str(" --corporate");
            }
            if let Some(directory) = crate::config::Config::names_path().parent() {
                args.push_str(&elevation_data_directory_arg(directory));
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
            } else if let Some(u) = w.upgrade() {
                u.set_note("Administrator launch cancelled.".into());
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
        if arg == "--windows-dhcp" {
            ui.set_windows_dhcp(true);
        }
        if arg == "--corporate" {
            ui.set_corporate(true);
            ui.set_custom(true);
            ui.set_mobile(false);
            ui.set_windows_dhcp(false);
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
                // Preserve the saved explicit adapter if it disappears during elevation.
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
            let Some(ui) = weak.upgrade() else {
                return;
            };
            if ui.get_busy() {
                return;
            }
            if matches!(
                cmd,
                Command::Policy(..)
                    | Command::Access(..)
                    | Command::ForgetOffline
                    | Command::ForgetDevice(_)
            ) && !ui.get_admin()
            {
                ui.set_note("Use Run as administrator for rules.".into());
                return;
            }
            let (pending_action, note) = match &cmd {
                Command::Approval(_) => (0, "Saving router approval settings..."),
                Command::Repair => (1, "Restarting Wi-Fi Direct..."),
                Command::Refresh => (0, "Checking Windows hotspot…"),
                Command::Power(false) | Command::StopHoldingBand(_) => (2, "Stopping hotspot…"),
                Command::Start(_, _, _, true, _, _) => (1, "Starting Mobile Hotspot…"),
                Command::Start(_, _, 3, _, _, _) => (1, "Checking compatible channels…"),
                Command::Start(_, _, 0, _, _, _) => (1, "Starting Wi-Fi Direct…"),
                Command::Start(..) => (1, "Preparing the Wi-Fi adapter…"),
                Command::Save(..) => (0, "Saving hotspot settings…"),
                Command::TestCorporate(..) => (0, "Testing corporate connectivity…"),
                Command::ForgetOffline => (0, "Clearing offline permissions…"),
                Command::ForgetDevice(_) => (0, "Removing saved device rule…"),
                _ => (0, "Applying device policy…"),
            };
            CANCEL_START.store(false, Ordering::Release);
            if tx.send(cmd).is_ok() {
                ui.set_pending_action(pending_action);
                ui.set_busy(true);
                ui.set_note(note.into());
            } else {
                ui.set_note("Network worker unavailable.".into());
            }
        }
    };
    let approval = handler();
    ui.on_change_approval(move |enabled| approval(Command::Approval(enabled)));
    let repair = handler();
    ui.on_repair(move || repair(Command::Repair));
    let retry = handler();
    ui.on_retry(move || retry(Command::Refresh));
    let power = handler();
    let window = ui.as_weak();
    ui.on_power(move |on| {
        let Some(u) = window.upgrade() else {
            return;
        };
        if !on {
            let band = u.get_target_band();
            if u.get_direct() && u.get_keep_band() && matches!(band, 1 | 2) {
                power(Command::StopHoldingBand(band));
            } else {
                power(Command::Power(false));
            }
            return;
        }
        let win_dhcp = u.get_windows_dhcp() && !u.get_corporate();
        let pool = if u.get_custom() || u.get_corporate() {
            let parsed = if win_dhcp {
                super::dhcp::Pool::parse("100", "180", "12", &u.get_dns())
            } else {
                super::dhcp::Pool::parse(
                    &u.get_first(),
                    &u.get_last(),
                    &u.get_hours(),
                    &u.get_dns(),
                )
            };
            match parsed {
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
            win_dhcp,
            u.get_corporate(),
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
    let advanced = handler();
    ui.on_set_limits(move |mac, ip, up, down, quota, from, to| {
        advanced(Command::Policy(
            mac.to_string(),
            ip.to_string(),
            0,
            Some(hotsoul_core::gateway::Limits {
                up: up as u32,
                down: down as u32,
                quota_mb: quota as u32,
                from_utc: from as u8,
                until_utc: to as u8,
            }),
        ))
    });
    let policy = handler();
    ui.on_policy(move |mac, ip, rate| {
        policy(Command::Policy(mac.to_string(), ip.to_string(), rate, None))
    });
    let access = handler();
    ui.on_device_access(move |mac, ip, level| {
        access(Command::Access(mac.to_string(), ip.to_string(), level))
    });
    let forget = handler();
    ui.on_forget_offline(move || forget(Command::ForgetOffline));
    let forget_device = handler();
    ui.on_forget_device(move |mac| forget_device(Command::ForgetDevice(mac.to_string())));
    let test_corporate = handler();
    let test_ui = ui.as_weak();
    ui.on_test_corporate(move || {
        if let Some(u) = test_ui.upgrade() {
            let (choice, draft_config) = if u.get_page() == 3 && u.get_network_settings() {
                match crate::corporate_from_ui(&u) {
                    Ok(config) => (u.get_draft_choice().to_string(), Some(Box::new(config))),
                    Err(error) => {
                        u.set_corp_status(error.as_str().into());
                        u.set_note(error.into());
                        return;
                    }
                }
            } else {
                (u.get_choice().to_string(), None)
            };
            test_corporate(Command::TestCorporate(choice, draft_config));
        }
    });
    let weak = ui.as_weak();
    let startup = std::env::args()
        .any(|a| {
            a == "--share-test"
                || (matches!(a.as_str(), "--start-after-elevation" | "--start")
                    && ui.get_admin()
                    && !source_missing)
        })
        .then(|| {
            let win_dhcp = ui.get_windows_dhcp() && !ui.get_corporate();
            let pool = if ui.get_custom() || ui.get_corporate() {
                Some(if win_dhcp {
                    super::dhcp::Pool::parse("100", "180", "12", &ui.get_dns()).ok()?
                } else {
                    super::dhcp::Pool::parse(
                        &ui.get_first(),
                        &ui.get_last(),
                        &ui.get_hours(),
                        &ui.get_dns(),
                    )
                    .ok()?
                })
            } else {
                None
            };
            Some(Command::Start(
                ui.get_choice().to_string(),
                pool,
                ui.get_target_band(),
                ui.get_mobile(),
                win_dhcp,
                ui.get_corporate(),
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
        match super::policies::Rules::load(true) {
            Ok(rules) => {
                let _ =
                    weak.upgrade_in_event_loop(move |ui| ui.set_require_approval(rules.approval));
            }
            Err(_) => {
                let _ = weak.upgrade_in_event_loop(|ui| ui.set_approval_available(false));
            }
        }
        let mut automation = super::automation::Automation::load();
        let mut engine = None;
        let recover = std::env::args().any(|a| a == "--recover");
        let mut previous_start: Option<(Command, Option<GUID>)> = None;
        let mut retry_at: Option<std::time::Instant> = None;
        let mut command = startup;
        let mut last_failure_logged = false;
        let mut idle_ticks: u64 = 0;
        let mut env_pending = false;
        let mut npcap_cached = false;
        let mut restricted_cached = false;
        #[derive(Default, PartialEq)]
        struct LastUiState {
            health: &'static str,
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
            corp_running: bool,
            corp_enforced: bool,
            corp_counts: (usize, usize, usize),
            corp_diag: Option<hotsoul_core::corporate::CorporateDiagnosticReport>,
            saved_devices: Vec<OfflineRule>,
            corp_rules_rejected: bool,
            route_warning: bool,
            egress_blocked: bool,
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
            let check_env = env_pending || action || (!defer_env && idle_ticks.is_multiple_of(3));
            env_pending = false;
            let starting = matches!(command, Some(Command::Start(..) | Command::Repair));
            if action {
                retry_at = None;
            }
            if matches!(
                command,
                Some(Command::Power(false) | Command::StopHoldingBand(_) | Command::Start(..))
            ) {
                previous_start = None;
            }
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
            let approval_change = match command.as_ref() {
                Some(Command::Approval(enabled)) => Some(*enabled),
                _ => None,
            };
            let saved_band = match command.as_ref() {
                Some(Command::Save(_, _, n, mobile, keep)) => Some((*n, *mobile, *keep)),
                _ => None,
            };
            let corporate_test_action =
                matches!(command.as_ref(), Some(Command::TestCorporate(..)));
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
                let mut error = pending.and_then(|c| {
                    let execute = || -> Result<()> {
                        let mut pin = None;
                        let c = if matches!(c, Command::Repair) {
                            let (start, id) = previous_start
                                .as_ref()
                                .ok_or("No previous Direct session.")?;
                            if let (Some(id), Command::Start(choice, ..)) = (id, start)
                                && !super::adapter::sources()
                                    .iter()
                                    .any(|s| s.id == *id && s.name == *choice)
                            {
                                return Err("Original adapter unavailable.".into());
                            }
                            pin = *id;
                            if e.direct.is_some() {
                                e.apply(Command::Power(false))?;
                            }
                            start.clone()
                        } else {
                            c
                        };
                        if let Command::Start(choice, _, _, false, _, _) = &c {
                            let id = if choice == "Automatic" || choice.is_empty() {
                                None
                            } else {
                                Some(
                                    super::adapter::sources()
                                        .into_iter()
                                        .find(|s| s.name == *choice)
                                        .ok_or("Selected adapter disconnected.")?
                                        .id,
                                )
                            };
                            e.apply_pinned(c.clone(), pin.or(id))?;
                            previous_start = Some((c, id));
                        } else {
                            e.apply(c)?;
                        }
                        Ok(())
                    };
                    execute().err().map(|x| x.to_string())
                });
                // Cancellation can arrive during the final blocking WinRT or ICS call.
                if starting && error.is_none() && cancelled() {
                    e.apply(Command::Power(false))?;
                    previous_start = None;
                    error = Some("Startup cancelled.".to_string());
                }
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
                if let Some(error) = problem.as_ref() {
                    timing(error);
                    timing("Action failed");
                } else if active {
                    timing("Sharing active");
                } else {
                    timing("Idle");
                }
            }
            let was_stopping = STOPPING.get();
            STOPPING.set(false);
            if !defer_env && !was_stopping && (!npcap_cached || check_env) {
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
            if recover
                && !action
                && !active
                && previous_start.is_some()
                && last_ui.as_ref().is_some_and(|s| s.sharing && s.direct)
            {
                retry_at = Some(std::time::Instant::now() + Duration::from_secs(4));
            }
            let scheduled = if state.is_some() && problem.is_none() && !source_missing {
                automation.tick(active, starting, &devices)
            } else {
                None
            };
            let next_ui = if mobile_pending {
                LastUiState {
                    health: "Unknown",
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
                    corp_running: false,
                    corp_enforced: false,
                    corp_counts: (0, 0, 0),
                    corp_diag: last_ui.as_ref().and_then(|u| u.corp_diag.clone()),
                    saved_devices: last_ui
                        .as_ref()
                        .map(|u| u.saved_devices.clone())
                        .unwrap_or_default(),
                    corp_rules_rejected: last_ui.as_ref().is_some_and(|u| u.corp_rules_rejected),
                    route_warning: last_ui.as_ref().is_some_and(|u| u.route_warning),
                    egress_blocked: false,
                }
            } else if let Some(s) = &state {
                LastUiState {
                    health: if !s.on {
                        "Idle"
                    } else if s.egress_blocked {
                        "Internet blocked"
                    } else if s.details == "Waiting for internet source" {
                        let vpn =
                            super::adapter::SourceKind::detect(&s.source, "", 6, false).is_vpn();
                        health_label(0, vpn)
                    } else {
                        match s.warp_status {
                            Some(true) => "WARP on",
                            Some(false) => "WARP off",
                            None => connectivity(&s.source),
                        }
                    },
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
                    corp_running: s.corporate_running,
                    corp_enforced: s.corporate_enforced,
                    corp_counts: s.corporate_counts,
                    corp_diag: s.corporate_diag.clone(),
                    saved_devices: s.saved_devices.clone(),
                    corp_rules_rejected: s.corporate_rules_rejected,
                    route_warning: s.route_warning,
                    egress_blocked: s.egress_blocked,
                }
            } else {
                LastUiState {
                    health: "Unknown",
                    lan: Default::default(),
                    dhcp: "",
                    held,
                    restricted,
                    npcap,
                    direct: false,
                    radio: String::new(),
                    live_source: String::new(),
                    info: String::new(),
                    sharing: false,
                    ssid: "Unavailable".into(),
                    password: String::new(),
                    band: last_ui.as_ref().map(|u| u.band).unwrap_or(0),
                    ready: false,
                    clients: devices,
                    corp_running: false,
                    corp_enforced: false,
                    corp_counts: (0, 0, 0),
                    corp_diag: last_ui.as_ref().and_then(|u| u.corp_diag.clone()),
                    saved_devices: last_ui
                        .as_ref()
                        .map(|u| u.saved_devices.clone())
                        .unwrap_or_default(),
                    corp_rules_rejected: last_ui.as_ref().is_some_and(|u| u.corp_rules_rejected),
                    route_warning: last_ui.as_ref().is_some_and(|u| u.route_warning),
                    egress_blocked: false,
                }
            };
            let ui_differs = last_ui.as_ref() != Some(&next_ui);
            let should_push = first_tick || action || problem.is_some() || ui_differs;
            if (action || problem.is_some() && !last_failure_logged)
                && let Some(f) = session_log.as_mut()
            {
                use std::io::Write;
                let _ = writeln!(f, "active={active} error={problem:?}");
                if let Some(snapshot) = &state {
                    let _ = writeln!(f, "source={} {}", snapshot.source, snapshot.details);
                }
                for a in super::adapter::sources() {
                    let _ = writeln!(f, "adapter {} {}", a.index, a.name);
                }
            }
            last_failure_logged = problem.is_some();
            if should_push {
                let prev = last_ui.as_ref();
                let push_held = prev.is_none_or(|u| u.held != next_ui.held);
                let push_restricted = prev.is_none_or(|u| u.restricted != next_ui.restricted);
                let push_npcap = prev.is_none_or(|u| u.npcap != next_ui.npcap);
                let push_direct = prev.is_none_or(|u| u.direct != next_ui.direct);
                let push_sharing = prev.is_none_or(|u| u.sharing != next_ui.sharing);
                let push_band = prev.is_none_or(|u| u.band != next_ui.band);
                let push_ready = prev.is_none_or(|u| u.ready != next_ui.ready);

                let health = next_ui.health;
                let held_v = next_ui.held;
                let restricted_v = next_ui.restricted;
                let npcap_v = next_ui.npcap;
                let direct_v = next_ui.direct;
                let sharing_v = next_ui.sharing;
                let band_v = next_ui.band;
                let ready_v = next_ui.ready;

                let lan_v = prev
                    .is_none_or(|u| u.lan != next_ui.lan)
                    .then(|| next_ui.lan.clone());
                let dhcp_v = prev
                    .is_none_or(|u| u.dhcp != next_ui.dhcp)
                    .then_some(next_ui.dhcp);
                let radio_v = prev
                    .is_none_or(|u| u.radio != next_ui.radio)
                    .then(|| next_ui.radio.clone());
                let live_source_v = prev
                    .is_none_or(|u| u.live_source != next_ui.live_source)
                    .then(|| next_ui.live_source.clone());
                let info_v = prev
                    .is_none_or(|u| u.info != next_ui.info)
                    .then(|| next_ui.info.clone());
                let ssid_v = prev
                    .is_none_or(|u| u.ssid != next_ui.ssid)
                    .then(|| next_ui.ssid.clone());
                let password_v = prev
                    .is_none_or(|u| u.password != next_ui.password)
                    .then(|| next_ui.password.clone());
                let clients_v = prev
                    .is_none_or(|u| u.clients != next_ui.clients)
                    .then(|| next_ui.clients.clone());
                let saved_v = prev
                    .is_none_or(|u| u.saved_devices != next_ui.saved_devices)
                    .then(|| next_ui.saved_devices.clone());
                let corp_changed = corporate_test_action
                    || prev.is_none_or(|u| {
                        u.corp_running != next_ui.corp_running
                            || u.corp_enforced != next_ui.corp_enforced
                            || u.corp_counts != next_ui.corp_counts
                            || u.corp_diag != next_ui.corp_diag
                            || u.corp_rules_rejected != next_ui.corp_rules_rejected
                            || u.route_warning != next_ui.route_warning
                    });
                let corp_v = corp_changed.then(|| {
                    let diag = next_ui.corp_diag.clone();
                    let dns = diag
                        .as_ref()
                        .map(|d| {
                            if d.corporate_dns_reachable {
                                "Reachable"
                            } else {
                                "Unreachable"
                            }
                        })
                        .unwrap_or("Unchecked");
                    let dns_error = diag
                        .as_ref()
                        .map(|d| d.dns_error.clone())
                        .unwrap_or_default();
                    let discovery = diag
                        .as_ref()
                        .map(|d| {
                            if d.domain_discovery {
                                "Successful"
                            } else {
                                "Failed"
                            }
                        })
                        .unwrap_or("Unchecked");
                    let dcs = diag
                        .as_ref()
                        .map(|d| format!("{} available", d.domain_controllers_available))
                        .unwrap_or_else(|| "Unchecked".to_string());
                    let dns_conflicts = diag
                        .as_ref()
                        .map(|d| {
                            if d.conflicting_dns_listeners {
                                "Detected"
                            } else {
                                "None"
                            }
                        })
                        .unwrap_or("Unchecked");
                    let overlap = diag
                        .as_ref()
                        .map(|d| {
                            if d.overlapping_subnets {
                                "Detected"
                            } else {
                                "None"
                            }
                        })
                        .unwrap_or("Unchecked");
                    let rules_rejected = next_ui.corp_rules_rejected
                        || diag.as_ref().is_some_and(|d| d.saved_rules_rejected);
                    let route_warning =
                        next_ui.route_warning || diag.as_ref().is_some_and(|d| d.route_warning);
                    (
                        next_ui.corp_running,
                        next_ui.corp_enforced,
                        next_ui.corp_counts,
                        dns.to_string(),
                        discovery.to_string(),
                        dcs,
                        dns_conflicts.to_string(),
                        overlap.to_string(),
                        dns_error,
                        rules_rejected,
                        route_warning,
                    )
                });
                let ok = problem.is_none();
                let has_state = state.is_some();
                let push_egress = prev.is_none_or(|u| u.egress_blocked != next_ui.egress_blocked);
                let egress_blocked_note = if next_ui.egress_blocked && next_ui.sharing {
                    Some(if state.as_ref().is_some_and(|s| s.direct_ethernet) {
                        "Windows blocked direct Ethernet. Retrying automatically."
                    } else {
                        "Windows blocked internet access on this adapter."
                    })
                } else {
                    None
                };
                let set_note_status =
                    action || push_sharing || push_ready || first_tick || push_egress;

                last_ui = Some(next_ui);
                if weak
                    .upgrade_in_event_loop(move |ui| {
                        ui.set_health(health.into());
                        if ok && let Some(enabled) = approval_change {
                            ui.set_require_approval(enabled);
                        }
                        if push_held {
                            ui.set_held(held_v);
                        }
                        if push_restricted {
                            ui.set_restricted(restricted_v);
                        }
                        if push_npcap {
                            ui.set_npcap(npcap_v);
                        }
                        if let Some(lan) = lan_v {
                            ui.set_lan_address(lan.0.into());
                            ui.set_lan_network(lan.1.into());
                            ui.set_lan_mask(lan.2.into());
                        }
                        if let Some(dhcp) = dhcp_v {
                            ui.set_dhcp_provider(dhcp.into());
                        }
                        if action {
                            ui.set_restoring(false);
                            ui.set_busy(false);
                        }
                        if let Some(error) = problem {
                            if corporate_test_action {
                                ui.set_corp_status(error.as_str().into());
                            }
                            ui.set_note(error.into());
                            if !active && !ui.window().is_visible() {
                                let _ = ui.show();
                                ui.set_window_active(true);
                            }
                        } else if set_note_status {
                            let msg = if let Some(warning) = egress_blocked_note {
                                warning
                            } else if saved_band.is_some() && ok {
                                "Settings saved"
                            } else if corporate_test_action && ok {
                                "Corporate test complete"
                            } else if active {
                                "Sharing enabled"
                            } else {
                                "Ready"
                            };
                            ui.set_note(msg.into());
                        }
                        if let Some((
                            running,
                            enforced,
                            counts,
                            dns,
                            discovery,
                            dcs,
                            dns_conflicts,
                            overlap,
                            dns_error,
                            rules_rejected,
                            route_warning,
                        )) = corp_v
                        {
                            if corporate_test_action && ok {
                                let summary = if dns_conflicts == "Detected" {
                                    "Test failed: conflicting DNS listener detected".to_string()
                                } else if overlap == "Detected" {
                                    "Test failed: subnet overlap detected".to_string()
                                } else {
                                    format!("DNS {dns} · SRV {discovery} · {dcs}")
                                };
                                ui.set_corp_status(summary.into());
                            }
                            ui.set_corp_running(running);
                            ui.set_corp_enforced(enforced);
                            ui.set_corp_corporate_count(counts.0 as i32);
                            ui.set_corp_internet_count(counts.1 as i32);
                            ui.set_corp_blocked_count(counts.2 as i32);
                            let short_dns_error = dns_error
                                .split(" (")
                                .next()
                                .unwrap_or(dns_error.as_str())
                                .to_string();
                            ui.set_corp_dns_status(
                                if dns == "Unreachable" && !dns_error.is_empty() {
                                    format!("Unreachable: {short_dns_error}").into()
                                } else {
                                    dns.into()
                                },
                            );
                            ui.set_corp_dns_error(dns_error.into());
                            ui.set_corp_discovery_status(discovery.into());
                            ui.set_corp_dc_status(dcs.into());
                            ui.set_corp_dns_conflicts(dns_conflicts.into());
                            ui.set_corp_subnet_overlap(overlap.into());
                            ui.set_corp_rules_rejected(rules_rejected);
                            ui.set_corp_route_warning(route_warning);
                        }
                        if let Some(saved) = saved_v {
                            let list: Vec<crate::SavedDevice> = saved
                                .iter()
                                .map(|rule| crate::SavedDevice {
                                    mac: rule.mac.as_str().into(),
                                    label: rule.label.as_str().into(),
                                })
                                .collect();
                            ui.set_saved_devices(slint::ModelRc::from(list.as_slice()));
                            if list.is_empty() {
                                ui.set_saved_open(false);
                            }
                        }
                        if let Some(devices) = clients_v {
                            let list: Vec<crate::Client> = devices
                                .iter()
                                .map(|d| crate::Client {
                                    ip: d.ip.as_str().into(),
                                    mac: d.mac.as_str().into(),
                                    rate: d.rate,
                                    access: d.access,
                                    name: d.name.as_str().into(),
                                    speed: d.speed.as_str().into(),
                                    usage: d.usage.as_str().into(),
                                    up: d.limits.up as i32,
                                    down: d.limits.down as i32,
                                    quota: d.limits.quota_mb as i32,
                                    from_hour: d.limits.from_utc as i32,
                                    until_hour: d.limits.until_utc as i32,
                                })
                                .collect();
                            if !list.iter().any(|d| d.mac == ui.get_selected()) {
                                ui.set_selected("".into());
                                ui.set_limits_for("".into());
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
                        if let Some(ssid) = ssid_v {
                            ui.set_ssid(ssid.into());
                            if has_state {
                                ui.invoke_save_prefs();
                            }
                        }
                        if let Some(password) = password_v {
                            ui.set_password(password.into());
                        }
                        if push_direct {
                            ui.set_direct(direct_v);
                        }
                        if let Some(radio) = radio_v {
                            ui.set_radio(radio.into());
                        }
                        if let Some(live_source) = live_source_v {
                            ui.set_live_source(live_source.into());
                        }
                        if let Some(info) = info_v {
                            ui.set_info(info.into());
                        }
                        if push_band {
                            ui.set_band(band_v);
                        }
                        if has_state
                            && let Some((n, mobile, keep)) = saved_band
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
                    })
                    .is_err()
                {
                    break;
                }
            }
            // Apply scheduling after the first snapshot has populated ready, sharing and credentials.
            if let Some(Command::Power(next)) = scheduled {
                let _ = weak.upgrade_in_event_loop(move |ui| {
                    if !ui.get_busy()
                        && ui.get_sharing() != next
                        && ui.get_admin()
                        && (!next || ui.get_ready())
                    {
                        ui.invoke_power(next);
                    }
                });
            }
            if active || scheduled.is_some() || !automation.permits_recovery() {
                retry_at = None;
            }
            if retry_at.is_some_and(|t| t <= std::time::Instant::now()) && !active {
                retry_at = None;
                let _ = weak.upgrade_in_event_loop(|ui| {
                    if !ui.get_busy() && !ui.get_sharing() && ui.get_admin() {
                        ui.invoke_repair();
                    }
                });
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
                command = match rx.recv_timeout(Duration::from_secs(if active {
                    2
                } else if state.is_none() || retry_at.is_some() {
                    4
                } else {
                    15
                })) {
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
            && let Err(error) = e.apply(Command::Power(false))
        {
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
        drop(engine);
        timing("Shutdown complete");
    });
    (send, thread)
}
