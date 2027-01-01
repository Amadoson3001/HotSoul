#![windows_subsystem = "windows"]
mod config;
mod diagnostics;
#[cfg(any(target_os = "linux", test))]
mod linux;
mod names;
#[cfg(windows)]
mod platform;
mod portable;
mod qr;
#[cfg(windows)]
use platform::{network, tray, verify};
use slint::{
    ComponentHandle, LogicalSize, Model, ModelRc, SharedString, Timer, TimerMode, VecModel,
};
use std::time::{Duration, Instant};
slint::slint! { #[edition = "1.19"] export { Dashboard, Client, UplinkInfo, Portable, ApprovedResourceRow, SavedDevice } from "ui/dashboard.slint"; }

const COMPACT_W: f32 = 376.0;
const WINDOW_H: f32 = 640.0;
mod traffic;
use traffic::TrafficGraph;

#[derive(Clone, Copy)]
struct DragOrigin {
    cursor_x: i32,
    cursor_y: i32,
    win_x: i32,
    win_y: i32,
}

#[cfg(windows)]
fn cursor_pos() -> Option<(i32, i32)> {
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;
    let mut pt = POINT { x: 0, y: 0 };
    if unsafe { GetCursorPos(&mut pt) } != 0 {
        Some((pt.x, pt.y))
    } else {
        None
    }
}
#[cfg(not(windows))]
fn cursor_pos() -> Option<(i32, i32)> {
    None
}

#[cfg(windows)]
fn copy_to_clipboard(owner: windows_sys::Win32::Foundation::HWND, text: &str) -> bool {
    use std::ffi::c_void;
    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn OpenClipboard(hwnd: *mut c_void) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(format: u32, mem: *mut c_void) -> *mut c_void;
        fn CloseClipboard() -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
        fn GlobalLock(mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(mem: *mut c_void) -> i32;
        fn GlobalFree(mem: *mut c_void) -> *mut c_void;
    }
    if text.is_empty() || text.contains('\0') {
        return false;
    }
    let data: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let hmem = GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of_val(data.as_slice()));
        if hmem.is_null() {
            return false;
        }
        let dst = GlobalLock(hmem).cast::<u16>();
        if dst.is_null() {
            GlobalFree(hmem);
            return false;
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        GlobalUnlock(hmem);
        let copied = if OpenClipboard(owner) != 0 {
            let ok = EmptyClipboard() != 0 && !SetClipboardData(CF_UNICODETEXT, hmem).is_null();
            CloseClipboard();
            ok
        } else {
            false
        };
        if !copied {
            GlobalFree(hmem);
        }
        copied
    }
}

fn validate_credentials(name: &str, pass: &str) -> &'static str {
    if name.trim().is_empty() || name.len() > 32 || name.chars().any(char::is_control) {
        "Use 1–32 bytes with no control characters."
    } else if !(8..=63).contains(&pass.len()) || !pass.bytes().all(|b| (32..127).contains(&b)) {
        "Use 8–63 printable ASCII characters."
    } else {
        ""
    }
}

#[cfg(windows)]
struct CounterTracker {
    index: u32,
    name: String,
    ticks_since_scan: u8,
}
#[cfg(windows)]
impl CounterTracker {
    fn new() -> Self {
        Self {
            index: 0,
            name: String::new(),
            ticks_since_scan: 15,
        }
    }
    fn scan() -> Option<(u32, u64, u64, String)> {
        use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2};
        let mut table = std::ptr::null_mut();
        // The OS owns the variable-length table until FreeMibTable. Copy only scalar counters.
        unsafe {
            if GetIfTable2(&mut table) != 0 || table.is_null() {
                return None;
            }
            let rows =
                std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            let result = rows
                .iter()
                .filter(|r| {
                    r.OperStatus == 1
                        && matches!(r.Type, 6 | 71)
                        && !platform::adapter::is_wifi_direct(&r.Description)
                })
                .min_by_key(|r| {
                    (
                        r.InterfaceAndOperStatusFlags._bitfield & 1 == 0,
                        r.Type,
                        r.InterfaceIndex,
                    )
                })
                .map(|r| {
                    (
                        r.InterfaceIndex,
                        r.InOctets,
                        r.OutOctets,
                        String::from_utf16_lossy(
                            r.Alias.split(|c| *c == 0).next().unwrap_or_default(),
                        ),
                    )
                });
            FreeMibTable(table.cast());
            result
        }
    }
    fn poll(&mut self, hotspot_idx: u32, prefer_hotspot: bool) -> Option<(u32, u64, u64, &str)> {
        use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
        if prefer_hotspot {
            if hotspot_idx == 0 {
                return None;
            }
            let mut row = MIB_IF_ROW2 {
                InterfaceIndex: hotspot_idx,
                ..Default::default()
            };
            if unsafe { GetIfEntry2(&mut row) } == 0 && row.OperStatus == 1 {
                // Swap directions: bytes leaving the AP are client downloads.
                return Some((hotspot_idx, row.OutOctets, row.InOctets, "Hotspot"));
            }
            return None;
        }
        if self.index != 0 && self.ticks_since_scan < 15 {
            self.ticks_since_scan += 1;
            let mut row = MIB_IF_ROW2 {
                InterfaceIndex: self.index,
                ..Default::default()
            };
            if unsafe { GetIfEntry2(&mut row) } == 0 && row.OperStatus == 1 {
                return Some((self.index, row.InOctets, row.OutOctets, &self.name));
            }
        }
        self.ticks_since_scan = 0;
        let (idx, rx, tx, name) = Self::scan()?;
        self.index = idx;
        self.name = name;
        Some((idx, rx, tx, &self.name))
    }
}
#[cfg(not(windows))]
struct CounterTracker;
#[cfg(not(windows))]
impl CounterTracker {
    fn new() -> Self {
        Self
    }
    fn poll(&mut self, _: u32, _: bool) -> Option<(u32, u64, u64, &str)> {
        None
    }
}

#[inline]
fn speed_key(n: f32) -> i32 {
    if n < 1.0 {
        (n * 1000.0).round() as i32
    } else {
        10_000 + (n * 10.0).round() as i32
    }
}

fn unit(n: f32) -> slint::SharedString {
    if n < 1.0 { "Kbps" } else { "Mbps" }.into()
}

fn readout(n: f32) -> slint::SharedString {
    if n < 1.0 {
        format!("{:.0}", n * 1000.0).into()
    } else {
        format!("{n:.1}").into()
    }
}

fn speed(n: f32) -> slint::SharedString {
    format!("{} {}", readout(n), unit(n)).into()
}

fn set_sources(ui: &Dashboard, mut profiles: Vec<UplinkInfo>, best: &str) {
    let mut automatic = UplinkInfo {
        name: "Automatic".into(),
        label: "Automatic".into(),
        kind: "auto".into(),
        ..Default::default()
    };
    if let Some(active) = profiles.iter().find(|p| p.name == best) {
        automatic.address = active.address.clone();
    }
    profiles.insert(0, automatic);
    ui.set_active_source(best.into());
    ui.set_uplinks(slint::ModelRc::from(profiles.as_slice()));
}

fn sample_sources() -> Vec<UplinkInfo> {
    [
        ("CloudflareWARP", "Cloudflare WARP", "warp", "192.0.2.9"),
        ("Wi-Fi", "Wi-Fi", "wifi", "192.0.2.17"),
        ("Ethernet", "Ethernet", "ethernet", "192.0.2.24"),
        ("VMnet1", "VMware VMnet1", "virtual", "192.0.2.40"),
        ("VMnet8", "VMware VMnet8", "virtual", "192.0.2.41"),
    ]
    .into_iter()
    .map(|(name, label, kind, ip)| UplinkInfo {
        name: name.into(),
        label: label.into(),
        kind: kind.into(),
        address: ip.into(),
        gateway: "192.0.2.1".into(),
    })
    .collect()
}

type CounterSample = (u32, u64, u64, String);

// A requested hotspot view never falls back to PC counters: if the hotspot
// adapter cannot be read, the dashboard must report it as unavailable instead
// of labelling PC traffic as hotspot traffic.
fn select_traffic_source(
    wants_hotspot: bool,
    hotspot: Option<(u32, u64, u64)>,
    poll_pc: impl FnOnce() -> Option<CounterSample>,
) -> (Option<CounterSample>, bool) {
    if wants_hotspot {
        match hotspot {
            Some((id, rx, tx)) => (Some((id, rx, tx, "Hotspot".to_string())), true),
            None => (None, false),
        }
    } else {
        (poll_pc(), false)
    }
}

fn click(ui: &Dashboard, x: f32, y: f32) {
    use slint::platform::{PointerEventButton, WindowEvent};
    let position = slint::LogicalPosition::new(x, y);
    let button = PointerEventButton::Left;
    ui.window()
        .dispatch_event(WindowEvent::PointerPressed { position, button });
    ui.window()
        .dispatch_event(WindowEvent::PointerReleased { position, button });
}

fn click_hotspot_switch(ui: &Dashboard) {
    click(ui, 324., 157.);
}

fn split_list(raw: &str) -> impl Iterator<Item = &str> {
    raw.split([',', ';', ' ', '\t', '\r', '\n'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn parse_ip_list(raw: &str, label: &str) -> Result<Vec<std::net::Ipv4Addr>, String> {
    split_list(raw)
        .map(|value| {
            value
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| format!("Invalid {label} address: {value}"))
        })
        .collect()
}

fn parse_approved_rows(
    rows: &[(String, String)],
) -> Result<Vec<hotsoul_core::corporate::ApprovedResource>, String> {
    let mut approved_resources = Vec::new();
    for (network_raw, ports_raw) in rows {
        let network_raw = network_raw.trim();
        let ports_raw = ports_raw.trim();
        if network_raw.is_empty() && ports_raw.is_empty() {
            continue;
        }
        if network_raw.is_empty() {
            return Err("Approved resource needs a network in CIDR notation.".to_string());
        }
        let network = network_raw.parse::<hotsoul_core::corporate::Ipv4Network>()?;
        let mut ports = Vec::new();
        for part in ports_raw.split(['+', ',', ';', ' ', '\t', ':']) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let port: u16 = part
                .parse()
                .map_err(|_| format!("Invalid approved resource port: {part}"))?;
            if port == 0 {
                return Err("Approved resource ports must be 1-65535.".to_string());
            }
            ports.push(port);
        }
        approved_resources.push(hotsoul_core::corporate::ApprovedResource::new(
            network, ports,
        ));
    }
    Ok(approved_resources)
}

#[allow(clippy::too_many_arguments)]
fn corporate_from_fields(
    domain: &str,
    dns_rows: &[String],
    dcs: &str,
    protected: &str,
    internet_dns: &str,
    approved_rows: &[(String, String)],
    rpc_start: &str,
    rpc_end: &str,
    public_dns: bool,
    default_blocked: bool,
    protect_internal: bool,
    prevent_guest: bool,
    stop_on_failure: bool,
) -> Result<hotsoul_core::corporate::CorporateConfig, String> {
    let mut dns_servers = Vec::new();
    for raw in dns_rows {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        let address = value
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| format!("Invalid corporate DNS address: {value}"))?;
        if !dns_servers.contains(&address) {
            dns_servers.push(address);
        }
    }
    let domain_controllers = parse_ip_list(dcs, "domain controller")?;
    let protected_networks = split_list(protected)
        .map(|value| value.parse::<hotsoul_core::corporate::Ipv4Network>())
        .collect::<Result<Vec<_>, _>>()?;
    let internet_dns = parse_ip_list(internet_dns, "internet-only DNS")?;
    let approved_resources = parse_approved_rows(approved_rows)?;
    let dynamic_rpc_start = rpc_start
        .trim()
        .parse::<u16>()
        .map_err(|_| "Dynamic RPC start port must be 1024-65535.".to_string())?;
    let dynamic_rpc_end = rpc_end
        .trim()
        .parse::<u16>()
        .map_err(|_| "Dynamic RPC end port must be 1024-65535.".to_string())?;
    if dynamic_rpc_start < 1024 || dynamic_rpc_end < dynamic_rpc_start || dynamic_rpc_end == 0 {
        return Err("Dynamic RPC range must be 1024-65535 with start no higher than end.".into());
    }
    let config = hotsoul_core::corporate::CorporateConfig {
        domain: domain.trim().trim_end_matches('.').to_ascii_lowercase(),
        dns_servers,
        domain_controllers,
        protected_networks,
        internet_dns,
        approved_resources,
        dynamic_rpc_start,
        dynamic_rpc_end,
        default_access: hotsoul_core::corporate::CorporateAccess::InternetOnly,
        default_blocked,
        warp_internet: false,
        corporate_public_dns: public_dns,
        protect_internal_networks: protect_internal,
        prevent_guest_corporate_dns: prevent_guest,
        stop_on_enforcement_failure: stop_on_failure,
    };
    config.validate()?;
    Ok(config)
}

fn corporate_from_ui(u: &Dashboard) -> Result<hotsoul_core::corporate::CorporateConfig, String> {
    let dns_rows: Vec<String> = u
        .get_corp_dns_list()
        .iter()
        .map(|value| value.to_string())
        .collect();
    let approved_rows: Vec<(String, String)> = u
        .get_corp_approved_list()
        .iter()
        .map(|row| (row.network.to_string(), row.ports.to_string()))
        .collect();
    let mut config = corporate_from_fields(
        u.get_corp_domain().as_str(),
        &dns_rows,
        u.get_corp_dcs().as_str(),
        u.get_corp_protected().as_str(),
        u.get_corp_internet_dns().as_str(),
        &approved_rows,
        u.get_corp_rpc_start().as_str(),
        u.get_corp_rpc_end().as_str(),
        u.get_corp_public_dns(),
        u.get_corp_default_blocked(),
        u.get_corp_protect_internal(),
        u.get_corp_prevent_guest_dns(),
        u.get_corp_stop_on_failure(),
    )?;
    config.warp_internet = u.get_corp_warp_internet();
    Ok(config)
}

fn set_corporate_fields(ui: &Dashboard, config: &hotsoul_core::corporate::CorporateConfig) {
    ui.set_corp_domain(config.domain.clone().into());
    let dns_rows: Vec<SharedString> = config
        .dns_servers
        .iter()
        .map(|address| address.to_string().into())
        .collect();
    ui.set_corp_dns_list(ModelRc::new(VecModel::from(dns_rows)));
    ui.set_corp_dcs(
        config
            .domain_controllers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
            .into(),
    );
    ui.set_corp_protected(
        config
            .protected_networks
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
            .into(),
    );
    ui.set_corp_internet_dns(
        config
            .internet_dns
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
            .into(),
    );
    let approved_rows: Vec<ApprovedResourceRow> = config
        .approved_resources
        .iter()
        .map(|resource| ApprovedResourceRow {
            network: resource.network.to_string().into(),
            ports: resource
                .ports
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("+")
                .into(),
        })
        .collect();
    ui.set_corp_approved_list(ModelRc::new(VecModel::from(approved_rows)));
    ui.set_corp_rpc_start(config.dynamic_rpc_start.to_string().into());
    ui.set_corp_rpc_end(config.dynamic_rpc_end.to_string().into());
    ui.set_corp_warp_internet(config.warp_internet);
    ui.set_corp_public_dns(config.corporate_public_dns);
    ui.set_corp_default_blocked(config.default_blocked);
    ui.set_corp_protect_internal(config.protect_internal_networks);
    ui.set_corp_prevent_guest_dns(config.prevent_guest_corporate_dns);
    ui.set_corp_stop_on_failure(config.stop_on_enforcement_failure);
}

fn bind_corporate_list_editing(ui: &Dashboard) {
    let weak = ui.as_weak();
    ui.on_corp_dns_add(move || {
        let Some(u) = weak.upgrade() else { return };
        let model = u.get_corp_dns_list();
        if let Some(rows) = model.as_any().downcast_ref::<VecModel<SharedString>>() {
            rows.push(SharedString::new());
        } else {
            let mut items: Vec<SharedString> = model.iter().collect();
            items.push(SharedString::new());
            u.set_corp_dns_list(ModelRc::new(VecModel::from(items)));
        }
    });
    let weak = ui.as_weak();
    ui.on_corp_dns_remove(move |index| {
        let Some(u) = weak.upgrade() else { return };
        if index < 0 {
            return;
        }
        let index = index as usize;
        let model = u.get_corp_dns_list();
        if let Some(rows) = model.as_any().downcast_ref::<VecModel<SharedString>>() {
            if index < rows.row_count() {
                let _ = rows.remove(index);
            }
        } else {
            let mut items: Vec<SharedString> = model.iter().collect();
            if index < items.len() {
                items.remove(index);
                u.set_corp_dns_list(ModelRc::new(VecModel::from(items)));
            }
        }
    });
    let weak = ui.as_weak();
    ui.on_corp_dns_edit(move |index, value| {
        let Some(u) = weak.upgrade() else { return };
        if index < 0 {
            return;
        }
        let index = index as usize;
        let model = u.get_corp_dns_list();
        if let Some(rows) = model.as_any().downcast_ref::<VecModel<SharedString>>() {
            if index < rows.row_count() {
                rows.set_row_data(index, value);
            }
        } else {
            let mut items: Vec<SharedString> = model.iter().collect();
            if let Some(slot) = items.get_mut(index) {
                *slot = value;
                u.set_corp_dns_list(ModelRc::new(VecModel::from(items)));
            }
        }
    });
    let weak = ui.as_weak();
    ui.on_corp_approved_add(move || {
        let Some(u) = weak.upgrade() else { return };
        let row = ApprovedResourceRow {
            network: SharedString::new(),
            ports: SharedString::new(),
        };
        let model = u.get_corp_approved_list();
        if let Some(rows) = model
            .as_any()
            .downcast_ref::<VecModel<ApprovedResourceRow>>()
        {
            rows.push(row);
        } else {
            let mut items: Vec<ApprovedResourceRow> = model.iter().collect();
            items.push(row);
            u.set_corp_approved_list(ModelRc::new(VecModel::from(items)));
        }
    });
    let weak = ui.as_weak();
    ui.on_corp_approved_remove(move |index| {
        let Some(u) = weak.upgrade() else { return };
        if index < 0 {
            return;
        }
        let index = index as usize;
        let model = u.get_corp_approved_list();
        if let Some(rows) = model
            .as_any()
            .downcast_ref::<VecModel<ApprovedResourceRow>>()
        {
            if index < rows.row_count() {
                let _ = rows.remove(index);
            }
        } else {
            let mut items: Vec<ApprovedResourceRow> = model.iter().collect();
            if index < items.len() {
                items.remove(index);
                u.set_corp_approved_list(ModelRc::new(VecModel::from(items)));
            }
        }
    });
    let weak = ui.as_weak();
    ui.on_corp_approved_network_edit(move |index, value| {
        let Some(u) = weak.upgrade() else { return };
        if index < 0 {
            return;
        }
        let index = index as usize;
        let model = u.get_corp_approved_list();
        if let Some(rows) = model
            .as_any()
            .downcast_ref::<VecModel<ApprovedResourceRow>>()
        {
            if let Some(mut row) = rows.row_data(index) {
                row.network = value;
                rows.set_row_data(index, row);
            }
        } else {
            let mut items: Vec<ApprovedResourceRow> = model.iter().collect();
            if let Some(row) = items.get_mut(index) {
                row.network = value;
                u.set_corp_approved_list(ModelRc::new(VecModel::from(items)));
            }
        }
    });
    let weak = ui.as_weak();
    ui.on_corp_approved_ports_edit(move |index, value| {
        let Some(u) = weak.upgrade() else { return };
        if index < 0 {
            return;
        }
        let index = index as usize;
        let model = u.get_corp_approved_list();
        if let Some(rows) = model
            .as_any()
            .downcast_ref::<VecModel<ApprovedResourceRow>>()
        {
            if let Some(mut row) = rows.row_data(index) {
                row.ports = value;
                rows.set_row_data(index, row);
            }
        } else {
            let mut items: Vec<ApprovedResourceRow> = model.iter().collect();
            if let Some(row) = items.get_mut(index) {
                row.ports = value;
                u.set_corp_approved_list(ModelRc::new(VecModel::from(items)));
            }
        }
    });
}

fn snapshot(ui: &impl ComponentHandle, path: &str) {
    // Only sample-data checks take snapshots. A failed write must fail the check.
    slint::platform::update_timers_and_animations();
    let buf = ui.window().take_snapshot().expect("capture UI check");
    let file = std::fs::File::create(diagnostics::path(path)).expect("create UI snapshot");
    let mut encoder = png::Encoder::new(file, buf.width(), buf.height());
    encoder.set_color(png::ColorType::Rgba);
    let mut writer = encoder.write_header().expect("write snapshot header");
    writer
        .write_image_data(buf.as_bytes())
        .expect("write snapshot data");
    writer.finish().expect("finish snapshot");
}

fn main() -> Result<(), slint::PlatformError> {
    let result = run();
    #[cfg(windows)]
    if let Err(error) = &result {
        let message =
            format!("HotSoul could not open its window. Check the display settings.\n\n{error}");
        let _ = std::fs::write(diagnostics::path("startup.log"), &message);
        if !std::env::args().any(|a| a == "--check") {
            use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MessageBoxW};
            let text: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    text.as_ptr(),
                    windows_sys::w!("HotSoul"),
                    MB_ICONERROR,
                );
            }
        }
    }
    result
}

#[cfg(windows)]
fn work_area() -> Option<(i32, i32, i32, i32)> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SPI_GETWORKAREA, SystemParametersInfoW};
    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    let mut rect = Rect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let ok = unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut rect).cast(), 0) };
    (ok != 0 && rect.right > rect.left && rect.bottom > rect.top).then_some((
        rect.left,
        rect.top,
        rect.right,
        rect.bottom,
    ))
}

fn resolve_data_directory(
    args: &[String],
    interactive_user_directory: Option<&std::path::Path>,
    local_app_data: Option<&std::path::Path>,
) -> Option<std::path::PathBuf> {
    if let Some(directory) = args.iter().find_map(|arg| arg.strip_prefix("--data-dir=")) {
        let directory = directory.trim_matches('"');
        if !directory.is_empty() && std::path::Path::new(directory).is_absolute() {
            return Some(std::path::PathBuf::from(directory));
        }
    }
    let interactive = interactive_user_directory?;
    let current = local_app_data.map(|root| root.join("HotSoul"));
    (current.as_deref() != Some(interactive)).then(|| interactive.to_path_buf())
}

fn run() -> Result<(), slint::PlatformError> {
    let args: Vec<String> = std::env::args().collect();
    // If HotSoul was launched as a different elevated admin account, use the
    // interactive desktop user's settings/rules directory unless --data-dir
    // was explicitly passed by the launcher.
    #[cfg(windows)]
    let interactive_user_directory = platform::adapter::interactive_user_data_directory();
    #[cfg(not(windows))]
    let interactive_user_directory: Option<std::path::PathBuf> = None;
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from);
    if let Some(directory) = resolve_data_directory(
        &args,
        interactive_user_directory.as_deref(),
        local_app_data.as_deref(),
    ) {
        hotsoul_core::corporate::set_default_directory(directory);
    }
    if std::env::args().nth(1).as_deref() == Some("--core-check") {
        let Some(report) = hotsoul_core::self_check() else {
            std::process::exit(1)
        };
        if std::fs::write(diagnostics::path("core-check.log"), report).is_err() {
            std::process::exit(2);
        }
        return Ok(());
    }
    #[cfg(windows)]
    if let Some(arg) = std::env::args()
        .nth(1)
        .filter(|a| matches!(a.as_str(), "--wifi-check" | "--warp-check"))
    {
        if network::router_check(arg == "--warp-check").is_err() {
            std::process::exit(1);
        }
        return Ok(());
    }
    #[cfg(windows)]
    if let Some(arg) = std::env::args()
        .nth(1)
        .filter(|x| x == "--probe" || x == "--cycle")
    {
        if let Err(e) = network::probe(arg == "--cycle") {
            let _ = std::fs::write(
                diagnostics::path("network-check.log"),
                format!("Failed: {e}"),
            );
            std::process::exit(1)
        }
        return Ok(());
    }
    #[cfg(windows)]
    if let Some(arg) = std::env::args()
        .nth(1)
        .filter(|x| matches!(x.as_str(), "--start-check" | "--client-check"))
    {
        verify::execute(&arg);
        return Ok(());
    }
    let checking = std::env::args().any(|arg| arg == "--check");
    if std::env::args().any(|arg| arg == "--portable") || (!cfg!(windows) && !checking) {
        return portable::run(checking);
    }
    let started = Instant::now();
    let ui = Dashboard::new()?;
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::*;
        let mut light = 0u32;
        let mut bytes = 4;
        if unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                windows_sys::w!(
                    "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"
                ),
                windows_sys::w!("AppsUseLightTheme"),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&raw mut light).cast(),
                &mut bytes,
            )
        } == 0
        {
            ui.set_system_light(light != 0);
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
        };
        let mut animate = 1i32;
        // SAFETY: SPI_GETCLIENTAREAANIMATION writes one BOOL.
        unsafe {
            SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut animate).cast(), 0);
        }
        ui.set_reduced_motion(
            animate == 0 || (checking && std::env::args().any(|arg| arg == "--still")),
        );
    }
    names::bind(&ui, checking);
    #[cfg(windows)]
    ui.on_generate_password(|| {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                provider: *mut std::ffi::c_void,
                buf: *mut u8,
                len: u32,
                flags: u32,
            ) -> i32;
        }
        let mut data = [0u8; 20];
        let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
        if unsafe { BCryptGenRandom(std::ptr::null_mut(), data.as_mut_ptr(), 20, 2) } != 0 {
            return "".into();
        }
        data.into_iter()
            .map(|b| alphabet[(b & 63) as usize] as char)
            .collect::<String>()
            .into()
    });
    let report = ui.as_weak();
    ui.on_copy_report(move ||{
        let Some(u)=report.upgrade() else {return false};
        let text=format!("HotSoul {}\nAdmin {} / Npcap {} / ICS restricted {}\nSharing {} / Direct {} / Router {} / Corporate {}\nHealth {} / DHCP {} / Uptime {} seconds\nCorporate running {} / Windows filters installed {} / DNS {} / discovery {} / DCs {} / DNS isolation and IPv6 protection unverified\nCorporate saved rules rejected {} / route warning {} / DNS error {}\nCorporate DNS listener conflicts {} / subnet overlap {}\nCorporate devices {} / internet-only {} / blocked {}\n{}",
            env!("CARGO_PKG_VERSION"),u.get_admin(),u.get_npcap(),u.get_restricted(),u.get_sharing(),u.get_direct(),u.get_custom(),u.get_corporate(),u.get_health(),u.get_dhcp_provider(),u.get_uptime(),
            u.get_corp_running(),u.get_corp_enforced(),u.get_corp_dns_status(),u.get_corp_discovery_status(),u.get_corp_dc_status(),
            u.get_corp_rules_rejected(),u.get_corp_route_warning(),u.get_corp_dns_error(),
            u.get_corp_dns_conflicts(),u.get_corp_subnet_overlap(),
            u.get_corp_corporate_count(),u.get_corp_internet_count(),u.get_corp_blocked_count(),u.get_session());
        u.invoke_copy_text(text.into())
    });
    ui.on_source_index(|name, profiles| {
        use slint::Model;
        profiles
            .iter()
            .position(|p| p.name == name)
            .map_or(-1, |index| index as i32)
    });
    ui.on_find_uplink(|name, profiles| {
        use slint::Model;
        profiles.iter().find(|p| p.name == name).unwrap_or_default()
    });
    let weak = ui.as_weak();
    ui.on_validate(|name, pass| validate_credentials(&name, &pass).into());
    ui.on_number(|value, max| {
        value
            .parse::<i32>()
            .ok()
            .filter(|n| (0..=max).contains(n))
            .unwrap_or(-1)
    });
    ui.on_text_len(|text| text.chars().count() as i32);
    ui.on_validate_dhcp(|a, b, h, d| {
        match hotsoul_core::lease::Pool::parse(a.as_str(), b.as_str(), h.as_str(), d.as_str()) {
            Ok(_) => "".into(),
            Err(e) => e.to_string().into(),
        }
    });
    ui.on_minimize(move || {
        if let Some(u) = weak.upgrade() {
            u.window().set_minimized(true);
        }
    });
    #[cfg(windows)]
    ui.on_copy_text(|text| {
        let mut hwnd =
            unsafe { windows_sys::Win32::UI::Input::KeyboardAndMouse::GetActiveWindow() };
        if hwnd.is_null() {
            hwnd = unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow() };
        }
        copy_to_clipboard(hwnd, &text)
    });
    let weak_qr = ui.as_weak();
    let qr_cache: std::rc::Rc<std::cell::RefCell<Option<(String, String)>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    ui.on_refresh_qr(move || {
        let Some(u) = weak_qr.upgrade() else { return };
        let ssid = u.get_ssid();
        let password = u.get_password();
        let mut cache = qr_cache.borrow_mut();
        if cache
            .as_ref()
            .is_some_and(|(s, p)| s == ssid.as_str() && p == password.as_str())
        {
            return;
        }
        u.set_qr_image(qr::wifi_qr_image(ssid.as_str(), password.as_str(), 180));
        *cache = Some((ssid.to_string(), password.to_string()));
    });
    ui.on_cancel_start(|| {
        #[cfg(windows)]
        network::CANCEL_START.store(true, std::sync::atomic::Ordering::Release);
    });
    #[cfg(windows)]
    let tray = tray::Tray::new(&ui).map(std::rc::Rc::new);
    #[cfg(windows)]
    let has_tray = tray.is_some();
    #[cfg(not(windows))]
    let has_tray = false;
    let close = move |ui: &Dashboard| {
        ui.invoke_save_prefs();
        if ui.get_sharing() || ui.get_busy() {
            if has_tray && ui.hide().is_ok() {
                ui.set_window_active(false);
            } else {
                ui.window().set_minimized(true);
            }
        } else {
            let _ = slint::quit_event_loop();
        }
    };
    let weak = ui.as_weak();
    ui.on_exit(move || {
        if let Some(u) = weak.upgrade() {
            close(&u);
        }
    });
    let weak = ui.as_weak();
    ui.window().on_close_requested(move || {
        if let Some(u) = weak.upgrade() {
            close(&u);
        }
        slint::CloseRequestResponse::KeepWindowShown
    });
    let drag_state = std::rc::Rc::new(std::cell::Cell::new(None::<DragOrigin>));
    let weak = ui.as_weak();
    let ds = drag_state.clone();
    ui.on_drag_start(move || {
        if let (Some(u), Some((cx, cy))) = (weak.upgrade(), cursor_pos()) {
            let p = u.window().position();
            ds.set(Some(DragOrigin {
                cursor_x: cx,
                cursor_y: cy,
                win_x: p.x,
                win_y: p.y,
            }));
        }
    });
    let weak = ui.as_weak();
    let ds = drag_state.clone();
    ui.on_drag_move(move || {
        if let (Some(u), Some(origin), Some((cx, cy))) = (weak.upgrade(), ds.get(), cursor_pos()) {
            u.window().set_position(slint::PhysicalPosition::new(
                origin.win_x + (cx - origin.cursor_x),
                origin.win_y + (cy - origin.cursor_y),
            ));
        }
    });
    ui.on_drag_end(move || {
        drag_state.set(None);
    });
    let weak = ui.as_weak();
    let last_saved_cfg: std::rc::Rc<std::cell::RefCell<Option<config::Config>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    if !checking {
        let cfg = config::Config::load();
        ui.set_choice(cfg.choice.clone().into());
        ui.set_theme(cfg.theme);
        ui.set_custom(cfg.custom);
        ui.set_corporate(cfg.corporate);
        ui.set_windows_dhcp(cfg.windows_dhcp);
        ui.set_mobile(cfg.mobile);
        ui.set_target_band(cfg.target_band);
        ui.set_keep_band(cfg.keep_band);
        ui.set_first(cfg.first.clone().into());
        ui.set_last(cfg.last.clone().into());
        ui.set_hours(cfg.hours.clone().into());
        ui.set_dns(cfg.dns.clone().into());
        ui.set_hotspot_graph(cfg.prefer_hotspot_graph);
        if !cfg.last_ssid.is_empty() {
            ui.set_ssid(cfg.last_ssid.clone().into());
        }
        ui.set_corp_internet_dns(cfg.dns.clone().into());
        match hotsoul_core::corporate::CorporateConfig::load() {
            Ok(config) => {
                set_corporate_fields(&ui, &config);
                #[cfg(windows)]
                if let Err(error) = platform::policies::CorporateRules::load(&config.domain) {
                    ui.set_corp_rules_rejected(true);
                    ui.set_corp_status(
                        "Saved corporate rules invalid. Internet-only defaults apply.".into(),
                    );
                    diagnostics::append_log(
                        "corporate.log",
                        &format!("startup rejected saved corporate rules: {error}"),
                    );
                }
            }
            Err(error) => {
                if hotsoul_core::corporate::CorporateConfig::path().exists() {
                    ui.set_corp_status(
                        format!("Saved corporate configuration invalid: {error}").into(),
                    );
                    diagnostics::append_log(
                        "corporate.log",
                        &format!("startup rejected saved corporate configuration: {error}"),
                    );
                }
            }
        }
        *last_saved_cfg.borrow_mut() = Some(cfg);
    }
    bind_corporate_list_editing(&ui);
    let corporate_state = ui.as_weak();
    ui.on_save_corporate(move || {
        let Some(u) = corporate_state.upgrade() else {
            return false;
        };
        if u.get_sharing() || u.get_busy() {
            u.set_corp_status("Turn off sharing to change corporate settings.".into());
            return false;
        }
        match corporate_from_ui(&u) {
            Ok(config) => {
                if checking {
                    u.set_corp_dirty(false);
                    u.set_corp_status("Corporate settings validated.".into());
                    return true;
                }
                match config.save() {
                    Ok(()) => {
                        u.set_corp_dirty(false);
                        u.set_corp_status("Corporate settings saved.".into());
                        true
                    }
                    Err(error) => {
                        u.set_corp_status(error.into());
                        false
                    }
                }
            }
            Err(error) => {
                u.set_corp_status(error.into());
                false
            }
        }
    });
    let reload_state = ui.as_weak();
    ui.on_reload_corporate(move || {
        if checking {
            return;
        }
        let Some(u) = reload_state.upgrade() else {
            return;
        };
        match hotsoul_core::corporate::CorporateConfig::load() {
            Ok(config) => {
                set_corporate_fields(&u, &config);
                u.set_corp_dirty(false);
            }
            Err(_) if !hotsoul_core::corporate::CorporateConfig::path().exists() => {
                let mut defaults = hotsoul_core::corporate::CorporateConfig::default();
                if let Ok(ip) = u.get_dns().trim().parse::<std::net::Ipv4Addr>()
                    && hotsoul_core::corporate::config::is_public_unicast(ip)
                {
                    defaults.internet_dns = vec![ip];
                }
                set_corporate_fields(&u, &defaults);
                u.set_corp_dirty(false);
            }
            Err(_) => {}
        }
    });
    #[cfg(windows)]
    {
        let suggest_state = ui.as_weak();
        ui.on_suggest_corporate(move |choice| {
            let Some(u) = suggest_state.upgrade() else {
                return;
            };
            let source = platform::adapter::sources()
                .into_iter()
                .find(|source| source.name == choice.as_str());
            let Some(source) = source else {
                u.set_corp_status("Select an active upstream adapter first.".into());
                return;
            };
            let Some(suggestion) = platform::adapter::suggest_corporate(&source) else {
                u.set_corp_status("Could not read adapter suggestions.".into());
                return;
            };
            if !suggestion.dns_suffix.is_empty() {
                u.set_corp_domain(
                    suggestion
                        .dns_suffix
                        .trim_start_matches('.')
                        .to_ascii_lowercase()
                        .into(),
                );
            }
            if !suggestion.dns.is_empty() {
                let rows: Vec<SharedString> = suggestion
                    .dns
                    .iter()
                    .map(|address| address.to_string().into())
                    .collect();
                u.set_corp_dns_list(ModelRc::new(VecModel::from(rows)));
            }
            let networks = suggestion.routes;
            if !networks.is_empty() {
                u.set_corp_protected(
                    networks
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                        .into(),
                );
            }
            if !suggestion.internet_dns.is_empty() {
                u.set_corp_internet_dns(
                    suggestion
                        .internet_dns
                        .iter()
                        .take(2)
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                        .into(),
                );
            } else if u.get_corp_internet_dns().trim().is_empty()
                && let Some(config) = config::Config::load().dns.parse::<std::net::Ipv4Addr>().ok()
                && hotsoul_core::corporate::config::is_public_unicast(config)
            {
                u.set_corp_internet_dns(config.to_string().into());
            }
            let domain = u.get_corp_domain().trim().to_string();
            let dns: Vec<std::net::Ipv4Addr> = u
                .get_corp_dns_list()
                .iter()
                .filter_map(|value| value.trim().parse().ok())
                .collect();
            let discovered = if !domain.is_empty() && !dns.is_empty() {
                platform::corporate_diag::discover_domain_controllers(
                    &domain,
                    &dns,
                    hotsoul_core::gateway::Uplink {
                        ip: source.ipv4,
                        index: source.index,
                    },
                )
            } else {
                Vec::new()
            };
            if !discovered.is_empty() {
                u.set_corp_dcs(
                    discovered
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                        .into(),
                );
                u.set_corp_dirty(true);
                u.set_corp_status(
                    format!(
                        "Suggested from adapter. Discovered {} domain controller(s) via SRV; review before saving.",
                        discovered.len()
                    )
                    .into(),
                );
            } else if !domain.is_empty() && !dns.is_empty() {
                u.set_corp_dirty(true);
                u.set_corp_status(
                    "Suggested from adapter. SRV discovery found no domain controllers; enter them manually."
                        .into(),
                );
            } else {
                u.set_corp_dirty(true);
                u.set_corp_status(
                    "Suggested from adapter. Review fields, domain controllers and internet DNS before saving."
                        .into(),
                );
            }
        });
    }
    #[cfg(not(windows))]
    {
        let suggest_state = ui.as_weak();
        ui.on_suggest_corporate(move |_| {
            if let Some(u) = suggest_state.upgrade() {
                u.set_corp_status("Adapter suggestions require Windows.".into());
            }
        });
    }
    #[cfg(windows)]
    if checking {
        let checking_corp = ui.as_weak();
        ui.on_test_corporate(move || {
            if let Some(u) = checking_corp.upgrade() {
                u.set_corp_status("Corporate test requires a running hotspot.".into());
            }
        });
    }
    let weak_prefs = ui.as_weak();
    let (write_tx, write_rx) = std::sync::mpsc::channel::<Option<config::Config>>();
    let notify = ui.as_weak();
    let write_failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failed = write_failed.clone();
    let writer = std::thread::spawn(move || {
        while let Ok(Some(cfg)) = write_rx.recv() {
            if cfg.save().is_err() {
                failed.store(true, std::sync::atomic::Ordering::Release);
                let _ = notify.upgrade_in_event_loop(|u| {
                    u.set_note("Could not save preferences. Check folder permissions.".into())
                });
            }
        }
    });
    let stop_writer = write_tx.clone();
    let last_saved_cb = last_saved_cfg.clone();
    ui.on_save_prefs(move || {
        if checking {
            return;
        }
        let Some(u) = weak_prefs.upgrade() else {
            return;
        };
        let choice = u.get_choice();
        let custom = u.get_custom();
        let corporate = u.get_corporate();
        let windows_dhcp = u.get_windows_dhcp();
        let mobile = u.get_mobile();
        let target_band = u.get_target_band();
        let keep_band = u.get_keep_band();
        let first = u.get_first();
        let last = u.get_last();
        let hours = u.get_hours();
        let dns = u.get_dns();
        let prefer_hotspot_graph = u.get_hotspot_graph();
        let ssid_raw = u.get_ssid();
        let last_ssid = if ssid_raw.as_str() == "Unavailable" {
            ""
        } else {
            ssid_raw.as_str()
        };
        let mut prev = last_saved_cb.borrow_mut();
        if !write_failed.swap(false, std::sync::atomic::Ordering::AcqRel)
            && let Some(p) = prev.as_ref()
            && p.theme == u.get_theme()
            && p.choice == choice.as_str()
            && p.custom == custom
            && p.corporate == corporate
            && p.windows_dhcp == windows_dhcp
            && p.mobile == mobile
            && p.target_band == target_band
            && p.keep_band == keep_band
            && p.first == first.as_str()
            && p.last == last.as_str()
            && p.hours == hours.as_str()
            && p.dns == dns.as_str()
            && p.prefer_hotspot_graph == prefer_hotspot_graph
            && p.last_ssid == last_ssid
        {
            return;
        }
        let cfg = config::Config {
            choice: choice.to_string(),
            theme: u.get_theme(),
            custom,
            corporate,
            windows_dhcp,
            mobile,
            target_band,
            keep_band,
            first: first.to_string(),
            last: last.to_string(),
            hours: hours.to_string(),
            dns: dns.to_string(),
            prefer_hotspot_graph,
            last_ssid: last_ssid.to_string(),
        };
        if write_tx.send(Some(cfg.clone())).is_ok() {
            *prev = Some(cfg);
        } else {
            u.set_note("Could not save preferences. Check folder permissions.".into());
        }
    });
    #[cfg(windows)]
    let worker = (!checking).then(|| network::bind(&ui));
    if checking && std::env::args().any(|s| s == "--tray-check") {
        #[cfg(windows)]
        {
            ui.set_direct(true);
            ui.set_sharing(true);
            ui.set_window_active(true);
            ui.show()?;
            let weak = ui.as_weak();
            let test = tray.as_ref().expect("Tray unavailable");
            ui.invoke_exit();
            assert!(!ui.window().is_visible());
            test.test_restore();
            slint::Timer::single_shot(Duration::from_millis(600), move || {
                let u = weak.unwrap();
                assert!(u.window().is_visible() && u.get_sharing());
                u.set_sharing(false);
                u.invoke_exit();
            });
            return slint::run_event_loop_until_quit();
        }
    }
    if checking {
        ui.set_admin(true);
        set_sources(&ui, sample_sources(), "Ethernet");
        ui.set_ready(true);
        ui.set_ssid("Test network".into());
        ui.set_password("test-only".into());
        // Exercise copy feedback without touching the system clipboard.
        ui.on_copy_text(|value| value == "test-only");
        ui.set_note("Ready".into());
        ui.set_adapter("Ethernet".into());
        let w = ui.as_weak();
        ui.on_power(move |on| w.unwrap().set_sharing(on));
        let w = ui.as_weak();
        ui.on_change_approval(move |enabled| w.unwrap().set_require_approval(enabled));
        let w = ui.as_weak();
        ui.on_save(move |_, _, n, mobile, keep| {
            let u = w.unwrap();
            u.set_target_band(n);
            u.set_mobile(mobile);
            u.set_keep_band(keep);
            if mobile {
                u.set_custom(false);
            }
            u.invoke_open(0)
        });
    }
    let resize = ui.as_weak();
    ui.on_resize_height(move |h| {
        if let Some(u) = resize.upgrade() {
            let scale = u.window().scale_factor().max(0.1);
            let width = u.window().size().width as f32 / scale;
            let desired = h.clamp(WINDOW_H, 1040.);
            #[cfg(windows)]
            if let Some((left, top, right, bottom)) = work_area() {
                let max_height = ((bottom - top) as f32 / scale).max(WINDOW_H);
                let height = desired.min(max_height);
                let physical_height = (height * scale).round() as i32;
                let physical_width = (width * scale).round() as i32;
                let position = u.window().position();
                let y = position.y.clamp(top, (bottom - physical_height).max(top));
                let x = position.x.clamp(left, (right - physical_width).max(left));
                if x != position.x || y != position.y {
                    u.window().set_position(slint::PhysicalPosition::new(x, y));
                }
                u.window().set_size(LogicalSize::new(width, height));
                return;
            }
            u.window().set_size(LogicalSize::new(width, desired));
        }
    });
    let mut last_width = COMPACT_W;
    ui.on_resize(move |width| {
        if (width - last_width).abs() <= 0.5 {
            return;
        }
        last_width = width;
        if checking {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .append(true)
                .open(diagnostics::path("check.log"))
            {
                let _ = writeln!(f, "{} ms width {width}", started.elapsed().as_millis());
            }
        }
        let Some(u) = weak.upgrade() else { return };
        let height = u.window().size().height as f32 / u.window().scale_factor();
        u.window()
            .set_size(LogicalSize::new(width, height.clamp(WINDOW_H, 1040.)));
    });
    // The native window supplies the monitor scale for the first graph frame.
    ui.set_window_active(true);
    ui.show()?;
    let graph = std::rc::Rc::new(std::cell::RefCell::new(TrafficGraph::new(&ui)));
    if checking {
        for i in -1..61 {
            let t = i as f32;
            let down = 6.0 + 3.0 * (t / 6.0).sin() + 1.4 * (t / 2.1).cos();
            let up = 1.4 + 0.7 * (t / 4.1).cos();
            graph.borrow_mut().push(down, up);
            ui.set_down(readout(down));
            ui.set_down_unit(unit(down));
            ui.set_up(readout(up));
            ui.set_up_unit(unit(up));
        }
        graph.borrow_mut().demo_times();
    }
    let mut last_peak_key: i32 = -2;
    let first_plot = graph.borrow_mut().render(&ui, true);
    if let Some(img) = first_plot {
        ui.set_plot(img);
        ui.set_peak(if checking {
            speed(graph.borrow().smoothed_max)
        } else {
            "—".into()
        });
        last_peak_key = -1;
    }
    let chart = graph.clone();
    let weak_chart = ui.as_weak();
    ui.on_redraw_chart(move || {
        let Some(u) = weak_chart.upgrade() else {
            return;
        };
        let mut graph = chart.borrow_mut();
        if let Some(image) = graph.render(&u, true) {
            u.set_plot(image);
            u.set_peak(if graph.was_flat {
                "—".into()
            } else {
                speed(graph.smoothed_max)
            });
        }
    });
    let timer = Timer::default();
    let mut tracker = CounterTracker::new();
    let mut last = None;
    let mut time = Instant::now();
    let mut last_adapter = String::new();
    let mut was_hotspot = false;
    let mut last_down_key: i32 = -2;
    let mut last_up_key: i32 = -2;
    let mut sharing_since: Option<Instant> = None;
    let mut last_uptime: i32 = -1;
    #[cfg(windows)]
    let mut last_tray_active: Option<bool> = None;
    #[cfg(windows)]
    let mut known = std::collections::HashSet::<String>::new();
    let mut baseline: Option<(u32, u64, u64)> = None;
    let mut session = [0u64; 2];
    let weak = ui.as_weak();
    #[cfg(windows)]
    let tray_for_timer = tray.clone();
    timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
        let Some(u) = weak.upgrade() else { return };
        let sharing = u.get_sharing();
        #[cfg(windows)]
        if let Some(t) = &tray_for_timer
            && last_tray_active != Some(sharing)
        {
            last_tray_active = Some(sharing);
            t.set_active(sharing);
        }
        let visible = u.window().is_visible() && !u.window().is_minimized();
        if sharing {
            let since = sharing_since.get_or_insert_with(Instant::now);
            if visible && u.get_window_active() {
                let secs = since.elapsed().as_secs().min(i32::MAX as u64) as i32;
                if secs != last_uptime {
                    last_uptime = secs;
                    u.set_uptime(secs);
                }
            }
        } else {
            sharing_since = None;
            if last_uptime != 0 {
                last_uptime = 0;
                u.set_uptime(0);
            }
        }
        #[cfg(windows)]
        let hs_idx = if sharing && u.get_direct() {
            network::HOTSPOT_INDEX.load(std::sync::atomic::Ordering::Acquire)
        } else {
            0
        };
        #[cfg(not(windows))]
        let hs_idx = 0;
        if checking {
            return;
        }
        #[cfg(windows)]
        {
            use slint::Model;
            if !sharing {
                known.clear();
            }
            if sharing && !u.get_busy() {
                for client in u.get_clients().iter() {
                    if known.insert(client.mac.to_string())
                        && let Some(t) = &tray_for_timer
                    {
                        t.joined(if client.name.is_empty() {
                            client.ip.as_str()
                        } else {
                            client.name.as_str()
                        });
                    }
                }
            }
        }
        let hotspot = if hs_idx != 0 {
            tracker
                .poll(hs_idx, true)
                .map(|(id, rx, tx, _)| (id, rx, tx))
        } else {
            None
        };
        if !sharing {
            session = [0; 2];
        }
        if let (Some((id, rx, tx)), Some((old, a, b))) = (hotspot, baseline)
            && id == old
            && rx >= a
            && tx >= b
        {
            session[0] += rx - a;
            session[1] += tx - b;
        }
        baseline = hotspot;
        if !visible {
            return;
        }
        u.set_session(if hotspot.is_some() {
            format!(
                "Down {:.1} MB   Up {:.1} MB",
                session[0] as f64 / 1e6,
                session[1] as f64 / 1e6
            )
            .into()
        } else {
            "".into()
        });
        let wants_hotspot = sharing && u.get_direct() && u.get_hotspot_graph();
        let (now_sample, hotspot_available) = select_traffic_source(wants_hotspot, hotspot, || {
            tracker
                .poll(0, false)
                .map(|(id, rx, tx, name)| (id, rx, tx, name.to_string()))
        });
        u.set_hotspot_data(hotspot_available);
        let elapsed = time.elapsed().as_secs_f32().max(0.001);
        time = Instant::now();
        if elapsed > 3.0 || was_hotspot != wants_hotspot {
            was_hotspot = wants_hotspot;
            // A tray restore or sleep invalidates both the sample and its history.
            last = None;
        }
        let (adapter_s, down_val, up_val, next_last) = match (last, now_sample) {
            (Some((id, a, b)), Some((next, c, d, name))) if id == next && c >= a && d >= b => {
                let down = (c - a) as f32 * 0.000008 / elapsed;
                let up = (d - b) as f32 * 0.000008 / elapsed;
                graph.borrow_mut().push(down, up);
                (name, Some(down), Some(up), Some((next, c, d)))
            }
            (_, Some((next, rx, tx, name))) => {
                graph.borrow_mut().clear();
                (name, None, None, Some((next, rx, tx)))
            }
            _ => {
                graph.borrow_mut().clear();
                ("No adapter data".to_string(), None, None, None)
            }
        };
        if adapter_s != last_adapter {
            u.set_adapter(adapter_s.as_str().into());
            last_adapter.clear();
            last_adapter.push_str(&adapter_s);
        }
        let down_key = down_val.map_or(-1, speed_key);
        if down_key != last_down_key {
            last_down_key = down_key;
            u.set_down(down_val.map_or_else(|| "—".into(), readout));
            u.set_down_unit(down_val.map(unit).unwrap_or_default());
        }
        let up_key = up_val.map_or(-1, speed_key);
        if up_key != last_up_key {
            last_up_key = up_key;
            u.set_up(up_val.map_or_else(|| "—".into(), readout));
            u.set_up_unit(up_val.map(unit).unwrap_or_default());
        }
        let mut graph = graph.borrow_mut();
        if let Some(img) = graph.render(&u, false) {
            u.set_plot(img);
            let peak_key = if graph.was_flat {
                -1
            } else {
                speed_key(graph.smoothed_max)
            };
            if peak_key != last_peak_key {
                last_peak_key = peak_key;
                u.set_peak(if graph.was_flat {
                    "—".into()
                } else {
                    speed(graph.smoothed_max)
                });
            }
        }
        last = next_last;
    });
    #[cfg(windows)]
    let _tray_check = if !checking
        && std::env::args().any(|a| a == "--live-tray-check")
        && std::env::args().any(|a| a == "--share-test")
    {
        tray.clone().map(|t| t.check_session(&ui))
    } else {
        None
    };
    #[cfg(windows)]
    if checking && std::env::args().any(|a| a == "--sources-check") {
        // Sample credentials and no network engine. Only the adapter list is live.
        ui.set_uplinks(Default::default());
        ui.set_active_source("".into());
        ui.set_custom(true);
        ui.set_npcap(true);
        platform::adapter::bind_sources(&ui);
        ui.invoke_open(3);
        ui.set_network_settings(true);
        let weak = ui.as_weak();
        slint::Timer::single_shot(Duration::from_secs(1), move || {
            let u = weak.unwrap();
            click(&u, 563., 226.);
            assert!(u.get_picker_open());
            slint::Timer::single_shot(Duration::from_secs(2), move || {
                use slint::Model;
                assert!(u.get_uplinks().row_count() > 0);
                snapshot(&u, "live-sources.png");
                let _ = slint::quit_event_loop();
            });
        });
        return slint::run_event_loop_until_quit();
    }
    if checking {
        let weak = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(10), move || {
            let u = weak.unwrap();
            let _ = std::fs::write(
                diagnostics::path("check.log"),
                format!(
                    "First timer {:?} compact {:?}\n",
                    started.elapsed(),
                    u.window().size()
                ),
            );
            // Clicking the titlebar must never trap subsequent pointer clicks.
            click(&u, 158., 20.);
            for expected in [5, 15, 1] {
                click(&u, 305., 296.);
                assert_eq!(u.get_range_minutes(), expected);
            }
            // Hotspot switch, centered on the network name row.
            click_hotspot_switch(&u);
            assert!(u.get_sharing());
            click_hotspot_switch(&u);
            assert!(!u.get_sharing());
            // Hotspot settings row
            click(&u, 158., 533.);
            assert_eq!(u.get_page(), 2);
        });
        let weak = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(1400), move || {
            let u = weak.unwrap();
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(diagnostics::path("check.log"))
                .unwrap();
            writeln!(
                f,
                "Expanded {:?} {} {}",
                u.window().size(),
                u.get_adapter(),
                u.get_down()
            )
            .unwrap();
            // Band 2 (5 GHz) button inside drawer
            click(&u, 612., 418.);
            snapshot(&u, "expanded.png");
            slint::Timer::single_shot(Duration::from_millis(200), move || {
                u.set_sharing(true);
                u.set_direct(true);
                u.set_health("Connected".into());
                u.set_hotspot_data(true);
                u.set_radio("5 GHz · Ch 161 · 780 Mbps link".into());
                snapshot(&u, "radio.png");
                u.set_clients(slint::ModelRc::from(
                    &[
                        Client {
                            mac: "02:00:00:00:00:01".into(),
                            ip: "192.168.137.21".into(),
                            rate: 0,
                            access: 0,
                            name: "iPhone".into(),
                            speed: "12.4 Mbps".into(),
                            ..Default::default()
                        },
                        Client {
                            mac: "02:00:00:00:00:02".into(),
                            ip: "192.168.137.22".into(),
                            rate: 5,
                            access: 1,
                            name: "Laptop".into(),
                            speed: "1.8 Mbps".into(),
                            ..Default::default()
                        },
                    ][..],
                ));
                // Devices row
                click(&u, 158., 473.);
                assert_eq!(u.get_page(), 1);
                // Second device row
                click(&u, 563., 236.);
                assert_eq!(u.get_selected().as_str(), "02:00:00:00:00:02");
                snapshot(&u, "devices.png");
                click(&u, 680., 530.);
                assert_eq!(u.get_limits_for(), u.get_selected());
                snapshot(&u, "limits.png");
                click(&u, 585., 520.);
                assert!(u.get_limits_for().is_empty());
                u.set_custom(true);
                u.set_npcap(true);
                click(&u, 680., 530.);
                snapshot(&u, "router-limits.png");
                click(&u, 585., 520.);
                assert!(u.get_limits_for().is_empty());
                u.set_custom(false);
                u.set_npcap(false);
                let mac = u.get_selected();
                click(&u, 582., 381.);
                assert_eq!(u.get_editing(), mac);
                u.set_draft("Office".into());
                snapshot(&u, "rename.png");
                click(&u, 686., 474.);
                assert!(u.get_editing().is_empty());
                assert_eq!(u.invoke_alias(mac.clone(), 1).as_str(), "Office");
                assert!(u.invoke_rename_device(mac.clone(), "".into()));
                assert!(u.invoke_alias(mac, 2).is_empty());
                assert!(u.invoke_inspect(30).contains("Mbps"));
                u.window()
                    .dispatch_event(slint::platform::WindowEvent::PointerMoved {
                        position: slint::LogicalPosition::new(188., 365.),
                    });
                snapshot(&u, "inspection.png");
                u.window()
                    .dispatch_event(slint::platform::WindowEvent::PointerExited);
                u.set_sharing(false);
                u.set_clients(Default::default());
                // Network row
                click(&u, 158., 593.);
                assert_eq!(u.get_page(), 3);
                click(&u, 568., 129.);
                assert!(u.get_diagnostics());
                snapshot(&u, "diagnostics.png");
                click(&u, 655., 181.);
                assert_eq!(u.get_theme(), 1);
                u.invoke_redraw_chart();
                snapshot(&u, "light.png");
                u.set_theme(0);
                u.invoke_redraw_chart();
                assert_eq!(u.invoke_number("1001".into(), 1000), -1);
                assert_eq!(u.invoke_number("42".into(), 1000), 42);
                click(&u, 654., 129.);
                assert!(u.get_network_settings());
                // Simulate a VPN connecting while the picker is open.
                let mut without_vpn = sample_sources();
                without_vpn.remove(0);
                set_sources(&u, without_vpn.clone(), "Ethernet");
                click(&u, 563., 226.);
                assert!(u.get_picker_open());
                set_sources(&u, sample_sources(), "CloudflareWARP");
                assert_eq!(u.get_draft_choice().as_str(), "Automatic");
                snapshot(&u, "sources.png");
                click(&u, 563., 326.);
                assert_eq!(u.get_draft_choice().as_str(), "CloudflareWARP");
                assert!(!u.get_picker_open());
                snapshot(&u, "warp.png");
                let mut long = sample_sources();
                long[0].label = "Example VPN with a very long adapter name".into();
                long[0].address = "192.168.123.254".into();
                set_sources(&u, long, "CloudflareWARP");
                u.set_ssid("Home office guest wireless 5 GHz".into());
                snapshot(&u, "long-header.png");
                u.set_ssid("Test network".into());
                set_sources(&u, sample_sources(), "CloudflareWARP");
                click(&u, 258., 228.);
                assert!(u.get_copied());
                snapshot(&u, "copied.png");
                set_sources(&u, without_vpn, "Ethernet");
                assert_eq!(u.get_draft_choice().as_str(), "CloudflareWARP");
                snapshot(&u, "source-offline.png");
                set_sources(&u, sample_sources(), "Ethernet");
                click(&u, 563., 226.);
                click_hotspot_switch(&u);
                assert!(!u.get_picker_open() && !u.get_sharing());
                use slint::platform::{Key, WindowEvent};
                let key = |k: Key| {
                    u.window()
                        .dispatch_event(WindowEvent::KeyPressed { text: k.into() });
                    u.window()
                        .dispatch_event(WindowEvent::KeyReleased { text: k.into() });
                };
                click(&u, 563., 226.);
                key(Key::Escape);
                assert!(!u.get_picker_open() && u.get_page() == 3);
                click(&u, 563., 226.);
                key(Key::DownArrow);
                key(Key::DownArrow);
                key(Key::Return);
                assert_eq!(u.get_draft_choice().as_str(), "Ethernet");
                let mut many = sample_sources();
                many.push(UplinkInfo {
                    name: "Extra".into(),
                    label: "Extra".into(),
                    ..Default::default()
                });
                set_sources(&u, many, "Ethernet");
                click(&u, 563., 226.);
                click(&u, 695., 528.);
                click(&u, 563., 286.);
                assert_eq!(u.get_draft_choice().as_str(), "Extra");
                set_sources(&u, sample_sources(), "Ethernet");
                click(&u, 563., 226.);
                click(&u, 563., 406.);
                assert_eq!(u.get_draft_choice().as_str(), "Ethernet");
                assert_eq!(u.get_choice().as_str(), "Automatic");
                u.invoke_open(0);
                assert_eq!(u.get_choice().as_str(), "Automatic");
                u.invoke_open(3);
                u.set_network_settings(true);
                u.set_draft_choice("Ethernet".into());
                u.invoke_commit_network();
                assert_eq!(u.get_choice().as_str(), "Ethernet");
                u.invoke_open(3);
                u.set_network_settings(true);
                u.set_sharing(true);
                click(&u, 563., 226.);
                assert!(!u.get_picker_open());
                u.set_sharing(false);
                u.set_restricted(true);
                click_hotspot_switch(&u);
                assert!(!u.get_sharing());
                snapshot(&u, "policy.png");
                u.set_npcap(true);
                u.set_mobile(true);
                click(&u, 310., 294.);
                assert!(u.get_custom() && !u.get_mobile() && u.get_sharing());
                click_hotspot_switch(&u);
                assert!(!u.get_sharing());
                u.set_custom(false);
                u.invoke_open(0);
                u.invoke_open(3);
                u.set_network_settings(true);
                u.set_restricted(false);
                snapshot(&u, "routing.png");
                // Rust router segmented button (three modes: ICS / Router / Corporate)
                click(&u, 565., 321.);
                assert!(u.get_draft_custom());
                assert!(!u.get_draft_corporate());
                assert!(!u.get_draft_windows_dhcp());
                snapshot(&u, "advanced-closed.png");
                click(&u, 664., 368.);
                assert!(u.get_advanced());
                // Toggle DHCP server to Windows (backup) and back
                click(&u, 654., 405.);
                assert!(u.get_draft_windows_dhcp());
                snapshot(&u, "dhcp-windows.png");
                click(&u, 488., 405.);
                assert!(!u.get_draft_windows_dhcp());
                u.set_draft_first("200".into());
                u.invoke_commit_network();
                assert_eq!(u.get_first().as_str(), "100");
                assert_eq!(u.get_page(), 3);
                u.set_draft_first("100".into());
                u.invoke_commit_network();
                assert!(u.get_custom());
                u.invoke_open(1);
                click(&u, 670., 376.);
                assert!(u.get_require_approval());
                snapshot(&u, "approval.png");
                click(&u, 670., 376.);
                assert!(!u.get_require_approval());
                u.invoke_open(3);
                u.set_network_settings(true);
                u.set_restricted(true);
                u.set_npcap(false);
                click_hotspot_switch(&u);
                assert!(!u.get_sharing());
                u.set_npcap(true);
                assert_eq!(
                    u.invoke_validate_dhcp(
                        "100".into(),
                        "180".into(),
                        "12".into(),
                        "1.1.1.1".into()
                    )
                    .as_str(),
                    ""
                );
                assert!(
                    !u.invoke_validate_dhcp(
                        "200".into(),
                        "100".into(),
                        "12".into(),
                        "1.1.1.1".into()
                    )
                    .is_empty()
                );
                click_hotspot_switch(&u);
                assert!(u.get_sharing());
                click_hotspot_switch(&u);
                assert!(!u.get_sharing());
                let panel = u.as_weak();
                slint::Timer::single_shot(Duration::from_millis(200), move || {
                    let u = panel.unwrap();
                    snapshot(&u, "dhcp.png");
                    click(&u, 482., 129.);
                    assert!(!u.get_network_settings());
                    u.set_sharing(true);
                    u.set_live_source("Ethernet".into());
                    u.set_lan_address("192.168.137.1".into());
                    u.set_lan_mask("255.255.255.0".into());
                    u.set_lan_network("192.168.137.0/24".into());
                    u.set_dhcp_provider("Windows".into());
                });
                slint::Timer::single_shot(Duration::from_millis(500), move || {
                    snapshot(&u, "network.png");
                    u.set_sharing(false);
                    u.set_live_source("".into());
                    u.set_lan_address("".into());
                    u.set_lan_mask("".into());
                    u.set_lan_network("".into());
                    u.set_dhcp_provider("".into());
                    // Hotspot settings row
                    click(&u, 158., 533.);
                    assert_eq!(u.get_page(), 2);
                    // Mobile Hotspot button
                    click(&u, 654., 332.);
                    // Save button
                    click(&u, 693., 600.);
                    assert_eq!(u.get_page(), 0);
                    assert!(u.get_mobile() && !u.get_custom());
                    u.invoke_open(2);
                    // Wi-Fi Direct button
                    click(&u, 488., 332.);
                    // 2.4 GHz band button
                    click(&u, 529., 418.);
                    // Keep-band MiniToggle
                    click(&u, 719., 476.);
                    // Save button
                    click(&u, 693., 600.);
                    assert!(u.get_keep_band());
                    assert!(!u.get_mobile());
                    u.set_restricted(false);
                    u.set_ready(false);
                    u.set_note("Check Wi-Fi and internet access.".into());
                    let retry = u.as_weak();
                    u.on_retry(move || retry.unwrap().set_ready(true));
                    click(&u, 310., 294.);
                    assert!(u.get_ready());
                    u.set_note("Ready".into());
                    // Corporate NAT settings, device access selector and diagnostics snapshots.
                    u.set_corporate(false);
                    u.set_custom(false);
                    u.invoke_open(0);
                    u.invoke_open(3);
                    u.set_network_settings(true);
                    click(&u, 680., 321.);
                    assert!(u.get_draft_corporate() && u.get_draft_custom());
                    // A refresh must preserve split routing. Reselecting Ethernet
                    // explicitly chooses direct internet, even on the same NIC.
                    u.set_corp_warp_internet(true);
                    set_sources(&u, sample_sources(), "CloudflareWARP");
                    assert!(u.get_corp_warp_internet());
                    click(&u, 563., 226.);
                    click(&u, 563., 406.);
                    assert_eq!(u.get_draft_choice().as_str(), "Ethernet");
                    assert!(!u.get_corp_warp_internet() && u.get_corp_dirty());
                    u.set_corp_domain("corp.example.com".into());
                    u.set_corp_dns_list(ModelRc::new(VecModel::from(vec![
                        SharedString::from("10.10.0.10"),
                        SharedString::from("10.10.0.11"),
                        SharedString::from("10.10.0.12"),
                    ])));
                    u.set_corp_dcs("10.10.0.10, 10.10.0.11".into());
                    u.set_corp_protected("10.10.0.0/16".into());
                    u.set_corp_internet_dns("1.1.1.1".into());
                    u.set_corp_approved_list(ModelRc::new(VecModel::from(vec![
                        ApprovedResourceRow {
                            network: "10.10.30.0/24".into(),
                            ports: "443+445".into(),
                        },
                    ])));
                    u.set_corp_rpc_start("49152".into());
                    u.set_corp_rpc_end("65535".into());
                    u.set_corp_status("Saved".into());
                    snapshot(&u, "corporate-settings.png");
                    u.set_corp_status("Example invalid setting".into());
                    snapshot(&u, "corporate-settings-error.png");
                    u.invoke_commit_network();
                    assert!(u.get_corporate() && u.get_custom());
                    assert!(!corporate_from_ui(&u).unwrap().warp_internet);
                    u.set_clients(slint::ModelRc::from(
                        &[
                            Client {
                                mac: "02:00:00:00:00:01".into(),
                                ip: "192.168.137.21".into(),
                                rate: 0,
                                access: 0,
                                name: "Personal-Phone".into(),
                                ..Default::default()
                            },
                            Client {
                                mac: "02:00:00:00:00:02".into(),
                                ip: "192.168.137.22".into(),
                                rate: 0,
                                access: 1,
                                name: "Work-Laptop".into(),
                                ..Default::default()
                            },
                            Client {
                                mac: "02:00:00:00:00:03".into(),
                                ip: "192.168.137.23".into(),
                                rate: -1,
                                access: 2,
                                name: "Unknown-Device".into(),
                                ..Default::default()
                            },
                        ][..],
                    ));
                    u.invoke_open(1);
                    u.set_busy(false);
                    u.set_selected("02:00:00:00:00:02".into());
                    snapshot(&u, "corporate-devices.png");
                    u.set_clients(Default::default());
                    u.invoke_open(3);
                    u.set_diagnostics(true);
                    u.set_sharing(true);
                    u.set_direct(true);
                    u.set_corp_running(true);
                    u.set_corp_enforced(true);
                    u.set_corp_dns_status("Reachable".into());
                    u.set_corp_discovery_status("Successful".into());
                    u.set_corp_dc_status("2 available".into());
                    u.set_corp_dns_conflicts("None".into());
                    u.set_corp_subnet_overlap("None".into());
                    u.set_corp_corporate_count(2);
                    u.set_corp_internet_count(4);
                    u.set_corp_blocked_count(1);
                    snapshot(&u, "corporate-diagnostics.png");
                    u.set_sharing(false);
                    u.set_direct(false);
                    u.set_corporate(false);
                    u.set_custom(false);
                    u.set_corp_running(false);
                    u.set_corp_enforced(false);
                    u.invoke_open(0);
                    u.set_note("Ready".into());
                    // Start the final wait only after the last interaction. A slow
                    // machine may still be writing the other snapshots at 4 s.
                    slint::Timer::single_shot(Duration::from_millis(1300), move || {
                        let mut f = std::fs::OpenOptions::new()
                            .append(true)
                            .open(diagnostics::path("check.log"))
                            .unwrap();
                        let size = u.window().size();
                        writeln!(f, "Collapsed {size:?}").unwrap();
                        assert_eq!(u.get_page(), 0);
                        assert!(
                            (size.width as f32 / u.window().scale_factor() - COMPACT_W).abs() < 2.
                        );
                        snapshot(&u, "compact.png");
                        // Capture the settled switch and the full live timer at compact width.
                        set_sources(&u, sample_sources(), "Ethernet");
                        u.set_live_source("Ethernet".into());
                        u.set_health("Connected".into());
                        u.set_sharing(true);
                        slint::Timer::single_shot(Duration::from_millis(350), move || {
                            u.set_uptime(12 * 60 + 48);
                            snapshot(&u, "compact-live.png");
                            // The QR view replaces the compact panel without a drawer.
                            click(&u, 93., 228.);
                            assert_eq!(u.get_page(), 4);
                            assert_eq!(u.window().size(), size);
                            snapshot(&u, "qr.png");
                            click(&u, 332., 82.);
                            assert_eq!(u.get_page(), 0);
                            let _ = slint::quit_event_loop();
                        });
                    });
                });
            });
        });
    }
    let result = slint::run_event_loop_until_quit();
    ui.invoke_save_prefs();
    let _ = stop_writer.send(None);
    let _ = writer.join();
    #[cfg(windows)]
    if let Some((tx, thread)) = worker {
        network::CANCEL_START.store(true, std::sync::atomic::Ordering::Release);
        let _ = tx.send(network::Command::Quit);
        let _ = thread.join();
    }
    result
}

#[test]
fn data_directory_resolution_prefers_cli_then_interactive_profile() {
    let root = std::env::temp_dir().join("hotsoul-data-dir-resolution-test");
    let explicit = root.join("explicit");
    let interactive = root.join("HotSoul");
    let admin_local = root.join("admin-profile");
    let explicit_args = vec![
        "HotSoul".to_string(),
        format!("--data-dir=\"{}\"", explicit.display()),
    ];
    assert_eq!(
        resolve_data_directory(
            &explicit_args,
            Some(interactive.as_path()),
            Some(admin_local.as_path())
        ),
        Some(explicit.clone())
    );
    // Relative or empty CLI values are ignored in favor of the interactive
    // desktop profile when the elevated profile differs.
    for invalid in ["--data-dir=relative/path", "--data-dir=\"\"", "--data-dir="] {
        let args = vec!["HotSoul".to_string(), invalid.to_string()];
        assert_eq!(
            resolve_data_directory(
                &args,
                Some(interactive.as_path()),
                Some(admin_local.as_path())
            ),
            Some(interactive.clone()),
            "{invalid}"
        );
    }
    // Same profile as the elevated process needs no override.
    assert_eq!(
        resolve_data_directory(&[], Some(interactive.as_path()), Some(root.as_path())),
        None
    );
    // Missing LOCALAPPDATA still uses a discovered interactive profile.
    assert_eq!(
        resolve_data_directory(&[], Some(interactive.as_path()), None),
        Some(interactive.clone())
    );
    assert_eq!(
        resolve_data_directory(&[], None, Some(admin_local.as_path())),
        None
    );
}

#[test]
fn corporate_settings_build_validated_profile() {
    let dns_rows = vec![
        "10.10.20.20".to_string(),
        "10.10.20.220".to_string(),
        "172.16.32.60".to_string(),
    ];
    let approved_rows = vec![("10.10.30.0/24".to_string(), "443+445".to_string())];
    let config = corporate_from_fields(
        "Corp.Example.com.",
        &dns_rows,
        "10.10.0.10, 10.10.0.11",
        "10.10.0.0/16, 203.0.113.0/24",
        "1.1.1.1, 8.8.8.8",
        &approved_rows,
        "50000",
        "55000",
        true,
        true,
        true,
        true,
        true,
    )
    .unwrap();
    assert_eq!(config.domain, "corp.example.com");
    assert_eq!(config.dns_servers.len(), 3);
    assert_eq!(config.dynamic_rpc_start, 50000);
    assert_eq!(config.dynamic_rpc_end, 55000);
    assert_eq!(config.approved_resources[0].ports, vec![443, 445]);
    assert!(config.default_blocked);
    assert!(config.corporate_public_dns);
    assert_eq!(
        config.default_access,
        hotsoul_core::corporate::CorporateAccess::InternetOnly
    );
    for (domain, dns, internet, protect, guest, stop) in [
        (
            "corp.example.com",
            "10.10.0.10",
            "10.10.0.53",
            true,
            true,
            true,
        ),
        (
            "corp.example.com",
            "10.10.0.10",
            "1.1.1.1",
            false,
            true,
            true,
        ),
        (
            "corp.example.com",
            "10.10.0.10",
            "1.1.1.1",
            true,
            false,
            true,
        ),
        (
            "corp.example.com",
            "10.10.0.10",
            "1.1.1.1",
            true,
            true,
            false,
        ),
        ("bad domain", "10.10.0.10", "1.1.1.1", true, true, true),
    ] {
        assert!(
            corporate_from_fields(
                domain,
                &[dns.to_string()],
                "10.10.0.10",
                "10.10.0.0/16",
                internet,
                &[],
                "49152",
                "65535",
                false,
                false,
                protect,
                guest,
                stop,
            )
            .is_err(),
            "{domain} {dns} {internet} {protect} {guest} {stop}"
        );
    }
    assert!(
        corporate_from_fields(
            "corp.example.com",
            &[dns_rows[0].clone()],
            "10.10.0.10",
            "10.10.0.0/16",
            "1.1.1.1",
            &approved_rows,
            "65000",
            "49152",
            false,
            false,
            true,
            true,
            true,
        )
        .is_err()
    );
}

#[test]
fn hotspot_credentials_use_utf8_bytes_and_printable_passwords() {
    assert!(validate_credentials(&"é".repeat(16), "12345678").is_empty());
    for name in [" ", "bad\0name", "bad\rname", &"é".repeat(17)] {
        assert!(!validate_credentials(name, "12345678").is_empty());
    }
    for pass in ["short", "1234567\n", "pässword", &"a".repeat(64)] {
        assert!(!validate_credentials("Test", pass).is_empty());
    }
}

#[test]
fn hotspot_traffic_view_never_falls_back_to_pc_counters() {
    let mut polled_pc = false;
    let (sample, available) = select_traffic_source(true, None, || {
        polled_pc = true;
        Some((7, 1, 2, "Ethernet".to_string()))
    });
    assert!(sample.is_none());
    assert!(!available);
    assert!(!polled_pc, "PC counters were polled for a hotspot request");

    let (sample, available) = select_traffic_source(true, Some((9, 10, 20)), || {
        unreachable!("PC counters must not be polled when hotspot data exists")
    });
    assert_eq!(sample, Some((9, 10, 20, "Hotspot".to_string())));
    assert!(available);

    let (sample, available) = select_traffic_source(false, Some((9, 10, 20)), || {
        Some((7, 3, 4, "Ethernet".to_string()))
    });
    assert_eq!(sample, Some((7, 3, 4, "Ethernet".to_string())));
    assert!(!available);
}
