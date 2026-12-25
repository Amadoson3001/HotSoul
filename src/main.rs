#![windows_subsystem = "windows"]
mod config;
mod diagnostics;
#[cfg(windows)]
mod platform;
mod qr;
#[cfg(windows)]
use platform::{network, tray, verify};
use slint::{ComponentHandle, Image, LogicalSize, Rgba8Pixel, SharedPixelBuffer, Timer, TimerMode};
use std::time::{Duration, Instant};
slint::slint! { #[edition = "1.19"] export { Dashboard, Client, UplinkInfo } from "ui/dashboard.slint"; }

const COMPACT_W: f32 = 360.0;
const EXPANDED_W: f32 = 740.0;
const WINDOW_H: f32 = 520.0;
const GRAPH_W: usize = 318;
const GRAPH_H: usize = 84;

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
pub fn copy_to_clipboard(text: &str) {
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
    let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return;
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if !hmem.is_null() {
            let ptr = GlobalLock(hmem) as *mut u16;
            if !ptr.is_null() {
                std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                GlobalUnlock(hmem);
                if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
                    GlobalFree(hmem);
                }
            } else {
                GlobalFree(hmem);
            }
        }
        CloseClipboard();
    }
}
#[cfg(not(windows))]
pub fn copy_to_clipboard(_: &str) {}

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
        if prefer_hotspot && hotspot_idx != 0 {
            let mut row = MIB_IF_ROW2 {
                InterfaceIndex: hotspot_idx,
                ..Default::default()
            };
            if unsafe { GetIfEntry2(&mut row) } == 0 && row.OperStatus == 1 {
                // Swap directions: bytes leaving the AP are client downloads.
                return Some((hotspot_idx, row.OutOctets, row.InOctets, "Hotspot"));
            }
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
fn blend_u8_256(dst: &mut [u8], r: u32, g: u32, b: u32, alpha: u32) {
    let inv = 256 - alpha;
    dst[0] = ((r * alpha + dst[0] as u32 * inv + 128) >> 8) as u8;
    dst[1] = ((g * alpha + dst[1] as u32 * inv + 128) >> 8) as u8;
    dst[2] = ((b * alpha + dst[2] as u32 * inv + 128) >> 8) as u8;
    dst[3] = 255;
}

#[inline]
fn speed_key(n: f32) -> i32 {
    if n < 1.0 {
        (n * 1000.0).round() as i32
    } else {
        10_000 + (n * 10.0).round() as i32
    }
}

struct TrafficGraph {
    buffers: [SharedPixelBuffer<Rgba8Pixel>; 2],
    next_buf: usize,
    base_frame: Vec<u8>,
    down: [f32; 61],
    up: [f32; 61],
    smoothed_max: f32,
    was_flat: bool,
}

impl TrafficGraph {
    fn new() -> Self {
        // Precompute the recessed background (#1A1D23) + 3 subtle horizontal guides (#252932).
        let mut base_frame = vec![0u8; GRAPH_W * GRAPH_H * 4];
        for px in base_frame.chunks_exact_mut(4) {
            px[0] = 26;
            px[1] = 29;
            px[2] = 35;
            px[3] = 255;
        }
        for gy in [21_usize, 42, 63] {
            let row = gy * GRAPH_W * 4;
            for x in 0..GRAPH_W {
                let off = row + x * 4;
                base_frame[off] = 37;
                base_frame[off + 1] = 41;
                base_frame[off + 2] = 50;
                base_frame[off + 3] = 255;
            }
        }
        Self {
            buffers: [
                SharedPixelBuffer::<Rgba8Pixel>::new(GRAPH_W as u32, GRAPH_H as u32),
                SharedPixelBuffer::<Rgba8Pixel>::new(GRAPH_W as u32, GRAPH_H as u32),
            ],
            next_buf: 0,
            base_frame,
            down: [0.0; 61],
            up: [0.0; 61],
            smoothed_max: 0.05,
            was_flat: false,
        }
    }

    fn push(&mut self, down: f32, up: f32) {
        self.down.rotate_left(1);
        self.down[60] = down.max(0.0);
        self.up.rotate_left(1);
        self.up[60] = up.max(0.0);
    }

    fn clear(&mut self) {
        self.down.fill(0.0);
        self.up.fill(0.0);
    }

    fn render(&mut self, force: bool) -> Option<(Image, slint::SharedString)> {
        let down_max = self.down.iter().copied().fold(0.0_f32, f32::max);
        let up_max = self.up.iter().copied().fold(0.0_f32, f32::max);
        let raw_max = down_max.max(up_max);
        let is_flat = raw_max <= 0.0001;
        if is_flat && self.was_flat && !force {
            return None;
        }
        self.was_flat = is_flat;
        let target = raw_max.max(0.05);
        self.smoothed_max = if target > self.smoothed_max {
            target
        } else {
            (self.smoothed_max * 0.85 + target * 0.15).max(target)
        };
        let max = self.smoothed_max;
        let peak_label: slint::SharedString = if is_flat { "—".into() } else { speed(max) };

        let buf = &mut self.buffers[self.next_buf];
        self.next_buf ^= 1;
        let bytes = buf.make_mut_bytes();
        bytes.copy_from_slice(&self.base_frame);

        let baseline = (GRAPH_H - 5) as f32;
        let plot_h = (GRAPH_H - 13) as f32;
        let inv_max = plot_h / max;
        let mut prev_down = baseline - self.down[0] * inv_max;
        let mut prev_up = baseline - self.up[0] * inv_max;
        let mut prev_uv = self.up[0];
        let mut last_down_y = prev_down;

        for x in 0..GRAPH_W {
            let t = x as f32 * 60.0 / (GRAPH_W - 1) as f32;
            let i = (t.floor() as usize).min(59);
            let frac = t - i as f32;
            let dv = self.down[i] + (self.down[i + 1] - self.down[i]) * frac;
            let uv = self.up[i] + (self.up[i + 1] - self.up[i]) * frac;
            let down_y = baseline - dv * inv_max;
            let up_y = baseline - uv * inv_max;
            let dy_dn = down_y - prev_down;
            let down_slope = if dy_dn.abs() < 0.01 {
                1.0
            } else {
                dy_dn.hypot(1.0)
            };

            // Download gradient fill beneath the download curve (skip flat-zero columns).
            if !is_flat && dv > 0.0001 {
                let fill_start = (down_y.floor().max(0.0) as usize).min(GRAPH_H - 1);
                let fill_end = baseline.ceil().min((GRAPH_H - 1) as f32) as usize;
                if fill_end > fill_start {
                    let span = (baseline - down_y).max(1.0);
                    for y in fill_start..=fill_end {
                        let ratio = ((baseline - y as f32) / span).clamp(0.0, 1.0);
                        let a = (5.0 + ratio * 56.0) as u32;
                        let off = (y * GRAPH_W + x) * 4;
                        blend_u8_256(&mut bytes[off..off + 4], 91, 155, 213, a);
                    }
                }
            }

            // Upload anti-aliased stroke (#7D8B9C, 1.3px); skip flat-zero columns.
            if uv > 0.0 || prev_uv > 0.0 {
                let dy_up = up_y - prev_up;
                let up_slope = if dy_up.abs() < 0.01 {
                    1.0
                } else {
                    dy_up.hypot(1.0)
                };
                let up_top = (up_y - 2.0 * up_slope).floor().max(0.0) as usize;
                let up_bot = (up_y + 2.0 * up_slope).ceil().min((GRAPH_H - 1) as f32) as usize;
                for y in up_top..=up_bot {
                    let d = (y as f32 - up_y).abs() / up_slope;
                    let a = ((1.35 - d).clamp(0.0, 1.0) * 218.0) as u32;
                    if a > 2 {
                        let off = (y * GRAPH_W + x) * 4;
                        blend_u8_256(&mut bytes[off..off + 4], 125, 139, 156, a);
                    }
                }
            }

            // Download anti-aliased stroke (#5B9BD5, 1.8px)
            let dn_top = (down_y - 2.5 * down_slope).floor().max(0.0) as usize;
            let dn_bot = (down_y + 2.5 * down_slope).ceil().min((GRAPH_H - 1) as f32) as usize;
            for y in dn_top..=dn_bot {
                let d = (y as f32 - down_y).abs() / down_slope;
                let a = ((1.85 - d).clamp(0.0, 1.0) * 256.0) as u32;
                if a > 2 {
                    let off = (y * GRAPH_W + x) * 4;
                    blend_u8_256(&mut bytes[off..off + 4], 91, 155, 213, a);
                }
            }

            prev_down = down_y;
            prev_up = up_y;
            prev_uv = uv;
            last_down_y = down_y;
        }

        // Crisp live tip indicator dot on the latest download point when active.
        if !is_flat {
            let cx = (GRAPH_W - 2) as f32;
            let cy = last_down_y.clamp(4.0, (GRAPH_H - 4) as f32);
            let x0 = (cx - 4.0).floor().max(0.0) as usize;
            let x1 = (cx + 4.0).ceil().min((GRAPH_W - 1) as f32) as usize;
            let y0 = (cy - 4.0).floor().max(0.0) as usize;
            let y1 = (cy + 4.0).ceil().min((GRAPH_H - 1) as f32) as usize;
            for y in y0..=y1 {
                for x in x0..=x1 {
                    let dist = (x as f32 - cx).hypot(y as f32 - cy);
                    if dist <= 4.0 {
                        let off = (y * GRAPH_W + x) * 4;
                        let halo = ((4.0 - dist) * 32.0).clamp(0.0, 96.0) as u32;
                        blend_u8_256(&mut bytes[off..off + 4], 91, 155, 213, halo);
                    }
                    if dist <= 2.2 {
                        let off = (y * GRAPH_W + x) * 4;
                        let core = ((2.2 - dist) * 256.0).clamp(0.0, 256.0) as u32;
                        blend_u8_256(&mut bytes[off..off + 4], 155, 201, 242, core);
                    }
                }
            }
        }
        Some((Image::from_rgba8(buf.clone()), peak_label))
    }
}

fn speed(n: f32) -> slint::SharedString {
    if n < 1.0 {
        format!("{:.0} Kbps", n * 1000.0).into()
    } else {
        format!("{n:.1} Mbps").into()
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

fn snapshot(ui: &Dashboard, path: &str) {
    if let Ok(buf) = ui.window().take_snapshot() {
        let mut encoder = png::Encoder::new(
            std::fs::File::create(diagnostics::path(path)).unwrap(),
            buf.width(),
            buf.height(),
        );
        encoder.set_color(png::ColorType::Rgba);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(buf.as_bytes())
            .unwrap();
    }
}

fn main() -> Result<(), slint::PlatformError> {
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
    let started = Instant::now();
    let ui = Dashboard::new()?;
    ui.on_find_uplink(|name, profiles| {
        use slint::Model;
        profiles.iter().find(|p| p.name == name).unwrap_or_default()
    });
    let weak = ui.as_weak();
    ui.on_validate(|name, pass| {
        if name.trim().is_empty() || name.len() > 32 {
            "Use a network name of 1–32 bytes.".into()
        } else if !(8..=63).contains(&pass.len()) || !pass.bytes().all(|b| (32..127).contains(&b)) {
            "Use 8–63 printable ASCII characters.".into()
        } else {
            "".into()
        }
    });
    ui.on_validate_dhcp(|a, b, h, d| {
        match hotsoul_core::lease::Pool::parse(a.as_str(), b.as_str(), h.as_str(), d.as_str()) {
            Ok(_) => "".into(),
            Err(e) => e.to_string().into(),
        }
    });
    ui.on_minimize(move || weak.unwrap().window().set_minimized(true));
    ui.on_copy_text(|text| copy_to_clipboard(text.as_str()));
    let weak_qr = ui.as_weak();
    ui.on_refresh_qr(move || {
        let u = weak_qr.unwrap();
        u.set_qr_image(qr::wifi_qr_image(
            u.get_ssid().as_str(),
            u.get_password().as_str(),
            180,
        ));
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
            if !has_tray || ui.hide().is_err() {
                ui.window().set_minimized(true);
            }
        } else {
            let _ = slint::quit_event_loop();
        }
    };
    let weak = ui.as_weak();
    ui.on_exit(move || close(&weak.unwrap()));
    let weak = ui.as_weak();
    ui.window().on_close_requested(move || {
        close(&weak.unwrap());
        slint::CloseRequestResponse::KeepWindowShown
    });
    let drag_state: std::rc::Rc<std::cell::Cell<Option<(i32, i32, i32, i32)>>> =
        std::rc::Rc::new(std::cell::Cell::new(None));
    let weak = ui.as_weak();
    let ds = drag_state.clone();
    ui.on_drag_start(move || {
        if let Some((cx, cy)) = cursor_pos() {
            let p = weak.unwrap().window().position();
            ds.set(Some((cx, cy, p.x, p.y)));
        }
    });
    let weak = ui.as_weak();
    let ds = drag_state.clone();
    ui.on_drag_move(move || {
        if let (Some((sx, sy, wx, wy)), Some((cx, cy))) = (ds.get(), cursor_pos()) {
            weak.unwrap()
                .window()
                .set_position(slint::PhysicalPosition::new(wx + (cx - sx), wy + (cy - sy)));
        }
    });
    ui.on_drag_end(move || {
        drag_state.set(None);
    });
    let weak = ui.as_weak();
    let checking = std::env::args().any(|arg| arg == "--check");
    let last_saved_cfg: std::rc::Rc<std::cell::RefCell<Option<config::Config>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    if !checking {
        let cfg = config::Config::load();
        ui.set_choice(cfg.choice.clone().into());
        ui.set_custom(cfg.custom);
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
        *last_saved_cfg.borrow_mut() = Some(cfg);
    }
    let weak_prefs = ui.as_weak();
    let last_saved_cb = last_saved_cfg.clone();
    ui.on_save_prefs(move || {
        if checking {
            return;
        }
        let u = weak_prefs.unwrap();
        let ssid = u.get_ssid().to_string();
        let cfg = config::Config {
            choice: u.get_choice().to_string(),
            custom: u.get_custom(),
            mobile: u.get_mobile(),
            target_band: u.get_target_band(),
            keep_band: u.get_keep_band(),
            first: u.get_first().to_string(),
            last: u.get_last().to_string(),
            hours: u.get_hours().to_string(),
            dns: u.get_dns().to_string(),
            prefer_hotspot_graph: u.get_hotspot_graph(),
            last_ssid: if ssid == "Unavailable" {
                String::new()
            } else {
                ssid
            },
        };
        let mut prev = last_saved_cb.borrow_mut();
        if prev.as_ref() != Some(&cfg) {
            cfg.save();
            *prev = Some(cfg);
        }
    });
    #[cfg(windows)]
    let worker = (!checking).then(|| network::bind(&ui));
    if checking && std::env::args().any(|s| s == "--tray-check") {
        #[cfg(windows)]
        {
            ui.set_direct(true);
            ui.set_sharing(true);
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
        ui.set_sources(slint::ModelRc::from(
            &[
                slint::SharedString::from("Automatic"),
                "Ethernet".into(),
                "CloudflareWARP".into(),
            ][..],
        ));
        ui.set_ready(true);
        ui.set_ssid("Test network".into());
        ui.set_password("test-only".into());
        ui.set_note("UI check".into());
        let w = ui.as_weak();
        ui.on_power(move |on| w.unwrap().set_sharing(on));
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
        let u = weak.unwrap();
        u.window().set_size(LogicalSize::new(width, WINDOW_H));
    });
    let mut graph = TrafficGraph::new();
    if let Some((img, peak)) = graph.render(true) {
        ui.set_plot(img);
        ui.set_peak(peak);
    }
    let timer = Timer::default();
    let mut tracker = CounterTracker::new();
    let mut last = tracker.poll(0, false).map(|(id, rx, tx, _)| (id, rx, tx));
    let mut time = Instant::now();
    let mut last_adapter = String::new();
    let mut last_down_key: i32 = -2;
    let mut last_up_key: i32 = -2;
    let mut last_peak_key: i32 = -2;
    let weak = ui.as_weak();
    #[cfg(windows)]
    let tray_for_timer = tray.clone();
    timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
        let Some(u) = weak.upgrade() else { return };
        #[cfg(windows)]
        if let Some(t) = &tray_for_timer {
            t.set_active(u.get_sharing());
        }
        if !u.window().is_visible() || u.window().is_minimized() {
            return;
        }
        #[cfg(windows)]
        let hs_idx = if u.get_sharing() && u.get_direct() {
            network::HOTSPOT_INDEX.load(std::sync::atomic::Ordering::Acquire)
        } else {
            0
        };
        #[cfg(not(windows))]
        let hs_idx = 0;
        let now_sample = tracker.poll(hs_idx, u.get_hotspot_graph());
        let elapsed = time.elapsed().as_secs_f32().max(0.001);
        time = Instant::now();
        if elapsed > 3.0 {
            // Skip stale interval (e.g. after restoring from tray) so the graph doesn't spike.
            last = now_sample.map(|(id, rx, tx, _)| (id, rx, tx));
            if let Some((_, _, _, name)) = now_sample
                && name != last_adapter
            {
                u.set_adapter(name.into());
                last_adapter.clear();
                last_adapter.push_str(name);
            }
            return;
        }
        let (adapter_s, down_val, up_val, next_last) =
            if let (Some((id, a, b)), Some((next, c, d, name))) = (last, now_sample)
                && id == next
                && c >= a
                && d >= b
            {
                let down = (c - a) as f32 * 0.000008 / elapsed;
                let up = (d - b) as f32 * 0.000008 / elapsed;
                graph.push(down, up);
                (name, Some(down), Some(up), Some((next, c, d)))
            } else if let Some((next, rx, tx, name)) = now_sample {
                graph.clear();
                (name, None, None, Some((next, rx, tx)))
            } else {
                graph.clear();
                ("No adapter data", None, None, None)
            };
        if adapter_s != last_adapter {
            u.set_adapter(adapter_s.into());
            last_adapter.clear();
            last_adapter.push_str(adapter_s);
        }
        let down_key = down_val.map_or(-1, speed_key);
        if down_key != last_down_key {
            last_down_key = down_key;
            u.set_down(down_val.map_or_else(|| "—".into(), speed));
        }
        let up_key = up_val.map_or(-1, speed_key);
        if up_key != last_up_key {
            last_up_key = up_key;
            u.set_up(up_val.map_or_else(|| "—".into(), speed));
        }
        if let Some((img, peak)) = graph.render(false) {
            u.set_plot(img);
            let peak_key = if graph.was_flat {
                -1
            } else {
                speed_key(graph.smoothed_max)
            };
            if peak_key != last_peak_key {
                last_peak_key = peak_key;
                u.set_peak(peak);
            }
        }
        last = next_last;
    });
    ui.show()?;
    #[cfg(windows)]
    let _tray_check = if !checking
        && std::env::args().any(|a| a == "--live-tray-check")
        && std::env::args().any(|a| a == "--share-test")
    {
        tray.clone().map(|t| t.check_session(&ui))
    } else {
        None
    };
    if std::env::args().any(|arg| arg == "--check") {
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
            click(&u, 150., 20.);
            // PowerSwitch center: x=1+286+26=313, y=40+38+14=92
            click(&u, 313., 92.);
            assert!(u.get_sharing());
            click(&u, 313., 92.);
            assert!(!u.get_sharing());
            // Hotspot settings row: y=40+375+23=438
            click(&u, 150., 438.);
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
            // Band 2 (5 GHz) button inside drawer: x=359+22+3+166+40=590, y=40+276+18=334
            click(&u, 590., 334.);
            snapshot(&u, "expanded.png");
            slint::Timer::single_shot(Duration::from_millis(200), move || {
                u.set_sharing(true);
                u.set_direct(true);
                u.set_radio("5 GHz · Ch 161 · 780 Mbps link".into());
                snapshot(&u, "radio.png");
                u.set_clients(slint::ModelRc::from(
                    &[
                        Client {
                            mac: "02:00:00:00:00:01".into(),
                            ip: "192.168.137.21".into(),
                            rate: 0,
                            name: "iPhone".into(),
                            speed: "12.4 Mbps".into(),
                        },
                        Client {
                            mac: "02:00:00:00:00:02".into(),
                            ip: "192.168.137.22".into(),
                            rate: 5,
                            name: "Laptop".into(),
                            speed: "1.8 Mbps".into(),
                        },
                    ][..],
                ));
                // Devices row: y=40+325+23=388
                click(&u, 150., 388.);
                assert_eq!(u.get_page(), 1);
                // Second device row: y=40+76+4+50+24=194, x=359+22+160=541
                click(&u, 541., 194.);
                assert_eq!(u.get_selected().as_str(), "02:00:00:00:00:02");
                snapshot(&u, "devices.png");
                // Open QR drawer via QR button: x=222+20=242, y=40+69+11=120
                click(&u, 242., 120.);
                assert_eq!(u.get_page(), 4);
                snapshot(&u, "qr.png");
                u.set_sharing(false);
                u.set_clients(Default::default());
                // Network row
                click(&u, 150., 488.);
                assert_eq!(u.get_page(), 3);
                u.set_uplinks(slint::ModelRc::from(
                    &[UplinkInfo {
                        name: "Ethernet".into(),
                        address: "192.0.2.24".into(),
                        gateway: "192.0.2.1".into(),
                    }][..],
                ));
                click(&u, 632., 110.);
                assert!(u.get_network_settings());
                // Select each source in Settings.
                click(&u, 541., 245.);
                assert_eq!(u.get_choice().as_str(), "CloudflareWARP");
                // Source 1 (Ethernet): y=40+42+74+4+34+17=211
                click(&u, 541., 211.);
                assert_eq!(u.get_choice().as_str(), "Ethernet");
                u.set_restricted(true);
                click(&u, 313., 92.);
                assert!(!u.get_sharing());
                snapshot(&u, "policy.png");
                u.set_npcap(true);
                u.set_mobile(true);
                click(&u, 260., 150.);
                assert!(u.get_custom() && !u.get_mobile() && u.get_sharing());
                click(&u, 313., 92.);
                assert!(!u.get_sharing());
                u.set_custom(false);
                u.set_restricted(false);
                snapshot(&u, "routing.png");
                // Rust router segmented button: x=359+22+169+82=632, y=40+42+218+18=318
                click(&u, 632., 318.);
                assert!(u.get_custom());
                u.set_restricted(true);
                u.set_npcap(false);
                click(&u, 313., 92.);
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
                click(&u, 313., 92.);
                assert!(u.get_sharing());
                click(&u, 313., 92.);
                assert!(!u.get_sharing());
                let panel = u.as_weak();
                slint::Timer::single_shot(Duration::from_millis(200), move || {
                    let u = panel.unwrap();
                    snapshot(&u, "dhcp.png");
                    click(&u, 460., 110.);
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
                    // Hotspot settings row: y=438
                    click(&u, 150., 438.);
                    assert_eq!(u.get_page(), 2);
                    // Mobile Hotspot button: x=359+22+3+166+82=632, y=40+208+18=266
                    click(&u, 632., 266.);
                    // Save button: x=359+22+244+46=671, y=40+429+17=486
                    click(&u, 671., 486.);
                    assert_eq!(u.get_page(), 0);
                    assert!(u.get_mobile() && !u.get_custom());
                    u.invoke_open(2);
                    // Wi-Fi Direct button: x=359+22+3+82=466, y=266
                    click(&u, 466., 266.);
                    // 2.4 GHz band button: x=359+22+3+83+40=507, y=334
                    click(&u, 507., 334.);
                    // Keep-band MiniToggle: x=359+22+296+20=697, y=40+326+3+11=380
                    click(&u, 697., 380.);
                    // Save button: x=671, y=486
                    click(&u, 671., 486.);
                    assert!(u.get_keep_band());
                    assert!(!u.get_mobile());
                    let _ = EXPANDED_W;
                });
            });
        });
        let weak = ui.as_weak();
        slint::Timer::single_shot(Duration::from_secs(4), move || {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(diagnostics::path("check.log"))
                .unwrap();
            writeln!(f, "Collapsed {:?}", weak.unwrap().window().size()).unwrap();
            snapshot(&weak.unwrap(), "compact.png");
            let _ = slint::quit_event_loop();
        });
    }
    let result = slint::run_event_loop_until_quit();
    ui.invoke_save_prefs();
    #[cfg(windows)]
    if let Some((tx, thread)) = worker {
        network::CANCEL_START.store(true, std::sync::atomic::Ordering::Release);
        let _ = tx.send(network::Command::Quit);
        let _ = thread.join();
    }
    result
}
