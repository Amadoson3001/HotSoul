#![windows_subsystem = "windows"]
mod diagnostics;
#[cfg(windows)]
mod platform;
#[cfg(windows)]
use platform::{network, tray, verify};
use slint::{ComponentHandle, Image, LogicalSize, Rgba8Pixel, SharedPixelBuffer, Timer, TimerMode};
use std::time::{Duration, Instant};
slint::slint! { export { Dashboard, Client } from "ui/dashboard.slint"; }

#[cfg(windows)]
fn counters() -> Option<(u32, u64, u64, String)> {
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
            .filter(|r| r.OperStatus == 1 && matches!(r.Type, 6 | 71))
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
                    String::from_utf16_lossy(r.Alias.split(|c| *c == 0).next().unwrap_or_default()),
                )
            });
        FreeMibTable(table.cast());
        result
    }
}
#[cfg(not(windows))]
fn counters() -> Option<(u32, u64, u64, String)> {
    None
}

fn graph(samples: &[f32; 61]) -> Image {
    let mut pixels = SharedPixelBuffer::<Rgba8Pixel>::new(600, 144);
    let bytes = pixels.make_mut_bytes();
    let max = samples.iter().copied().fold(0.01_f32, f32::max);
    let mut prev = 137. - samples[0] * 128. / max;
    for x in 0..600 {
        let i = x / 10;
        let value = samples[i] + (samples[i + 1] - samples[i]) * (x % 10) as f32 / 10.;
        let line = 137. - value * 128. / max;
        let slope = (line - prev).hypot(1.);
        for y in 0..144 {
            let d = y as f32 - line;
            let alpha = (1.98 - d.abs() / slope).clamp(0., 1.) * 245.;
            let fill = if d > 0. { (144 - y) as f32 * 0.31 } else { 0. };
            let offset = (y * 600 + x) * 4;
            bytes[offset..offset + 4].copy_from_slice(&[157, 189, 209, alpha.max(fill) as u8]);
        }
        prev = line;
    }
    Image::from_rgba8(pixels)
}

fn speed(n: f32) -> slint::SharedString {
    if n < 1. {
        format!("{:.0} Kbps", n * 1000.).into()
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
    ui.on_minimize(move || weak.unwrap().window().set_minimized(true));
    #[cfg(windows)]
    let tray = tray::Tray::new(&ui).map(std::rc::Rc::new);
    #[cfg(windows)]
    let has_tray = tray.is_some();
    #[cfg(not(windows))]
    let has_tray = false;
    let close = move |ui: &Dashboard| {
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
    let weak = ui.as_weak();
    ui.on_drag(move |dx, dy| {
        let u = weak.unwrap();
        let w = u.window();
        let mut p = w.position();
        p.x += (dx * w.scale_factor()).round() as i32;
        p.y += (dy * w.scale_factor()).round() as i32;
        w.set_position(p);
    });
    let weak = ui.as_weak();
    let checking = std::env::args().any(|arg| arg == "--check");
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
    ui.on_resize(move |width| {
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
        u.window().set_size(LogicalSize::new(width, 488.));
    });
    let mut samples = [0_f32; 61];
    ui.set_plot(graph(&samples));
    let timer = Timer::default();
    let mut last = counters();
    let mut time = Instant::now();
    let weak = ui.as_weak();
    timer.start(TimerMode::Repeated, Duration::from_secs(1), move || {
        let Some(u) = weak.upgrade() else { return };
        if !u.window().is_visible() || u.window().is_minimized() {
            return;
        }
        let now = counters();
        let elapsed = time.elapsed().as_secs_f32();
        time = Instant::now();
        if let (Some((id, a, b, _)), Some((next, c, d, name))) = (&last, &now)
            && id == next
            && *c >= *a
            && *d >= *b
        {
            let down = (c - a) as f32 * 0.000008 / elapsed;
            let up = (d - b) as f32 * 0.000008 / elapsed;
            samples.rotate_left(1);
            samples[60] = down;
            u.set_adapter(name.as_str().into());
            u.set_down(speed(down));
            u.set_up(speed(up));
        } else {
            samples.fill(0.);
            u.set_adapter("No adapter data".into());
            u.set_down("—".into());
            u.set_up("—".into());
        }
        u.set_plot(graph(&samples));
        last = now;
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
            click(&u, 295., 89.);
            assert!(u.get_sharing());
            click(&u, 295., 89.);
            assert!(!u.get_sharing());
            click(&u, 120., 400.);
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
            click(&u, 510., 365.);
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
                        },
                        Client {
                            mac: "02:00:00:00:00:02".into(),
                            ip: "192.168.137.22".into(),
                            rate: 5,
                        },
                    ][..],
                ));
                click(&u, 120., 352.);
                assert_eq!(u.get_page(), 1);
                click(&u, 482., 172.);
                assert_eq!(u.get_selected().as_str(), "02:00:00:00:00:02");
                snapshot(&u, "devices.png");
                u.set_sharing(false);
                u.set_clients(Default::default());
                click(&u, 120., 450.);
                assert_eq!(u.get_page(), 3);
                click(&u, 510., 206.);
                assert_eq!(u.get_choice().as_str(), "CloudflareWARP");
                click(&u, 510., 172.);
                assert_eq!(u.get_choice().as_str(), "Ethernet");
                u.set_restricted(true);
                click(&u, 295., 89.);
                assert!(!u.get_sharing());
                snapshot(&u, "policy.png");
                u.set_restricted(false);
                snapshot(&u, "routing.png");
                click(&u, 590., 274.);
                assert!(u.get_custom());
                u.set_restricted(true);
                u.set_npcap(false);
                click(&u, 295., 89.);
                assert!(!u.get_sharing());
                u.set_npcap(true);
                click(&u, 295., 89.);
                assert!(u.get_sharing());
                click(&u, 295., 89.);
                assert!(!u.get_sharing());
                let panel = u.as_weak();
                slint::Timer::single_shot(Duration::from_millis(200), move || {
                    snapshot(&panel.unwrap(), "dhcp.png")
                });
                slint::Timer::single_shot(Duration::from_millis(300), move || {
                    click(&u, 120., 400.);
                    assert_eq!(u.get_page(), 2);
                    click(&u, 630., 288.);
                    click(&u, 630., 448.);
                    assert_eq!(u.get_page(), 0);
                    assert!(u.get_mobile() && !u.get_custom());
                    u.invoke_open(2);
                    click(&u, 441., 288.);
                    click(&u, 475., 364.);
                    click(&u, 652., 397.);
                    click(&u, 630., 448.);
                    assert!(u.get_keep_band());
                    assert!(!u.get_mobile());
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
    #[cfg(windows)]
    if let Some((tx, thread)) = worker {
        let _ = tx.send(network::Command::Quit);
        let _ = thread.join();
    }
    result
}
