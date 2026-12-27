//! Notification-area window with native Wi-Fi icon and quick actions.
use crate::Dashboard;
use slint::ComponentHandle;
use std::{
    cell::{Cell, RefCell},
    ptr::null_mut,
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::LibraryLoader::GetModuleHandleW,
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    w,
};

struct TrayIcons {
    idle: (HICON, bool),
    active: (HICON, bool),
}

thread_local! {
    static APP: RefCell<Option<slint::Weak<Dashboard>>> = const { RefCell::new(None) };
    static ICONS: Cell<(HICON, HICON)> = const { Cell::new((null_mut(), null_mut())) };
    static ACTIVE: Cell<bool> = const { Cell::new(false) };
}

const EVENT: u32 = WM_APP + 18;

fn taskbar_created_msg() -> u32 {
    static MSG: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *MSG.get_or_init(|| unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) })
}

fn make_tray_icon(active: bool) -> (HICON, bool) {
    let s = unsafe { GetSystemMetrics(SM_CXSMICON) }.clamp(16, 48);
    let scale = s as f32 / 16.0;
    unsafe {
        let mut bmi = BITMAPINFO::default();
        bmi.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = s;
        bmi.bmiHeader.biHeight = -s; // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        let mut bits = null_mut();
        let color = CreateDIBSection(null_mut(), &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        if color.is_null() || bits.is_null() {
            return (LoadIconW(null_mut(), IDI_APPLICATION), false);
        }
        let px = std::slice::from_raw_parts_mut(bits.cast::<u8>(), (s * s * 4) as usize);
        let (cr, cg, cb): (u8, u8, u8) = if active {
            (67, 201, 149) // connected
        } else {
            (101, 173, 255) // idle
        };
        let cx = 7.5_f32;
        let cy = 12.2_f32;
        for y in 0..s {
            for x in 0..s {
                let fx = (x as f32 + 0.5) / scale - 0.5;
                let fy = (y as f32 + 0.5) / scale - 0.5;
                let dx = fx - cx;
                let dy = cy - fy;
                let r = dx.hypot(dy);
                let mut a = 0.0_f32;
                // Taper the signal point into a flame at small icon sizes.
                if r <= 1.7 {
                    a = (2.1 - r).clamp(0., 1.);
                }
                if (0.0..3.2).contains(&dy) {
                    a = a.max((2.0 - dy * 0.54 - (dx - dy * 0.19).abs()).clamp(0., 1.));
                }
                // Inner and outer Wi-Fi arcs facing upward
                if dy > 0.3 && dx.abs() <= dy * 1.18 {
                    let d1 = (r - 4.7).abs();
                    if d1 < 1.25 {
                        a = a.max((1.25 - d1) / 0.85);
                    }
                    let d2 = (r - 8.2).abs();
                    if d2 < 1.25 {
                        a = a.max((1.25 - d2) / 0.85);
                    }
                }
                // Tiny glowing status dot at bottom-right when live
                let (mut pr, mut pg, mut pb) = (cr, cg, cb);
                if active {
                    let gd = (fx - 12.5).hypot(fy - 12.5);
                    if gd <= 2.7 {
                        a = 1.0;
                        if gd <= 1.8 {
                            pr = 140;
                            pg = 245;
                            pb = 195;
                        } else {
                            pr = 20;
                            pg = 30;
                            pb = 26;
                        }
                    }
                }
                let alpha = a.clamp(0.0, 1.0);
                let off = ((y * s + x) * 4) as usize;
                // BGRA premultiplied
                px[off] = (pb as f32 * alpha) as u8;
                px[off + 1] = (pg as f32 * alpha) as u8;
                px[off + 2] = (pr as f32 * alpha) as u8;
                px[off + 3] = (255.0 * alpha) as u8;
            }
        }
        // Monochrome mask scanlines must be 16-bit (word) aligned.
        let mask_stride = (s as usize).div_ceil(16) * 2;
        let mask_bytes = [0u8; 6 * 48];
        let mask = CreateBitmap(
            s,
            s,
            1,
            1,
            mask_bytes[..mask_stride * s as usize].as_ptr().cast(),
        );
        let info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask,
            hbmColor: color,
        };
        let hicon = CreateIconIndirect(&info);
        if !mask.is_null() {
            DeleteObject(mask);
        }
        DeleteObject(color);
        if hicon.is_null() {
            (LoadIconW(null_mut(), IDI_APPLICATION), false)
        } else {
            (hicon, true)
        }
    }
}

fn icon_data(hwnd: HWND, active: bool) -> NOTIFYICONDATAW {
    let mut d = NOTIFYICONDATAW::default();
    d.cbSize = size_of_val(&d) as u32;
    d.hWnd = hwnd;
    d.uID = 1;
    d.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    d.uCallbackMessage = EVENT;
    let (idle, live) = ICONS.get();
    let chosen = if active { live } else { idle };
    d.hIcon = if chosen.is_null() {
        unsafe { LoadIconW(null_mut(), IDI_APPLICATION) }
    } else {
        chosen
    };
    let tip = if active {
        "HotSoul — Sharing active"
    } else {
        "HotSoul — Ready"
    };
    // NOTIFYICONDATAW is packed on 32-bit Windows.
    let mut tooltip = [0u16; 128];
    for (slot, c) in tooltip.iter_mut().zip(tip.encode_utf16()) {
        *slot = c;
    }
    d.szTip = tooltip;
    d
}

fn restore() {
    APP.with(|app| {
        if let Some(ui) = app.borrow().as_ref().and_then(|w| w.upgrade()) {
            ui.set_window_active(true);
            let _ = ui.show();
            ui.window().set_minimized(false);
        }
    });
}

unsafe extern "system" fn callback(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    unsafe {
        if msg == EVENT {
            match l as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => restore(),
                WM_RBUTTONUP => {
                    let menu = CreatePopupMenu();
                    if !menu.is_null() {
                        let (sharing, can_copy) = APP.with(|app| {
                            app.borrow()
                                .as_ref()
                                .and_then(|w| w.upgrade())
                                .map(|ui| (ui.get_sharing(), !ui.get_password().is_empty()))
                                .unwrap_or((false, false))
                        });
                        AppendMenuW(menu, MF_STRING, 1, w!("Open HotSoul"));
                        AppendMenuW(
                            menu,
                            MF_STRING,
                            3,
                            if sharing {
                                w!("Stop sharing")
                            } else {
                                w!("Start sharing")
                            },
                        );
                        if can_copy {
                            AppendMenuW(menu, MF_STRING, 4, w!("Copy Wi-Fi password"));
                        }
                        AppendMenuW(menu, MF_SEPARATOR, 0, null_mut());
                        AppendMenuW(menu, MF_STRING, 2, w!("Stop HotSoul and exit"));
                        let mut p = POINT::default();
                        GetCursorPos(&mut p);
                        SetForegroundWindow(hwnd);
                        let selected = TrackPopupMenu(
                            menu,
                            TPM_RETURNCMD | TPM_RIGHTBUTTON,
                            p.x,
                            p.y,
                            0,
                            hwnd,
                            null_mut(),
                        );
                        DestroyMenu(menu);
                        PostMessageW(hwnd, WM_NULL, 0, 0);
                        match selected {
                            1 => restore(),
                            2 => {
                                let _ = slint::quit_event_loop();
                            }
                            3 => {
                                APP.with(|app| {
                                    if let Some(ui) =
                                        app.borrow().as_ref().and_then(|w| w.upgrade())
                                    {
                                        if ui.get_ready() && !ui.get_busy() {
                                            if ui.get_admin() || ui.get_sharing() {
                                                let next = !ui.get_sharing();
                                                ui.set_pending_action(if next { 1 } else { 2 });
                                                ui.invoke_power(next);
                                            } else {
                                                restore();
                                                ui.invoke_open(3);
                                                ui.set_note(
                                                    "Run as administrator to start sharing.".into(),
                                                );
                                            }
                                        } else {
                                            restore();
                                        }
                                    }
                                });
                            }
                            4 => {
                                APP.with(|app| {
                                    if let Some(ui) =
                                        app.borrow().as_ref().and_then(|w| w.upgrade())
                                        && !crate::copy_to_clipboard(
                                            hwnd,
                                            ui.get_password().as_str(),
                                        )
                                    {
                                        restore();
                                        ui.set_note(
                                            "Clipboard unavailable. Try copying again.".into(),
                                        );
                                    }
                                });
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
            return 0;
        }
        if msg >= 0xc000 && msg == taskbar_created_msg() {
            Shell_NotifyIconW(NIM_ADD, &icon_data(hwnd, ACTIVE.get()));
            return 0;
        }
        DefWindowProcW(hwnd, msg, w, l)
    }
}

pub struct Tray {
    hwnd: HWND,
    icons: TrayIcons,
}

impl Tray {
    pub fn new(ui: &Dashboard) -> Option<Self> {
        unsafe {
            let instance = GetModuleHandleW(null_mut());
            let cls = WNDCLASSW {
                lpfnWndProc: Some(callback),
                lpszClassName: w!("HotSoul.Notification"),
                hInstance: instance,
                ..Default::default()
            };
            if RegisterClassW(&cls) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
                return None;
            }
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                cls.lpszClassName,
                w!("HotSoul tray"),
                WS_POPUP,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                instance,
                null_mut(),
            );
            if hwnd.is_null() {
                UnregisterClassW(cls.lpszClassName, instance);
                return None;
            }
            let icons = TrayIcons {
                idle: make_tray_icon(false),
                active: make_tray_icon(true),
            };
            ICONS.set((icons.idle.0, icons.active.0));
            ACTIVE.set(false);
            if Shell_NotifyIconW(NIM_ADD, &icon_data(hwnd, false)) == 0 {
                if icons.idle.1 && !icons.idle.0.is_null() {
                    DestroyIcon(icons.idle.0);
                }
                if icons.active.1 && !icons.active.0.is_null() {
                    DestroyIcon(icons.active.0);
                }
                ICONS.set((null_mut(), null_mut()));
                DestroyWindow(hwnd);
                UnregisterClassW(cls.lpszClassName, instance);
                return None;
            }
            APP.with(|cell| cell.replace(Some(ui.as_weak())));
            Some(Self { hwnd, icons })
        }
    }

    pub fn joined(&self, name: &str) {
        let mut data = icon_data(self.hwnd, true);
        data.uFlags = NIF_INFO;
        let mut msg = [0u16; 256];
        for (slot, ch) in msg[..255]
            .iter_mut()
            .zip(format!("Device connected: {name}").encode_utf16())
        {
            *slot = ch;
        }
        data.szInfo = msg;
        let mut title = [0u16; 64];
        for (slot, ch) in title.iter_mut().zip("HotSoul".encode_utf16()) {
            *slot = ch;
        }
        data.szInfoTitle = title;
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &data);
        }
    }
    pub fn set_active(&self, active: bool) {
        if ACTIVE.get() == active {
            return;
        }
        ACTIVE.set(active);
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &icon_data(self.hwnd, active));
        }
    }

    // Exercise the real close callback and tray event against a running session.
    pub fn check_session(self: std::rc::Rc<Self>, ui: &Dashboard) -> std::rc::Rc<slint::Timer> {
        use std::{io::Write, time::Duration};
        let timer = std::rc::Rc::new(slint::Timer::default());
        let stop = std::rc::Rc::downgrade(&timer);
        let weak = ui.as_weak();
        let mut ticks = 0;
        let Some(mut log) = crate::diagnostics::new_log("tray.log") else {
            return timer;
        };
        timer.start(
            slint::TimerMode::Repeated,
            Duration::from_secs(1),
            move || {
                let Some(ui) = weak.upgrade() else { return };
                let active = ui.get_sharing() && ui.get_direct() && ui.get_custom();
                if ticks == 0 && !active {
                    return;
                }
                ticks += 1;
                if ticks == 2 && active {
                    ui.invoke_exit();
                }
                if matches!(ticks, 2 | 9 | 12 | 30 | 60) {
                    let _ = writeln!(
                        log,
                        "t={ticks} visible={} router={active} leases={} status={}",
                        ui.window().is_visible(),
                        slint::Model::row_count(&ui.get_clients()),
                        ui.get_info()
                    );
                }
                if ticks == 9 {
                    self.test_restore();
                }
                if ticks == 60
                    && let Some(t) = stop.upgrade()
                {
                    t.stop();
                }
            },
        );
        timer
    }

    pub fn test_restore(&self) {
        unsafe {
            PostMessageW(self.hwnd, EVENT, 0, WM_LBUTTONUP as isize);
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            let mut del = NOTIFYICONDATAW::default();
            del.cbSize = size_of_val(&del) as u32;
            del.hWnd = self.hwnd;
            del.uID = 1;
            Shell_NotifyIconW(NIM_DELETE, &del);
            DestroyWindow(self.hwnd);
            UnregisterClassW(w!("HotSoul.Notification"), GetModuleHandleW(null_mut()));
            if self.icons.idle.1 && !self.icons.idle.0.is_null() {
                DestroyIcon(self.icons.idle.0);
            }
            if self.icons.active.1 && !self.icons.active.0.is_null() {
                DestroyIcon(self.icons.active.0);
            }
        }
        ICONS.set((null_mut(), null_mut()));
        APP.with(|cell| cell.replace(None));
    }
}
