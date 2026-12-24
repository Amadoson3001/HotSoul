//! Notification-area window on Slint's Windows event thread.
use crate::Dashboard;
use slint::ComponentHandle;
use std::{cell::RefCell, ptr::null_mut};
use windows_sys::{
    Win32::{
        Foundation::*,
        System::LibraryLoader::GetModuleHandleW,
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    w,
};
thread_local! {static APP:RefCell<Option<slint::Weak<Dashboard>>>=const{RefCell::new(None)};}
const EVENT: u32 = WM_APP + 18;
fn icon(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut d = NOTIFYICONDATAW::default();
    d.cbSize = size_of_val(&d) as u32;
    d.hWnd = hwnd;
    d.uID = 1;
    d.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    d.uCallbackMessage = EVENT;
    d.hIcon = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };
    for (slot, c) in d
        .szTip
        .iter_mut()
        .zip("HotSoul — Open hotspot controls".encode_utf16())
    {
        *slot = c
    }
    d
}
fn restore() {
    APP.with(|app| {
        if let Some(ui) = app.borrow().as_ref().and_then(|w| w.upgrade()) {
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
                        AppendMenuW(menu, MF_STRING, 1, w!("Open HotSoul"));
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
                        match selected {
                            1 => restore(),
                            2 => {
                                let _ = slint::quit_event_loop();
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
            return 0;
        }
        if msg >= 0xc000 && msg == RegisterWindowMessageW(w!("TaskbarCreated")) {
            Shell_NotifyIconW(NIM_ADD, &icon(hwnd));
            return 0;
        }
        DefWindowProcW(hwnd, msg, w, l)
    }
}
pub struct Tray(HWND);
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
            if RegisterClassW(&cls) == 0 {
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
                return None;
            }
            if Shell_NotifyIconW(NIM_ADD, &icon(hwnd)) == 0 {
                DestroyWindow(hwnd);
                return None;
            }
            APP.with(|cell| cell.replace(Some(ui.as_weak())));
            Some(Self(hwnd))
        }
    }
    // Exercise the real close callback and tray event against a running session.
    pub fn check_session(self: std::rc::Rc<Self>, ui: &Dashboard) -> std::rc::Rc<slint::Timer> {
        use std::{io::Write, time::Duration};
        let timer = std::rc::Rc::new(slint::Timer::default());
        let stop = std::rc::Rc::downgrade(&timer);
        let weak = ui.as_weak();
        let mut ticks = 0;
        let Ok(path) = std::env::current_exe() else {
            return timer;
        };
        let Ok(mut log) = std::fs::File::create_new(path.with_extension("tray.log")) else {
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
                if ticks == 60 {
                    if let Some(t) = stop.upgrade() {
                        t.stop();
                    }
                }
            },
        );
        timer
    }
    pub fn test_restore(&self) {
        unsafe {
            PostMessageW(self.0, EVENT, 0, WM_LBUTTONUP as isize);
        }
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &icon(self.0));
            DestroyWindow(self.0);
        }
        APP.with(|cell| cell.replace(None));
    }
}
