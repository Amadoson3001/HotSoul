use crate::{Portable, qr, validate_credentials};
use slint::ComponentHandle;

pub fn run(checking: bool) -> Result<(), slint::PlatformError> {
    let ui = Portable::new()?;
    let weak = ui.as_weak();
    ui.on_generate(move || {
        let Some(u) = weak.upgrade() else { return };
        let (name, password) = (u.get_ssid(), u.get_password());
        let error = validate_credentials(&name, &password);
        if !error.is_empty() {
            u.set_status(error.into());
            return;
        }
        if !u.get_busy() && !u.get_active() {
            u.set_status("".into());
        }
        u.set_code(qr::wifi_qr_image(&name, &password, 200));
        u.set_showing(true);
    });
    if checking {
        ui.set_supports_sharing(true);
        ui.set_ssid("Test network".into());
        ui.invoke_generate();
        assert!(!ui.get_showing() && !ui.get_status().is_empty());
        ui.set_password("test-only".into());
        ui.invoke_generate();
        assert!(ui.get_showing() && ui.get_code().size().width > 0);
        let weak = ui.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(400), move || {
            if let Some(u) = weak.upgrade() {
                crate::snapshot(&u, "portable.png");
                let _ = u.hide();
            }
        });
        return ui.run();
    }
    #[cfg(target_os = "linux")]
    let shutdown = crate::linux::bind(&ui);
    let result = ui.run();
    #[cfg(target_os = "linux")]
    shutdown();
    result
}
