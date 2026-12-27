//! NetworkManager controls the Linux radio and routing. Only touch the
//! temporary profile we create, and never displace a connected Wi-Fi uplink.
type Result<T> = std::result::Result<T, &'static str>;

trait Manager {
    fn run(&self, args: &[&str], pass: Option<&str>) -> Result<String>;
}

struct Session<M> {
    nm: M,
    uuid: Option<String>,
}

impl<M: Manager> Session<M> {
    fn start(&mut self, uuid: &str, ssid: &str, pass: &str) -> Result<()> {
        if self.uuid.is_some() {
            return Err("Stop the current hotspot first.");
        }
        let error = crate::validate_credentials(ssid, pass);
        if !error.is_empty() {
            return Err(error);
        }
        if pass.trim() != pass {
            return Err("Remove spaces at the start or end of the password.");
        }
        let devices = self.nm.run(
            &[
                "-t",
                "-e",
                "no",
                "-f",
                "DEVICE,TYPE,STATE",
                "device",
                "status",
            ],
            None,
        )?;
        let mut idle = devices
            .lines()
            .filter_map(|s| s.strip_suffix(":wifi:disconnected"));
        let device = idle
            .next()
            .ok_or("No idle Wi-Fi adapter. Turn on Wi-Fi and use Ethernet.")?;
        if idle.next().is_some() {
            return Err("Multiple idle Wi-Fi adapters. Keep only one enabled.");
        }
        self.nm.run(
            &[
                "connection",
                "add",
                "save",
                "no",
                "type",
                "wifi",
                "ifname",
                device,
                "con-name",
                "HotSoul",
                "connection.uuid",
                uuid,
                "connection.autoconnect",
                "no",
                "ssid",
                ssid,
                "802-11-wireless.mode",
                "ap",
                "wifi-sec.key-mgmt",
                "wpa-psk",
                "wifi-sec.proto",
                "rsn",
                "wifi-sec.psk-flags",
                "2",
                "ipv4.method",
                "shared",
                "ipv6.method",
                "disabled",
            ],
            None,
        )?;
        self.uuid = Some(uuid.to_owned());
        if let Err(err) = self.nm.run(
            &[
                "connection",
                "up",
                "uuid",
                uuid,
                "ifname",
                device,
                "passwd-file",
                "/dev/stdin",
            ],
            Some(pass),
        ) {
            self.stop()?;
            return Err(err);
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        if let Some(id) = &self.uuid
            && self
                .nm
                .run(&["connection", "delete", "uuid", id], None)
                .is_err()
        {
            // Another tool may already have deleted this exact profile.
            let profiles = self
                .nm
                .run(&["-t", "-f", "UUID", "connection", "show"], None)?;
            if profiles.lines().any(|line| line == id) {
                return Err("Could not remove HotSoul. Retry Stop or check NetworkManager.");
            }
        }
        self.uuid = None;
        Ok(())
    }

    fn check_active(&mut self) -> Result<()> {
        if let Some(id) = &self.uuid {
            let active = self.nm.run(
                &["-t", "-f", "UUID", "connection", "show", "--active"],
                None,
            )?;
            if !active.lines().any(|line| line == id) {
                self.stop()?;
                return Err("NetworkManager stopped the hotspot.");
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
struct Nmcli;

#[cfg(target_os = "linux")]
impl Manager for Nmcli {
    fn run(&self, args: &[&str], pass: Option<&str>) -> Result<String> {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let mut child = Command::new("nmcli")
            .env("LC_ALL", "C")
            .args(["--wait", "20"])
            .args(args)
            .stdin(if pass.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Install NetworkManager and nmcli to share Wi-Fi.")?;
        if let Some(pass) = pass
            && let Some(mut input) = child.stdin.take()
        {
            // No password in argv, the environment, or a persistent profile.
            let _ = writeln!(input, "802-11-wireless-security.psk:{pass}");
        }
        let out = child
            .wait_with_output()
            .map_err(|_| "Could not read NetworkManager status.")?;
        match out.status.code() {
            Some(0) => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
            Some(3) => Err("NetworkManager timed out. Check the Wi-Fi adapter."),
            Some(4) => Err("Cannot start the hotspot. Check Wi-Fi access point support."),
            Some(8) => Err("Start NetworkManager and try again."),
            _ => Err("Check NetworkManager permissions and Wi-Fi settings."),
        }
    }
}

#[cfg(target_os = "linux")]
enum Request {
    Start(String, String),
    Stop,
    Quit,
}

#[cfg(target_os = "linux")]
pub fn bind(ui: &crate::Portable) -> impl FnOnce() {
    use slint::ComponentHandle;
    use std::{
        sync::mpsc::{RecvTimeoutError, channel},
        time::Duration,
    };
    let (tx, rx) = channel();
    let shutdown = tx.clone();
    ui.set_supports_sharing(true);
    let weak = ui.as_weak();
    ui.on_toggle(move || {
        let Some(u) = weak.upgrade() else { return };
        if u.get_busy() {
            return;
        }
        let request = if u.get_active() {
            Request::Stop
        } else {
            let name = u.get_ssid();
            let pass = u.get_password();
            let error = crate::validate_credentials(&name, &pass);
            if !error.is_empty() {
                u.set_status(error.into());
                return;
            }
            Request::Start(name.to_string(), pass.to_string())
        };
        if tx.send(request).is_err() {
            u.set_status("Restart HotSoul to reconnect to NetworkManager.".into());
            return;
        }
        u.set_busy(true);
        u.set_status(
            if u.get_active() {
                "Stopping hotspot…"
            } else {
                "Starting hotspot…"
            }
            .into(),
        );
    });
    let weak = ui.as_weak();
    let worker = std::thread::spawn(move || {
        let mut session = Session {
            nm: Nmcli,
            uuid: None,
        };
        loop {
            let result = match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Request::Start(name, pass)) => {
                    std::fs::read_to_string("/proc/sys/kernel/random/uuid")
                        .map_err(|_| "Cannot allocate a temporary network ID.")
                        .and_then(|id| session.start(id.trim(), &name, &pass))
                }
                Ok(Request::Stop) => session.stop(),
                Ok(Request::Quit) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => match session.check_active() {
                    Ok(()) => continue,
                    Err(e) => Err(e),
                },
            };
            let active = session.uuid.is_some();
            if weak
                .upgrade_in_event_loop(move |ui| {
                    ui.set_busy(false);
                    ui.set_active(active);
                    ui.set_status(result.err().unwrap_or_default().into());
                })
                .is_err()
            {
                break;
            }
        }
        if let Err(err) = session.stop() {
            eprintln!("{err}");
        }
    });
    move || {
        let _ = shutdown.send(Request::Quit);
        let _ = worker.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    struct Mock {
        devices: &'static str,
        fail_activation: bool,
        commands: RefCell<Vec<String>>,
    }
    impl Manager for Mock {
        fn run(&self, args: &[&str], pass: Option<&str>) -> Result<String> {
            self.commands.borrow_mut().push(args.join(" "));
            if args.contains(&"status") {
                return Ok(self.devices.into());
            }
            if args.contains(&"up") {
                assert_eq!(pass, Some("secret-test"));
                assert!(args.ends_with(&["passwd-file", "/dev/stdin"]));
                if self.fail_activation {
                    return Err("failed");
                }
            } else {
                assert!(pass.is_none());
            }
            Ok(String::new())
        }
    }
    fn session(devices: &'static str, fail_activation: bool) -> Session<Mock> {
        Session {
            nm: Mock {
                devices,
                fail_activation,
                commands: RefCell::default(),
            },
            uuid: None,
        }
    }
    #[test]
    fn never_replace_an_active_or_ambiguous_wifi_connection() {
        for devices in [
            "wlan0:wifi:connected",
            "w0:wifi:disconnected\nw1:wifi:disconnected",
        ] {
            let mut s = session(devices, false);
            assert!(s.start("test-id", "Test", "secret-test").is_err());
            assert_eq!(s.nm.commands.borrow().len(), 1);
        }
    }
    #[test]
    fn temporary_profiles_are_removed_on_failure_stop_and_disconnect() {
        for mode in 0..3 {
            let mut s = session(
                "eth0:ethernet:connected\nwlan0:wifi:disconnected",
                mode == 0,
            );
            let started = s.start("test-id", "Hot Soul", "secret-test");
            assert_eq!(started.is_ok(), mode != 0);
            if mode == 2 {
                assert!(s.check_active().is_err());
            }
            s.stop().unwrap();
            assert!(s.uuid.is_none());
            let calls = s.nm.commands.borrow();
            assert!(calls[1].contains("save no"));
            assert!(calls.iter().all(|c| !c.contains("secret-test")));
            assert_eq!(calls.last().unwrap(), "connection delete uuid test-id");
            assert_eq!(calls.iter().filter(|c| c.contains("delete")).count(), 1);
        }
    }
}
