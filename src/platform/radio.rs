use std::ptr::{null, null_mut};
use windows_sys::{
    Win32::{Foundation::HANDLE, NetworkManagement::IpHelper::*},
    core::GUID,
};

#[link(name = "wlanapi")]
unsafe extern "system" {
    fn WlanOpenHandle(
        version: u32,
        reserved: *const (),
        negotiated: *mut u32,
        handle: *mut HANDLE,
    ) -> u32;
    fn WlanQueryInterface(
        handle: HANDLE,
        id: *const GUID,
        opcode: i32,
        reserved: *const (),
        size: *mut u32,
        data: *mut *mut u8,
        kind: *mut i32,
    ) -> u32;
    fn WlanFreeMemory(data: *mut u8);
    fn WlanCloseHandle(handle: HANDLE, reserved: *const ()) -> u32;
}

// Query the active virtual interface, not the physical station's connection.
fn channel(id: &GUID) -> Option<u32> {
    const WLAN_INTF_OPCODE_CHANNEL_NUMBER: i32 = 8;
    let mut handle = null_mut();
    let mut version = 0;
    let mut size = 0;
    let mut data = null_mut();
    unsafe {
        if WlanOpenHandle(2, null(), &mut version, &mut handle) != 0 {
            return None;
        }
        let status = WlanQueryInterface(
            handle,
            id,
            WLAN_INTF_OPCODE_CHANNEL_NUMBER,
            null(),
            &mut size,
            &mut data,
            null_mut(),
        );
        let value = if status == 0 && !data.is_null() {
            let result = (size >= 4).then(|| data.cast::<u32>().read_unaligned());
            WlanFreeMemory(data);
            result.filter(|ch| *ch != 0)
        } else {
            None
        };
        WlanCloseHandle(handle, null());
        value
    }
}

fn format_radio(channel: Option<u32>, tx: u64) -> String {
    let mut s = match channel {
        Some(n @ 1..=14) => format!("2.4 GHz · Ch {n}"),
        Some(n @ 36..=177) => format!("5 GHz · Ch {n}"),
        Some(n) => format!("Ch {n}"),
        None => "Auto band".to_owned(),
    };
    if tx >= 1_000_000 && tx != u64::MAX {
        s.push_str(&format!(" · {} Mbps link", tx / 1_000_000));
    }
    s
}

pub fn describe(index: u32) -> String {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    if unsafe { GetIfEntry2(&mut row) } != 0 {
        return "Wi-Fi Direct".to_owned();
    }
    format_radio(channel(&row.InterfaceGuid), row.TransmitLinkSpeed)
}

#[test]
fn radio_readings() {
    assert_eq!(
        format_radio(Some(161), 780000000),
        "5 GHz · Ch 161 · 780 Mbps link"
    );
    assert_eq!(
        format_radio(Some(6), 130000000),
        "2.4 GHz · Ch 6 · 130 Mbps link"
    );
    assert_eq!(format_radio(Some(36), 0), "5 GHz · Ch 36");
    assert_eq!(format_radio(None, u64::MAX), "Auto band");
}

use super::network::Result;
use std::{
    io::{BufRead, BufReader, Write},
    os::windows::process::CommandExt,
    process::{Child, Command, Stdio},
};

pub struct BandLease(Child);

impl BandLease {
    pub fn acquire(band: i32) -> Result<Option<Self>> {
        let request = match band {
            0 => return Ok(None),
            1 => "24",
            2 => "5",
            _ => return Err("Unsupported radio mode.".into()),
        };
        let root = super::port::system_dir();
        let shell = root.join(r"WindowsPowerShell\v1.0");
        let mut child = Command::new(shell.join("powershell.exe"))
            .current_dir(&root)
            .env("PSModulePath", shell.join("Modules"))
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                include_str!("band.ps1"),
            ])
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut line = String::new();
        writeln!(child.stdin.as_mut().unwrap(), "{request}")?;
        let mut output = BufReader::new(child.stdout.take().unwrap());
        output.read_line(&mut line)?;
        if line.trim() != "READY" {
            drop(child.stdin.take());
            let _ = child.wait();
            return Err(if line.trim().is_empty() {
                "Intel radio switch failed.".to_owned()
            } else {
                line.trim().to_owned()
            }
            .into());
        }
        child.stdout = Some(output.into_inner());
        Ok(Some(Self(child)))
    }
    pub fn fallback_to_24(&mut self) -> Result<()> {
        self.request("24")
    }
    pub fn check_prepared(&mut self) -> Result<()> {
        self.request("CHECK")
    }
    fn request(&mut self, command: &str) -> Result<()> {
        writeln!(
            self.0.stdin.as_mut().ok_or("Radio helper unavailable.")?,
            "{command}"
        )?;
        let mut result = String::new();
        BufReader::new(self.0.stdout.as_mut().ok_or("Radio helper unavailable.")?)
            .read_line(&mut result)?;
        if result.trim() != "READY" {
            return Err(if result.trim().is_empty() {
                "Radio helper stopped. Retry.".to_string()
            } else {
                result.trim().to_owned()
            }
            .into());
        }
        Ok(())
    }
    // Closing the pipe tells the helper to begin restoring the driver.
    // Drop still waits for confirmation, including on startup failure.
    pub fn begin_restore(&mut self) {
        drop(self.0.stdin.take());
    }
    pub fn verify(&self, index: u32, band: i32) -> Result<u32> {
        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: index,
            ..Default::default()
        };
        for _ in 0..12 {
            if unsafe { GetIfEntry2(&mut row) } == 0
                && let Some(ch) = channel(&row.InterfaceGuid)
            {
                if matches!((band, ch), (1, 1..=14) | (2, 36..=177)) {
                    return Ok(ch);
                }
                return Err(format!("Driver chose Ch {ch}. Try Auto.").into());
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        Err("Could not verify the Wi-Fi channel.".into())
    }
}
pub fn low_five(ch: u32) -> bool {
    matches!(ch, 36 | 40 | 44 | 48)
}
#[test]
fn compatibility_channels() {
    for ch in [36, 40, 44, 48] {
        assert!(low_five(ch));
    }
    for ch in [0, 6, 38, 52, 149, 153, 161] {
        assert!(!low_five(ch));
    }
}
impl Drop for BandLease {
    fn drop(&mut self) {
        self.begin_restore();
        if !self.0.wait().is_ok_and(|s| s.success()) {
            use windows_sys::{Win32::UI::WindowsAndMessaging::*, w};
            unsafe {
                MessageBoxW(
                    null_mut(),
                    w!(
                        "Unable to confirm restoration of Intel Wi-Fi settings. Check the adapter's Wireless Mode and Channel Width in Device Manager."
                    ),
                    w!("HotSoul"),
                    MB_OK | MB_ICONWARNING,
                );
            }
        }
    }
}
#[test]
fn automatic_leaves_driver_alone() {
    assert!(BandLease::acquire(0).unwrap().is_none());
    assert!(BandLease::acquire(3).is_err());
}
