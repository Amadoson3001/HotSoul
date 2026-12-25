//! Scoped coordination with Windows' automatic DHCP server on Wi-Fi Direct.
use super::{adapter, network::Result};
use std::{net::Ipv4Addr, ptr::null_mut, thread::sleep, time::Duration};
use windows_sys::{
    Win32::{
        NetworkManagement::IpHelper::*, Networking::WinSock::AF_INET, System::Services::*,
        UI::WindowsAndMessaging::*,
    },
    w,
};

struct Handle(SC_HANDLE);
unsafe impl Send for Handle {}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
fn service() -> Result<Handle> {
    unsafe {
        let scm = Handle(OpenSCManagerW(null_mut(), null_mut(), SC_MANAGER_CONNECT));
        if scm.0.is_null() {
            return Err("Service manager unavailable.".into());
        }
        let h = OpenServiceW(
            scm.0,
            w!("SharedAccess"),
            SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_START,
        );
        if h.is_null() {
            return Err("Cannot manage SharedAccess.".into());
        }
        Ok(Handle(h))
    }
}
fn query(h: &Handle) -> Result<SERVICE_STATUS_PROCESS> {
    let mut s = SERVICE_STATUS_PROCESS::default();
    let mut n = 0;
    if unsafe {
        QueryServiceStatusEx(
            h.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut s).cast(),
            size_of_val(&s) as u32,
            &mut n,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(s)
}
fn eligible(rows: &[(Ipv4Addr, u32)], ips: &[Ipv4Addr], pid: u32) -> bool {
    pid != 0
        && !rows.is_empty()
        && rows
            .iter()
            .all(|(a, p)| *p == pid && !a.is_unspecified() && ips.contains(a))
}
fn owns(index: u32, h: &Handle) -> Result<bool> {
    let status = query(h)?;
    if status.dwCurrentState != SERVICE_RUNNING {
        return Ok(false);
    }
    let ips = adapter::private_ips(index);
    let mut n = 0;
    unsafe {
        GetExtendedUdpTable(
            null_mut(),
            &mut n,
            0,
            AF_INET.into(),
            UDP_TABLE_OWNER_PID,
            0,
        );
        let mut data = vec![0u32; n as usize / 4 + 128];
        n = (data.len() * 4) as u32;
        let t = data.as_mut_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
        if GetExtendedUdpTable(t.cast(), &mut n, 0, AF_INET.into(), UDP_TABLE_OWNER_PID, 0) != 0 {
            return Err("Cannot identify DHCP owner.".into());
        }
        let rows = std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
        let ports: Vec<_> = rows
            .iter()
            .filter(|r| u16::from_be(r.dwLocalPort as u16) == 67)
            .map(|r| (Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()), r.dwOwningPid))
            .collect();
        Ok(eligible(&ports, &ips, status.dwProcessId))
    }
}
pub fn service_state() -> Option<u32> {
    unsafe {
        let scm = Handle(OpenSCManagerW(null_mut(), null_mut(), SC_MANAGER_CONNECT));
        if scm.0.is_null() {
            return None;
        }
        let h = OpenServiceW(scm.0, w!("SharedAccess"), SERVICE_QUERY_STATUS);
        if h.is_null() {
            return None;
        }
        query(&Handle(h)).ok().map(|s| s.dwCurrentState)
    }
}
pub struct Pause(Handle);
pub fn standalone(index: u32) -> Result<bool> {
    if adapter::listeners(67)?.is_empty() {
        return Ok(false);
    }
    owns(index, &service()?)
}

pub fn use_windows_dhcp(index: u32) -> Result<bool> {
    if !standalone(index)? {
        return Ok(false);
    }
    let answer = unsafe {
        MessageBoxW(
            null_mut(),
            w!(
                "Use Windows DHCP with the Rust router?\n\nYes: Windows assigns addresses so Wi-Fi Direct can track connections. HotSoul still routes traffic through the selected adapter.\n\nNo: use the custom DHCP pool instead. Some devices may reconnect every 30 seconds."
            ),
            w!("HotSoul — Choose DHCP server"),
            MB_YESNOCANCEL | MB_ICONQUESTION | MB_SETFOREGROUND,
        )
    };
    match answer {
        IDYES => Ok(true),
        IDNO => Ok(false),
        _ => Err("Startup cancelled.".into()),
    }
}
impl Pause {
    pub fn offer(index: u32) -> Result<Option<Self>> {
        if adapter::listeners(67)?.is_empty() {
            return Ok(None);
        }
        let h = service()?;
        if !owns(index, &h)? {
            return Ok(None);
        }
        super::network::progress("Waiting for DHCP confirmation…", false);
        let answer = unsafe {
            MessageBoxW(
                null_mut(),
                w!(
                    "Windows SharedAccess is serving DHCP on this hotspot. Pause it so HotSoul can assign addresses?\n\nThis can interrupt other Windows sharing. HotSoul will restart SharedAccess when you stop the router or if startup fails. Closing to the tray keeps the router running."
                ),
                w!("HotSoul — DHCP conflict"),
                MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING | MB_SETFOREGROUND,
            )
        };
        super::network::progress("Checking Windows sharing…", false);
        if answer != IDYES {
            return Err("Windows DHCP left running.".into());
        }
        if !owns(index, &h)? {
            return Err("DHCP owner changed. Retry.".into());
        }
        let mut status = SERVICE_STATUS::default();
        if unsafe { ControlService(h.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            return Err("Windows refused to pause DHCP.".into());
        }
        let pause = Self(h);
        for _ in 0..600 {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            if query(&pause.0)?.dwCurrentState == SERVICE_STOPPED {
                return Ok(Some(pause));
            }
            sleep(Duration::from_millis(10))
        }
        Err("Windows DHCP is still stopping.".into())
    }
}
impl Drop for Pause {
    fn drop(&mut self) {
        let mut requested = false;
        for _ in 0..1000 {
            match query(&self.0).map(|s| s.dwCurrentState) {
                Ok(SERVICE_RUNNING) => return,
                Ok(SERVICE_STOPPED) if !requested => {
                    requested = unsafe { StartServiceW(self.0.0, 0, null_mut()) } != 0;
                }
                _ => {}
            }
            sleep(Duration::from_millis(10))
        }
        unsafe {
            MessageBoxW(
                null_mut(),
                w!(
                    "Could not confirm SharedAccess restarted. Check Internet Connection Sharing in Windows Services."
                ),
                w!("HotSoul"),
                MB_OK | MB_ICONWARNING,
            );
        }
    }
}
#[test]
fn only_pause_private_owner() {
    let ip = Ipv4Addr::new(192, 168, 137, 1);
    let ips = [ip];
    assert!(eligible(&[(ip, 123)], &ips, 123));
    for rows in [
        vec![],
        vec![(ip, 456)],
        vec![(Ipv4Addr::UNSPECIFIED, 123)],
        vec![(ip, 123), (Ipv4Addr::LOCALHOST, 123)],
    ] {
        assert!(!eligible(&rows, &ips, 123))
    }
}
