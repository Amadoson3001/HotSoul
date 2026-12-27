//! Scoped detection of Windows' automatic DHCP server on Wi-Fi Direct.
use super::{adapter, network::Result};
use std::{mem::offset_of, net::Ipv4Addr, ptr::null_mut};
use windows_sys::{
    Win32::{
        Foundation::ERROR_INSUFFICIENT_BUFFER, NetworkManagement::IpHelper::*,
        Networking::WinSock::AF_INET, System::Services::*,
    },
    w,
};

struct Handle(SC_HANDLE);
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
        let h = OpenServiceW(scm.0, w!("SharedAccess"), SERVICE_QUERY_STATUS);
        if h.is_null() {
            return Err("Cannot query SharedAccess.".into());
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
fn port_67_owners() -> Result<Vec<(Ipv4Addr, u32)>> {
    let mut n = 0u32;
    unsafe {
        GetExtendedUdpTable(
            null_mut(),
            &mut n,
            0,
            AF_INET.into(),
            UDP_TABLE_OWNER_PID,
            0,
        );
        for _ in 0..3 {
            let mut data = vec![0u32; (n as usize).div_ceil(4) + 32];
            n = (data.len() * 4) as u32;
            let t = data.as_mut_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
            let err =
                GetExtendedUdpTable(t.cast(), &mut n, 0, AF_INET.into(), UDP_TABLE_OWNER_PID, 0);
            if err == ERROR_INSUFFICIENT_BUFFER {
                continue;
            }
            if err != 0 {
                return Err("Cannot identify DHCP owner.".into());
            }
            let cap = (data.len() * 4).saturating_sub(offset_of!(MIB_UDPTABLE_OWNER_PID, table))
                / size_of::<MIB_UDPROW_OWNER_PID>();
            let count = ((*t).dwNumEntries as usize).min(cap);
            let rows = std::slice::from_raw_parts((*t).table.as_ptr(), count);
            return Ok(rows
                .iter()
                .filter(|r| u16::from_be(r.dwLocalPort as u16) == 67)
                .map(|r| (Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()), r.dwOwningPid))
                .collect());
        }
    }
    Err("Cannot identify DHCP owner.".into())
}

fn owns_with_ports(index: u32, h: &Handle, ports: &[(Ipv4Addr, u32)]) -> Result<bool> {
    if ports.is_empty() {
        return Ok(false);
    }
    let status = query(h)?;
    if status.dwCurrentState != SERVICE_RUNNING {
        return Ok(false);
    }
    let ips = adapter::private_ips(index);
    Ok(eligible(ports, &ips, status.dwProcessId))
}

pub fn service_state() -> Option<u32> {
    service()
        .ok()
        .and_then(|h| query(&h).ok())
        .map(|s| s.dwCurrentState)
}

pub fn standalone(index: u32) -> Result<bool> {
    let ports = port_67_owners()?;
    if ports.is_empty() {
        return Ok(false);
    }
    owns_with_ports(index, &service()?, &ports)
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
