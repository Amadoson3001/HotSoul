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
    fs,
    mem::size_of,
    path::PathBuf,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::*,
    Foundation::{ERROR_NO_MORE_ITEMS, INVALID_HANDLE_VALUE},
    System::Registry::*,
};

const INTEL_8265_DESC: &str = "Intel(R) Dual Band Wireless-AC 8265";
const NET_CLASS_GUID_STR: &str = "{4d36e972-e325-11ce-bfc1-08002be10318}";
const NET_CLASS_REG_PATH: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn utf16_slice_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn format_guid_upper(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

fn desired_props(band: i32) -> Result<&'static [(&'static str, &'static str)]> {
    match band {
        1 => Ok(&[
            ("WirelessMode", "32"),
            ("ChannelWidth24", "1"),
            ("FatChannelIntolerant", "0"),
        ]),
        2 => Ok(&[("WirelessMode", "17"), ("ChannelWidth52", "1")]),
        _ => Err("Unsupported radio mode.".into()),
    }
}

struct RegKey(HKEY);
impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn open_key(path: &str, access: u32) -> Option<RegKey> {
    let sub = wide(path);
    let mut key: HKEY = null_mut();
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.as_ptr(), 0, access, &mut key) };
    (status == 0 && !key.is_null()).then_some(RegKey(key))
}

fn read_reg_sz(key: HKEY, name: &str) -> Option<String> {
    let val_name = wide(name);
    let mut kind = 0u32;
    let mut bytes = 0u32;
    let status = unsafe {
        RegQueryValueExW(
            key,
            val_name.as_ptr(),
            null(),
            &mut kind,
            null_mut(),
            &mut bytes,
        )
    };
    if status != 0 || kind != REG_SZ || bytes == 0 {
        return None;
    }
    let mut buf = vec![0u16; (bytes as usize + 1) / 2];
    let mut len = (buf.len() * 2) as u32;
    let status = unsafe {
        RegQueryValueExW(
            key,
            val_name.as_ptr(),
            null(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if status != 0 || kind != REG_SZ {
        return None;
    }
    let used = (len as usize / 2).min(buf.len());
    Some(utf16_slice_to_string(&buf[..used]))
}

fn write_reg_sz(key: HKEY, name: &str, value: &str) -> Result<()> {
    let val_name = wide(name);
    let data = wide(value);
    let status = unsafe {
        RegSetValueExW(
            key,
            val_name.as_ptr(),
            0,
            REG_SZ,
            data.as_ptr().cast(),
            (data.len() * 2) as u32,
        )
    };
    if status != 0 {
        return Err(format!("Failed to set {name} (error {status}).").into());
    }
    Ok(())
}

fn enum_value_exists(subkey_path: &str, prop: &str, value: &str) -> bool {
    let enum_path = format!(r"{subkey_path}\Ndi\params\{prop}\enum");
    let Some(enum_key) = open_key(&enum_path, KEY_READ) else {
        return false;
    };
    let val_name = wide(value);
    let mut kind = 0u32;
    let mut bytes = 0u32;
    unsafe {
        RegQueryValueExW(
            enum_key.0,
            val_name.as_ptr(),
            null(),
            &mut kind,
            null_mut(),
            &mut bytes,
        ) == 0
    }
}

fn find_class_subkey(guid: &GUID) -> Result<String> {
    let target = format_guid_upper(guid);
    let class_key = open_key(NET_CLASS_REG_PATH, KEY_READ).ok_or("Missing network class key.")?;
    let mut index = 0u32;
    let mut name_buf = [0u16; 256];
    loop {
        let mut name_len = name_buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                class_key.0,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        index += 1;
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status != 0 {
            continue;
        }
        let sub = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let path = format!(r"{NET_CLASS_REG_PATH}\{sub}");
        if let Some(sub_key) = open_key(&path, KEY_READ)
            && let Some(id) = read_reg_sz(sub_key.0, "NetCfgInstanceId")
            && id.trim().eq_ignore_ascii_case(&target)
        {
            return Ok(sub);
        }
    }
    Err("Missing Intel adapter registry entry.".into())
}

fn find_intel_8265() -> Result<(GUID, u64)> {
    let mut table = null_mut();
    unsafe {
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return Err("Cannot enumerate network adapters.".into());
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let direct_up = rows
            .iter()
            .any(|r| super::adapter::is_wifi_direct(&r.Description) && r.OperStatus == 1);
        let mut matches = Vec::new();
        for r in rows {
            let hardware = (r.InterfaceAndOperStatusFlags._bitfield & 1) != 0;
            if hardware && utf16_slice_to_string(&r.Description) == INTEL_8265_DESC {
                matches.push((r.InterfaceGuid, r.InterfaceLuid.Value, r.OperStatus));
            }
        }
        FreeMibTable(table.cast());
        if matches.len() != 1 {
            return Err("Band switch needs one Intel 8265.".into());
        }
        let (guid, luid, oper) = matches[0];
        if oper == 1 {
            return Err("Disconnect Wi-Fi first. Keep Ethernet.".into());
        }
        if direct_up {
            return Err("Wi-Fi Direct already in use.".into());
        }
        Ok((guid, luid))
    }
}

fn adapter_status_by_guid(target: &GUID) -> Option<(u64, i32)> {
    let mut table = null_mut();
    unsafe {
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return None;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let found = rows
            .iter()
            .find(|r| guid_eq(&r.InterfaceGuid, target))
            .map(|r| (r.InterfaceLuid.Value, r.OperStatus));
        FreeMibTable(table.cast());
        found
    }
}

fn restart_adapter(driver_prop: &str, luid: u64, check_cancel: bool) -> Result<()> {
    unsafe {
        let devs = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, null(), null_mut(), DIGCF_PRESENT);
        if devs == INVALID_HANDLE_VALUE as isize || devs == 0 {
            return Err("Cannot open network device list.".into());
        }
        let mut found = false;
        let mut index = 0u32;
        let mut devinfo = SP_DEVINFO_DATA {
            cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        let mut prop_buf = [0u16; 256];
        let mut reg_type = 0u32;
        let mut req_bytes = 0u32;
        while SetupDiEnumDeviceInfo(devs, index, &mut devinfo) != 0 {
            index += 1;
            if SetupDiGetDeviceRegistryPropertyW(
                devs,
                &devinfo,
                SPDRP_DRIVER,
                &mut reg_type,
                prop_buf.as_mut_ptr().cast(),
                (prop_buf.len() * 2) as u32,
                &mut req_bytes,
            ) != 0
                && utf16_slice_to_string(&prop_buf).eq_ignore_ascii_case(driver_prop)
            {
                let params = SP_PROPCHANGE_PARAMS {
                    ClassInstallHeader: SP_CLASSINSTALL_HEADER {
                        cbSize: size_of::<SP_CLASSINSTALL_HEADER>() as u32,
                        InstallFunction: DIF_PROPERTYCHANGE,
                    },
                    StateChange: DICS_PROPCHANGE,
                    Scope: DICS_FLAG_GLOBAL,
                    HwProfile: 0,
                };
                if SetupDiSetClassInstallParamsW(
                    devs,
                    &devinfo,
                    (&raw const params).cast(),
                    size_of::<SP_PROPCHANGE_PARAMS>() as u32,
                ) == 0
                    || SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, devs, &mut devinfo) == 0
                {
                    SetupDiDestroyDeviceInfoList(devs);
                    return Err("Windows failed to restart the Wi-Fi adapter.".into());
                }
                found = true;
                break;
            }
        }
        SetupDiDestroyDeviceInfoList(devs);
        if !found {
            return Err("Intel Wi-Fi adapter device not found.".into());
        }
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if check_cancel && super::network::cancelled() {
            return Err("Startup cancelled.".into());
        }
        let mut row = MIB_IF_ROW2::default();
        row.InterfaceLuid.Value = luid;
        if unsafe { GetIfEntry2(&mut row) } == 0
            && (row.OperStatus == 1 || row.OperStatus == 2)
            && row.AdminStatus == 1
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err("Wi-Fi restart timed out.".into())
}

fn recovery_path() -> PathBuf {
    let root = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    root.join("HotSoul").join("radio-restore.ini")
}

#[derive(Debug, PartialEq, Eq)]
struct RecoveryState {
    guid: String,
    subkey: String,
    entries: Vec<(String, String, String)>, // (key, orig, applied)
}

fn serialize_recovery(state: &RecoveryState) -> String {
    let mut out = format!("guid={}\nsubkey={}\n", state.guid, state.subkey);
    for (k, orig, applied) in &state.entries {
        out.push_str(&format!("{k}={orig}|{applied}\n"));
    }
    out
}

fn parse_recovery(text: &str) -> Option<RecoveryState> {
    let mut guid = String::new();
    let mut subkey = String::new();
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "guid" => guid = v.trim().to_string(),
            "subkey" => subkey = v.trim().to_string(),
            key => {
                if let Some((orig, applied)) = v.split_once('|') {
                    entries.push((
                        key.trim().to_string(),
                        orig.trim().to_string(),
                        applied.trim().to_string(),
                    ));
                }
            }
        }
    }
    (!guid.is_empty() && !subkey.is_empty() && !entries.is_empty()).then_some(RecoveryState {
        guid,
        subkey,
        entries,
    })
}

fn save_recovery(guid: &GUID, subkey: &str, entries: &[(String, String, String)]) {
    let path = recovery_path();
    if let Some(dir) = path.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let state = RecoveryState {
        guid: format_guid_upper(guid),
        subkey: subkey.to_string(),
        entries: entries.to_vec(),
    };
    let tmp = path.with_extension("tmp");
    let data = serialize_recovery(&state);
    if fs::write(&tmp, &data).is_ok() && fs::rename(&tmp, &path).is_err() {
        let _ = fs::write(&path, &data);
        let _ = fs::remove_file(&tmp);
    }
}

fn clear_recovery() {
    let _ = fs::remove_file(recovery_path());
}

fn apply_restore_entries(
    subkey_path: &str,
    driver_prop: &str,
    luid: u64,
    entries: &[(String, String, String)],
) -> Result<()> {
    let mut need_restart = false;
    {
        let key = open_key(subkey_path, KEY_READ | KEY_WRITE)
            .ok_or("Cannot open Intel adapter registry key for restore.")?;
        for (prop, orig, applied) in entries {
            if orig != applied
                && let Some(cur) = read_reg_sz(key.0, prop)
                && cur == *applied
            {
                write_reg_sz(key.0, prop, orig)?;
                need_restart = true;
            }
        }
    }
    if need_restart {
        restart_adapter(driver_prop, luid, false)?;
    }
    Ok(())
}

/// Restore Intel 8265 settings left behind by a previous crashed session.
pub fn recover_orphaned() {
    let path = recovery_path();
    let Ok(text) = fs::read_to_string(&path) else {
        return;
    };
    let Some(state) = parse_recovery(&text) else {
        clear_recovery();
        return;
    };
    let Ok((guid, luid)) = find_intel_8265() else {
        return;
    };
    if !format_guid_upper(&guid).eq_ignore_ascii_case(&state.guid) {
        return;
    }
    let subkey_path = format!(r"{NET_CLASS_REG_PATH}\{}", state.subkey);
    let driver_prop = format!(r"{NET_CLASS_GUID_STR}\{}", state.subkey);
    if let Some(key) = open_key(&subkey_path, KEY_READ)
        && !read_reg_sz(key.0, "NetCfgInstanceId")
            .is_some_and(|id| id.trim().eq_ignore_ascii_case(&state.guid))
    {
        clear_recovery();
        return;
    }
    if apply_restore_entries(&subkey_path, &driver_prop, luid, &state.entries).is_ok() {
        clear_recovery();
    }
}

pub struct BandLease {
    adapter_guid: GUID,
    adapter_luid: u64,
    class_subkey: String,
    driver_prop: String,
    previous: Vec<(String, String)>,
    changes: Vec<(String, String)>,
}

impl BandLease {
    pub fn acquire(band: i32) -> Result<Option<Self>> {
        if band == 0 {
            return Ok(None);
        }
        desired_props(band)?;
        let (adapter_guid, adapter_luid) = find_intel_8265()?;
        let class_subkey = find_class_subkey(&adapter_guid)?;
        let driver_prop = format!(r"{NET_CLASS_GUID_STR}\{class_subkey}");
        let mut lease = Self {
            adapter_guid,
            adapter_luid,
            class_subkey,
            driver_prop,
            previous: Vec::new(),
            changes: Vec::new(),
        };
        lease.apply_band(band)?;
        Ok(Some(lease))
    }

    fn subkey_path(&self) -> String {
        format!(r"{NET_CLASS_REG_PATH}\{}", self.class_subkey)
    }

    fn recovery_entries(&self) -> Vec<(String, String, String)> {
        self.changes
            .iter()
            .filter_map(|(k, applied)| {
                self.previous
                    .iter()
                    .find(|(pk, _)| pk == k)
                    .map(|(_, orig)| (k.clone(), orig.clone(), applied.clone()))
            })
            .collect()
    }

    fn apply_band(&mut self, band: i32) -> Result<()> {
        let wanted = desired_props(band)?;
        let (guid, luid) = find_intel_8265()?;
        if !guid_eq(&guid, &self.adapter_guid) {
            return Err("Adapter changed.".into());
        }
        self.adapter_luid = luid;
        let path = self.subkey_path();
        for &(prop, val) in wanted {
            if !enum_value_exists(&path, prop, val) {
                return Err("Unsupported Intel radio mode.".into());
            }
        }
        let mut current = Vec::with_capacity(wanted.len());
        {
            let key = open_key(&path, KEY_READ).ok_or("Missing Intel radio setting.")?;
            for &(prop, _) in wanted {
                let val = read_reg_sz(key.0, prop).ok_or("Missing Intel radio setting.")?;
                if let Some((_, applied)) = self.changes.iter().find(|(k, _)| k == prop)
                    && val != *applied
                {
                    return Err("Radio setting changed externally.".into());
                }
                if !self.previous.iter().any(|(k, _)| k == prop) {
                    self.previous.push((prop.to_string(), val.clone()));
                }
                current.push((prop, val));
            }
        }
        let mut pending = Vec::new();
        for (&(prop, target), (_, cur)) in wanted.iter().zip(current.iter()) {
            if cur != target {
                pending.push((prop, target));
            }
        }
        if pending.is_empty() {
            return Ok(());
        }
        // Persist crash-recovery state before modifying any registry value.
        let mut recovery = self.recovery_entries();
        for &(prop, target) in &pending {
            if let Some((_, orig)) = self.previous.iter().find(|(k, _)| k == prop) {
                if let Some(entry) = recovery.iter_mut().find(|(k, _, _)| k == prop) {
                    entry.2 = target.to_string();
                } else {
                    recovery.push((prop.to_string(), orig.clone(), target.to_string()));
                }
            }
        }
        save_recovery(&self.adapter_guid, &self.class_subkey, &recovery);
        {
            let key = open_key(&path, KEY_READ | KEY_WRITE)
                .ok_or("Cannot open Intel adapter settings for writing.")?;
            for &(prop, target) in &pending {
                write_reg_sz(key.0, prop, target)?;
                if let Some(entry) = self.changes.iter_mut().find(|(k, _)| k == prop) {
                    entry.1 = target.to_string();
                } else {
                    self.changes.push((prop.to_string(), target.to_string()));
                }
            }
        }
        restart_adapter(&self.driver_prop, self.adapter_luid, true)?;
        let key = open_key(&path, KEY_READ).ok_or("Missing Intel radio setting.")?;
        for &(prop, target) in wanted {
            let after = read_reg_sz(key.0, prop).ok_or("Missing Intel radio setting.")?;
            if after != target {
                return Err("Radio mode rejected.".into());
            }
        }
        Ok(())
    }

    pub fn fallback_to_24(&mut self) -> Result<()> {
        self.apply_band(1)
    }

    pub fn check_prepared(&mut self) -> Result<()> {
        let Some((luid, oper)) = adapter_status_by_guid(&self.adapter_guid) else {
            return Err("Wi-Fi changed. Disconnect and retry.".into());
        };
        if oper == 1 {
            return Err("Wi-Fi changed. Disconnect and retry.".into());
        }
        self.adapter_luid = luid;
        let path = self.subkey_path();
        let key = open_key(&path, KEY_READ).ok_or("Wi-Fi settings changed. Retry.")?;
        for (prop, orig) in &self.previous {
            let expected = self
                .changes
                .iter()
                .find(|(k, _)| k == prop)
                .map_or(orig.as_str(), |(_, v)| v.as_str());
            let cur = read_reg_sz(key.0, prop).ok_or("Wi-Fi settings changed. Retry.")?;
            if cur != expected {
                return Err("Wi-Fi settings changed. Retry.".into());
            }
        }
        Ok(())
    }

    pub fn begin_restore(&mut self) {}

    pub fn verify(&self, index: u32, band: i32) -> Result<u32> {
        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: index,
            ..Default::default()
        };
        for _ in 0..160 {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            if unsafe { GetIfEntry2(&mut row) } == 0
                && let Some(ch) = channel(&row.InterfaceGuid)
            {
                if matches!((band, ch), (1, 1..=14) | (2, 36..=177)) {
                    return Ok(ch);
                }
                return Err(format!("Driver chose Ch {ch}. Try Auto.").into());
            }
            std::thread::sleep(Duration::from_millis(15));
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

#[test]
fn recovery_round_trip() {
    let state = RecoveryState {
        guid: "{CC2E8987-EC51-4770-AFD9-5BABCC73B41C}".into(),
        subkey: "0001".into(),
        entries: vec![
            ("WirelessMode".into(), "34".into(), "17".into()),
            ("ChannelWidth52".into(), "0".into(), "1".into()),
        ],
    };
    let text = serialize_recovery(&state);
    assert_eq!(parse_recovery(&text), Some(state));
    assert!(parse_recovery("invalid").is_none());
}

#[test]
fn band_desired_properties() {
    let b24 = desired_props(1).unwrap();
    assert!(b24.contains(&("WirelessMode", "32")));
    assert!(b24.contains(&("ChannelWidth24", "1")));
    assert!(b24.contains(&("FatChannelIntolerant", "0")));
    let b5 = desired_props(2).unwrap();
    assert!(b5.contains(&("WirelessMode", "17")));
    assert!(b5.contains(&("ChannelWidth52", "1")));
    assert!(desired_props(0).is_err());
    assert!(desired_props(3).is_err());
}

impl Drop for BandLease {
    fn drop(&mut self) {
        if self.changes.is_empty() {
            return;
        }
        let entries = self.recovery_entries();
        let path = self.subkey_path();
        if apply_restore_entries(&path, &self.driver_prop, self.adapter_luid, &entries).is_ok() {
            clear_recovery();
        } else {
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
