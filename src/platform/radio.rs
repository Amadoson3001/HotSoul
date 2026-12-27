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

struct WlanHandle(HANDLE);

impl Drop for WlanHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WlanCloseHandle(self.0, null());
            }
        }
    }
}

impl WlanHandle {
    fn open() -> Option<Self> {
        let mut handle = null_mut();
        let mut version = 0;
        let status = unsafe { WlanOpenHandle(2, null(), &mut version, &mut handle) };
        (status == 0 && !handle.is_null()).then_some(Self(handle))
    }

    fn channel(&self, id: &GUID) -> Option<u32> {
        const WLAN_INTF_OPCODE_CHANNEL_NUMBER: i32 = 8;
        let mut size = 0;
        let mut data = null_mut();
        unsafe {
            let status = WlanQueryInterface(
                self.0,
                id,
                WLAN_INTF_OPCODE_CHANNEL_NUMBER,
                null(),
                &mut size,
                &mut data,
                null_mut(),
            );
            let value = if status == 0 && !data.is_null() {
                (size >= 4).then(|| data.cast::<u32>().read_unaligned())
            } else {
                None
            };
            if !data.is_null() {
                WlanFreeMemory(data);
            }
            value.filter(|&ch| ch != 0)
        }
    }
}

// Query the active virtual interface, not the physical station's connection.
fn channel(id: &GUID) -> Option<u32> {
    WlanHandle::open()?.channel(id)
}

fn format_radio(channel: Option<u32>, tx: u64) -> String {
    use std::fmt::Write;
    let mut s = match channel {
        Some(n @ 1..=14) => format!("2.4 GHz · Ch {n}"),
        Some(n @ 36..=177) => format!("5 GHz · Ch {n}"),
        Some(n) => format!("Ch {n}"),
        None => "Auto band".to_owned(),
    };
    if tx >= 1_000_000 && tx != u64::MAX {
        let _ = write!(s, " · {} Mbps link", tx / 1_000_000);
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

/// True when any physical hardware Wi-Fi station adapter is currently connected.
pub fn wifi_connected() -> bool {
    let mut table = null_mut();
    unsafe {
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return false;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let up = rows.iter().any(|r| {
            (r.InterfaceAndOperStatusFlags._bitfield & 1) != 0
                && r.Type == IF_TYPE_IEEE80211
                && !is_virtual_wifi_desc(&r.Description)
                && r.OperStatus == 1
        });
        FreeMibTable(table.cast());
        up
    }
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

const IF_TYPE_IEEE80211: u32 = 71;
const NET_CLASS_GUID_STR: &str = "{4d36e972-e325-11ce-bfc1-08002be10318}";
const NET_CLASS_REG_PATH: &str =
    r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

#[derive(Debug, Clone)]
struct RadioParam {
    keyword: String,
    desc: String,
    current: String,
    enums: Vec<(String, String)>, // (registry value, display label)
}

#[derive(Clone)]
struct WifiAdapter {
    guid: GUID,
    luid: u64,
    oper: i32,
    desc: String,
    subkey: String,
}

fn band_label(band: i32) -> &'static str {
    match band {
        1 => "2.4 GHz",
        2 => "5 GHz",
        _ => "requested",
    }
}

fn is_virtual_wifi_desc(desc: &[u16]) -> bool {
    if super::adapter::is_wifi_direct(desc) {
        return true;
    }
    let s = utf16_slice_to_string(desc).to_ascii_lowercase();
    s.contains("hosted network") || s.contains("virtual adapter") || s.contains("virtual wifi")
}

fn strip_leading_index(label: &str) -> &str {
    let trimmed = label.trim();
    let mut saw_digit = false;
    for (idx, ch) in trimmed.char_indices() {
        if ch.is_ascii_digit() {
            saw_digit = true;
        } else if saw_digit && matches!(ch, '.' | ')' | ':') {
            return trimmed[idx + 1..].trim();
        } else {
            break;
        }
    }
    trimmed
}

fn is_disabled_label(label: &str) -> bool {
    let clean = strip_leading_index(label).to_lowercase();
    matches!(
        clean.as_str(),
        "disabled"
            | "disable"
            | "off"
            | "deaktiviert"
            | "désactivé"
            | "desactivado"
            | "desativado"
            | "disabilitato"
            | "отключено"
            | "禁用"
            | "已禁用"
            | "無効"
            | "사용 안 함"
    )
}

fn is_auto_label(label: &str) -> bool {
    let clean = strip_leading_index(label).to_lowercase();
    clean == "auto" || clean.starts_with("auto ") || clean.starts_with("automatic")
}

/// Extract 802.11 band capability flags from an enum display label.
/// Returns `(has_24, has_5, has_6)`.
fn classify_band_label(label: &str) -> (bool, bool, bool) {
    let clean = strip_leading_index(label).to_lowercase();
    let mut has_24 = false;
    let mut has_5 = false;
    let mut has_6 = false;

    // Parse protocol suffixes right after "802.11" or "11" (e.g. "802.11b/g/n/ax").
    let mut search = clean.as_str();
    while let Some(pos) = search.find("802.11") {
        let rest = &search[pos + 6..];
        let end = rest
            .find(|c: char| !matches!(c, 'a'..='z' | '/' | ',' | '-' | '+'))
            .unwrap_or(rest.len());
        let modes = &rest[..end];
        for tok in modes.split(['/', ',', '-', '+']) {
            match tok {
                "a" | "ac" => has_5 = true,
                "b" | "g" => has_24 = true,
                _ => {}
            }
        }
        search = &rest[end..];
    }

    // Also accept explicit frequency tags (e.g. "2.4GHz", "5G first", "6 GHz").
    if clean.contains("2.4g") || clean.contains("2.4 g") || clean.contains("2g") {
        has_24 = true;
    }
    if clean.contains("5g") || clean.contains("5 g") || clean.contains("5.0g") {
        has_5 = true;
    }
    if clean.contains("6g") || clean.contains("6 g") || clean.contains("6e") {
        has_6 = true;
    }
    (has_24, has_5, has_6)
}

fn protocol_score(label: &str) -> u32 {
    let clean = strip_leading_index(label).to_lowercase();
    let mut score = 0u32;
    let mut search = clean.as_str();
    while let Some(pos) = search.find("802.11") {
        let rest = &search[pos + 6..];
        let end = rest
            .find(|c: char| !matches!(c, 'a'..='z' | '/' | ',' | '-' | '+'))
            .unwrap_or(rest.len());
        for tok in rest[..end].split(['/', ',', '-', '+']) {
            score += match tok {
                "be" => 100,
                "ax" => 64,
                "ac" => 32,
                "n" => 16,
                "g" => 8,
                "a" => 4,
                "b" => 2,
                _ => 0,
            };
        }
        search = &rest[end..];
    }
    score
}

fn is_mode_like_param(keyword_lower: &str, desc_lower: &str) -> bool {
    let excluded = [
        "width", "channel", "bw", "bandw", "power", "roam", "beacon", "rts", "frag", "wake",
        "preamble", "sleep", "mcc", "fat", "uapsd", "mimo", "amsdu", "ampdu", "tx", "rx", "qos",
        "vlan", "dot11d", "11d", "random", "country", "region",
    ];
    if excluded
        .iter()
        .any(|w| keyword_lower.contains(w) || desc_lower.contains(w))
    {
        return false;
    }
    let included = ["protocol", "mode", "phy", "band"];
    included
        .iter()
        .any(|w| keyword_lower.contains(w) || desc_lower.contains(w))
}

fn is_per_band_24(keyword_lower: &str, desc_lower: &str) -> bool {
    if !is_mode_like_param(keyword_lower, desc_lower) {
        return false;
    }
    keyword_lower.contains("2g")
        || keyword_lower.contains("24")
        || keyword_lower.contains("2_4")
        || keyword_lower.contains("2.4")
        || desc_lower.contains("2.4g")
        || desc_lower.contains("2.4 g")
}

fn is_per_band_5(keyword_lower: &str, desc_lower: &str) -> bool {
    if !is_mode_like_param(keyword_lower, desc_lower) || is_per_band_24(keyword_lower, desc_lower) {
        return false;
    }
    keyword_lower.contains("5g")
        || keyword_lower.contains("5_0")
        || keyword_lower.contains("5.0")
        || keyword_lower.ends_with("_5")
        || keyword_lower.ends_with("52")
        || desc_lower.contains("5g")
        || desc_lower.contains("5 g")
}

fn is_per_band_6(keyword_lower: &str, desc_lower: &str) -> bool {
    if !is_mode_like_param(keyword_lower, desc_lower) {
        return false;
    }
    keyword_lower.contains("6g")
        || keyword_lower.contains("6e")
        || keyword_lower.contains("6_0")
        || keyword_lower.ends_with("_6")
        || desc_lower.contains("6g")
        || desc_lower.contains("6 g")
        || desc_lower.contains("6e")
}

fn is_preferred_band_param(keyword_lower: &str, desc_lower: &str) -> bool {
    matches!(
        keyword_lower,
        "preferband"
            | "preferredband"
            | "roamingpreferredbandtype"
            | "bandselection"
            | "selectedband"
            | "bandtype"
            | "wirelessband"
            | "preferred_band"
            | "prefer_band"
    ) || desc_lower.contains("preferred band")
        || desc_lower.contains("band selection")
        || desc_lower.contains("operating band")
}

fn is_combined_wireless_mode(keyword_lower: &str, desc_lower: &str) -> bool {
    if is_per_band_24(keyword_lower, desc_lower)
        || is_per_band_5(keyword_lower, desc_lower)
        || is_per_band_6(keyword_lower, desc_lower)
        || is_preferred_band_param(keyword_lower, desc_lower)
    {
        return false;
    }
    matches!(
        keyword_lower,
        "wirelessmode" | "wifimode" | "dot11mode" | "phy_mode" | "phymode" | "networkmode"
    ) || desc_lower == "wireless mode"
        || desc_lower.contains("802.11a/b/g")
}

fn pick_disabled_value(param: &RadioParam) -> Option<&str> {
    let mut matches = param
        .enums
        .iter()
        .filter(|(_, label)| is_disabled_label(label));
    let first = matches.next()?;
    if first.0 == "0" {
        return Some(first.0.as_str());
    }
    matches
        .find(|(val, _)| val == "0")
        .map_or(Some(first.0.as_str()), |(val, _)| Some(val.as_str()))
}

fn pick_best_enabled_value<'a>(param: &'a RadioParam, preferred: &str) -> Option<&'a str> {
    if let Some((val, label)) = param.enums.iter().find(|(v, _)| v == preferred)
        && !is_disabled_label(label)
    {
        return Some(val.as_str());
    }
    param
        .enums
        .iter()
        .filter(|(_, label)| !is_disabled_label(label))
        .max_by_key(|(val, label)| {
            (
                protocol_score(label),
                label.len(),
                val.parse::<u64>().unwrap_or(0),
            )
        })
        .map(|(val, _)| val.as_str())
}

fn pick_preferred_band_value(param: &RadioParam, band: i32, allow_6_with_5: bool) -> Option<&str> {
    let mut pure_match = None;
    let mut mixed_56_match = None;
    for (val, label) in &param.enums {
        let clean = strip_leading_index(label).to_lowercase();
        if clean.contains("no ")
            || clean == "none"
            || clean.contains("auto")
            || clean.contains("default")
            || clean.contains("dual")
            || clean.contains("all")
            || clean.contains("any")
            || clean.contains("both")
            || is_disabled_label(label)
        {
            continue;
        }
        let (has_24, has_5, has_6) = classify_band_label(label);
        match band {
            1 if has_24 && !has_5 && !has_6 => {
                pure_match = Some(val.as_str());
                break;
            }
            2 if has_5 && !has_24 && !has_6 => {
                pure_match = Some(val.as_str());
                break;
            }
            2 if allow_6_with_5 && has_5 && has_6 && !has_24 && mixed_56_match.is_none() => {
                mixed_56_match = Some(val.as_str());
            }
            _ => {}
        }
    }
    pure_match.or(mixed_56_match)
}

fn pick_combined_mode_value(param: &RadioParam, band: i32) -> Option<&str> {
    param
        .enums
        .iter()
        .filter(|(_, label)| {
            if is_disabled_label(label) {
                return false;
            }
            let (has_24, has_5, has_6) = classify_band_label(label);
            match band {
                1 => has_24 && !has_5 && !has_6,
                2 => has_5 && !has_24 && !has_6,
                _ => false,
            }
        })
        .max_by_key(|(val, label)| {
            (
                protocol_score(label),
                label.len(),
                val.parse::<u64>().unwrap_or(0),
            )
        })
        .map(|(val, _)| val.as_str())
}

fn append_companions(
    params: &[RadioParam],
    band: i32,
    allow_6_with_5: bool,
    out: &mut Vec<(String, String)>,
) {
    let push_unique = |out: &mut Vec<(String, String)>, key: &str, val: &str| {
        if !out.iter().any(|(k, _)| k.eq_ignore_ascii_case(key)) {
            out.push((key.to_owned(), val.to_owned()));
        }
    };
    for p in params {
        let kw = p.keyword.to_ascii_lowercase();
        let desc = p.desc.to_lowercase();
        if is_preferred_band_param(&kw, &desc)
            && let Some(val) = pick_preferred_band_value(p, band, allow_6_with_5)
        {
            push_unique(out, &p.keyword, val);
        } else if band == 1
            && (kw == "channelwidth24"
                || (desc.contains("channel width") && (desc.contains("2.4") || kw.contains("24"))))
            && let Some((val, _)) = p.enums.iter().find(|(_, label)| is_auto_label(label))
        {
            push_unique(out, &p.keyword, val);
        } else if band == 2
            && (kw == "channelwidth52"
                || (desc.contains("channel width")
                    && (desc.contains("5g") || desc.contains("5 g") || kw.contains("52"))))
            && let Some((val, _)) = p.enums.iter().find(|(_, label)| is_auto_label(label))
        {
            push_unique(out, &p.keyword, val);
        } else if band == 1
            && kw == "fatchannelintolerant"
            && let Some(val) = pick_disabled_value(p)
        {
            push_unique(out, &p.keyword, val);
        }
    }
}

/// Compute the minimal valid registry writes to lock a Wi-Fi adapter onto `band`
/// (`1` = 2.4 GHz, `2` = 5 GHz) using its own `Ndi\params` metadata.
/// `previous` holds original values captured earlier in the same lease so a
/// 5 -> 2.4 GHz fallback restores the user's real enabled protocol instead of
/// keeping a value we temporarily disabled.
fn plan_band_changes(
    params: &[RadioParam],
    band: i32,
    previous: &[(String, String)],
) -> Option<Vec<(String, String)>> {
    if band != 1 && band != 2 {
        return None;
    }
    fn original_for<'a>(p: &'a RadioParam, previous: &'a [(String, String)]) -> &'a str {
        previous
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&p.keyword))
            .map_or(p.current.as_str(), |(_, v)| v.as_str())
    }

    // Strategy A: Per-band protocol toggles (Realtek Wi-Fi 6/6E/7, MediaTek, Qualcomm, etc.).
    let p24 = params
        .iter()
        .find(|p| is_per_band_24(&p.keyword.to_ascii_lowercase(), &p.desc.to_lowercase()));
    let p5 = params
        .iter()
        .find(|p| is_per_band_5(&p.keyword.to_ascii_lowercase(), &p.desc.to_lowercase()));
    if let (Some(p24), Some(p5)) = (p24, p5)
        && let (Some(dis24), Some(dis5)) = (pick_disabled_value(p24), pick_disabled_value(p5))
        && let (Some(en24), Some(en5)) = (
            pick_best_enabled_value(p24, original_for(p24, previous)),
            pick_best_enabled_value(p5, original_for(p5, previous)),
        )
    {
        let mut out = if band == 1 {
            vec![
                (p24.keyword.clone(), en24.to_owned()),
                (p5.keyword.clone(), dis5.to_owned()),
            ]
        } else {
            vec![
                (p24.keyword.clone(), dis24.to_owned()),
                (p5.keyword.clone(), en5.to_owned()),
            ]
        };
        for p6 in params
            .iter()
            .filter(|p| is_per_band_6(&p.keyword.to_ascii_lowercase(), &p.desc.to_lowercase()))
        {
            if let Some(dis6) = pick_disabled_value(p6) {
                out.push((p6.keyword.clone(), dis6.to_owned()));
            }
        }
        append_companions(params, band, false, &mut out);
        return Some(out);
    }

    // Strategy B: Combined WirelessMode (all Intel AC/AX/BE, Killer, older Broadcom/Qualcomm).
    if let Some(mode) = params.iter().find(|p| {
        is_combined_wireless_mode(&p.keyword.to_ascii_lowercase(), &p.desc.to_lowercase())
    }) && let Some(target) = pick_combined_mode_value(mode, band)
    {
        let mut out = vec![(mode.keyword.clone(), target.to_owned())];
        append_companions(params, band, true, &mut out);
        return Some(out);
    }

    // Strategy C: PreferredBand / BandSelection only (MediaTek/Qualcomm/Broadcom preference).
    if let Some(pref) = params
        .iter()
        .find(|p| is_preferred_band_param(&p.keyword.to_ascii_lowercase(), &p.desc.to_lowercase()))
        && let Some(target) = pick_preferred_band_value(pref, band, false)
    {
        let mut out = vec![(pref.keyword.clone(), target.to_owned())];
        append_companions(params, band, false, &mut out);
        return Some(out);
    }

    None
}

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

fn read_ndi_params(subkey_path: &str) -> Vec<RadioParam> {
    let params_path = format!(r"{subkey_path}\Ndi\params");
    let Some(adapter_key) = open_key(subkey_path, KEY_READ) else {
        return Vec::new();
    };
    let Some(params_key) = open_key(&params_path, KEY_READ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut index = 0u32;
    let mut name_buf = [0u16; 256];
    let mut val_name_buf = [0u16; 256];
    let mut data_buf = [0u16; 256];
    loop {
        let mut name_len = name_buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                params_key.0,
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
        let keyword = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        // Only operate on REG_SZ settings so we never change a parameter's registry type.
        let Some(current) = read_reg_sz(adapter_key.0, &keyword) else {
            continue;
        };
        let p_path = format!(r"{params_path}\{keyword}");
        let desc = open_key(&p_path, KEY_READ)
            .and_then(|k| read_reg_sz(k.0, "ParamDesc"))
            .unwrap_or_else(|| keyword.clone());
        let enum_path = format!(r"{p_path}\enum");
        let Some(enum_key) = open_key(&enum_path, KEY_READ) else {
            continue;
        };
        let mut enums = Vec::new();
        let mut e_idx = 0u32;
        loop {
            let mut vn_len = val_name_buf.len() as u32;
            let mut d_bytes = (data_buf.len() * 2) as u32;
            let mut kind = 0u32;
            let est = unsafe {
                RegEnumValueW(
                    enum_key.0,
                    e_idx,
                    val_name_buf.as_mut_ptr(),
                    &mut vn_len,
                    null(),
                    &mut kind,
                    data_buf.as_mut_ptr().cast(),
                    &mut d_bytes,
                )
            };
            e_idx += 1;
            if est == ERROR_NO_MORE_ITEMS {
                break;
            }
            if est != 0 || kind != REG_SZ {
                continue;
            }
            let val = String::from_utf16_lossy(&val_name_buf[..vn_len as usize]);
            let used = (d_bytes as usize / 2).min(data_buf.len());
            let label = utf16_slice_to_string(&data_buf[..used]);
            enums.push((val, label));
        }
        if !enums.is_empty() {
            out.push(RadioParam {
                keyword,
                desc,
                current,
                enums,
            });
        }
    }
    out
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

struct DevInfoSet(HDEVINFO);
impl Drop for DevInfoSet {
    fn drop(&mut self) {
        unsafe {
            SetupDiDestroyDeviceInfoList(self.0);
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
    let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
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

fn find_class_subkey(guid: &GUID) -> Result<String> {
    let target = format_guid_upper(guid);
    let class_key = open_key(NET_CLASS_REG_PATH, KEY_READ).ok_or("Missing network class key.")?;
    let mut index = 0u32;
    let mut name_buf = [0u16; 256];
    let mut path = String::with_capacity(NET_CLASS_REG_PATH.len() + 16);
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
        path.clear();
        path.push_str(NET_CLASS_REG_PATH);
        path.push('\\');
        path.push_str(&sub);
        if let Some(sub_key) = open_key(&path, KEY_READ)
            && let Some(id) = read_reg_sz(sub_key.0, "NetCfgInstanceId")
            && id.trim().eq_ignore_ascii_case(&target)
        {
            return Ok(sub);
        }
    }
    Err("Missing Wi-Fi adapter registry entry.".into())
}

fn find_wifi_adapter(band: i32) -> Result<WifiAdapter> {
    let mut table = null_mut();
    let (direct_up, raw_candidates) = unsafe {
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return Err("Cannot enumerate network adapters.".into());
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let direct_up = rows
            .iter()
            .any(|r| super::adapter::is_wifi_direct(&r.Description) && r.OperStatus == 1);
        let mut raw = Vec::new();
        for r in rows {
            let hardware = (r.InterfaceAndOperStatusFlags._bitfield & 1) != 0;
            if hardware && r.Type == IF_TYPE_IEEE80211 && !is_virtual_wifi_desc(&r.Description) {
                raw.push((
                    r.InterfaceGuid,
                    r.InterfaceLuid.Value,
                    r.OperStatus,
                    utf16_slice_to_string(&r.Description),
                ));
            }
        }
        FreeMibTable(table.cast());
        (direct_up, raw)
    };
    if raw_candidates.is_empty() {
        return Err("No physical Wi-Fi adapter found.".into());
    }
    if direct_up {
        return Err("Wi-Fi Direct already in use.".into());
    }
    let mut candidates = Vec::with_capacity(raw_candidates.len());
    for (guid, luid, oper, desc) in raw_candidates {
        if let Ok(subkey) = find_class_subkey(&guid) {
            candidates.push(WifiAdapter {
                guid,
                luid,
                oper,
                desc,
                subkey,
            });
        }
    }
    if candidates.is_empty() {
        return Err("Missing Wi-Fi adapter registry entry.".into());
    }
    let chosen = if candidates.len() == 1 {
        candidates.pop().expect("single candidate")
    } else {
        // Prefer adapters exposing valid band controls for the requested band, then disconnected ones.
        let capable: Vec<WifiAdapter> = candidates
            .iter()
            .filter(|c| {
                let path = format!(r"{NET_CLASS_REG_PATH}\{}", c.subkey);
                plan_band_changes(&read_ndi_params(&path), band, &[]).is_some()
            })
            .cloned()
            .collect();
        let pool = if capable.is_empty() {
            candidates
        } else {
            capable
        };
        if pool.len() == 1 {
            pool.into_iter().next().expect("single capable")
        } else {
            let disconnected: Vec<WifiAdapter> = pool.into_iter().filter(|c| c.oper != 1).collect();
            if disconnected.len() == 1 {
                disconnected.into_iter().next().expect("single idle")
            } else {
                return Err("Multiple Wi-Fi adapters found. Use Auto band.".into());
            }
        }
    };
    if chosen.oper == 1 {
        return Err("Disconnect Wi-Fi first. Keep Ethernet.".into());
    }
    Ok(chosen)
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
        let raw_devs = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, null(), null_mut(), DIGCF_PRESENT);
        if raw_devs == INVALID_HANDLE_VALUE as isize || raw_devs == 0 {
            return Err("Cannot open network device list.".into());
        }
        let devs = DevInfoSet(raw_devs);
        let mut found = false;
        let mut index = 0u32;
        let mut devinfo = SP_DEVINFO_DATA {
            cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        let mut prop_buf = [0u16; 256];
        let mut reg_type = 0u32;
        let mut req_bytes = 0u32;
        while SetupDiEnumDeviceInfo(devs.0, index, &mut devinfo) != 0 {
            index += 1;
            if SetupDiGetDeviceRegistryPropertyW(
                devs.0,
                &devinfo,
                SPDRP_DRIVER,
                &mut reg_type,
                prop_buf.as_mut_ptr().cast(),
                (prop_buf.len() * 2) as u32,
                &mut req_bytes,
            ) != 0
                && reg_type == REG_SZ
            {
                let used = (req_bytes as usize / 2).min(prop_buf.len());
                if utf16_slice_to_string(&prop_buf[..used]).eq_ignore_ascii_case(driver_prop) {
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
                        devs.0,
                        &devinfo,
                        (&raw const params).cast(),
                        size_of::<SP_PROPCHANGE_PARAMS>() as u32,
                    ) == 0
                        || SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, devs.0, &devinfo) == 0
                    {
                        let err = std::io::Error::last_os_error();
                        return Err(format!(
                            "Windows failed to restart the Wi-Fi adapter ({err})."
                        )
                        .into());
                    }
                    found = true;
                    break;
                }
            }
        }
        if !found {
            return Err("Wi-Fi adapter device not found.".into());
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

// Hold this file lock across a prepared band, even while the AP is off.
// Windows releases it on process exit, including after a crash.
fn recovery_lock() -> Result<fs::File> {
    let path = recovery_path().with_extension("lock");
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    file.try_lock()
        .map_err(|_| "Wi-Fi settings in use. Close the other HotSoul window.")?;
    Ok(file)
}

#[derive(Debug, PartialEq, Eq)]
struct RecoveryState {
    guid: String,
    subkey: String,
    entries: Vec<(String, String, String)>, // (key, orig, applied)
}

fn serialize_recovery(state: &RecoveryState) -> String {
    use std::fmt::Write;
    let mut out = format!("guid={}\nsubkey={}\n", state.guid, state.subkey);
    for (k, orig, applied) in &state.entries {
        let _ = writeln!(out, "{k}={orig}|{applied}");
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
    if subkey.len() != 4 || !subkey.bytes().all(|b| b.is_ascii_digit()) || text.contains('\0') {
        return None;
    }
    (!guid.is_empty() && !entries.is_empty()).then_some(RecoveryState {
        guid,
        subkey,
        entries,
    })
}

fn save_recovery(guid: &GUID, subkey: &str, entries: &[(String, String, String)]) -> Result<()> {
    let path = recovery_path();
    let state = RecoveryState {
        guid: format_guid_upper(guid),
        subkey: subkey.to_string(),
        entries: entries.to_vec(),
    };
    let data = serialize_recovery(&state);
    if parse_recovery(&data).as_ref() != Some(&state) {
        return Err("Unsupported driver setting. Use Auto band.".into());
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut file = fs::File::create_new(&tmp)?;
    let result = (|| {
        use std::io::Write;
        file.write_all(data.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("Could not save Wi-Fi recovery data. Use Auto band.".into());
    }
    Ok(())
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
    let mut first_err: Option<Box<dyn std::error::Error>> = None;
    {
        let key = open_key(subkey_path, KEY_READ | KEY_WRITE)
            .ok_or("Cannot open Wi-Fi adapter registry key for restore.")?;
        for (prop, orig, applied) in entries {
            if orig != applied
                && let Some(cur) = read_reg_sz(key.0, prop)
                && cur == *applied
            {
                match write_reg_sz(key.0, prop, orig) {
                    Ok(()) => need_restart = true,
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
            }
        }
    }
    if need_restart {
        restart_adapter(driver_prop, luid, false)?;
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Restore Wi-Fi adapter settings left behind by a previous crashed session.
pub fn recover_orphaned() {
    let path = recovery_path();
    if !path.is_file() {
        return;
    }
    let Ok(_lock) = recovery_lock() else { return };
    let Ok(text) = fs::read_to_string(&path) else {
        return;
    };
    let Some(state) = parse_recovery(&text) else {
        clear_recovery();
        return;
    };
    let subkey_path = format!(r"{NET_CLASS_REG_PATH}\{}", state.subkey);
    let driver_prop = format!(r"{NET_CLASS_GUID_STR}\{}", state.subkey);
    let Some(key) = open_key(&subkey_path, KEY_READ) else {
        clear_recovery();
        return;
    };
    if !read_reg_sz(key.0, "NetCfgInstanceId")
        .is_some_and(|id| id.trim().eq_ignore_ascii_case(&state.guid))
    {
        clear_recovery();
        return;
    }
    drop(key);
    let Some((luid, oper)) = find_luid_by_guid_str(&state.guid) else {
        return;
    };
    if oper == 1 {
        return;
    }
    let params = read_ndi_params(&subkey_path);
    if !valid_recovery_entries(&params, &state.entries) {
        return;
    }
    if apply_restore_entries(&subkey_path, &driver_prop, luid, &state.entries).is_ok() {
        clear_recovery();
    }
}

fn find_luid_by_guid_str(guid_upper: &str) -> Option<(u64, i32)> {
    let mut table = null_mut();
    unsafe {
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return None;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let found = rows
            .iter()
            .find(|r| format_guid_upper(&r.InterfaceGuid).eq_ignore_ascii_case(guid_upper))
            .map(|r| (r.InterfaceLuid.Value, r.OperStatus));
        FreeMibTable(table.cast());
        found
    }
}

// A recovery file is user-writable. Only restore actual band controls and
// values currently advertised by this driver.
fn valid_recovery_entries(params: &[RadioParam], entries: &[(String, String, String)]) -> bool {
    let controls: Vec<_> = [1, 2]
        .into_iter()
        .filter_map(|band| plan_band_changes(params, band, &[]))
        .flatten()
        .collect();
    entries.iter().all(|(key, original, applied)| {
        controls.iter().any(|(k, _)| k == key)
            && params.iter().any(|p| {
                p.keyword == *key
                    && p.enums.iter().any(|(v, _)| v == original)
                    && p.enums.iter().any(|(v, _)| v == applied)
            })
    })
}

pub struct BandLease {
    _lock: fs::File,
    adapter_guid: GUID,
    adapter_luid: u64,
    adapter_desc: String,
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
        if band != 1 && band != 2 {
            return Err("Unsupported radio mode.".into());
        }
        let lock = recovery_lock()?;
        if recovery_path().try_exists()? {
            return Err("Wi-Fi restoration pending. Restart HotSoul or use Auto.".into());
        }
        let adapter = find_wifi_adapter(band)?;
        let driver_prop = format!(r"{NET_CLASS_GUID_STR}\{}", adapter.subkey);
        let mut lease = Self {
            _lock: lock,
            adapter_guid: adapter.guid,
            adapter_luid: adapter.luid,
            adapter_desc: adapter.desc,
            class_subkey: adapter.subkey,
            driver_prop,
            previous: Vec::new(),
            changes: Vec::new(),
        };
        lease.apply_band_with_luid(band, adapter.luid)?;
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
        let Some((luid, oper)) = adapter_status_by_guid(&self.adapter_guid) else {
            return Err("Adapter changed.".into());
        };
        if oper == 1 {
            return Err("Disconnect Wi-Fi first. Keep Ethernet.".into());
        }
        self.apply_band_with_luid(band, luid)
    }

    fn apply_band_with_luid(&mut self, band: i32, luid: u64) -> Result<()> {
        if band != 1 && band != 2 {
            return Err("Unsupported radio mode.".into());
        }
        self.adapter_luid = luid;
        let path = self.subkey_path();
        let params = read_ndi_params(&path);
        let wanted = plan_band_changes(&params, band, &self.previous).ok_or_else(|| {
            format!(
                "{} doesn't expose {} band switching. Choose Auto.",
                self.adapter_desc,
                band_label(band)
            )
        })?;
        let mut current = Vec::with_capacity(wanted.len());
        {
            let key = open_key(&path, KEY_READ).ok_or("Missing Wi-Fi radio setting.")?;
            for (prop, _) in &wanted {
                let val = read_reg_sz(key.0, prop).ok_or("Missing Wi-Fi radio setting.")?;
                if let Some((_, applied)) = self.changes.iter().find(|(k, _)| k == prop)
                    && val != *applied
                {
                    return Err("Radio setting changed externally.".into());
                }
                if !self.previous.iter().any(|(k, _)| k == prop) {
                    self.previous.push((prop.clone(), val.clone()));
                }
                current.push((prop.clone(), val));
            }
        }
        let mut pending = Vec::new();
        for ((prop, target), (_, cur)) in wanted.iter().zip(current.iter()) {
            if cur != target {
                pending.push((prop.as_str(), target.as_str()));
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
                    entry.2 = target.to_owned();
                } else {
                    recovery.push((prop.to_owned(), orig.clone(), target.to_owned()));
                }
            }
        }
        if !valid_recovery_entries(&params, &recovery) {
            return Err("Cannot restore this driver setting. Use Auto band.".into());
        }
        save_recovery(&self.adapter_guid, &self.class_subkey, &recovery)?;
        {
            let key = open_key(&path, KEY_READ | KEY_WRITE)
                .ok_or("Cannot open Wi-Fi adapter settings for writing.")?;
            for &(prop, target) in &pending {
                write_reg_sz(key.0, prop, target)?;
                if let Some(entry) = self.changes.iter_mut().find(|(k, _)| k == prop) {
                    entry.1 = target.to_owned();
                } else {
                    self.changes.push((prop.to_owned(), target.to_owned()));
                }
            }
        }
        restart_adapter(&self.driver_prop, self.adapter_luid, true)?;
        let key = open_key(&path, KEY_READ).ok_or("Missing Wi-Fi radio setting.")?;
        for (prop, target) in &wanted {
            let after = read_reg_sz(key.0, prop).ok_or("Missing Wi-Fi radio setting.")?;
            if after != *target {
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

    pub fn verify(&self, index: u32, band: i32) -> Result<u32> {
        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: index,
            ..Default::default()
        };
        let mut wlan = None;
        for _ in 0..160 {
            if super::network::cancelled() {
                return Err("Startup cancelled.".into());
            }
            if unsafe { GetIfEntry2(&mut row) } == 0 {
                let handle = match &wlan {
                    Some(h) => Some(h),
                    None => {
                        wlan = WlanHandle::open();
                        wlan.as_ref()
                    }
                };
                if let Some(ch) = handle.and_then(|h| h.channel(&row.InterfaceGuid)) {
                    if matches!((band, ch), (1, 1..=14) | (2, 36..=177)) {
                        return Ok(ch);
                    }
                    return Err(format!("Driver chose Ch {ch}. Try Auto.").into());
                }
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
    assert!(parse_recovery(&text.replace("0001", "0001\\Ndi")).is_none());
    assert!(parse_recovery(&text.replace("0001", "00\0a")).is_none());
}

#[test]
fn plans_realtek_rtl8852be() {
    let params = vec![
        RadioParam {
            keyword: "WifiProtocol_2g".into(),
            desc: "2.4G Wireless Mode".into(),
            current: "45".into(),
            enums: vec![
                ("0".into(), "Disabled".into()),
                ("1".into(), "IEEE 802.11b".into()),
                ("5".into(), "IEEE 802.11b/g".into()),
                ("13".into(), "IEEE 802.11b/g/n".into()),
                ("45".into(), "IEEE 802.11b/g/n/ax".into()),
            ],
        },
        RadioParam {
            keyword: "WifiProtocol_5g".into(),
            desc: "5G Wireless Mode".into(),
            current: "58".into(),
            enums: vec![
                ("0".into(), "Disabled".into()),
                ("2".into(), "IEEE 802.11a".into()),
                ("10".into(), "IEEE 802.11a/n".into()),
                ("26".into(), "IEEE 802.11a/n/ac".into()),
                ("58".into(), "IEEE 802.11a/n/ac/ax".into()),
            ],
        },
        RadioParam {
            keyword: "PreferBand".into(),
            desc: "Preferred Band".into(),
            current: "2".into(),
            enums: vec![
                ("0".into(), "1. No Preference".into()),
                ("1".into(), "2. 2.4G first".into()),
                ("2".into(), "3. 5G first".into()),
            ],
        },
    ];
    let p5 = plan_band_changes(&params, 2, &[]).unwrap();
    let recovery: Vec<_> = p5
        .iter()
        .map(|(key, applied)| {
            let param = params.iter().find(|p| p.keyword == *key).unwrap();
            (key.clone(), param.current.clone(), applied.clone())
        })
        .collect();
    assert!(valid_recovery_entries(&params, &recovery));
    assert!(!valid_recovery_entries(
        &params,
        &[("Other".into(), "1".into(), "0".into())]
    ));
    assert!(!valid_recovery_entries(
        &params,
        &[(p5[0].0.clone(), "invalid".into(), p5[0].1.clone())]
    ));
    assert!(p5.contains(&("WifiProtocol_2g".into(), "0".into())));
    assert!(p5.contains(&("WifiProtocol_5g".into(), "58".into())));
    assert!(p5.contains(&("PreferBand".into(), "2".into())));

    // Fallback to 2.4 GHz when 2g is currently disabled must restore saved original "45".
    let mut after_5 = params.clone();
    after_5[0].current = "0".into();
    let previous = vec![
        ("WifiProtocol_2g".into(), "45".into()),
        ("WifiProtocol_5g".into(), "58".into()),
        ("PreferBand".into(), "2".into()),
    ];
    let p24 = plan_band_changes(&after_5, 1, &previous).unwrap();
    assert!(p24.contains(&("WifiProtocol_2g".into(), "45".into())));
    assert!(p24.contains(&("WifiProtocol_5g".into(), "0".into())));
    assert!(p24.contains(&("PreferBand".into(), "1".into())));
}

#[test]
fn plans_intel_and_wifi6e_adapters() {
    let intel = vec![
        RadioParam {
            keyword: "WirelessMode".into(),
            desc: "802.11a/b/g Wireless Mode".into(),
            current: "34".into(),
            enums: vec![
                ("17".into(), "1. 802.11a".into()),
                ("2".into(), "2. 802.11b".into()),
                ("4".into(), "3. 802.11g".into()),
                ("32".into(), "4. 802.11b/g".into()),
                ("18".into(), "5. 802.11a/g".into()),
                ("34".into(), "6. Dual Band 802.11a/b/g".into()),
            ],
        },
        RadioParam {
            keyword: "ChannelWidth24".into(),
            desc: "Channel Width for 2.4GHz".into(),
            current: "0".into(),
            enums: vec![
                ("0".into(), "20 MHz Only".into()),
                ("1".into(), "Auto".into()),
            ],
        },
        RadioParam {
            keyword: "ChannelWidth52".into(),
            desc: "Channel Width for 5GHz".into(),
            current: "0".into(),
            enums: vec![
                ("0".into(), "20 MHz Only".into()),
                ("1".into(), "Auto".into()),
            ],
        },
        RadioParam {
            keyword: "FatChannelIntolerant".into(),
            desc: "Fat Channel Intolerant".into(),
            current: "1".into(),
            enums: vec![
                ("0".into(), "Disabled".into()),
                ("1".into(), "Enabled".into()),
            ],
        },
        RadioParam {
            keyword: "PreferredBand".into(),
            desc: "Preferred Band".into(),
            current: "0".into(),
            enums: vec![
                ("0".into(), "1. No Preference".into()),
                ("1".into(), "2. Prefer 2.4GHz band".into()),
                ("2".into(), "3. Prefer 5GHz & 6GHz".into()),
            ],
        },
    ];
    let p24 = plan_band_changes(&intel, 1, &[]).unwrap();
    assert!(p24.contains(&("WirelessMode".into(), "32".into())));
    assert!(p24.contains(&("ChannelWidth24".into(), "1".into())));
    assert!(p24.contains(&("FatChannelIntolerant".into(), "0".into())));
    assert!(p24.contains(&("PreferredBand".into(), "1".into())));

    let p5 = plan_band_changes(&intel, 2, &[]).unwrap();
    assert!(p5.contains(&("WirelessMode".into(), "17".into())));
    assert!(p5.contains(&("ChannelWidth52".into(), "1".into())));
    assert!(p5.contains(&("PreferredBand".into(), "2".into())));
}

#[test]
fn plans_tri_band_and_preferred_band_only() {
    let tri = vec![
        RadioParam {
            keyword: "WifiProtocol_2g".into(),
            desc: "2.4G Wireless Mode".into(),
            current: "45".into(),
            enums: vec![
                ("0".into(), "Disabled".into()),
                ("45".into(), "IEEE 802.11b/g/n/ax".into()),
            ],
        },
        RadioParam {
            keyword: "WifiProtocol_5g".into(),
            desc: "5G Wireless Mode".into(),
            current: "58".into(),
            enums: vec![
                ("0".into(), "Disabled".into()),
                ("58".into(), "IEEE 802.11a/n/ac/ax".into()),
            ],
        },
        RadioParam {
            keyword: "WifiProtocol_6g".into(),
            desc: "6G Wireless Mode".into(),
            current: "1".into(),
            enums: vec![
                ("0".into(), "Disabled".into()),
                ("1".into(), "IEEE 802.11ax".into()),
            ],
        },
    ];
    let p5 = plan_band_changes(&tri, 2, &[]).unwrap();
    assert!(p5.contains(&("WifiProtocol_2g".into(), "0".into())));
    assert!(p5.contains(&("WifiProtocol_5g".into(), "58".into())));
    assert!(p5.contains(&("WifiProtocol_6g".into(), "0".into())));

    let mediatek = vec![RadioParam {
        keyword: "RoamingPreferredBandType".into(),
        desc: "Preferred Band".into(),
        current: "0".into(),
        enums: vec![
            ("0".into(), "No Preference".into()),
            ("1".into(), "Prefer 2.4GHz".into()),
            ("2".into(), "Prefer 5GHz".into()),
        ],
    }];
    assert_eq!(
        plan_band_changes(&mediatek, 1, &[]).unwrap(),
        vec![("RoamingPreferredBandType".into(), "1".into())]
    );
    assert_eq!(
        plan_band_changes(&mediatek, 2, &[]).unwrap(),
        vec![("RoamingPreferredBandType".into(), "2".into())]
    );
    assert!(plan_band_changes(&[], 1, &[]).is_none());
    assert!(plan_band_changes(&tri, 0, &[]).is_none());
    assert!(plan_band_changes(&tri, 3, &[]).is_none());
}

impl Drop for BandLease {
    fn drop(&mut self) {
        if self.changes.is_empty() {
            return;
        }
        // Never restart an active Wi-Fi station connection; leave radio-restore.ini for recovery.
        if adapter_status_by_guid(&self.adapter_guid).is_some_and(|(_, oper)| oper == 1) {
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
                        "Unable to confirm restoration of Wi-Fi adapter settings. Check your Wi-Fi adapter's Advanced properties in Device Manager."
                    ),
                    w!("HotSoul"),
                    MB_OK | MB_ICONWARNING,
                );
            }
        }
    }
}

#[test]
fn live_adapter_plan_is_valid_if_present() {
    let mut table = null_mut();
    let guids: Vec<(GUID, String)> = unsafe {
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let list = rows
            .iter()
            .filter(|r| {
                (r.InterfaceAndOperStatusFlags._bitfield & 1) != 0
                    && r.Type == IF_TYPE_IEEE80211
                    && !is_virtual_wifi_desc(&r.Description)
            })
            .map(|r| (r.InterfaceGuid, utf16_slice_to_string(&r.Description)))
            .collect();
        FreeMibTable(table.cast());
        list
    };
    for (guid, _desc) in guids {
        let Ok(subkey) = find_class_subkey(&guid) else {
            continue;
        };
        let path = format!(r"{NET_CLASS_REG_PATH}\{subkey}");
        let params = read_ndi_params(&path);
        for band in [1, 2] {
            if let Some(plan) = plan_band_changes(&params, band, &[]) {
                for (k, v) in plan {
                    let p = params.iter().find(|p| p.keyword == k).expect("known param");
                    assert!(
                        p.enums.iter().any(|(ev, _)| ev == &v),
                        "planned {k}={v} missing from enum"
                    );
                }
            }
        }
    }
}

#[test]
fn automatic_leaves_driver_alone() {
    assert!(BandLease::acquire(0).unwrap().is_none());
    assert!(BandLease::acquire(3).is_err());
}
