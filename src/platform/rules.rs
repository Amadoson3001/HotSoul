//! Temporary IPv4 forwarding filters and downstream packet scheduling.
use super::network::Result;
use std::{
    mem::{offset_of, size_of},
    net::Ipv4Addr,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE},
    NetworkManagement::{IpHelper::*, QoS::*, WindowsFilteringPlatform::*},
    Networking::WinSock::{AF_INET, FLOWSPEC},
};

pub(crate) fn wfp_error_message(code: u32) -> String {
    match code {
        5 | 1314 | 0x8007_0005 => {
            "Reopen HotSoul as administrator to manage Windows firewall rules.".into()
        }
        0x8032_0001 | 0x8032_0002 | 0x8032_0005 | 0x8032_0006 => {
            "Windows Filtering Platform components are missing. Restart HotSoul or repair Windows networking.".into()
        }
        0x8032_0003 | 0x8032_0007 | 0x8032_0008 => {
            "The Windows Filtering Platform filter session expired. Stop and restart sharing.".into()
        }
        0x8032_0004 => {
            "The Windows Filtering Platform layer is unavailable. Enable the Base Filtering Engine service and restart.".into()
        }
        0x8032_0009 => {
            "A HotSoul firewall filter already exists. Stop sharing before retrying.".into()
        }
        0x8032_000A | 0x8032_000B | 0x8032_000E => {
            "Windows Filtering Platform is busy with another session. Wait a moment and retry.".into()
        }
        0x8032_0010 | 0x8032_000F => {
            "Windows Filtering Platform aborted the session. Restart HotSoul or the Base Filtering Engine service.".into()
        }
        0x8032_0012 => {
            "Windows Filtering Platform timed out. Retry or restart the Base Filtering Engine service.".into()
        }
        0x8032_001A | 0x8032_0022 | 0x8032_0023 | 0x8032_0024 | 0x8032_0025 => {
            format!("Windows Filtering Platform rejected the filter as invalid ({code:#x}). Update Windows or restart HotSoul.")
        }
        code if code & 0xffff_0000 == 0x8032_0000 => {
            format!("Windows Filtering Platform rejected the network rule ({code:#x}). Check Windows firewall policy or restart the Base Filtering Engine service.")
        }
        0x8007_0032 | 0x8007_004E => {
            "A required Windows networking service is not running. Start the Base Filtering Engine service and retry.".into()
        }
        _ => format!("Windows network filter error {code:#x}. Restart HotSoul or check the Windows Filtering Platform service."),
    }
}
fn check(code: u32) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        let message = wfp_error_message(code);
        crate::diagnostics::append_log(
            "corporate.log",
            &format!("WFP enforcement failure: {message}"),
        );
        Err(message.into())
    }
}
fn parse_mac(mac: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut i = 0;
    let bytes = mac.as_bytes();
    let hex = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    for slot in &mut out {
        while i < bytes.len() && matches!(bytes[i], b':' | b'-') {
            i += 1;
        }
        let hi = hex(*bytes.get(i)?)?;
        let lo = hex(*bytes.get(i + 1)?)?;
        *slot = (hi << 4) | lo;
        i += 2;
    }
    while i < bytes.len() && matches!(bytes[i], b':' | b'-') {
        i += 1;
    }
    (i == bytes.len()).then_some(out)
}
pub fn neighbor(mac: &str) -> Option<Ipv4Addr> {
    let target = parse_mac(mac)?;
    let mut table = null_mut();
    unsafe {
        if GetIpNetTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return None;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let result = rows
            .iter()
            .filter(|r| r.PhysicalAddressLength == 6 && (2..=5).contains(&r.State))
            .find_map(|r| {
                if r.PhysicalAddress[..6] != target {
                    return None;
                }
                let ip = Ipv4Addr::from(r.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                let mut index = 0;
                (ip.is_private()
                    && GetBestInterface(u32::from(ip).to_be(), &mut index) == 0
                    && index == r.InterfaceIndex)
                    .then_some(ip)
            });
        FreeMibTable(table.cast());
        result
    }
}
#[derive(Default)]
pub struct Rule {
    engine: HANDLE,
    client: HANDLE,
    interface: HANDLE,
    flow: HANDLE,
    filter: HANDLE,
}
impl Drop for Rule {
    fn drop(&mut self) {
        unsafe {
            if !self.filter.is_null() {
                TcDeleteFilter(self.filter);
            }
            if !self.flow.is_null() {
                TcDeleteFlow(self.flow);
            }
            if !self.interface.is_null() {
                TcCloseInterface(self.interface);
            }
            if !self.client.is_null() {
                TcDeregisterClient(self.client);
            }
            if !self.engine.is_null() {
                FwpmEngineClose0(self.engine);
            }
        }
    }
}

/// Dynamic WFP filter that mutes outbound Windows DHCP replies (UDP 67 -> 68)
/// strictly on the active Wi-Fi Direct virtual adapter. Leaving SharedAccess
/// running lets it record client DHCPREQUEST leases for WlanSvc while phones
/// only receive HotSoul's custom DHCP offers and acknowledgments via Npcap.
pub struct DhcpMute {
    engine: HANDLE,
}
impl Drop for DhcpMute {
    fn drop(&mut self) {
        unsafe {
            if !self.engine.is_null() {
                FwpmEngineClose0(self.engine);
            }
        }
    }
}
impl DhcpMute {
    pub fn install(index: u32) -> Result<Self> {
        let mut luid = Default::default();
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut title: Vec<u16> = "HotSoul custom DHCP mute\0".encode_utf16().collect();
        unsafe {
            check(ConvertInterfaceIndexToLuid(index, &mut luid))?;
            let mut engine = null_mut();
            check(FwpmEngineOpen0(null(), 10, null(), &session, &mut engine))?;
            let guard = Self { engine };
            let mut luid_value = luid.Value;
            let mut conditions = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint64: &mut luid_value,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: 17 },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 67 },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 68 },
                    },
                },
            ];
            let mut filter = FWPM_FILTER0 {
                layerKey: FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
                subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 15 },
                },
                ..Default::default()
            };
            filter.displayData.name = title.as_mut_ptr();
            filter.action.r#type = FWP_ACTION_BLOCK;
            check(FwpmFilterAdd0(
                guard.engine,
                &filter,
                null_mut(),
                null_mut(),
            ))?;
            Ok(guard)
        }
    }
}
/// Dynamic WFP enforcement for Corporate NAT. Blocks Windows kernel IPv4/IPv6
/// forwarding on the hotspot adapter (so ICS or `IpEnableRouter` cannot bypass
/// the user-mode policy engine), blocks inbound traffic to local Windows
/// services except the DHCP listener needed by WlanSvc, and blocks IPv6
/// transport/forwarding/advertisements on the hotspot interface. All filters
/// are removed when the dynamic engine closes (guard drop).
pub struct CorporateGuard {
    engine: HANDLE,
}
impl Drop for CorporateGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.engine.is_null() {
                FwpmEngineClose0(self.engine);
            }
        }
    }
}
#[allow(clippy::too_many_arguments)]
unsafe fn add_corp_filter(
    engine: HANDLE,
    layer: windows_sys::core::GUID,
    title: &mut Vec<u16>,
    conditions: &mut [FWPM_FILTER_CONDITION0],
    weight: u64,
    action: FWP_ACTION_TYPE,
) -> Result<()> {
    let mut weight_value = weight;
    let mut filter = FWPM_FILTER0 {
        layerKey: layer,
        subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        weight: FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight_value,
            },
        },
        ..Default::default()
    };
    filter.displayData.name = title.as_mut_ptr();
    filter.action.r#type = action;
    check(unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) })
}
unsafe fn iface_condition(luid: *mut u64) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: luid },
        },
    }
}
unsafe fn forward_iface_condition(luid: *mut u64) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_FORWARD_INTERFACE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: luid },
        },
    }
}
unsafe fn proto_condition(protocol: u8) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: protocol },
        },
    }
}
unsafe fn port_condition(field: windows_sys::core::GUID, port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
        },
    }
}
impl CorporateGuard {
    pub fn install(index: u32) -> Result<Self> {
        let mut luid = Default::default();
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        unsafe {
            check(ConvertInterfaceIndexToLuid(index, &mut luid))?;
            let mut luid_value = luid.Value;
            let mut engine = null_mut();
            check(FwpmEngineOpen0(null(), 10, null(), &session, &mut engine))?;
            let guard = Self { engine };
            let title = |text: &str| text.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
            for (layer, name) in [
                (
                    FWPM_LAYER_IPFORWARD_V4,
                    "HotSoul corporate forward V4 block",
                ),
                (
                    FWPM_LAYER_IPFORWARD_V6,
                    "HotSoul corporate forward V6 block",
                ),
                (
                    FWPM_LAYER_INBOUND_TRANSPORT_V4,
                    "HotSoul corporate local service block",
                ),
                (
                    FWPM_LAYER_INBOUND_TRANSPORT_V6,
                    "HotSoul corporate IPv6 inbound block",
                ),
                (
                    FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
                    "HotSoul corporate IPv6 outbound block",
                ),
                (
                    FWPM_LAYER_INBOUND_IPPACKET_V6,
                    "HotSoul corporate IPv6 packet inbound block",
                ),
                (
                    FWPM_LAYER_OUTBOUND_IPPACKET_V6,
                    "HotSoul corporate IPv6 packet outbound block",
                ),
            ] {
                let mut name = title(name);
                let mut conditions = [iface_condition(&mut luid_value)];
                add_corp_filter(
                    guard.engine,
                    layer,
                    &mut name,
                    &mut conditions,
                    0x0FFF_FFFF_FFFF_FF00,
                    FWP_ACTION_BLOCK,
                )?;
            }
            for (layer, name) in [
                (
                    FWPM_LAYER_IPFORWARD_V4,
                    "HotSoul corporate forward V4 egress block",
                ),
                (
                    FWPM_LAYER_IPFORWARD_V6,
                    "HotSoul corporate forward V6 egress block",
                ),
            ] {
                let mut name = title(name);
                let mut conditions = [forward_iface_condition(&mut luid_value)];
                add_corp_filter(
                    guard.engine,
                    layer,
                    &mut name,
                    &mut conditions,
                    0x0FFF_FFFF_FFFF_FF00,
                    FWP_ACTION_BLOCK,
                )?;
            }
            // Keep the minimum local service required by WlanSvc/SharedAccess:
            // inbound DHCP (client 68 -> server 67) on the hotspot adapter.
            let mut name = title("HotSoul corporate DHCP permit");
            let mut conditions = [
                iface_condition(&mut luid_value),
                proto_condition(17),
                port_condition(FWPM_CONDITION_IP_LOCAL_PORT, 67),
                port_condition(FWPM_CONDITION_IP_REMOTE_PORT, 68),
            ];
            add_corp_filter(
                guard.engine,
                FWPM_LAYER_INBOUND_TRANSPORT_V4,
                &mut name,
                &mut conditions,
                0x0FFF_FFFF_FFFF_FF10,
                FWP_ACTION_PERMIT,
            )?;
            Ok(guard)
        }
    }
}

unsafe extern "system" fn notify(
    _: HANDLE,
    _: HANDLE,
    _: u32,
    _: HANDLE,
    _: u32,
    _: *const std::ffi::c_void,
) {
}
fn contains_ascii_icase_utf16(haystack: &[u16], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower)
            .all(|(&ch, &nb)| ch <= 0x7f && (ch as u8).to_ascii_lowercase() == nb)
    })
}

fn flow_rate(mbps: i32) -> Result<u32> {
    if !(1..=1000).contains(&mbps) {
        return Err("Choose 1–1000 Mbps.".into());
    }
    Ok(mbps as u32 * 125_000)
}
impl Rule {
    pub fn install(ip: Ipv4Addr, rate: i32) -> Result<Self> {
        if !ip.is_private() {
            return Err("Private IPv4 address required.".into());
        }
        let mut rule = Self::default();
        if rate == -1 {
            rule.block(ip)?
        } else {
            rule.shape(ip, flow_rate(rate)?)?
        }
        Ok(rule)
    }
    fn block(&mut self, ip: Ipv4Addr) -> Result<()> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut title: Vec<u16> = "HotSoul client block\0".encode_utf16().collect();
        unsafe {
            check(FwpmEngineOpen0(
                null(),
                10,
                null(),
                &session,
                &mut self.engine,
            ))?;
            for key in [
                FWPM_CONDITION_IP_SOURCE_ADDRESS,
                FWPM_CONDITION_IP_DESTINATION_ADDRESS,
            ] {
                let mut condition = FWPM_FILTER_CONDITION0 {
                    fieldKey: key,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: u32::from(ip),
                        },
                    },
                };
                let mut filter = FWPM_FILTER0 {
                    layerKey: FWPM_LAYER_IPFORWARD_V4,
                    subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
                    numFilterConditions: 1,
                    filterCondition: &mut condition,
                    ..Default::default()
                };
                filter.displayData.name = title.as_mut_ptr();
                filter.action.r#type = FWP_ACTION_BLOCK;
                check(FwpmFilterAdd0(self.engine, &filter, null_mut(), null_mut()))?;
            }
        }
        Ok(())
    }
    fn shape(&mut self, ip: Ipv4Addr, bytes: u32) -> Result<()> {
        // TC enumerates variable-sized records. Only open the route's own interface.
        let callbacks = TCI_CLIENT_FUNC_LIST {
            ClNotifyHandler: Some(notify),
            ..Default::default()
        };
        unsafe {
            let mut index = 0;
            check(GetBestInterface(u32::from(ip).to_be(), &mut index))?;
            let mut luid = Default::default();
            let mut guid = windows_sys::core::GUID::default();
            check(ConvertInterfaceIndexToLuid(index, &mut luid))?;
            check(ConvertInterfaceLuidToGuid(&luid, &mut guid))?;
            let id = format!(
                "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                guid.data1,
                guid.data2,
                guid.data3,
                guid.data4[0],
                guid.data4[1],
                guid.data4[2],
                guid.data4[3],
                guid.data4[4],
                guid.data4[5],
                guid.data4[6],
                guid.data4[7],
            );
            let id_bytes = id.as_bytes();
            check(TcRegisterClient(
                CURRENT_TCI_VERSION,
                null_mut(),
                &callbacks,
                &mut self.client,
            ))?;
            let mut data = vec![0u64; 2048];
            let mut len;
            loop {
                len = (data.len() * 8) as u32;
                let code = TcEnumerateInterfaces(self.client, &mut len, data.as_mut_ptr().cast());
                if code == ERROR_INSUFFICIENT_BUFFER && len as usize > data.len() * 8 {
                    let needed = (len as usize).div_ceil(8) + 64;
                    if needed > 1 << 20 {
                        return Err("QoS interface buffer too large.".into());
                    }
                    data.resize(needed, 0);
                    continue;
                }
                check(code)?;
                break;
            }
            let buf_start = data.as_ptr().cast::<u8>() as usize;
            let buf_end = buf_start + (len as usize).min(data.len() * 8);
            let mut cursor = 0;
            while cursor + size_of::<TC_IFC_DESCRIPTOR>() <= len as usize {
                let desc = data
                    .as_ptr()
                    .cast::<u8>()
                    .add(cursor)
                    .cast::<TC_IFC_DESCRIPTOR>()
                    .read_unaligned();
                let step = desc.Length as usize;
                if step < size_of::<TC_IFC_DESCRIPTOR>()
                    || cursor.saturating_add(step) > len as usize
                {
                    break;
                }
                let matches = [desc.pInterfaceName, desc.pInterfaceID]
                    .into_iter()
                    .any(|s| {
                        if s.is_null() {
                            return false;
                        }
                        let addr = s as usize;
                        let max_u16 = if addr >= buf_start && addr < buf_end {
                            ((buf_end - addr) / 2).min(1024)
                        } else {
                            1024
                        };
                        let mut n = 0;
                        while n < max_u16 && *s.add(n) != 0 {
                            n += 1;
                        }
                        contains_ascii_icase_utf16(std::slice::from_raw_parts(s, n), id_bytes)
                    });
                if matches && !desc.pInterfaceName.is_null() {
                    check(TcOpenInterfaceW(
                        desc.pInterfaceName,
                        self.client,
                        null_mut(),
                        &mut self.interface,
                    ))?;
                    break;
                }
                cursor += step;
            }
            if self.interface.is_null() {
                return Err("QoS unavailable on this adapter.".into());
            }
            // qos.h QOS_OBJECT_SHAPING_RATE, in bytes per second.
            #[repr(C)]
            struct Flow {
                send: FLOWSPEC,
                recv: FLOWSPEC,
                length: u32,
                rate: QOS_SHAPING_RATE,
            }
            const {
                assert!(offset_of!(Flow, rate) == offset_of!(TC_GEN_FLOW, TcObjects));
            }
            let spec = FLOWSPEC {
                TokenRate: u32::MAX,
                TokenBucketSize: u32::MAX,
                PeakBandwidth: u32::MAX,
                Latency: u32::MAX,
                DelayVariation: u32::MAX,
                ServiceType: SERVICETYPE_BESTEFFORT,
                MaxSduSize: u32::MAX,
                MinimumPolicedSize: u32::MAX,
            };
            let length = size_of::<QOS_SHAPING_RATE>() as u32;
            let flow = Flow {
                send: spec,
                recv: spec,
                length,
                rate: QOS_SHAPING_RATE {
                    ObjectHdr: QOS_OBJECT_HDR {
                        ObjectType: 2003,
                        ObjectLength: length,
                    },
                    ShapingRate: bytes,
                },
            };
            check(TcAddFlow(
                self.interface,
                null_mut(),
                0,
                (&raw const flow).cast(),
                &mut self.flow,
            ))?;
            let mut pattern = IP_PATTERN {
                DstAddr: u32::from(ip).to_be(),
                ..Default::default()
            };
            let mut mask = IP_PATTERN {
                DstAddr: u32::MAX,
                ..Default::default()
            };
            let filter = TC_GEN_FILTER {
                AddressType: AF_INET,
                PatternSize: size_of::<IP_PATTERN>() as u32,
                Pattern: (&raw mut pattern).cast(),
                Mask: (&raw mut mask).cast(),
            };
            check(TcAddFilter(self.flow, &filter, &mut self.filter))?;
        }
        Ok(())
    }
}
#[test]
fn wfp_errors_are_actionable() {
    let denied = wfp_error_message(0x8032_0025);
    assert!(denied.contains("rejected the filter"));
    assert!(denied.contains("0x80320025"));
    assert!(wfp_error_message(0x8032_0003).contains("session expired"));
    assert!(wfp_error_message(0x8032_0004).contains("Base Filtering Engine"));
    assert!(wfp_error_message(0x8032_000B).contains("busy"));
    assert!(wfp_error_message(0x8032_0010).contains("aborted"));
    assert!(wfp_error_message(0x8032_0012).contains("timed out"));
    assert!(wfp_error_message(0x8032_0099).contains("0x80320099"));
    assert!(wfp_error_message(0x8032_0099).contains("Base Filtering Engine"));
    assert!(wfp_error_message(0x8007_0032).contains("service is not running"));
    assert!(wfp_error_message(1314).contains("administrator"));
    assert!(wfp_error_message(5).contains("administrator"));
    assert!(wfp_error_message(0x8007_0005).contains("administrator"));
    assert!(wfp_error_message(12345).contains("0x3039"));
}

#[test]
fn limits() {
    assert_eq!(flow_rate(8).unwrap(), 1_000_000);
    assert!(flow_rate(0).is_err());
    assert!(flow_rate(1001).is_err());
}

#[test]
fn ascii_icase_utf16_match() {
    let hay: Vec<u16> = "\\DEVICE\\{CC2E8987-EC51}".encode_utf16().collect();
    assert!(contains_ascii_icase_utf16(&hay, b"{cc2e8987-ec51}"));
    assert!(!contains_ascii_icase_utf16(&hay, b"{deadbeef}"));
}

#[test]
fn mac_parsing() {
    assert_eq!(
        parse_mac("aa:bb:cc:dd:ee:ff"),
        Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
    );
    assert_eq!(
        parse_mac("AA-BB-CC-DD-EE-FF"),
        Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
    );
    assert!(parse_mac("aa:bb:cc").is_none());
    assert!(parse_mac("gg:bb:cc:dd:ee:ff").is_none());
}
