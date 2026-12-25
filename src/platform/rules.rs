//! Temporary IPv4 forwarding filters and downstream packet scheduling.
use super::network::Result;
use std::{
    mem::{offset_of, size_of},
    net::Ipv4Addr,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::{IpHelper::*, QoS::*, WindowsFilteringPlatform::*},
    Networking::WinSock::{AF_INET, FLOWSPEC},
};

fn check(code: u32) -> Result<()> {
    match code {
        0 => Ok(()),
        5 | 1314 => Err("Reopen HotSoul as administrator.".into()),
        _ => Err(format!("Windows network rule error {code:#x}").into()),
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
unsafe extern "system" fn notify(
    _: HANDLE,
    _: HANDLE,
    _: u32,
    _: HANDLE,
    _: u32,
    _: *const std::ffi::c_void,
) {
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
                "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
                guid.data1,
                guid.data2,
                guid.data3,
                guid.data4[0],
                guid.data4[1],
                guid.data4[2..]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            check(TcRegisterClient(
                CURRENT_TCI_VERSION,
                null_mut(),
                &callbacks,
                &mut self.client,
            ))?;
            let mut data = vec![0u64; 32768];
            let mut len = (data.len() * 8) as u32;
            check(TcEnumerateInterfaces(
                self.client,
                &mut len,
                data.as_mut_ptr().cast(),
            ))?;
            let mut cursor = 0;
            while cursor + size_of::<TC_IFC_DESCRIPTOR>() <= len as usize {
                let desc = data
                    .as_ptr()
                    .cast::<u8>()
                    .add(cursor)
                    .cast::<TC_IFC_DESCRIPTOR>()
                    .read_unaligned();
                if desc.Length == 0 {
                    break;
                }
                let matches = [desc.pInterfaceName, desc.pInterfaceID]
                    .into_iter()
                    .any(|s| {
                        if s.is_null() {
                            return false;
                        }
                        let mut n = 0;
                        while n < 1024 && *s.add(n) != 0 {
                            n += 1
                        }
                        String::from_utf16_lossy(std::slice::from_raw_parts(s, n))
                            .to_lowercase()
                            .contains(&id)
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
                cursor += desc.Length as usize;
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
fn limits() {
    assert_eq!(flow_rate(8).unwrap(), 1_000_000);
    assert!(flow_rate(0).is_err());
    assert!(flow_rate(1001).is_err());
}
