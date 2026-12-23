//! Non-promiscuous Ethernet I/O on the application's own Wi-Fi Direct adapter.
use crate::network::Result;
use libloading::os::windows::Library;
use std::ffi::{CString, c_char, c_void};
use windows::core::GUID;
type Handle = *mut c_void;
#[repr(C)]
struct Header {
    seconds: i32,
    micros: i32,
    captured: u32,
    length: u32,
}
pub struct Port {
    _lib: Library,
    h: Handle,
    next: unsafe extern "C" fn(Handle, *mut *const Header, *mut *const u8) -> i32,
    send: unsafe extern "C" fn(Handle, *const u8, i32) -> i32,
    close: unsafe extern "C" fn(Handle),
}
impl Drop for Port {
    fn drop(&mut self) {
        unsafe { (self.close)(self.h) }
    }
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buf: *mut u16, n: u32) -> u32;
}
fn path() -> std::path::PathBuf {
    let mut buf = [0; 260];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), 260) } as usize;
    assert!(n > 0 && n < 260);
    std::path::PathBuf::from(String::from_utf16_lossy(&buf[..n])).join(r"Npcap\wpcap.dll")
}
pub fn installed() -> bool {
    path().is_file()
}
impl Port {
    pub fn open(id: GUID) -> Result<Self> {
        let name = CString::new(format!(r"\Device\NPF_{{{id:?}}}"))?;
        unsafe {
            // Search only the installed Npcap directory and System32.
            let lib = Library::load_with_flags(path(), 0x100 | 0x800)
                .map_err(|_| "Npcap unavailable in System32.")?;
            let open = *lib.get::<unsafe extern "C" fn(
                *const c_char,
                i32,
                i32,
                i32,
                *mut c_char,
            ) -> Handle>(b"pcap_open_live\0")?;
            let nonblock = *lib.get::<unsafe extern "C" fn(Handle, i32, *mut c_char) -> i32>(
                b"pcap_setnonblock\0",
            )?;
            let link = *lib.get::<unsafe extern "C" fn(Handle) -> i32>(b"pcap_datalink\0")?;
            let next = *lib.get(b"pcap_next_ex\0")?;
            let send = *lib.get(b"pcap_sendpacket\0")?;
            let close = *lib.get(b"pcap_close\0")?;
            let mut err = [0; 256];
            let h = open(name.as_ptr(), 2048, 0, 1, err.as_mut_ptr());
            if h.is_null() {
                return Err("Npcap cannot open Wi-Fi Direct.".into());
            }
            let port = Self {
                _lib: lib,
                h,
                next,
                send,
                close,
            };
            if link(h) != 1 || nonblock(h, 1, err.as_mut_ptr()) != 0 {
                return Err("Wi-Fi Direct packet I/O unsupported.".into());
            }
            Ok(port)
        }
    }
    pub fn read(&mut self) -> Result<Option<&[u8]>> {
        let mut header = std::ptr::null();
        let mut bytes = std::ptr::null();
        unsafe {
            match (self.next)(self.h, &mut header, &mut bytes) {
                0 => Ok(None),
                1 if !header.is_null() && !bytes.is_null() && (*header).captured <= 2048 => {
                    Ok(Some(std::slice::from_raw_parts(
                        bytes,
                        (*header).captured as usize,
                    )))
                }
                _ => Err("Wi-Fi Direct read failed.".into()),
            }
        }
    }
    pub fn write(&mut self, b: &[u8]) -> Result<()> {
        if unsafe { (self.send)(self.h, b.as_ptr(), b.len() as i32) } != 0 {
            return Err("Wi-Fi Direct send failed.".into());
        }
        Ok(())
    }
}
