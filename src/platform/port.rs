//! Non-promiscuous Ethernet I/O on the application's own Wi-Fi Direct adapter.
use super::network::Result;
use libloading::os::windows::Library;
use std::ffi::{CString, c_char, c_void};
use std::time::Duration;
use windows::core::GUID;
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE, WAIT_FAILED},
    System::Threading::*,
};
type Handle = *mut c_void;

// The capture event belongs to Npcap. The timer is ours and also wakes
// the worker for upstream socket reads when no phone packets arrive.
struct PacketWait {
    event: Handle,
    timer: Handle,
}
impl PacketWait {
    fn new(event: Handle) -> Option<Self> {
        if event.is_null() || event == INVALID_HANDLE_VALUE {
            return None;
        }
        let timer = unsafe {
            CreateWaitableTimerExW(
                std::ptr::null(),
                std::ptr::null(),
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS,
            )
        };
        if timer.is_null() {
            return None;
        }
        Some(Self { event, timer })
    }
    fn wait(&self, delay: Duration) -> Option<u32> {
        let due = -(delay.as_nanos() as i64 / 100).max(1);
        let handles = [self.event, self.timer];
        unsafe {
            if SetWaitableTimer(self.timer, &due, 0, None, std::ptr::null(), 0) == 0 {
                return None;
            }
            let result =
                WaitForMultipleObjects(2, handles.as_ptr(), 0, delay.as_millis() as u32 + 20);
            (result != WAIT_FAILED).then_some(result)
        }
    }
}
impl Drop for PacketWait {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.timer);
        }
    }
}
#[repr(C)]
struct Header {
    seconds: i32,
    micros: i32,
    captured: u32,
    length: u32,
}
// Npcap owns the queue and its storage. Reuse it between batches.
#[repr(C)]
struct SendQueue {
    capacity: u32,
    len: u32,
    data: *mut c_char,
}
struct Batch {
    q: *mut SendQueue,
    enqueue: unsafe extern "C" fn(*mut SendQueue, *const Header, *const u8) -> i32,
    transmit: unsafe extern "C" fn(Handle, *mut SendQueue, i32) -> u32,
    destroy: unsafe extern "C" fn(*mut SendQueue),
}
impl Batch {
    fn new(lib: &Library) -> Option<Self> {
        unsafe {
            let allocate = *lib
                .get::<unsafe extern "C" fn(u32) -> *mut SendQueue>(b"pcap_sendqueue_alloc\0")
                .ok()?;
            let enqueue = *lib.get(b"pcap_sendqueue_queue\0").ok()?;
            let transmit = *lib.get(b"pcap_sendqueue_transmit\0").ok()?;
            let destroy = *lib.get(b"pcap_sendqueue_destroy\0").ok()?;
            let q = allocate(65536);
            if q.is_null() {
                return None;
            }
            Some(Self {
                q,
                enqueue,
                transmit,
                destroy,
            })
        }
    }
    fn submit(&mut self, h: Handle, frames: &[Vec<u8>]) -> usize {
        unsafe {
            (*self.q).len = 0;
            for b in frames {
                let n = b.len() as u32;
                let header = Header {
                    seconds: 0,
                    micros: 0,
                    captured: n,
                    length: n,
                };
                if (self.enqueue)(self.q, &header, b.as_ptr()) != 0 {
                    return 0;
                }
            }
            let sent = (self.transmit)(h, self.q, 0);
            let mut bytes = 0;
            frames
                .iter()
                .take_while(|b| {
                    bytes += size_of::<Header>() + b.len();
                    bytes <= sent as usize
                })
                .count()
        }
    }
}
impl Drop for Batch {
    fn drop(&mut self) {
        unsafe { (self.destroy)(self.q) }
    }
}
pub struct Port {
    // The queue must be released before unloading wpcap.dll.
    batch: Option<Batch>,
    wake: Option<PacketWait>,
    pub batches: u64,
    pub singles: u64,
    pub bytes: u64,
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
pub fn system_dir() -> std::path::PathBuf {
    let mut buf = [0; 260];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), 260) } as usize;
    assert!(n > 0 && n < 260);
    std::path::PathBuf::from(String::from_utf16_lossy(&buf[..n]))
}
fn path() -> std::path::PathBuf {
    system_dir().join(r"Npcap\wpcap.dll")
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
            // Default Npcap capture buffer (~256 KiB) overflows during high-rate bursts.
            if let Ok(setbuff) =
                lib.get::<unsafe extern "C" fn(Handle, i32) -> i32>(b"pcap_setbuff\0")
            {
                (setbuff)(h, 2 * 1024 * 1024);
            }
            let mut port = Self {
                wake: None,
                batch: Batch::new(&lib),
                batches: 0,
                singles: 0,
                bytes: 0,
                _lib: lib,
                h,
                next,
                send,
                close,
            };
            if link(h) != 1 || nonblock(h, 1, err.as_mut_ptr()) != 0 {
                return Err("Wi-Fi Direct packet I/O unsupported.".into());
            }
            if let (Ok(event), Ok(minimum)) = (
                port._lib
                    .get::<unsafe extern "C" fn(Handle) -> Handle>(b"pcap_getevent\0"),
                port._lib
                    .get::<unsafe extern "C" fn(Handle, i32) -> i32>(b"pcap_setmintocopy\0"),
            ) && minimum(h, 1) == 0
            {
                port.wake = PacketWait::new(event(h));
            }
            Ok(port)
        }
    }
    pub fn wait(&mut self, delay: Duration) {
        if self.wake.as_ref().and_then(|w| w.wait(delay)).is_none() {
            self.wake = None;
            std::thread::sleep(delay);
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
    pub fn write_frames(&mut self, frames: &[Vec<u8>]) -> Result<()> {
        let mut sent = 0;
        if frames.len() > 1
            && let Some(batch) = self.batch.as_mut()
        {
            sent = batch.submit(self.h, frames);
            if sent > 0 {
                self.batches += 1;
            }
            // Unsupported or partial queue write: resume at the unsent frame.
            if sent < frames.len() {
                self.batch = None
            }
        }
        for b in &frames[sent..] {
            self.write(b)?;
            self.singles += 1;
        }
        self.bytes += frames.iter().map(|b| b.len() as u64).sum::<u64>();
        Ok(())
    }
    fn write(&mut self, b: &[u8]) -> Result<()> {
        if unsafe { (self.send)(self.h, b.as_ptr(), b.len() as i32) } != 0 {
            return Err("Wi-Fi Direct send failed.".into());
        }
        Ok(())
    }
}

#[test]
fn packet_event_wakes_before_deadline_and_timer_handles_silence() {
    unsafe {
        let event = CreateEventW(std::ptr::null(), 0, 1, std::ptr::null());
        let waiter = PacketWait::new(event).unwrap();
        assert_eq!(waiter.wait(Duration::from_millis(100)), Some(0));
        assert_eq!(waiter.wait(Duration::from_millis(1)), Some(1));
        drop(waiter);
        assert_ne!(CloseHandle(event), 0);
    }
}
