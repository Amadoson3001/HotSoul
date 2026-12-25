//! Non-promiscuous Ethernet I/O on the application's own Wi-Fi Direct adapter.
use super::network::Result;
use libloading::os::windows::Library;
use std::ffi::{CString, c_char, c_void};
use std::sync::OnceLock;
use std::time::Duration;
use windows::core::GUID;
use windows_sys::Win32::{
    Foundation::{CloseHandle, INVALID_HANDLE_VALUE, WAIT_FAILED},
    System::Threading::*,
};
pub type Handle = *mut c_void;

// The capture event belongs to Npcap; the timer wakes us for upstream reads,
// and stop_event wakes shutdown immediately without waiting for timeout.
struct PacketWait {
    event: Handle,
    timer: Handle,
    stop_event: Handle,
}
impl PacketWait {
    fn new(event: Handle, stop_event: Handle) -> Option<Self> {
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
        Some(Self {
            event,
            timer,
            stop_event,
        })
    }
    fn wait(&self, delay: Duration) -> Option<u32> {
        let due = -(delay.as_nanos() as i64 / 100).max(1);
        let has_stop = !self.stop_event.is_null() && self.stop_event != INVALID_HANDLE_VALUE;
        let handles = [self.event, self.timer, self.stop_event];
        let count = if has_stop { 3 } else { 2 };
        unsafe {
            if SetWaitableTimer(self.timer, &due, 0, None, std::ptr::null(), 0) == 0 {
                return None;
            }
            let result =
                WaitForMultipleObjects(count, handles.as_ptr(), 0, delay.as_millis() as u32 + 20);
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

type PcapOpenLive = unsafe extern "C" fn(*const c_char, i32, i32, i32, *mut c_char) -> Handle;
type PcapCreate = unsafe extern "C" fn(*const c_char, *mut c_char) -> Handle;
type PcapSetInt = unsafe extern "C" fn(Handle, i32) -> i32;
type PcapActivate = unsafe extern "C" fn(Handle) -> i32;
type PcapSetNonblock = unsafe extern "C" fn(Handle, i32, *mut c_char) -> i32;
type PcapDatalink = unsafe extern "C" fn(Handle) -> i32;
type PcapNextEx = unsafe extern "C" fn(Handle, *mut *const Header, *mut *const u8) -> i32;
type PcapSendPacket = unsafe extern "C" fn(Handle, *const u8, i32) -> i32;
type PcapClose = unsafe extern "C" fn(Handle);
type PcapGetEvent = unsafe extern "C" fn(Handle) -> Handle;
type PcapSendQueueAlloc = unsafe extern "C" fn(u32) -> *mut SendQueue;
type PcapSendQueueQueue = unsafe extern "C" fn(*mut SendQueue, *const Header, *const u8) -> i32;
type PcapSendQueueTransmit = unsafe extern "C" fn(Handle, *mut SendQueue, i32) -> u32;
type PcapSendQueueDestroy = unsafe extern "C" fn(*mut SendQueue);

struct WpcapApi {
    // Keep wpcap.dll loaded for the lifetime of the process so pointers stay valid.
    _lib: Library,
    open_live: PcapOpenLive,
    create: Option<PcapCreate>,
    set_snaplen: Option<PcapSetInt>,
    set_promisc: Option<PcapSetInt>,
    set_timeout: Option<PcapSetInt>,
    set_immediate_mode: Option<PcapSetInt>,
    set_buffer_size: Option<PcapSetInt>,
    activate: Option<PcapActivate>,
    setbuff: Option<PcapSetInt>,
    nonblock: PcapSetNonblock,
    datalink: PcapDatalink,
    next: PcapNextEx,
    send: PcapSendPacket,
    close: PcapClose,
    getevent: Option<PcapGetEvent>,
    setmintocopy: Option<PcapSetInt>,
    sq_alloc: Option<PcapSendQueueAlloc>,
    sq_queue: Option<PcapSendQueueQueue>,
    sq_transmit: Option<PcapSendQueueTransmit>,
    sq_destroy: Option<PcapSendQueueDestroy>,
}

// Library and resolved function pointers are immutable after initialization.
unsafe impl Send for WpcapApi {}
unsafe impl Sync for WpcapApi {}

fn wpcap() -> std::result::Result<&'static WpcapApi, &'static str> {
    static API: OnceLock<std::result::Result<WpcapApi, &'static str>> = OnceLock::new();
    match API.get_or_init(|| unsafe {
        // Search only the installed Npcap directory and System32.
        let lib = Library::load_with_flags(path(), 0x100 | 0x800)
            .map_err(|_| "Npcap unavailable in System32.")?;
        let open_live = *lib
            .get::<PcapOpenLive>(b"pcap_open_live\0")
            .map_err(|_| "Npcap missing pcap_open_live.")?;
        let nonblock = *lib
            .get::<PcapSetNonblock>(b"pcap_setnonblock\0")
            .map_err(|_| "Npcap missing pcap_setnonblock.")?;
        let datalink = *lib
            .get::<PcapDatalink>(b"pcap_datalink\0")
            .map_err(|_| "Npcap missing pcap_datalink.")?;
        let next = *lib
            .get::<PcapNextEx>(b"pcap_next_ex\0")
            .map_err(|_| "Npcap missing pcap_next_ex.")?;
        let send = *lib
            .get::<PcapSendPacket>(b"pcap_sendpacket\0")
            .map_err(|_| "Npcap missing pcap_sendpacket.")?;
        let close = *lib
            .get::<PcapClose>(b"pcap_close\0")
            .map_err(|_| "Npcap missing pcap_close.")?;
        let create = lib.get::<PcapCreate>(b"pcap_create\0").ok().map(|s| *s);
        let set_snaplen = lib
            .get::<PcapSetInt>(b"pcap_set_snaplen\0")
            .ok()
            .map(|s| *s);
        let set_promisc = lib
            .get::<PcapSetInt>(b"pcap_set_promisc\0")
            .ok()
            .map(|s| *s);
        let set_timeout = lib
            .get::<PcapSetInt>(b"pcap_set_timeout\0")
            .ok()
            .map(|s| *s);
        let set_immediate_mode = lib
            .get::<PcapSetInt>(b"pcap_set_immediate_mode\0")
            .ok()
            .map(|s| *s);
        let set_buffer_size = lib
            .get::<PcapSetInt>(b"pcap_set_buffer_size\0")
            .ok()
            .map(|s| *s);
        let activate = lib.get::<PcapActivate>(b"pcap_activate\0").ok().map(|s| *s);
        let setbuff = lib.get::<PcapSetInt>(b"pcap_setbuff\0").ok().map(|s| *s);
        let getevent = lib.get::<PcapGetEvent>(b"pcap_getevent\0").ok().map(|s| *s);
        let setmintocopy = lib
            .get::<PcapSetInt>(b"pcap_setmintocopy\0")
            .ok()
            .map(|s| *s);
        let sq_alloc = lib
            .get::<PcapSendQueueAlloc>(b"pcap_sendqueue_alloc\0")
            .ok()
            .map(|s| *s);
        let sq_queue = lib
            .get::<PcapSendQueueQueue>(b"pcap_sendqueue_queue\0")
            .ok()
            .map(|s| *s);
        let sq_transmit = lib
            .get::<PcapSendQueueTransmit>(b"pcap_sendqueue_transmit\0")
            .ok()
            .map(|s| *s);
        let sq_destroy = lib
            .get::<PcapSendQueueDestroy>(b"pcap_sendqueue_destroy\0")
            .ok()
            .map(|s| *s);
        Ok(WpcapApi {
            _lib: lib,
            open_live,
            create,
            set_snaplen,
            set_promisc,
            set_timeout,
            set_immediate_mode,
            set_buffer_size,
            activate,
            setbuff,
            nonblock,
            datalink,
            next,
            send,
            close,
            getevent,
            setmintocopy,
            sq_alloc,
            sq_queue,
            sq_transmit,
            sq_destroy,
        })
    }) {
        Ok(api) => Ok(api),
        Err(msg) => Err(msg),
    }
}

struct Batch {
    q: *mut SendQueue,
    enqueue: PcapSendQueueQueue,
    transmit: PcapSendQueueTransmit,
    destroy: PcapSendQueueDestroy,
}
impl Batch {
    fn new(api: &WpcapApi) -> Option<Self> {
        let allocate = api.sq_alloc?;
        let enqueue = api.sq_queue?;
        let transmit = api.sq_transmit?;
        let destroy = api.sq_destroy?;
        let q = unsafe { allocate(131_072) };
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
    batch: Option<Batch>,
    wake: Option<PacketWait>,
    pub batches: u64,
    pub singles: u64,
    pub bytes: u64,
    api: &'static WpcapApi,
    h: Handle,
}
impl Drop for Port {
    fn drop(&mut self) {
        self.batch.take();
        unsafe { (self.api.close)(self.h) }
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
    pub fn open(id: GUID, stop_event: Handle) -> Result<Self> {
        let api = wpcap()?;
        let name = CString::new(format!(r"\Device\NPF_{{{id:?}}}"))?;
        let mut err = [0; 256];
        let h = unsafe {
            let mut opened: Handle = std::ptr::null_mut();
            if let (
                Some(create),
                Some(set_snaplen),
                Some(set_promisc),
                Some(set_timeout),
                Some(set_buffer_size),
                Some(activate),
            ) = (
                api.create,
                api.set_snaplen,
                api.set_promisc,
                api.set_timeout,
                api.set_buffer_size,
                api.activate,
            ) {
                let cand = create(name.as_ptr(), err.as_mut_ptr());
                if !cand.is_null() {
                    let _ = set_snaplen(cand, 2048);
                    let _ = set_promisc(cand, 0);
                    let _ = set_timeout(cand, 1);
                    if let Some(imm) = api.set_immediate_mode {
                        let _ = imm(cand, 1);
                    }
                    let _ = set_buffer_size(cand, 2 * 1024 * 1024);
                    if activate(cand) == 0 {
                        opened = cand;
                    } else {
                        (api.close)(cand);
                    }
                }
            }
            if opened.is_null() {
                opened = (api.open_live)(name.as_ptr(), 2048, 0, 1, err.as_mut_ptr());
                // Npcap can bind after Windows reports the new virtual NIC up.
                for _ in 0..20 {
                    if !opened.is_null() {
                        break;
                    }
                    if super::network::cancelled() {
                        return Err("Startup cancelled.".into());
                    }
                    std::thread::sleep(Duration::from_millis(100));
                    opened = (api.open_live)(name.as_ptr(), 2048, 0, 1, err.as_mut_ptr());
                }
                if opened.is_null() {
                    return Err("Npcap cannot open Wi-Fi Direct.".into());
                }
                if let Some(setbuff) = api.setbuff {
                    setbuff(opened, 2 * 1024 * 1024);
                }
            }
            opened
        };
        let mut port = Self {
            wake: None,
            batch: Batch::new(api),
            batches: 0,
            singles: 0,
            bytes: 0,
            api,
            h,
        };
        unsafe {
            if (api.datalink)(h) != 1 || (api.nonblock)(h, 1, err.as_mut_ptr()) != 0 {
                return Err("Wi-Fi Direct packet I/O unsupported.".into());
            }
            if let (Some(event), Some(minimum)) = (api.getevent, api.setmintocopy)
                && minimum(h, 1) == 0
            {
                port.wake = PacketWait::new(event(h), stop_event);
            }
        }
        Ok(port)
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
            match (self.api.next)(self.h, &mut header, &mut bytes) {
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
            // Only disable batching if sendqueue appears unsupported on a small batch.
            if sent == 0 && frames.len() <= 8 {
                self.batch = None;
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
        if unsafe { (self.api.send)(self.h, b.as_ptr(), b.len() as i32) } != 0 {
            return Err("Wi-Fi Direct send failed.".into());
        }
        Ok(())
    }
}

#[test]
fn packet_event_wakes_before_deadline_and_timer_handles_silence() {
    unsafe {
        let event = CreateEventW(std::ptr::null(), 0, 1, std::ptr::null());
        let waiter = PacketWait::new(event, std::ptr::null_mut()).unwrap();
        assert_eq!(waiter.wait(Duration::from_millis(100)), Some(0));
        assert_eq!(waiter.wait(Duration::from_millis(1)), Some(1));
        drop(waiter);
        assert_ne!(CloseHandle(event), 0);
    }
}

#[test]
fn stop_event_wakes_packet_wait_immediately() {
    unsafe {
        let pkt = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
        let stop = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        let waiter = PacketWait::new(pkt, stop).unwrap();
        SetEvent(stop);
        let started = std::time::Instant::now();
        assert_eq!(waiter.wait(Duration::from_millis(500)), Some(2));
        assert!(started.elapsed() < Duration::from_millis(50));
        drop(waiter);
        assert_ne!(CloseHandle(pkt), 0);
        assert_ne!(CloseHandle(stop), 0);
    }
}
