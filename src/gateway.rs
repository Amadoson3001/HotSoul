//! IPv4 socket NAT. Only the private side needs Ethernet access.
use crate::{
    corporate::{
        CorporateAccess, CorporateConfig, dns as corp_dns,
        policy::{self, Decision, DeviceLevel, PolicyContext},
    },
    lease::{Leases, Pool},
    nat::{Flow, Protocol},
};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, Device, Medium},
    socket::tcp,
    time::Instant as Tick,
    wire::*,
};
use socket2::{Domain, Socket, Type};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{Ipv4Addr as Ip, Shutdown, SocketAddrV4 as Addr, TcpStream, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};
pub type Mac = [u8; 6];
pub const GW: Ip = Ip::new(192, 168, 213, 1);
#[derive(Default)]
struct FxHasher(u64);
impl FxHasher {
    #[inline]
    fn mix(&mut self, word: u64) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(K);
    }
}
impl std::hash::Hasher for FxHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            self.mix(u64::from_ne_bytes(bytes[..8].try_into().unwrap()));
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            self.mix(u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64);
            bytes = &bytes[4..];
        }
        for &b in bytes {
            self.mix(b as u64);
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.mix(i as u64);
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.mix(i as u64);
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(i as u64);
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}
#[derive(Default, Clone, Copy)]
struct FxBuildHasher;
impl std::hash::BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher::default()
    }
}
type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;

const ETH_HDR: usize = 14;
const MAX_POOL: usize = 64;

#[derive(Default)]
struct Link {
    input: Vec<u8>,
    has_input: bool,
    output: Vec<Vec<u8>>,
    pool: Vec<Vec<u8>>,
    tx_limit: Option<usize>,
}
struct Rx<'a>(&'a [u8]);
struct Tx<'a> {
    output: &'a mut Vec<Vec<u8>>,
    pool: &'a mut Vec<Vec<u8>>,
}
impl phy::RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, n: usize, f: F) -> R {
        let mut b = self
            .pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(ETH_HDR + n));
        b.clear();
        b.resize(ETH_HDR + n, 0);
        let r = f(&mut b[ETH_HDR..]);
        self.output.push(b);
        r
    }
}
impl Device for Link {
    type RxToken<'a> = Rx<'a>;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> phy::DeviceCapabilities {
        let mut c = phy::DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1500;
        // IPv4 RX checksum is already verified in Gateway::input_at.
        c.checksum.ipv4 = phy::Checksum::Tx;
        c
    }
    fn receive(&mut self, _: Tick) -> Option<(Rx<'_>, Tx<'_>)> {
        if !self.has_input {
            return None;
        }
        self.has_input = false;
        Some((
            Rx(&self.input),
            Tx {
                output: &mut self.output,
                pool: &mut self.pool,
            },
        ))
    }
    fn transmit(&mut self, _: Tick) -> Option<Tx<'_>> {
        if self.tx_limit.is_some_and(|max| self.output.len() >= max) {
            return None;
        }
        Some(Tx {
            output: &mut self.output,
            pool: &mut self.pool,
        })
    }
}
fn stack(ip: Ip, gateway: Ip) -> (Interface, Link) {
    let mut link = Link::default();
    let mut cfg = Config::new(HardwareAddress::Ip);
    use std::hash::{BuildHasher, RandomState};
    cfg.random_seed = RandomState::new().hash_one(ip);
    let mut iface = Interface::new(cfg, &mut link, Tick::ZERO);
    iface.update_ip_addrs(|a| a.push(IpCidr::new(ip.into(), 24)).unwrap());
    iface.routes_mut().add_default_ipv4_route(gateway).unwrap();
    iface.set_any_ip(ip == gateway);
    (iface, link)
}
// 256 KiB per direction enables TCP window scaling (shift 2) without
// oversized bursts that overflow the Wi-Fi Direct adapter's transmit queue.
const TCP_BUFFER: usize = 262_144;
const OS_SOCKET_BUFFER: usize = 1 << 20;
const MAX_FRAMES_PER_TICK: usize = 32;
fn endpoint() -> tcp::Socket<'static> {
    let mut s = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
    );
    // Without congestion control a large window blasts into the Wi-Fi Direct
    // radio, drops packets, then collapses on retransmission timeouts.
    s.set_congestion_control(tcp::CongestionControl::Reno);
    s.set_nagle_enabled(false);
    s.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
    s.set_timeout(Some(smoltcp::time::Duration::from_secs(300)));
    s
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uplink {
    pub ip: Ip,
    pub index: u32,
}
fn uses_warp(config: &CorporateConfig, dst: Ip, relay_dns: bool, access: CorporateAccess) -> bool {
    if !config.warp_internet {
        return false;
    }
    if relay_dns {
        return access == CorporateAccess::InternetOnly;
    }
    crate::corporate::config::is_public_unicast(dst)
        && !config.dns_servers.contains(&dst)
        && !config.domain_controllers.contains(&dst)
        && !config.protected_networks.iter().any(|n| n.contains(dst))
        && !config
            .approved_resources
            .iter()
            .any(|r| r.network.contains(dst))
}

fn is_egress_blocked_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(10013)
}

impl Uplink {
    /// Bind both the source IP and the Windows egress interface before use.
    pub fn bound_socket(&self, kind: Type) -> io::Result<Socket> {
        if self.ip.is_unspecified() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let s = Socket::new(Domain::IPV4, kind, None)?;
        #[cfg(windows)]
        if self.index != 0 {
            use std::os::windows::io::AsRawSocket;
            use windows_sys::Win32::Networking::WinSock::*;
            let i = self.index.to_be();
            if unsafe {
                setsockopt(
                    s.as_raw_socket() as SOCKET,
                    IPPROTO_IP,
                    IP_UNICAST_IF,
                    (&raw const i).cast(),
                    4,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        s.bind(&Addr::new(self.ip, 0).into())?;
        Ok(s)
    }
    fn socket(&self, kind: Type) -> io::Result<Socket> {
        let s = self.bound_socket(kind)?;
        if kind == Type::STREAM {
            s.set_tcp_nodelay(true)?;
        }
        // Winsock defaults (~64 KiB) stall high-bandwidth flows between polls.
        let _ = s.set_recv_buffer_size(OS_SOCKET_BUFFER);
        let _ = s.set_send_buffer_size(OS_SOCKET_BUFFER);
        s.set_nonblocking(true)?;
        Ok(s)
    }
}
struct DnsStreamGuard {
    config: Arc<CorporateConfig>,
    access: CorporateAccess,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
    outgoing_offset: usize,
    blocked: bool,
}
impl DnsStreamGuard {
    fn new(config: Arc<CorporateConfig>, access: CorporateAccess) -> Self {
        Self {
            config,
            access,
            incoming: Vec::new(),
            outgoing: Vec::new(),
            outgoing_offset: 0,
            blocked: false,
        }
    }
    fn flush(&mut self, wan: &mut TcpStream) -> io::Result<bool> {
        while self.outgoing_offset < self.outgoing.len() {
            let (n, status) = transfer(wan.write(&self.outgoing[self.outgoing_offset..]));
            status?;
            if n == 0 {
                return Ok(false);
            }
            self.outgoing_offset += n;
        }
        self.outgoing.clear();
        self.outgoing_offset = 0;
        Ok(true)
    }
    fn pump(&mut self, s: &mut tcp::Socket, wan: &mut TcpStream) -> io::Result<()> {
        if self.blocked {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DNS policy denied",
            ));
        }
        if !self.flush(wan)? {
            return Ok(());
        }
        for _ in 0..2 {
            if !s.can_recv() {
                break;
            }
            let moved = s
                .recv(|buf| {
                    let take = buf.len().min(4096);
                    if self.incoming.len() + take > 131_074 {
                        self.blocked = true;
                        return (0, 0);
                    }
                    self.incoming.extend_from_slice(&buf[..take]);
                    (take, take)
                })
                .unwrap();
            if self.blocked {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "DNS policy denied",
                ));
            }
            if moved == 0 {
                break;
            }
            loop {
                if self.incoming.len() < 2 {
                    break;
                }
                let len = u16::from_be_bytes([self.incoming[0], self.incoming[1]]) as usize;
                if len == 0 {
                    self.blocked = true;
                    break;
                }
                if self.incoming.len() < 2 + len {
                    break;
                }
                let allowed = corp_dns::tcp_message_allowed(
                    &self.config,
                    self.access,
                    &self.incoming[2..2 + len],
                );
                if !allowed {
                    self.blocked = true;
                    break;
                }
                self.outgoing.extend_from_slice(&self.incoming[..2 + len]);
                self.incoming.drain(..2 + len);
            }
            if self.blocked {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "DNS policy denied",
                ));
            }
            if !self.flush(wan)? {
                break;
            }
            if !self.outgoing.is_empty() {
                break;
            }
        }
        Ok(())
    }
}
struct UdpRetry {
    payload: Vec<u8>,
    resolvers: Vec<Ip>,
    next: usize,
    next_at: Instant,
}
struct UdpFlow {
    uplink: Uplink,
    socket: UdpSocket,
    resolver: Ip,
    last: Instant,
    retry: Option<UdpRetry>,
}
struct Stream {
    via_warp: bool,
    handle: SocketHandle,
    wan: TcpStream,
    connected: bool,
    started: Instant,
    fin: bool,
    dns_guard: Option<DnsStreamGuard>,
}
impl Stream {
    fn pump(
        &mut self,
        s: &mut tcp::Socket,
        stats: &mut Stats,
        #[cfg(windows)] poll_revents: Option<i16>,
    ) -> io::Result<()> {
        if !self.connected {
            if self.started.elapsed() > Duration::from_secs(12) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // Winsock can report the peer before a nonblocking connect finishes.
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawSocket;
                use windows_sys::Win32::Networking::WinSock::*;
                let revents = match poll_revents {
                    Some(r) => r,
                    None => {
                        let mut poll = WSAPOLLFD {
                            fd: self.wan.as_raw_socket() as SOCKET,
                            events: POLLWRNORM,
                            revents: 0,
                        };
                        match unsafe { WSAPoll(&mut poll, 1, 0) } {
                            0 => return Ok(()),
                            SOCKET_ERROR => {
                                return Err(io::Error::from_raw_os_error(unsafe {
                                    WSAGetLastError()
                                }));
                            }
                            _ => poll.revents,
                        }
                    }
                };
                if revents == 0 {
                    return Ok(());
                }
                if let Some(e) = self.wan.take_error()? {
                    return Err(e);
                }
                if revents & POLLWRNORM == 0 {
                    return Err(io::ErrorKind::NotConnected.into());
                }
            }
            #[cfg(not(windows))]
            {
                if let Some(e) = self.wan.take_error()? {
                    return Err(e);
                }
                if self.wan.peer_addr().is_err() {
                    return Ok(());
                }
            }
            self.connected = true;
            stats.tcp_opened += 1;
        }
        if let Some(guard) = &mut self.dns_guard {
            guard.pump(s, &mut self.wan)?;
        } else {
            for _ in 0..2 {
                if !s.can_recv() {
                    break;
                }
                let moved = s
                    .recv(|buf| {
                        let (n, status) = transfer(self.wan.write(buf));
                        (n, status.map(|_| n))
                    })
                    .unwrap()?;
                if moved == 0 {
                    break;
                }
            }
        }
        if matches!(s.state(), tcp::State::CloseWait | tcp::State::LastAck)
            && !s.can_recv()
            && !self.fin
        {
            let _ = self.wan.shutdown(Shutdown::Write);
            self.fin = true;
        }
        for _ in 0..2 {
            if !s.can_send() {
                break;
            }
            let (moved, eof) = s
                .send(|buf| {
                    let r = self.wan.read(buf);
                    let eof = matches!(r, Ok(0));
                    let (n, status) = transfer(r);
                    stats.tcp_reply_bytes += n as u64;
                    (n, status.map(|_| (n, eof)))
                })
                .unwrap()?;
            if eof {
                s.close();
                break;
            }
            if moved == 0 {
                break;
            }
        }
        Ok(())
    }
}
#[inline]
fn transfer(r: io::Result<usize>) -> (usize, io::Result<()>) {
    match r {
        Ok(n) => (n, Ok(())),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => (0, Ok(())),
        Err(e) => (0, Err(e)),
    }
}
/// An equal pair of hours means all day. Traffic is counted in Ethernet bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub up: u32,
    pub down: u32,
    pub quota_mb: u32,
    pub from_utc: u8,
    pub until_utc: u8,
}
impl Limits {
    pub fn valid(self) -> bool {
        self.up <= 1000 && self.down <= 1000 && self.from_utc < 24 && self.until_utc < 24
    }
    fn available(self, hour: u8) -> bool {
        match self.from_utc.cmp(&self.until_utc) {
            std::cmp::Ordering::Equal => true,
            std::cmp::Ordering::Less => (self.from_utc..self.until_utc).contains(&hour),
            std::cmp::Ordering::Greater => hour >= self.from_utc || hour < self.until_utc,
        }
    }
}
fn utc_hour() -> u8 {
    ((std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 3600)
        % 24) as u8
}
#[derive(Default, Clone, Copy)]
struct Bucket {
    credit: f64,
    last: Option<Instant>,
}
impl Bucket {
    fn accept(&mut self, rate: u32, n: usize, now: Instant) -> bool {
        if rate == 0 {
            return true;
        }
        let bytes = rate as f64 * 125000.;
        let elapsed = self
            .last
            .replace(now)
            .map_or(0.1, |t| now.saturating_duration_since(t).as_secs_f64());
        self.credit = (self.credit + elapsed * bytes).min(bytes * 0.1);
        if self.credit < n as f64 {
            return false;
        }
        self.credit -= n as f64;
        true
    }
}
struct Client {
    mac: Mac,
    name: String,
    expiry: Instant,
    rate: i32,
    credit: f64,
    last: Instant,
    limits: Limits,
    buckets: [Bucket; 2],
    used: [u64; 2],
    scheduled: bool,
    window_rx: u64,
    window_tx: u64,
    rx_bps: u32,
    tx_bps: u32,
    rate_at: Instant,
}
impl Client {
    fn paused(&self) -> bool {
        !self.scheduled
            || (self.limits.quota_mb > 0
                && self.used.iter().sum::<u64>() >= self.limits.quota_mb as u64 * 1_000_000)
    }
    fn admit(&mut self, n: usize, now: Instant, direction: usize) -> bool {
        if self.paused() || self.rate < 0 {
            return false;
        }
        let quota = self.limits.quota_mb as u64 * 1_000_000;
        if quota > 0 && self.used.iter().sum::<u64>() + n as u64 > quota {
            return false;
        }
        let rate = [self.limits.up, self.limits.down][direction];
        if !self.buckets[direction].accept(rate, n, now) || !self.allow_at(n, now) {
            return false;
        }
        self.used[direction] += n as u64;
        true
    }
    #[cfg(test)]
    fn allow(&mut self, n: usize) -> bool {
        self.allow_at(n, Instant::now())
    }
    #[inline]
    fn allow_at(&mut self, n: usize, now: Instant) -> bool {
        if self.rate <= 0 {
            return self.rate == 0;
        }
        let speed = self.rate as f64 * 125000.;
        self.credit = (self.credit
            + now.saturating_duration_since(self.last).as_secs_f64() * speed)
            .min(speed * 0.1);
        self.last = now;
        if self.credit < n as f64 {
            return false;
        }
        self.credit -= n as f64;
        true
    }
}
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub struct Stats {
    pub offers: u64,
    pub acks: u64,
    pub arp: u64,
    pub gateway_pings: u64,
    pub udp_sent: u64,
    pub udp_replies: u64,
    pub tcp_opened: u64,
    pub tcp_errors: u64,
    pub tcp_reply_bytes: u64,
}
pub struct Gateway {
    windows_dhcp: bool,
    endpoints: Vec<Ip>,
    pending_neighbor: FxHashMap<Ip, Instant>,
    forward_dns: bool,
    gateway: Ip,
    pub stats: Stats,
    mac: Mac,
    wan: Uplink,
    warp: Option<Uplink>,
    pool: Pool,
    leases: Leases,
    policies: FxHashMap<Mac, i32>,
    limits: FxHashMap<Mac, Limits>,
    previous_usage: FxHashMap<Mac, [u64; 2]>,
    approval: bool,
    clients: FxHashMap<Ip, Client>,
    corporate: Option<Arc<CorporateConfig>>,
    corporate_required: bool,
    corporate_access: FxHashMap<Mac, CorporateAccess>,
    udp: FxHashMap<Flow, UdpFlow>,
    tcp: FxHashMap<Flow, Stream>,
    iface: Interface,
    link: Link,
    set: SocketSet<'static>,
    start: Instant,
    next_expiry_check: Instant,
    last_udp_reply: Option<Instant>,
    tcp_streak: u8,
    frames: Vec<Vec<u8>>,
    neighbor_requests: Vec<(Mac, Ip)>,
    egress_blocked: bool,
    last_public_success: Option<Instant>,
    test_allow_loopback: bool,
    #[cfg(windows)]
    poll_fds: Vec<windows_sys::Win32::Networking::WinSock::WSAPOLLFD>,
}
#[inline]
fn fill_ethernet(frame: &mut [u8], dst: Mac, src: Mac, kind: u16) {
    frame[0..6].copy_from_slice(&dst);
    frame[6..12].copy_from_slice(&src);
    frame[12..14].copy_from_slice(&kind.to_be_bytes());
}
#[cfg(test)]
fn ethernet(dst: Mac, src: Mac, kind: u16, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(ETH_HDR + data.len());
    b.extend(dst);
    b.extend(src);
    b.extend(kind.to_be_bytes());
    b.extend(data);
    b
}
fn fill_datagram(buf: &mut [u8], src: Addr, dst: Addr, data: &[u8]) {
    let n = 28 + data.len();
    buf[0] = 0x45;
    let mut ip = Ipv4Packet::new_unchecked(&mut buf[..n]);
    ip.set_total_len(n as u16);
    ip.set_hop_limit(64);
    ip.set_next_header(IpProtocol::Udp);
    ip.set_src_addr(*src.ip());
    ip.set_dst_addr(*dst.ip());
    ip.fill_checksum();
    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
    udp.set_len((n - 20) as u16);
    udp.set_src_port(src.port());
    udp.set_dst_port(dst.port());
    udp.payload_mut().copy_from_slice(data);
    udp.fill_checksum(&(*src.ip()).into(), &(*dst.ip()).into());
}
fn datagram_frame(src: Addr, dst: Addr, data: &[u8], pool: &mut Vec<Vec<u8>>) -> Vec<u8> {
    let total = ETH_HDR + 28 + data.len();
    let mut b = pool.pop().unwrap_or_else(|| Vec::with_capacity(total));
    b.clear();
    b.resize(total, 0);
    fill_datagram(&mut b[ETH_HDR..], src, dst, data);
    b
}
#[cfg(test)]
fn datagram(src: Addr, dst: Addr, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 28 + data.len()];
    fill_datagram(&mut b, src, dst, data);
    b
}
impl Gateway {
    pub fn new(mac: Mac, wan: Uplink, pool: Pool) -> Self {
        Self::on_subnet(mac, wan, pool, GW)
    }
    pub fn on_subnet(mac: Mac, wan: Uplink, pool: Pool, gateway: Ip) -> Self {
        let (iface, mut link) = stack(gateway, gateway);
        link.tx_limit = Some(MAX_FRAMES_PER_TICK);
        Self {
            windows_dhcp: false,
            endpoints: vec![],
            pending_neighbor: Default::default(),
            forward_dns: false,
            gateway,
            stats: Stats::default(),
            mac,
            wan,
            warp: None,
            pool,
            leases: Leases::default(),
            policies: FxHashMap::default(),
            limits: FxHashMap::default(),
            previous_usage: FxHashMap::default(),
            approval: false,
            clients: FxHashMap::default(),
            corporate: None,
            corporate_required: false,
            corporate_access: FxHashMap::default(),
            udp: FxHashMap::default(),
            tcp: FxHashMap::default(),
            iface,
            link,
            set: SocketSet::new(vec![]),
            start: Instant::now(),
            next_expiry_check: Instant::now() + Duration::from_secs(1),
            last_udp_reply: None,
            tcp_streak: 0,
            frames: vec![],
            neighbor_requests: vec![],
            egress_blocked: false,
            last_public_success: None,
            test_allow_loopback: false,
            #[cfg(windows)]
            poll_fds: vec![],
        }
    }
    #[inline]
    fn is_client_ip(&self, ip: Ip) -> bool {
        ip.octets()[..3] == self.gateway.octets()[..3]
            && ip != self.gateway
            && !matches!(ip.octets()[3], 0 | 1 | 255)
    }
    pub fn take_neighbor_requests(&mut self) -> Vec<(Mac, Ip)> {
        std::mem::take(&mut self.neighbor_requests)
    }
    pub fn clients(&self) -> impl Iterator<Item = (Mac, Ip, i32)> + '_ {
        self.clients.iter().map(|(ip, c)| (c.mac, *ip, c.rate))
    }
    pub fn client_info(
        &self,
    ) -> impl Iterator<Item = (Mac, Ip, i32, &str, u32, u32, CorporateAccess)> + '_ {
        self.clients.iter().map(|(ip, c)| {
            (
                c.mac,
                *ip,
                c.rate,
                c.name.as_str(),
                c.rx_bps,
                c.tx_bps,
                self.access_for(c.mac),
            )
        })
    }
    fn clear(&mut self, ip: Ip) {
        let octets = ip.octets();
        self.udp.retain(|k, _| *k.source.ip() != ip);
        self.tcp.retain(|k, v| {
            if *k.source.ip() == ip {
                self.set.remove(v.handle);
                false
            } else {
                true
            }
        });
        let pool = &mut self.link.pool;
        self.frames.retain_mut(|b| {
            let drop_frame = b.len() >= 34 && b[12..14] == [8, 0] && b[30..34] == octets;
            if drop_frame && pool.len() < MAX_POOL {
                pool.push(std::mem::take(b));
            }
            !drop_frame
        });
    }
    fn clear_all_flows(&mut self) {
        self.udp.clear();
        for (_, stream) in self.tcp.drain() {
            self.set.remove(stream.handle);
        }
        let pool = &mut self.link.pool;
        self.frames.retain_mut(|b| {
            let drop_frame = b.len() >= 34 && b[12..14] == [8, 0];
            if drop_frame && pool.len() < MAX_POOL {
                pool.push(std::mem::take(b));
            }
            !drop_frame
        });
    }
    fn remove_flow(&mut self, key: &Flow) {
        self.udp.remove(key);
        if let Some(stream) = self.tcp.remove(key) {
            self.set.remove(stream.handle);
        }
    }
    pub fn require_approval(&mut self, enabled: bool) {
        self.approval = enabled;
    }
    fn blocks_new_devices(&self) -> bool {
        self.approval
            || self
                .corporate
                .as_ref()
                .is_some_and(|config| config.default_blocked)
    }
    pub fn configure_corporate(
        &mut self,
        config: CorporateConfig,
    ) -> std::result::Result<(), String> {
        config.validate()?;
        self.corporate = Some(Arc::new(config));
        self.corporate_required = true;
        self.forward_dns = true;
        self.clear_all_flows();
        Ok(())
    }
    /// Enter fail-closed corporate state. No forwarded traffic is accepted
    /// until a valid corporate configuration is installed.
    #[cfg(test)]
    pub fn configure_corporate_unchecked(&mut self, config: CorporateConfig) {
        self.corporate = Some(Arc::new(config));
        self.corporate_required = true;
        self.forward_dns = true;
        self.clear_all_flows();
        self.test_allow_loopback = true;
    }
    pub fn fail_closed_corporate(&mut self) {
        self.corporate = None;
        self.corporate_required = true;
        self.clear_all_flows();
    }
    pub fn corporate_configured(&self) -> bool {
        self.corporate.is_some()
    }
    pub fn corporate_config(&self) -> Option<&CorporateConfig> {
        self.corporate.as_deref()
    }
    fn access_for(&self, mac: Mac) -> CorporateAccess {
        self.corporate_access
            .get(&mac)
            .copied()
            .unwrap_or(CorporateAccess::InternetOnly)
    }
    pub fn access_for_mac(&self, mac: Mac) -> CorporateAccess {
        self.access_for(mac)
    }
    pub fn restore_access(&mut self, mac: Mac, access: CorporateAccess) {
        self.corporate_access.insert(mac, access);
    }
    pub fn set_access(&mut self, mac: Mac, ip: Ip, access: CorporateAccess) -> bool {
        let Some(client) = self.clients.get(&ip) else {
            return false;
        };
        if client.mac != mac {
            return false;
        }
        if access == CorporateAccess::Corporate && self.corporate.is_none() {
            return false;
        }
        self.corporate_access.insert(mac, access);
        self.clear(ip);
        true
    }
    pub fn remove_access(&mut self, mac: Mac) {
        self.corporate_access.remove(&mac);
        if let Some(ip) = self
            .clients
            .iter()
            .find(|(_, c)| c.mac == mac)
            .map(|(ip, _)| *ip)
        {
            self.clear(ip);
        }
    }
    /// Drop persisted corporate/rate state for an offline MAC. Live devices
    /// are left untouched so their active policy cannot be changed silently.
    pub fn remove_saved_access(&mut self, mac: Mac) -> bool {
        let online = self.clients.values().any(|c| c.mac == mac);
        self.corporate_access.remove(&mac);
        if !online {
            self.policies.remove(&mac);
            self.limits.remove(&mac);
        }
        online
    }
    pub fn forget_offline_access(&mut self) -> Vec<Mac> {
        let offline: Vec<Mac> = self
            .corporate_access
            .keys()
            .copied()
            .filter(|mac| !self.clients.values().any(|c| c.mac == *mac))
            .collect();
        for mac in &offline {
            self.corporate_access.remove(mac);
        }
        offline
    }
    pub fn corporate_counts(&self) -> (usize, usize, usize) {
        let mut corporate = 0;
        let mut internet = 0;
        let mut blocked = 0;
        for client in self.clients.values() {
            if client.rate < 0 {
                blocked += 1;
            } else if self.access_for(client.mac) == CorporateAccess::Corporate {
                corporate += 1;
            } else {
                internet += 1;
            }
        }
        (corporate, internet, blocked)
    }
    pub fn restore(&mut self, mac: Mac, rate: i32, limits: Limits) -> bool {
        if !limits.valid() || !(-1..=1000).contains(&rate) {
            return false;
        }
        self.policies.insert(mac, rate);
        self.limits.insert(mac, limits);
        if let Some(c) = self.clients.values_mut().find(|c| c.mac == mac) {
            c.limits = limits;
            c.scheduled = limits.available(utc_hour());
            c.buckets = Default::default();
        }
        true
    }
    pub fn usage(&self, ip: Ip) -> Option<([u64; 2], Limits, bool)> {
        self.clients
            .get(&ip)
            .map(|c| (c.used, c.limits, c.paused()))
    }
    pub fn policy(&mut self, mac: Mac, ip: Ip, rate: i32) -> bool {
        let retain_approval = self.blocks_new_devices();
        if !(-1..=1000).contains(&rate) {
            return false;
        }
        let Some(c) = self.clients.get_mut(&ip) else {
            return false;
        };
        if c.mac != mac || (c.rate < 0 && rate > 0) {
            return false;
        }
        if rate == 0 && !retain_approval {
            self.policies.remove(&mac);
        } else {
            self.policies.insert(mac, rate);
        }
        c.rate = rate;
        c.credit = 0.;
        if rate < 0 {
            self.clear(ip)
        }
        true
    }
    fn register(&mut self, mac: Mac, ip: Ip, name: String, now: Instant, expiry: Instant) {
        self.pending_neighbor.remove(&ip);
        if let Some(c) = self.clients.get_mut(&ip).filter(|c| c.mac == mac) {
            c.expiry = expiry;
            if !name.is_empty() {
                c.name = name;
            }
        } else {
            self.remove(mac);
            self.clear(ip);
            if let Some(old) = self.clients.remove(&ip) {
                self.previous_usage.insert(old.mac, old.used);
            }
            let limits = self.limits.get(&mac).copied().unwrap_or_default();
            self.clients.insert(
                ip,
                Client {
                    mac,
                    name,
                    expiry,
                    rate: self
                        .policies
                        .get(&mac)
                        .copied()
                        .unwrap_or_else(|| if self.blocks_new_devices() { -1 } else { 0 }),
                    limits,
                    scheduled: limits.available(utc_hour()),
                    buckets: Default::default(),
                    used: self.previous_usage.remove(&mac).unwrap_or_default(),
                    credit: 0.,
                    last: now,
                    window_rx: 0,
                    window_tx: 0,
                    rx_bps: 0,
                    tx_bps: 0,
                    rate_at: now,
                },
            );
        }
    }
    pub fn use_windows_dhcp(&mut self) {
        self.windows_dhcp = true;
    }
    pub fn forward_gateway_dns(&mut self) {
        self.forward_dns = true;
    }
    pub fn offline(&self) -> bool {
        self.wan.ip.is_unspecified()
    }
    pub fn egress_blocked(&self) -> bool {
        self.egress_blocked
    }
    /// A background check must never override newer successful client traffic.
    /// This is diagnostic only. Client connections are always free to retry.
    pub fn record_egress_check(&mut self, wan: Uplink, started: Instant, blocked: bool) {
        if self.wan == wan && self.last_public_success.is_none_or(|time| time < started) {
            self.egress_blocked = blocked;
        }
    }
    /// Drop only tunnel flows when WARP changes. Existing AD sessions stay on the primary adapter.
    pub fn set_warp(&mut self, next: Option<Uplink>) {
        if self.warp == next {
            return;
        }
        if let Some(old) = self.warp {
            self.udp.retain(|_, flow| flow.uplink != old);
            self.tcp.retain(|_, stream| {
                if stream.via_warp {
                    self.set.remove(stream.handle);
                }
                !stream.via_warp
            });
        }
        self.warp = next;
        self.egress_blocked = false;
    }
    pub fn warp_status(&self) -> Option<bool> {
        self.corporate
            .as_ref()
            .filter(|cfg| cfg.warp_internet)
            .map(|_| self.warp.is_some())
    }
    pub fn set_uplink(&mut self, wan: Uplink) {
        if self.wan.index == wan.index && self.wan.ip == wan.ip {
            return;
        }
        self.wan = wan;
        self.egress_blocked = false;
        self.last_public_success = None;
        self.udp.clear();
        for (_, stream) in self.tcp.drain() {
            self.set.remove(stream.handle);
        }
    }
    pub fn update_endpoints(&mut self, ips: Vec<Ip>) -> Vec<Ip> {
        let now = Instant::now();
        let mut missing = Vec::new();
        for &ip in &ips {
            if !self.is_client_ip(ip) {
                continue;
            }
            if let Some(c) = self.clients.get_mut(&ip) {
                c.expiry = now + Duration::from_secs(10);
            } else if !self.endpoints.contains(&ip) {
                missing.push(ip);
            }
        }
        self.endpoints = ips;
        missing
    }
    fn learn_endpoint(&mut self, mac: Mac, ip: Ip) {
        // Windows can complete a Wi-Fi Direct association without populating
        // its ARP cache. Only learn a new binding for an OS-confirmed peer.
        if self.windows_dhcp && !self.clients.contains_key(&ip) && self.endpoints.contains(&ip) {
            self.observe_neighbor(mac, ip);
        }
    }
    pub fn observe_neighbor(&mut self, mac: Mac, ip: Ip) {
        if !self.windows_dhcp
            || mac[0] & 1 != 0
            || mac == [0; 6]
            || mac == self.mac
            || !self.is_client_ip(ip)
        {
            return;
        }
        let now = Instant::now();
        self.register(mac, ip, String::new(), now, now + Duration::from_secs(10));
    }
    fn dhcp(&mut self, mac: Mac, b: &[u8]) {
        if self.windows_dhcp {
            return;
        }
        if b.get(28..34) != Some(&mac[..]) {
            return;
        }
        let reply = if self.corporate.is_some() || self.corporate_required {
            self.leases
                .reply_with_dns(b, self.gateway, self.pool, self.gateway)
        } else {
            self.leases.reply(b, self.gateway, self.pool)
        };
        if !self.leases.contains(mac) {
            self.remove(mac)
        }
        let Some(r) = reply else { return };
        if r[242] == 2 {
            self.stats.offers += 1;
        }
        if r[242] == 5 {
            self.stats.acks += 1;
            let ip = Ip::new(r[16], r[17], r[18], r[19]);
            self.neighbor_requests.push((mac, ip));
            let now = Instant::now();
            let expiry = now + Duration::from_secs(u64::from(self.pool.hours) * 3600);
            let name = self.leases.hostname(mac).unwrap_or_default().to_string();
            self.register(mac, ip, name, now, expiry);
        }
        // Renewals go to ciaddr. For initial offers and ACKs use yiaddr
        // and the client's MAC unless it requested broadcast. Always broadcast NAKs.
        let (dest, dest_mac) = if r[242] == 6 || (r[10] & 0x80 != 0 && r[12..16] == [0; 4]) {
            (Ip::BROADCAST, [255; 6])
        } else {
            (Ip::new(r[16], r[17], r[18], r[19]), mac)
        };
        let mut frame = datagram_frame(
            Addr::new(self.gateway, 67),
            Addr::new(dest, 68),
            &r,
            &mut self.link.pool,
        );
        fill_ethernet(&mut frame, dest_mac, self.mac, 0x0800);
        self.frames.push(frame);
    }
    fn remove(&mut self, mac: Mac) {
        if let Some(ip) = self
            .clients
            .iter()
            .find(|(_, c)| c.mac == mac)
            .map(|(ip, _)| *ip)
        {
            self.clear(ip);
            if let Some(old) = self.clients.remove(&ip) {
                self.previous_usage.insert(mac, old.used);
            }
        }
    }
    pub fn input(&mut self, b: &[u8]) {
        self.input_at(b, Instant::now());
    }
    pub fn input_at(&mut self, b: &[u8], now: Instant) {
        if b.len() < 34 || (b[..6] != self.mac && b[..6] != [255; 6]) {
            return;
        }
        let mac: Mac = b[6..12].try_into().unwrap();
        if mac == self.mac || mac[0] & 1 != 0 || mac == [0; 6] {
            return;
        }
        if b[12..14] == [8, 6] {
            if b.len() >= 42
                && b[14..22] == [0, 1, 8, 0, 6, 4, 0, 1]
                && b[22..28] == mac
                && b[38..42] == self.gateway.octets()
            {
                let sender = Ip::new(b[28], b[29], b[30], b[31]);
                self.learn_endpoint(mac, sender);
                // An ARP request can precede the WinRT endpoint notification.
                // Ask Windows to verify the sender on this interface first.
                if self.windows_dhcp
                    && self.is_client_ip(sender)
                    && !self.clients.contains_key(&sender)
                    && self
                        .pending_neighbor
                        .get(&sender)
                        .is_none_or(|t| now.saturating_duration_since(*t) > Duration::from_secs(5))
                {
                    self.pending_neighbor.insert(sender, now);
                    self.neighbor_requests.push((mac, sender));
                }
                let mut frame = self
                    .link
                    .pool
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(ETH_HDR + 46));
                frame.clear();
                // Pad short Ethernet frames to the minimum size without the FCS.
                frame.resize(ETH_HDR + 46, 0);
                fill_ethernet(&mut frame, mac, self.mac, 0x0806);
                frame[ETH_HDR..ETH_HDR + 8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
                frame[ETH_HDR + 8..ETH_HDR + 14].copy_from_slice(&self.mac);
                frame[ETH_HDR + 14..ETH_HDR + 18].copy_from_slice(&self.gateway.octets());
                frame[ETH_HDR + 18..ETH_HDR + 28].copy_from_slice(&b[22..32]);
                self.stats.arp += 1;
                self.frames.push(frame);
            }
            return;
        }
        if b[12..14] != [8, 0] || b[14] != 0x45 {
            return;
        }
        let Ok(ip) = Ipv4Packet::new_checked(&b[14..]) else {
            return;
        };
        if !ip.verify_checksum()
            || ip.more_frags()
            || ip.frag_offset() != 0
            || ip.total_len() > 1500
        {
            return;
        }
        let (src, dst) = (ip.src_addr(), ip.dst_addr());
        let data = ip.payload();
        let udp = if ip.next_header() == IpProtocol::Udp {
            let Ok(u) = UdpPacket::new_checked(data) else {
                return;
            };
            if u.checksum() != 0 && !u.verify_checksum(&src.into(), &dst.into()) {
                return;
            }
            if u.src_port() == 68
                && u.dst_port() == 67
                && (dst == self.gateway || dst.is_broadcast())
            {
                self.dhcp(mac, u.payload());
                return;
            }
            Some(u)
        } else {
            None
        };
        self.learn_endpoint(mac, src);
        let client_valid = self
            .clients
            .get(&src)
            .is_some_and(|c| c.mac == mac && c.expiry > now && c.rate >= 0);
        if !client_valid || b[..6] != self.mac || ip.hop_limit() == 0 {
            return;
        }
        if dst == self.gateway && ip.next_header() == IpProtocol::Icmp && data.first() == Some(&8) {
            let Some(c) = self.clients.get_mut(&src) else {
                return;
            };
            if !c.admit(b.len(), now, 0) {
                return;
            }
            c.window_rx += b.len() as u64;
            self.stats.gateway_pings += 1;
            let ip_len = ip.total_len() as usize;
            self.link.input.clear();
            self.link.input.extend_from_slice(&b[14..14 + ip_len]);
            self.link.has_input = true;
            self.poll_at(now);
            return;
        }
        let relay_dns = self.forward_dns
            && dst == self.gateway
            && matches!(ip.next_header(), IpProtocol::Tcp | IpProtocol::Udp)
            && data.get(2..4) == Some(&[0, 53]);
        let protocol = if udp.is_some() {
            Some(Protocol::Udp)
        } else if ip.next_header() == IpProtocol::Tcp && data.len() >= 4 {
            Some(Protocol::Tcp)
        } else {
            None
        };
        let ports = if let Some(u) = &udp {
            Some((u.src_port(), u.dst_port()))
        } else if protocol == Some(Protocol::Tcp) {
            Some((
                u16::from_be_bytes([data[0], data[1]]),
                u16::from_be_bytes([data[2], data[3]]),
            ))
        } else {
            None
        };
        let flow_key = match (protocol, ports) {
            (Some(protocol), Some((source_port, destination_port))) => Some(Flow {
                protocol,
                source: Addr::new(src, source_port),
                destination: Addr::new(dst, destination_port),
            }),
            _ => None,
        };
        let corporate = self.corporate.clone();
        let access = self.access_for(mac);
        if self.wan.ip.is_unspecified()
            || ip.hop_limit() < 2
            || (dst.octets()[..3] == self.gateway.octets()[..3] && !relay_dns)
            || dst.is_multicast()
            || dst.is_broadcast()
            || dst.is_unspecified()
            || dst.is_link_local()
            || (dst == self.wan.ip || dst.is_loopback())
                && !(cfg!(test) && self.wan.ip.is_loopback() && dst.is_loopback())
        {
            if let Some(k) = flow_key {
                self.remove_flow(&k);
            }
            return;
        }
        if self.corporate_required && corporate.is_none() && !relay_dns {
            if let Some(k) = flow_key {
                self.remove_flow(&k);
            }
            return;
        }
        let mut dns_resolvers: Option<Vec<Ip>> = None;
        let mut dns_guard: Option<(Arc<CorporateConfig>, CorporateAccess)> = None;
        if relay_dns {
            if let Some(config) = &corporate {
                match protocol {
                    Some(Protocol::Udp) => {
                        let payload = udp.as_ref().map(|u| u.payload()).unwrap_or(&[]);
                        match corp_dns::resolve_query(config, access, payload) {
                            Ok(list) => dns_resolvers = Some(list.to_vec()),
                            Err(_) => {
                                if let Some(k) = flow_key {
                                    self.remove_flow(&k);
                                }
                                return;
                            }
                        }
                    }
                    Some(Protocol::Tcp) => match corp_dns::resolver_for(config, access) {
                        Ok(list) => {
                            dns_resolvers = Some(list.to_vec());
                            dns_guard = Some((config.clone(), access));
                        }
                        Err(_) => {
                            if let Some(k) = flow_key {
                                self.remove_flow(&k);
                            }
                            return;
                        }
                    },
                    _ => return,
                }
            } else if self.corporate_required {
                if let Some(k) = flow_key {
                    self.remove_flow(&k);
                }
                return;
            } else {
                dns_resolvers = Some(vec![self.pool.dns]);
            }
        } else if let Some(config) = &corporate {
            let Some(context) = PolicyContext::new(self.gateway, self.wan.ip) else {
                if let Some(k) = flow_key {
                    self.remove_flow(&k);
                }
                return;
            };
            let Some(protocol) = protocol else {
                // Non-TCP/UDP packets are never forwarded by the engine, but
                // still deny them before any state is created.
                return;
            };
            let Some((_, destination_port)) = ports else {
                return;
            };
            let level = DeviceLevel::from((false, access));
            let allowed = matches!(
                policy::evaluate(config, &context, level, protocol, dst, destination_port),
                Decision::Allow
            ) || (cfg!(test)
                && self.test_allow_loopback
                && level == DeviceLevel::Corporate
                && dst.is_loopback());
            if !allowed {
                if let Some(k) = flow_key {
                    self.remove_flow(&k);
                }
                return;
            }
        }
        let Some(c) = self.clients.get_mut(&src) else {
            return;
        };
        if !c.admit(b.len(), now, 0) {
            return;
        }
        c.window_rx += b.len() as u64;
        // Destination policy has already run. Only Corporate NAT with
        // `warp_internet` enabled uses the secondary WARP tunnel, and a
        // missing tunnel is never permission to fall back to Ethernet.
        let via_warp = corporate
            .as_ref()
            .is_some_and(|cfg| uses_warp(cfg, dst, relay_dns, access));
        let uplink = if via_warp {
            let Some(tunnel) = self.warp else { return };
            if dst == tunnel.ip {
                return;
            }
            tunnel
        } else {
            self.wan
        };
        if let Some(u) = udp {
            let Some(k) = flow_key else { return };
            let resolvers = dns_resolvers.unwrap_or_else(|| vec![dst]);
            let stale = self.udp.get(&k).is_some_and(|flow| {
                flow.uplink != uplink || (relay_dns && !resolvers.contains(&flow.resolver))
            });
            if stale {
                self.udp.remove(&k);
            }
            if let Some(flow) = self.udp.get_mut(&k) {
                if flow.socket.send(u.payload()).is_ok() {
                    self.stats.udp_sent += 1;
                    flow.last = now;
                    if relay_dns && resolvers.len() > 1 {
                        let pos = resolvers
                            .iter()
                            .position(|r| *r == flow.resolver)
                            .unwrap_or(0);
                        let remaining: Vec<Ip> = resolvers
                            .iter()
                            .cycle()
                            .skip(pos + 1)
                            .take(resolvers.len().saturating_sub(1))
                            .copied()
                            .collect();
                        if !remaining.is_empty() {
                            flow.retry = Some(UdpRetry {
                                payload: u.payload().to_vec(),
                                resolvers: remaining,
                                next: 0,
                                next_at: now + Duration::from_millis(700),
                            });
                        }
                    }
                } else {
                    self.udp.remove(&k);
                }
            } else if self.udp.len() < 1024 {
                let mut created = None;
                for (index, resolver) in resolvers.iter().enumerate() {
                    let target = if relay_dns {
                        Addr::new(*resolver, 53)
                    } else {
                        Addr::new(*resolver, u.dst_port())
                    };
                    let Ok(s) = uplink.socket(Type::DGRAM) else {
                        continue;
                    };
                    if let Err(err) = s.connect(&target.into()) {
                        if !via_warp
                            && crate::corporate::config::is_public_unicast(*resolver)
                            && is_egress_blocked_error(&err)
                        {
                            self.egress_blocked = true;
                        }
                        continue;
                    }
                    let sock: UdpSocket = s.into();
                    match sock.send(u.payload()) {
                        Ok(_) => {
                            self.stats.udp_sent += 1;
                            let retry = if relay_dns && index + 1 < resolvers.len() {
                                Some(UdpRetry {
                                    payload: u.payload().to_vec(),
                                    resolvers: resolvers[index + 1..].to_vec(),
                                    next: 0,
                                    next_at: now + Duration::from_millis(700),
                                })
                            } else {
                                None
                            };
                            created = Some(UdpFlow {
                                uplink,
                                socket: sock,
                                resolver: *resolver,
                                last: now,
                                retry,
                            });
                            break;
                        }
                        Err(err) => {
                            if !via_warp
                                && crate::corporate::config::is_public_unicast(*resolver)
                                && is_egress_blocked_error(&err)
                            {
                                self.egress_blocked = true;
                            }
                        }
                    }
                }
                if let Some(flow) = created {
                    self.udp.insert(k, flow);
                }
            }
        } else if ip.next_header() == IpProtocol::Tcp {
            let Ok(t) = TcpPacket::new_checked(data) else {
                return;
            };
            let Some(flow_key) = flow_key else { return };
            if !self.tcp.contains_key(&flow_key) {
                if !t.syn()
                    || t.ack()
                    || t.rst()
                    || t.fin()
                    || t.dst_port() == 0
                    || t.src_port() == 0
                    || self.tcp.len() >= 1024
                    || !t.verify_checksum(&src.into(), &dst.into())
                {
                    return;
                }
                let resolvers = dns_resolvers.unwrap_or_else(|| vec![dst]);
                let mut wan = None;
                for resolver in resolvers {
                    let target = if relay_dns {
                        Addr::new(resolver, 53)
                    } else {
                        Addr::new(resolver, t.dst_port())
                    };
                    let Ok(s) = uplink.socket(Type::STREAM) else {
                        continue;
                    };
                    match s.connect(&target.into()) {
                        Ok(()) => {
                            if !via_warp && crate::corporate::config::is_public_unicast(resolver) {
                                self.egress_blocked = false;
                                self.last_public_success = Some(now);
                            }
                            wan = Some(s);
                            break;
                        }
                        Err(e) if matches!(e.raw_os_error(), Some(10035 | 115 | 36)) => {
                            wan = Some(s);
                            break;
                        }
                        Err(e) => {
                            if !via_warp
                                && crate::corporate::config::is_public_unicast(resolver)
                                && is_egress_blocked_error(&e)
                            {
                                self.egress_blocked = true;
                            }
                            continue;
                        }
                    }
                }
                let Some(s) = wan else { return };
                let mut local = endpoint();
                if local.listen((dst, t.dst_port())).is_err() {
                    return;
                }
                let dns_guard =
                    dns_guard.map(|(config, access)| DnsStreamGuard::new(config, access));
                self.tcp.insert(
                    flow_key,
                    Stream {
                        via_warp,
                        handle: self.set.add(local),
                        wan: s.into(),
                        started: now,
                        connected: false,
                        fin: false,
                        dns_guard,
                    },
                );
            }
            let ip_len = ip.total_len() as usize;
            self.link.input.clear();
            self.link.input.extend_from_slice(&b[14..14 + ip_len]);
            self.link.has_input = true;
            self.poll_at(now);
        }
    }
    fn poll_at(&mut self, now: Instant) {
        self.link.tx_limit = None;
        self.iface.poll_ingress_single(
            Tick::from_millis(now.saturating_duration_since(self.start).as_millis() as i64),
            &mut self.link,
            &mut self.set,
        );
    }
    pub fn recycle(&mut self, frames: &mut Vec<Vec<u8>>) {
        for b in frames.drain(..) {
            if self.link.pool.len() < MAX_POOL {
                self.link.pool.push(b);
            }
        }
    }
    // A full queue is a signal to poll again, not to park the worker.
    // Sleeping between every two bursts caps even a lossless TCP flow.
    pub fn idle_delay(&self, received: usize, sent: usize) -> Option<Duration> {
        if received >= 128 || sent > 0 {
            None
        } else if self.busy() {
            Some(Duration::from_micros(500))
        } else {
            Some(Duration::from_millis(15))
        }
    }
    pub fn busy(&self) -> bool {
        !self.tcp.is_empty() || !self.udp.is_empty()
    }
    pub fn tick(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        self.tick_into(&mut out);
        out
    }
    pub fn tick_into(&mut self, out: &mut Vec<Vec<u8>>) {
        let now = Instant::now();
        if now >= self.next_expiry_check {
            self.next_expiry_check = now + Duration::from_secs(1);
            self.pending_neighbor
                .retain(|_, t| now.saturating_duration_since(*t) <= Duration::from_secs(5));
            let mut expired = Vec::new();
            let hour = utc_hour();
            let mut paused = Vec::new();
            self.clients.retain(|ip, c| {
                c.scheduled = c.limits.available(hour);
                if c.paused() {
                    paused.push(*ip);
                }
                if c.expiry <= now {
                    self.previous_usage.insert(c.mac, c.used);
                    expired.push(*ip);
                    return false;
                }
                let elapsed = now
                    .saturating_duration_since(c.rate_at)
                    .as_secs_f64()
                    .max(0.001);
                c.rx_bps = ((c.window_rx as f64 / elapsed).min(u32::MAX as f64)) as u32;
                c.tx_bps = ((c.window_tx as f64 / elapsed).min(u32::MAX as f64)) as u32;
                c.window_rx = 0;
                c.window_tx = 0;
                c.rate_at = now;
                true
            });
            for ip in paused {
                self.clear(ip);
            }
            if !expired.is_empty() {
                self.udp.retain(|k, _| !expired.contains(k.source.ip()));
                self.tcp.retain(|k, v| {
                    if expired.contains(k.source.ip()) {
                        self.set.remove(v.handle);
                        false
                    } else {
                        true
                    }
                });
                let pool = &mut self.link.pool;
                self.frames.retain_mut(|b| {
                    let drop_frame = b.len() >= 34
                        && b[12..14] == [8, 0]
                        && expired.iter().any(|ip| b[30..34] == ip.octets());
                    if drop_frame && pool.len() < MAX_POOL {
                        pool.push(std::mem::take(b));
                    }
                    !drop_frame
                });
            }
        }
        #[cfg(windows)]
        let batch_poll = {
            use std::os::windows::io::AsRawSocket;
            use windows_sys::Win32::Networking::WinSock::{
                POLLWRNORM, SOCKET, SOCKET_ERROR, WSAPOLLFD, WSAPoll,
            };
            self.poll_fds.clear();
            for v in self.tcp.values() {
                if !v.connected {
                    self.poll_fds.push(WSAPOLLFD {
                        fd: v.wan.as_raw_socket() as SOCKET,
                        events: POLLWRNORM,
                        revents: 0,
                    });
                }
            }
            if self.poll_fds.is_empty() {
                Some(0)
            } else {
                let rc =
                    unsafe { WSAPoll(self.poll_fds.as_mut_ptr(), self.poll_fds.len() as u32, 0) };
                if rc == SOCKET_ERROR { None } else { Some(rc) }
            }
        };
        #[cfg(windows)]
        let mut poll_idx = 0usize;
        let mut wan_public_succeeded = false;
        let mut wan_public_blocked = false;
        self.tcp.retain(|k, v| {
            #[cfg(windows)]
            let revents = if !v.connected {
                match batch_poll {
                    Some(0) => Some(0),
                    Some(_) => {
                        let rv = self.poll_fds.get(poll_idx).map(|fd| fd.revents);
                        poll_idx += 1;
                        rv
                    }
                    None => None,
                }
            } else {
                None
            };
            let s = self.set.get_mut::<tcp::Socket>(v.handle);
            if !s.is_open() || s.is_listening() {
                self.set.remove(v.handle);
                return false;
            }
            let was_connected = v.connected;
            if let Err(err) = v.pump(
                s,
                &mut self.stats,
                #[cfg(windows)]
                revents,
            ) {
                if !was_connected
                    && !v.via_warp
                    && crate::corporate::config::is_public_unicast(*k.destination.ip())
                    && is_egress_blocked_error(&err)
                {
                    wan_public_blocked = true;
                }
                self.stats.tcp_errors += 1;
                s.abort();
                self.set.remove(v.handle);
                return false;
            }
            if !was_connected
                && v.connected
                && !v.via_warp
                && crate::corporate::config::is_public_unicast(*k.destination.ip())
            {
                wan_public_succeeded = true;
            }
            true
        });
        if wan_public_succeeded {
            self.egress_blocked = false;
            self.last_public_success = Some(now);
        } else if wan_public_blocked {
            self.egress_blocked = true;
        }
        // smoltcp emits at most one segment per socket per egress pass.
        // Drain the ready window without waiting for another ACK or timer tick.
        let time = Tick::from_millis(now.saturating_duration_since(self.start).as_millis() as i64);
        let budget = MAX_FRAMES_PER_TICK.saturating_sub(self.frames.len());
        let udp_active = self
            .last_udp_reply
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1));
        let reserve_udp = !self.udp.is_empty() && (udp_active || self.tcp_streak >= 3);
        let tcp_budget = if reserve_udp {
            budget.saturating_sub(4)
        } else {
            budget
        };
        if !self.tcp.is_empty() {
            self.link.tx_limit = Some(tcp_budget);
            while self.link.output.len() < tcp_budget {
                let before = self.link.output.len();
                self.iface.poll_egress(time, &mut self.link, &mut self.set);
                if self.link.output.len() == before {
                    break;
                }
            }
        }
        if budget > 0 && self.link.output.len() >= budget && !reserve_udp {
            self.tcp_streak = self.tcp_streak.saturating_add(1);
        } else {
            self.tcp_streak = 0;
        }
        if !self.udp.is_empty() {
            let mut buf = [0; 1473];
            self.udp.retain(|k, flow| {
                if let Some(retry) = flow.retry.as_mut()
                    && now >= retry.next_at
                {
                    if retry.next < retry.resolvers.len() {
                        let target = retry.resolvers[retry.next];
                        retry.next += 1;
                        retry.next_at = now + Duration::from_millis(700);
                        if let Ok(s) = flow.uplink.socket(Type::DGRAM)
                            && s.connect(&Addr::new(target, 53).into()).is_ok()
                        {
                            let sock: UdpSocket = s.into();
                            if sock.send(&retry.payload).is_ok() {
                                flow.socket = sock;
                                flow.resolver = target;
                                flow.last = now;
                            }
                        }
                    } else if now.saturating_duration_since(flow.last) > Duration::from_secs(5) {
                        return false;
                    }
                }
                for _ in 0..budget.saturating_sub(self.link.output.len()).min(24) {
                    let Ok(n) = flow.socket.recv(&mut buf) else {
                        break;
                    };
                    if n <= 1472 {
                        self.stats.udp_replies += 1;
                        if flow.uplink == self.wan
                            && crate::corporate::config::is_public_unicast(flow.resolver)
                        {
                            self.egress_blocked = false;
                            self.last_public_success = Some(now);
                        }
                        flow.last = now;
                        flow.retry = None;
                        self.last_udp_reply = Some(now);
                        self.link.output.push(datagram_frame(
                            k.destination,
                            k.source,
                            &buf[..n],
                            &mut self.link.pool,
                        ));
                    }
                }
                now.saturating_duration_since(flow.last) < Duration::from_secs(120)
            });
        }
        for mut frame in self.link.output.drain(..) {
            let dst = Ipv4Packet::new_unchecked(&frame[ETH_HDR..]).dst_addr();
            if let Some(c) = self.clients.get_mut(&dst)
                && c.admit(frame.len(), now, 1)
            {
                c.window_tx += frame.len() as u64;
                fill_ethernet(&mut frame, c.mac, self.mac, 0x0800);
                self.frames.push(frame);
            } else if self.link.pool.len() < MAX_POOL {
                self.link.pool.push(frame);
            }
        }
        // Pace frames leaving the router so the Wi-Fi Direct driver's TX queue
        // does not overflow on a large TCP window opening.
        let n = self.frames.len().min(MAX_FRAMES_PER_TICK);
        out.extend(self.frames.drain(..n));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const AP: Mac = [2, 1, 2, 3, 4, 5];
    const PHONE: Mac = [2, 6, 7, 8, 9, 10];
    const IP: Ip = Ip::new(192, 168, 213, 10);
    #[test]
    fn idle_worker_parks_and_bulk_worker_drains() {
        let g = router();
        assert_eq!(g.idle_delay(0, 0), Some(Duration::from_millis(15)));
        assert_eq!(g.idle_delay(0, MAX_FRAMES_PER_TICK), None);
        assert_eq!(g.idle_delay(0, 1), None);
        assert_eq!(g.idle_delay(128, 0), None);
    }
    #[test]
    fn socket_buffers_support_window_scaling() {
        let s = endpoint();
        assert!(s.recv_capacity() >= 1 << 18);
        assert!(s.send_capacity() >= 1 << 18);
        assert_eq!(s.congestion_control(), tcp::CongestionControl::Reno);
    }
    fn router() -> Gateway {
        let mut g = Gateway::new(
            AP,
            Uplink {
                ip: Ip::LOCALHOST,
                index: 0,
            },
            Pool::parse("10", "20", "1", "1.1.1.1").unwrap(),
        );
        for kind in [1, 3] {
            let mut d = vec![0; 236];
            d[..3].copy_from_slice(&[1, 1, 6]);
            d[28..34].copy_from_slice(&PHONE);
            d.extend([99, 130, 83, 99, 53, 1, kind, 50, 4]);
            d.extend(IP.octets());
            d.push(255);
            g.input(&ethernet(
                [255; 6],
                PHONE,
                0x800,
                &datagram(
                    Addr::new(Ip::UNSPECIFIED, 68),
                    Addr::new(Ip::BROADCAST, 67),
                    &d,
                ),
            ));
            let frames = g.tick();
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0][42 + 242], if kind == 1 { 2 } else { 5 });
            assert_eq!(frames[0][58..62], IP.octets());
            assert_eq!(frames[0][..6], PHONE);
            assert_eq!(frames[0][30..34], IP.octets());
        }
        g
    }
    #[test]
    fn windows_peer_without_a_neighbor_can_route_after_arp() {
        let mut g = Gateway::new(
            AP,
            Uplink {
                ip: Ip::LOCALHOST,
                index: 0,
            },
            Pool::parse("100", "180", "12", "1.1.1.1").unwrap(),
        );
        g.use_windows_dhcp();
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
        arp.extend(PHONE);
        arp.extend(IP.octets());
        arp.extend([0; 6]);
        arp.extend(GW.octets());
        let frame = ethernet([255; 6], PHONE, 0x806, &arp);
        g.input(&frame);
        g.input(&frame);
        assert_eq!(g.take_neighbor_requests(), vec![(PHONE, IP)]);
        assert_eq!(g.clients().count(), 0);
        assert_eq!(g.update_endpoints(vec![IP]), vec![IP]);
        g.input(&frame);
        assert_eq!(g.clients().next(), Some((PHONE, IP, 0)));
        assert!(g.update_endpoints(vec![IP]).is_empty());
        let packet = datagram(
            Addr::new(IP, 12345),
            Addr::new(Ip::LOCALHOST, 5555),
            b"test",
        );
        g.input(&ethernet(AP, PHONE, 0x800, &packet));
        assert_eq!(g.stats.udp_sent, 1);
    }
    #[test]
    fn windows_dhcp_tracks_local_neighbors_without_sending_a_second_offer() {
        let mut g = Gateway::new(
            AP,
            Uplink {
                ip: Ip::LOCALHOST,
                index: 0,
            },
            Pool::parse("100", "180", "12", "1.1.1.1").unwrap(),
        );
        g.observe_neighbor(PHONE, IP);
        assert_eq!(g.clients().count(), 0);
        g.use_windows_dhcp();
        let mut d = vec![0; 236];
        d[..3].copy_from_slice(&[1, 1, 6]);
        d[28..34].copy_from_slice(&PHONE);
        d.extend([99, 130, 83, 99, 53, 1, 1, 255]);
        g.dhcp(PHONE, &d);
        assert!(g.tick().is_empty());
        g.observe_neighbor(PHONE, GW);
        g.observe_neighbor(PHONE, Ip::new(192, 168, 1, 25));
        g.observe_neighbor([255; 6], IP);
        assert_eq!(g.clients().count(), 0);
        g.observe_neighbor(PHONE, IP);
        assert!(g.policy(PHONE, IP, -1));
        g.observe_neighbor(PHONE, IP);
        assert_eq!(g.clients().next(), Some((PHONE, IP, -1)));
        assert!(!g.policy(PHONE, IP, 5));
        assert!(g.policy(PHONE, IP, 0));
        let limits = Limits {
            quota_mb: 1,
            up: 1,
            ..Default::default()
        };
        assert!(g.restore(PHONE, 0, limits));
        let c = g.clients.get_mut(&IP).unwrap();
        let now = Instant::now();
        assert!(c.admit(12000, now, 0));
        assert!(!c.admit(12000, now, 0));
        assert!(c.admit(988000, now, 1));
        assert!(!c.admit(1, now, 1));
        g.remove(PHONE);
        g.observe_neighbor(PHONE, IP);
        assert!(g.usage(IP).unwrap().2);
        g.require_approval(true);
        g.remove(PHONE);
        g.observe_neighbor([2, 3, 4, 5, 6, 7], IP);
        assert_eq!(g.clients().next().unwrap().2, -1);
    }
    #[test]
    fn overnight_access() {
        let l = Limits {
            from_utc: 22,
            until_utc: 6,
            ..Default::default()
        };
        assert!(l.available(22) && l.available(5));
        assert!(!l.available(21) && !l.available(6));
    }
    #[test]
    fn leases_and_router_option_use_existing_direct_subnet() {
        let gw = Ip::new(192, 168, 5, 1);
        let mut g = Gateway::on_subnet(
            AP,
            Uplink {
                ip: Ip::LOCALHOST,
                index: 0,
            },
            Pool::parse("100", "180", "12", "1.1.1.1").unwrap(),
            gw,
        );
        let mut d = vec![0; 236];
        d[..3].copy_from_slice(&[1, 1, 6]);
        d[28..34].copy_from_slice(&PHONE);
        d.extend([99, 130, 83, 99, 53, 1, 1, 255]);
        for kind in [1, 3] {
            if kind == 3 {
                d[242] = kind;
                d.pop();
                d.extend([50, 4, 192, 168, 5, 100, 54, 4, 192, 168, 5, 1, 255]);
            }
            g.dhcp(PHONE, &d);
            let frame = g.tick().remove(0);
            assert_eq!(frame[26..30], gw.octets());
            assert_eq!(frame[58..62], [192, 168, 5, 100]);
            assert!(frame[282..].windows(6).any(|w| w == [3, 4, 192, 168, 5, 1]));
        }
        assert_eq!(g.clients().count(), 1);
    }
    #[test]
    fn dhcp_broadcast_renewal_and_nak() {
        let mut g = router();
        let mut d = vec![0; 236];
        d[..3].copy_from_slice(&[1, 1, 6]);
        d[10] = 128;
        d[28..34].copy_from_slice(&PHONE);
        d.extend([99, 130, 83, 99, 53, 1, 1, 255]);
        g.dhcp(PHONE, &d);
        let offer = g.tick().remove(0);
        assert_eq!(offer[..6], [255; 6]);
        assert_eq!(offer[30..34], [255; 4]);
        d[242] = 3;
        d[12..16].copy_from_slice(&IP.octets());
        g.dhcp(PHONE, &d);
        let ack = g.tick().remove(0);
        assert_eq!(ack[..6], PHONE);
        assert_eq!(ack[30..34], IP.octets());
        assert_eq!(ack[42 + 242], 5);
        d[10] = 0;
        d[15] = 99;
        g.dhcp(PHONE, &d);
        let nak = g.tick().remove(0);
        assert_eq!(nak[42 + 242], 6);
        assert_eq!(nak[..6], [255; 6]);
        assert_eq!(nak[30..34], [255; 4]);
    }
    #[test]
    fn take_neighbor_requests_drains_queue() {
        let mut g = router();
        assert_eq!(g.take_neighbor_requests(), vec![(PHONE, IP)]);
        assert!(g.take_neighbor_requests().is_empty());
    }
    #[test]
    fn clear_preserves_arp_frames_and_recycles_ipv4_frames() {
        let mut g = router();
        let mut arp = vec![0u8; ETH_HDR + 46];
        fill_ethernet(&mut arp, PHONE, AP, 0x0806);
        arp[30..34].copy_from_slice(&IP.octets());
        let mut ipv4 = vec![0u8; ETH_HDR + 40];
        fill_ethernet(&mut ipv4, PHONE, AP, 0x0800);
        ipv4[30..34].copy_from_slice(&IP.octets());
        g.frames.push(arp);
        g.frames.push(ipv4);
        let pool_before = g.link.pool.len();
        g.clear(IP);
        assert_eq!(g.frames.len(), 1);
        assert_eq!(&g.frames[0][12..14], &[0x08, 0x06]);
        assert_eq!(g.link.pool.len(), pool_before + 1);
    }
    #[test]
    fn gateway_echo() {
        let mut g = router();
        assert_eq!(g.stats.acks, 1);
        let mut pkt = datagram(Addr::new(IP, 1), Addr::new(GW, 1), b"ping");
        let mut ip = Ipv4Packet::new_unchecked(&mut pkt[..]);
        ip.set_next_header(IpProtocol::Icmp);
        ip.fill_checksum();
        let mut echo = Icmpv4Packet::new_unchecked(ip.payload_mut());
        echo.set_msg_type(Icmpv4Message::EchoRequest);
        echo.set_msg_code(0);
        echo.fill_checksum();
        g.input(&ethernet(AP, PHONE, 0x800, &pkt));
        let reply = g.tick().pop().unwrap();
        assert_eq!(reply[26..30], GW.octets());
        assert_eq!(reply[30..34], IP.octets());
        assert_eq!(reply[34], 0);
        assert_eq!(&reply[42..], b"ping");
    }
    #[test]
    fn ingress_responds_after_zero_tx_limit() {
        let mut g = router();
        g.link.tx_limit = Some(0);
        let mut pkt = datagram(Addr::new(IP, 1), Addr::new(GW, 1), b"ping");
        let mut ip = Ipv4Packet::new_unchecked(&mut pkt[..]);
        ip.set_next_header(IpProtocol::Icmp);
        ip.fill_checksum();
        let mut echo = Icmpv4Packet::new_unchecked(ip.payload_mut());
        echo.set_msg_type(Icmpv4Message::EchoRequest);
        echo.set_msg_code(0);
        echo.fill_checksum();
        g.input(&ethernet(AP, PHONE, 0x800, &pkt));
        let reply = g.tick().pop().expect("ingress reply must not be starved");
        assert_eq!(reply[34], 0);
        assert_eq!(&reply[42..], b"ping");
    }
    #[test]
    fn limit_and_arp() {
        let mut g = router();
        assert!(!g.policy(AP, IP, 1));
        assert!(g.policy(PHONE, IP, 1));
        let c = g.clients.get_mut(&IP).unwrap();
        c.last = Instant::now() - Duration::from_secs(1);
        assert!(c.allow(12000));
        assert!(!c.allow(13000));
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
        arp.extend(PHONE);
        arp.extend(IP.octets());
        arp.extend([0; 6]);
        arp.extend(GW.octets());
        g.input(&ethernet([255; 6], PHONE, 0x806, &arp));
        let reply = g.tick().pop().unwrap();
        assert_eq!(reply[20..22], [0, 2]);
        assert_eq!(reply[22..28], AP);
        assert_eq!(reply[28..32], GW.octets());
        assert_eq!(reply[32..38], PHONE);
    }
    #[test]
    fn lost_uplink_never_binds_the_default_route() {
        let wan = Uplink {
            ip: Ip::UNSPECIFIED,
            index: 0,
        };
        for kind in [Type::DGRAM, Type::STREAM] {
            assert_eq!(
                wan.socket(kind).unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
        }
    }
    #[test]
    fn set_uplink_resets_flows_without_dropping_clients() {
        let mut g = router();
        let udp = UdpSocket::bind((Ip::LOCALHOST, 0)).unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        g.input(&ethernet(
            AP,
            PHONE,
            0x800,
            &datagram(
                Addr::new(IP, 12345),
                Addr::new(Ip::LOCALHOST, udp_port),
                b"hi",
            ),
        ));
        assert_eq!(g.udp.len(), 1);
        let listener = std::net::TcpListener::bind((Ip::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let tcp_port = listener.local_addr().unwrap().port();
        let (mut iface, mut link) = stack(IP, GW);
        let mut set = SocketSet::new(vec![]);
        let mut s = endpoint();
        s.connect(iface.context(), (Ip::LOCALHOST, tcp_port), 23456)
            .unwrap();
        set.add(s);
        iface.poll(Tick::ZERO, &mut link, &mut set);
        for mut p in link.output.drain(..) {
            fill_ethernet(&mut p, AP, PHONE, 0x0800);
            g.input(&p);
        }
        assert_eq!(g.tcp.len(), 1);
        let new_wan = Uplink {
            ip: Ip::new(172, 16, 0, 2),
            index: 42,
        };
        g.set_uplink(new_wan);
        assert!(g.tcp.is_empty());
        g.set_uplink(Uplink {
            ip: Ip::UNSPECIFIED,
            index: 0,
        });
        assert!(g.offline());
        assert_eq!(g.clients().count(), 1);
        g.set_uplink(new_wan);
        assert!(!g.offline());
        assert_eq!(g.wan.ip, new_wan.ip);
        assert_eq!(g.wan.index, new_wan.index);
        assert!(g.udp.is_empty());
        assert_eq!(g.clients().count(), 1);
        assert!(
            g.tcp
                .values()
                .all(|st| !g.set.get::<tcp::Socket>(st.handle).is_active())
        );
    }
    #[test]
    fn custom_dhcp_relays_gateway_dns_when_enabled() {
        let mut g = router();
        assert!(!g.windows_dhcp);
        g.pool.dns = Ip::LOCALHOST;
        let dns = UdpSocket::bind((Ip::LOCALHOST, 53)).unwrap();
        dns.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let req = ethernet(
            AP,
            PHONE,
            0x800,
            &datagram(Addr::new(IP, 54321), Addr::new(GW, 53), b"dnsq"),
        );
        g.input(&req);
        assert_eq!(g.stats.udp_sent, 0);
        g.forward_gateway_dns();
        assert!(g.forward_dns);
        g.input(&req);
        assert_eq!(g.stats.udp_sent, 1);
        let mut buf = [0; 16];
        let (n, peer) = dns.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"dnsq");
        dns.send_to(b"dnsr", peer).unwrap();
        for _ in 0..100 {
            if let Some(p) = g.tick().pop() {
                assert_eq!(p[26..30], GW.octets());
                assert_eq!(p[30..34], IP.octets());
                assert_eq!(u16::from_be_bytes([p[34], p[35]]), 53);
                assert_eq!(u16::from_be_bytes([p[36], p[37]]), 54321);
                assert_eq!(&p[42..], b"dnsr");
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("no relayed DNS response");
    }
    #[test]
    fn live_udp_and_block() {
        let mut g = router();
        let echo = UdpSocket::bind((Ip::LOCALHOST, 0)).unwrap();
        echo.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let req = ethernet(
            AP,
            PHONE,
            0x800,
            &datagram(
                Addr::new(IP, 12345),
                Addr::new(Ip::LOCALHOST, echo.local_addr().unwrap().port()),
                b"hello",
            ),
        );
        g.input(&req);
        let mut buf = [0; 8];
        let (n, peer) = echo.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert!(peer.ip().is_loopback());
        echo.send_to(b"reply", peer).unwrap();
        for _ in 0..100 {
            if let Some(p) = g.tick().pop() {
                assert_eq!(&p[42..], b"reply");
                assert_eq!(p[30..34], IP.octets());
                assert_eq!(p[..6], PHONE);
                assert!(g.policy(PHONE, IP, -1));
                g.input(&req);
                assert!(!g.busy());
                assert!(echo.recv_from(&mut buf).is_err());
                return;
            }
            std::thread::sleep(Duration::from_millis(2))
        }
        panic!("no UDP response")
    }
    #[test]
    fn live_tcp() {
        let mut g = router();
        let echo = std::net::TcpListener::bind((Ip::LOCALHOST, 0)).unwrap();
        echo.set_nonblocking(true).unwrap();
        let (mut iface, mut link) = stack(IP, GW);
        let mut set = SocketSet::new(vec![]);
        let mut s = endpoint();
        s.connect(
            iface.context(),
            (Ip::LOCALHOST, echo.local_addr().unwrap().port()),
            23456,
        )
        .unwrap();
        let h = set.add(s);
        let mut sent = false;
        let mut peer = None;
        for i in 0..1500 {
            let time = Tick::from_millis(i * 2);
            iface.poll(time, &mut link, &mut set);
            for mut p in link.output.drain(..) {
                fill_ethernet(&mut p, AP, PHONE, 0x0800);
                g.input(&p);
            }
            for p in g.tick() {
                link.input.clear();
                link.input.extend_from_slice(&p[ETH_HDR..]);
                link.has_input = true;
                iface.poll(time, &mut link, &mut set);
            }
            if let Ok((stream, _)) = echo.accept() {
                stream.set_nonblocking(true).unwrap();
                peer = Some(stream)
            }
            if let Some(stream) = &mut peer {
                let mut buf = [0; 5];
                if let Ok(5) = stream.read(&mut buf) {
                    assert_eq!(&buf, b"hello");
                    stream.write_all(b"world").unwrap();
                }
            }
            let s = set.get_mut::<tcp::Socket>(h);
            if s.can_send() && !sent {
                s.send_slice(b"hello").unwrap();
                sent = true
            }
            if s.recv_queue() == 5 {
                let mut b = [0; 5];
                s.recv_slice(&mut b).unwrap();
                assert_eq!(&b, b"world");
                return;
            }
            std::thread::sleep(Duration::from_millis(2))
        }
        panic!(
            "TCP roundtrip failed {:?}",
            set.get::<tcp::Socket>(h).state()
        )
    }

    fn corporate_config() -> CorporateConfig {
        CorporateConfig {
            domain: "corp.example.com".into(),
            dns_servers: vec![Ip::new(10, 10, 0, 10), Ip::new(10, 10, 0, 11)],
            domain_controllers: vec![Ip::new(10, 10, 0, 10), Ip::new(10, 10, 0, 11)],
            protected_networks: vec!["10.10.0.0/16".parse().unwrap()],
            internet_dns: vec![Ip::new(1, 1, 1, 1)],
            approved_resources: vec!["10.10.30.0/24".parse().unwrap()],
            ..Default::default()
        }
    }
    #[test]
    fn split_tunnel_keeps_ad_and_corporate_dns_on_the_primary() {
        use CorporateAccess::{Corporate, InternetOnly};
        let mut cfg = corporate_config();
        let web = Ip::new(8, 8, 4, 4);
        assert!(!uses_warp(&cfg, web, false, Corporate));
        cfg.warp_internet = true;
        cfg.domain_controllers.push(Ip::new(203, 0, 113, 10));
        cfg.dns_servers.push(Ip::new(203, 0, 113, 11));
        cfg.approved_resources
            .push("203.0.113.12/32".parse().unwrap());
        cfg.protected_networks
            .push("203.0.113.16/28".parse().unwrap());
        for last in [10, 11, 12, 18] {
            assert!(!uses_warp(
                &cfg,
                Ip::new(203, 0, 113, last),
                false,
                Corporate
            ));
        }
        assert!(!uses_warp(
            &cfg,
            cfg.domain_controllers[0],
            false,
            Corporate
        ));
        assert!(!uses_warp(&cfg, GW, true, Corporate));
        assert!(uses_warp(&cfg, GW, true, InternetOnly));
        for access in [InternetOnly, Corporate] {
            assert!(uses_warp(&cfg, web, false, access));
        }
        let mut g = router();
        g.configure_corporate(cfg).unwrap();
        assert_eq!(g.warp_status(), Some(false));
        g.set_warp(Some(Uplink {
            ip: Ip::LOCALHOST,
            index: 0,
        }));
        assert_eq!(g.warp_status(), Some(true));
        g.set_warp(None);
        assert_eq!(g.warp_status(), Some(false));
        let frame = udp_frame(IP, 44000, web, 443, b"");
        g.input(&frame);
        assert!(g.udp.is_empty());
    }

    #[test]
    fn stale_ethernet_checks_cannot_override_clients_or_a_new_uplink() {
        let mut g = router();
        let wan = g.wan;
        let start = Instant::now();
        g.record_egress_check(wan, start, true);
        assert!(g.egress_blocked());
        g.record_egress_check(wan, start, false);
        assert!(!g.egress_blocked());
        g.last_public_success = Some(start);
        g.record_egress_check(wan, start, true);
        assert!(!g.egress_blocked());
        g.set_uplink(Uplink {
            index: wan.index + 1,
            ..wan
        });
        g.record_egress_check(wan, start, true);
        assert!(!g.egress_blocked());
    }

    #[test]
    fn egress_blocked_error_detects_wsaeacces_and_permission_denied() {
        assert!(is_egress_blocked_error(&io::Error::from_raw_os_error(
            10013
        )));
        assert!(is_egress_blocked_error(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
        assert!(!is_egress_blocked_error(&io::Error::from(
            io::ErrorKind::TimedOut
        )));
    }

    #[test]
    fn standard_router_mode_never_diverts_traffic_to_warp() {
        let mut g = router();
        let echo = UdpSocket::bind((Ip::LOCALHOST, 0)).unwrap();
        let port = echo.local_addr().unwrap().port();
        assert_eq!(g.warp_status(), None);
        // Even if a WARP uplink were set on a non-corporate gateway, standard
        // router mode must keep all traffic on the selected `wan` adapter and
        // never advertise WARP split-tunnel status.
        g.set_warp(Some(Uplink {
            ip: Ip::new(172, 16, 0, 2),
            index: 99,
        }));
        assert_eq!(g.warp_status(), None);
        let frame = udp_frame(IP, 44100, Ip::LOCALHOST, port, b"direct");
        g.input(&frame);
        assert_eq!(g.stats.udp_sent, 1);
        let flow = g.udp.values().next().expect("UDP flow created");
        assert_eq!(flow.uplink, g.wan);
    }

    fn dns_query(name: &str) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }
    fn udp_frame(client: Ip, port: u16, dst: Ip, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        ethernet(
            AP,
            PHONE,
            0x800,
            &datagram(Addr::new(client, port), Addr::new(dst, dst_port), payload),
        )
    }
    fn set_phone_access(g: &mut Gateway, access: CorporateAccess) -> bool {
        g.set_access(PHONE, IP, access)
    }
    #[test]
    fn corporate_policy_blocks_unapproved_destinations_and_dhcp_advertises_gateway_dns() {
        let mut g = Gateway::new(
            AP,
            Uplink {
                ip: Ip::LOCALHOST,
                index: 0,
            },
            Pool::parse("10", "20", "1", "1.1.1.1").unwrap(),
        );
        g.configure_corporate(corporate_config()).unwrap();
        // Corporate DHCP advertises the controlled gateway DNS relay.
        let mut d = vec![0; 236];
        d[..3].copy_from_slice(&[1, 1, 6]);
        d[28..34].copy_from_slice(&PHONE);
        d.extend([99, 130, 83, 99, 53, 1, 1, 255]);
        g.dhcp(PHONE, &d);
        let offer = g.tick().remove(0);
        assert!(
            offer[42..]
                .windows(6)
                .any(|w| w == [6, 4, 192, 168, 213, 1])
        );
        d[242] = 3;
        d.pop();
        d.extend([50, 4]);
        d.extend(IP.octets());
        d.push(255);
        g.dhcp(PHONE, &d);
        let _ = g.tick();
        assert_eq!(g.clients().count(), 1);
        assert_eq!(g.access_for_mac(PHONE), CorporateAccess::InternetOnly);
        // Default (Internet only) cannot reach corporate DNS/DC, a file share,
        // private addresses, host management or loopback.
        for (dst, port) in [
            (Ip::new(10, 10, 0, 10), 53),
            (Ip::new(10, 10, 0, 11), 389),
            (Ip::new(10, 10, 10, 5), 445),
            (Ip::new(192, 168, 1, 5), 445),
            (GW, 3389),
            (Ip::LOCALHOST, 80),
        ] {
            g.input(&udp_frame(IP, 40000 + port % 1000, dst, port, b"x"));
        }
        assert_eq!(g.stats.udp_sent, 0);
        assert!(g.udp.is_empty());
        // Granting corporate access permits approved destinations (policy
        // address tests are covered separately) while an unapproved internal
        // server and non-AD DC service remain blocked.
        assert!(set_phone_access(&mut g, CorporateAccess::Corporate));
        g.test_allow_loopback = true;
        let echo = UdpSocket::bind((Ip::LOCALHOST, 0)).unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        g.input(&udp_frame(IP, 41001, Ip::LOCALHOST, echo_port, b"allowed"));
        assert_eq!(g.stats.udp_sent, 1);
        g.input(&udp_frame(IP, 41004, Ip::new(10, 10, 50, 5), 445, b"x"));
        g.input(&udp_frame(IP, 41005, Ip::new(10, 10, 0, 11), 3389, b"x"));
        g.input(&udp_frame(IP, 41006, Ip::new(10, 10, 0, 11), 80, b"x"));
        assert_eq!(
            g.stats.udp_sent, 1,
            "unapproved corporate traffic must be denied"
        );
        // Revoking corporate access immediately removes existing flows.
        assert!(set_phone_access(&mut g, CorporateAccess::InternetOnly));
        assert!(g.udp.is_empty() && g.tcp.is_empty());
        g.input(&udp_frame(IP, 41007, Ip::LOCALHOST, echo_port, b"revoked"));
        assert_eq!(g.stats.udp_sent, 1);
    }

    #[test]
    fn corporate_dns_relay_selects_resolver_by_policy_and_drops_guest_corporate_queries() {
        let mut g = router();
        let mut config = corporate_config();
        // Loopback resolvers are used only by this offline policy test.
        config.dns_servers = vec![Ip::new(127, 0, 0, 2)];
        config.domain_controllers = vec![Ip::new(127, 0, 0, 2)];
        config.internet_dns = vec![Ip::new(127, 0, 0, 3)];
        g.configure_corporate_unchecked(config);
        // Guest query for a protected corporate name is dropped at the relay.
        let protected = dns_query("dc01.corp.example.com");
        g.input(&udp_frame(IP, 42001, GW, 53, &protected));
        assert_eq!(g.stats.udp_sent, 0);
        assert!(g.udp.is_empty());
        // Guest public query goes only to internet DNS.
        let public = dns_query("www.example.org");
        g.input(&udp_frame(IP, 42002, GW, 53, &public));
        assert_eq!(g.stats.udp_sent, 1);
        let peer = g.udp.values().next().unwrap().socket.peer_addr().unwrap();
        assert_eq!(peer, Addr::new(Ip::new(127, 0, 0, 3), 53).into());
        assert!(set_phone_access(&mut g, CorporateAccess::Corporate));
        assert!(g.udp.is_empty(), "permission change clears old relay flows");
        // Corporate device uses corporate DNS for protected and public names.
        g.input(&udp_frame(IP, 42003, GW, 53, &protected));
        assert_eq!(g.stats.udp_sent, 2);
        let peer = g.udp.values().next().unwrap().socket.peer_addr().unwrap();
        assert_eq!(peer, Addr::new(Ip::new(127, 0, 0, 2), 53).into());
        g.input(&udp_frame(IP, 42004, GW, 53, &public));
        assert_eq!(g.stats.udp_sent, 3);
        let peers: Vec<_> = g
            .udp
            .values()
            .map(|flow| flow.socket.peer_addr().unwrap())
            .collect();
        assert!(
            peers
                .iter()
                .all(|peer| *peer == Addr::new(Ip::new(127, 0, 0, 2), 53).into())
        );
    }

    fn tcp_dns_frame(query: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(query.len() + 2);
        frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
        frame.extend_from_slice(query);
        frame
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_dns_guard_exchange(
        g: &mut Gateway,
        server: &std::net::TcpListener,
        request: &[u8],
        expect_forward: bool,
        split_at: Option<usize>,
    ) -> (Vec<u8>, Vec<u8>) {
        let (mut iface, mut link) = stack(IP, GW);
        let mut set = SocketSet::new(vec![]);
        let mut client = endpoint();
        client.connect(iface.context(), (GW, 53), 23456).unwrap();
        let handle = set.add(client);
        let errors_before = g.stats.tcp_errors;
        let mut sent_stage = 0u8;
        let mut server_peer: Option<std::net::TcpStream> = None;
        let mut server_rx = Vec::new();
        let mut client_rx = Vec::new();
        let mut response_sent = false;
        for i in 0..3000 {
            let time = Tick::from_millis(i * 2);
            iface.poll(time, &mut link, &mut set);
            for mut packet in link.output.drain(..) {
                fill_ethernet(&mut packet, AP, PHONE, 0x0800);
                g.input(&packet);
            }
            for packet in g.tick() {
                link.input.clear();
                link.input.extend_from_slice(&packet[ETH_HDR..]);
                link.has_input = true;
                iface.poll(time, &mut link, &mut set);
            }
            if server_peer.is_none()
                && let Ok((stream, _)) = server.accept()
            {
                stream.set_nonblocking(true).unwrap();
                server_peer = Some(stream);
            }
            {
                let sock = set.get_mut::<tcp::Socket>(handle);
                if sock.can_send() {
                    match (sent_stage, split_at) {
                        (0, Some(at)) if at > 0 && at < request.len() => {
                            let sent = sock.send_slice(&request[..at]).unwrap();
                            assert_eq!(sent, at);
                            sent_stage = 1;
                        }
                        (0, _) => {
                            let sent = sock.send_slice(request).unwrap();
                            assert_eq!(sent, request.len());
                            sent_stage = 2;
                        }
                        (1, Some(at)) => {
                            let sent = sock.send_slice(&request[at..]).unwrap();
                            assert_eq!(sent, request.len() - at);
                            sent_stage = 2;
                        }
                        _ => {}
                    }
                }
            }
            if let Some(peer) = server_peer.as_mut() {
                if expect_forward {
                    let mut buf = [0u8; 512];
                    loop {
                        match peer.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => server_rx.extend_from_slice(&buf[..n]),
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => break,
                        }
                    }
                    if !response_sent && server_rx.len() >= request.len() {
                        peer.write_all(request).unwrap();
                        response_sent = true;
                    }
                } else {
                    let mut buf = [0u8; 32];
                    if let Ok(n) = peer.read(&mut buf)
                        && n > 0
                    {
                        server_rx.extend_from_slice(&buf[..n]);
                    }
                }
            }
            {
                let sock = set.get_mut::<tcp::Socket>(handle);
                while sock.can_recv() {
                    let chunk = sock.recv(|buf| (buf.len(), buf.to_vec())).unwrap();
                    if chunk.is_empty() {
                        break;
                    }
                    client_rx.extend_from_slice(&chunk);
                }
            }
            if expect_forward && response_sent && client_rx.len() >= request.len() {
                return (server_rx, client_rx);
            }
            if !expect_forward && g.stats.tcp_errors > errors_before {
                return (server_rx, client_rx);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!(
            "TCP DNS guard exchange timed out: sent_stage={sent_stage} server_rx={} client_rx={} tcp_errors={} tcp_flows={}",
            server_rx.len(),
            client_rx.len(),
            g.stats.tcp_errors,
            g.tcp.len()
        );
    }

    #[test]
    fn corporate_tcp_dns_stream_guard_end_to_end() {
        let Ok(listener) = std::net::TcpListener::bind((Ip::LOCALHOST, 53)) else {
            eprintln!("skipping TCP DNS stream guard test: loopback TCP 53 unavailable");
            return;
        };
        listener.set_nonblocking(true).unwrap();
        let config = || {
            let mut config = corporate_config();
            config.dns_servers = vec![Ip::LOCALHOST];
            config.domain_controllers = vec![Ip::LOCALHOST];
            config.internet_dns = vec![Ip::LOCALHOST];
            config
        };
        let public = tcp_dns_frame(&dns_query("www.example.org"));
        let protected = tcp_dns_frame(&dns_query("dc01.corp.example.com"));

        // Guest public query: allowed and framed across two TCP segments.
        let mut g = router();
        g.configure_corporate_unchecked(config());
        let (server_rx, client_rx) =
            tcp_dns_guard_exchange(&mut g, &listener, &public, true, Some(2));
        assert_eq!(server_rx, public);
        assert_eq!(client_rx, public);
        assert_eq!(g.stats.tcp_errors, 0);

        // Guest protected corporate query: the stream guard must drop it
        // before any bytes reach the upstream resolver.
        let mut g = router();
        g.configure_corporate_unchecked(config());
        let (server_rx, client_rx) =
            tcp_dns_guard_exchange(&mut g, &listener, &protected, false, None);
        assert!(server_rx.is_empty());
        assert!(client_rx.is_empty());
        assert_eq!(g.stats.tcp_errors, 1);
        assert!(g.tcp.is_empty());

        // Corporate device may send the same protected query and receives the
        // upstream response through the guard.
        let mut g = router();
        g.configure_corporate_unchecked(config());
        assert!(g.set_access(PHONE, IP, CorporateAccess::Corporate));
        let (server_rx, client_rx) =
            tcp_dns_guard_exchange(&mut g, &listener, &protected, true, None);
        assert_eq!(server_rx, protected);
        assert_eq!(client_rx, protected);
        assert_eq!(g.stats.tcp_errors, 0);
    }

    #[test]
    fn unlimited_approval_survives_reconnect_with_either_blocking_default() {
        for (approval, default_blocked) in [(false, true), (true, false), (true, true)] {
            let mut g = router();
            g.require_approval(approval);
            let mut config = corporate_config();
            config.default_blocked = default_blocked;
            g.configure_corporate(config).unwrap();
            let reconnect = |g: &mut Gateway, mac| {
                g.remove(PHONE);
                let now = Instant::now();
                g.register(mac, IP, String::new(), now, now + Duration::from_secs(60));
                g.clients[&IP].rate
            };
            assert_eq!(reconnect(&mut g, PHONE), -1);
            assert!(g.policy(PHONE, IP, 0));
            assert_eq!(reconnect(&mut g, PHONE), 0);
            assert_eq!(reconnect(&mut g, [2, 9, 9, 9, 9, 9]), -1);
        }
    }

    #[test]
    fn corporate_permissions_survive_same_mac_and_reset_on_new_mac_or_invalid_config() {
        let mut g = router();
        g.configure_corporate(corporate_config()).unwrap();
        assert!(g.set_access(PHONE, IP, CorporateAccess::Corporate));
        g.remove(PHONE);
        g.register(
            PHONE,
            IP,
            String::new(),
            Instant::now(),
            Instant::now() + Duration::from_secs(60),
        );
        assert_eq!(g.access_for_mac(PHONE), CorporateAccess::Corporate);
        // A different MAC receiving the same IP never inherits authorization.
        let other = [2, 9, 9, 9, 9, 9];
        g.register(
            other,
            IP,
            String::new(),
            Instant::now(),
            Instant::now() + Duration::from_secs(60),
        );
        assert_eq!(g.access_for_mac(other), CorporateAccess::InternetOnly);
        // Invalid configuration is rejected; fail-closed blocks forwarding.
        let mut invalid = corporate_config();
        invalid.domain = "not a domain".into();
        assert!(g.configure_corporate(invalid).is_err());
        g.fail_closed_corporate();
        let echo = UdpSocket::bind((Ip::LOCALHOST, 0)).unwrap();
        g.input(&udp_frame(
            IP,
            43001,
            Ip::LOCALHOST,
            echo.local_addr().unwrap().port(),
            b"blocked",
        ));
        assert_eq!(g.stats.udp_sent, 0);
    }

    #[test]
    fn corporate_access_allows_flow_and_revocation_clears_udp_and_tcp() {
        let mut g = router();
        g.configure_corporate_unchecked(corporate_config());
        assert!(g.set_access(PHONE, IP, CorporateAccess::Corporate));
        let echo = UdpSocket::bind((Ip::LOCALHOST, 0)).unwrap();
        g.input(&udp_frame(
            IP,
            44001,
            Ip::LOCALHOST,
            echo.local_addr().unwrap().port(),
            b"allowed",
        ));
        assert_eq!(g.stats.udp_sent, 1);
        assert_eq!(g.udp.len(), 1);
        // Add an active TCP flow and verify revocation clears both protocols.
        let listener = std::net::TcpListener::bind((Ip::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (mut iface, mut link) = stack(IP, GW);
        let mut set = SocketSet::new(vec![]);
        let mut client = endpoint();
        client
            .connect(
                iface.context(),
                (Ip::LOCALHOST, listener.local_addr().unwrap().port()),
                23456,
            )
            .unwrap();
        set.add(client);
        for _ in 0..300 {
            iface.poll(Tick::ZERO, &mut link, &mut set);
            for mut packet in link.output.drain(..) {
                fill_ethernet(&mut packet, AP, PHONE, 0x0800);
                g.input(&packet);
            }
            if !g.tcp.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(g.tcp.len(), 1);
        // Local loopback only bypasses corporate policy in this test helper;
        // regular policy denies host loopback (covered by policy unit tests).
        assert!(g.set_access(PHONE, IP, CorporateAccess::InternetOnly));
        assert!(g.udp.is_empty() && g.tcp.is_empty());
    }

    #[test]
    fn corporate_udp_dns_retry_rotates_on_reused_source_port() {
        let mut g = router();
        let mut config = corporate_config();
        config.dns_servers = vec![Ip::new(127, 0, 0, 2), Ip::new(127, 0, 0, 3)];
        g.configure_corporate_unchecked(config);
        assert!(g.set_access(PHONE, IP, CorporateAccess::Corporate));
        let query = dns_query("dc01.corp.example.com");
        let start = Instant::now();
        g.input_at(&udp_frame(IP, 45001, GW, 53, &query), start);
        let key = Flow {
            protocol: Protocol::Udp,
            source: Addr::new(IP, 45001),
            destination: Addr::new(GW, 53),
        };
        let flow = g.udp.get(&key).expect("UDP DNS flow created");
        assert_eq!(flow.resolver, Ip::new(127, 0, 0, 2));
        let retry = flow.retry.as_ref().expect("retry scheduled");
        assert_eq!(retry.resolvers, vec![Ip::new(127, 0, 0, 3)]);
        assert_eq!(retry.next, 0);

        // Expire the timer and exercise the actual socket replacement.
        g.udp.get_mut(&key).unwrap().retry.as_mut().unwrap().next_at = start;
        g.tick();
        assert_eq!(g.udp[&key].resolver, Ip::new(127, 0, 0, 3));
        g.input_at(
            &udp_frame(IP, 45001, GW, 53, &query),
            start + Duration::from_secs(1),
        );
        let retry = g.udp[&key]
            .retry
            .as_ref()
            .expect("retry rescheduled on reuse");
        assert_eq!(retry.resolvers, vec![Ip::new(127, 0, 0, 2)]);
        assert_eq!(retry.next, 0);
    }

    #[test]
    #[ignore = "Requires a real IPv4 uplink and permission to query Cloudflare"]
    fn internet_uplink() {
        let mut g = router();
        g.wan = Uplink {
            ip: std::env::var("HOTSOUL_IP").unwrap().parse().unwrap(),
            index: std::env::var("HOTSOUL_IF").unwrap().parse().unwrap(),
        };
        let remote = Ip::new(1, 1, 1, 1);
        let dns_target = if let Ok(index) = std::env::var("HOTSOUL_WARP_IF") {
            let mut cfg = CorporateConfig::load().unwrap();
            cfg.warp_internet = true;
            g.configure_corporate(cfg).unwrap();
            g.set_warp(Some(Uplink {
                index: index.parse().unwrap(),
                ip: std::env::var("HOTSOUL_WARP_IP").unwrap().parse().unwrap(),
            }));
            assert!(g.set_access(PHONE, IP, CorporateAccess::Corporate));
            GW
        } else {
            remote
        };
        let q=b"\x14\x21\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        g.input(&ethernet(
            AP,
            PHONE,
            0x800,
            &datagram(Addr::new(IP, 54321), Addr::new(dns_target, 53), q),
        ));
        let start = Instant::now();
        loop {
            if let Some(reply) = g.tick().pop() {
                assert_eq!(&reply[42..44], &q[..2]);
                assert!(reply[49] > 0);
                println!("UDP DNS reply through router");
                break;
            }
            assert!(start.elapsed().as_secs() < 5, "DNS timed out");
            std::thread::sleep(Duration::from_millis(3));
        }
        let (mut iface, mut link) = stack(IP, GW);
        let mut set = SocketSet::new(vec![]);
        let mut s = endpoint();
        s.connect(iface.context(), (remote, 80), 23456).unwrap();
        let h = set.add(s);
        let mut sent = false;
        while start.elapsed().as_secs() < 15 {
            let now = Tick::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(now, &mut link, &mut set);
            for mut p in link.output.drain(..) {
                fill_ethernet(&mut p, AP, PHONE, 0x0800);
                g.input(&p);
            }
            for p in g.tick() {
                link.input.clear();
                link.input.extend_from_slice(&p[ETH_HDR..]);
                link.has_input = true;
                iface.poll(now, &mut link, &mut set);
            }
            let s = set.get_mut::<tcp::Socket>(h);
            if !s.is_open() {
                panic!("closed sent={sent}")
            }
            if s.can_send() && !sent {
                s.send_slice(
                    b"HEAD / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
                sent = true;
            }
            if s.recv_queue() >= 12 {
                let mut b = [0; 12];
                s.recv_slice(&mut b).unwrap();
                assert!(b.starts_with(b"HTTP/"));
                println!("TCP reply through router: {}", String::from_utf8_lossy(&b));
                return;
            }
            std::thread::sleep(Duration::from_millis(3));
        }
        panic!("no HTTP reply {:?}", set.get::<tcp::Socket>(h).state())
    }

    #[test]
    #[ignore = "Local throughput comparison; no Wi-Fi or external network"]
    fn bulk_download() {
        const SIZE: usize = 8 * 1024 * 1024;
        let mut g = router();
        let listener = std::net::TcpListener::bind((Ip::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let writer = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            sock.set_write_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            sock.write_all(&vec![42; SIZE]).unwrap();
        });
        let (mut iface, mut link) = stack(IP, GW);
        let mut set = SocketSet::new(vec![]);
        let mut client = endpoint();
        client
            .connect(iface.context(), (Ip::LOCALHOST, port), 23456)
            .unwrap();
        let h = set.add(client);
        let start = Instant::now();
        let mut bytes = 0;
        let mut rounds = 0;
        while bytes < SIZE && start.elapsed().as_secs() < 20 {
            let time = Tick::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(time, &mut link, &mut set);
            for mut p in link.output.drain(..) {
                fill_ethernet(&mut p, AP, PHONE, 0x0800);
                g.input(&p);
            }
            let frames = g.tick();
            let delay = g.idle_delay(0, frames.len());
            for p in frames {
                link.input.clear();
                link.input.extend_from_slice(&p[ETH_HDR..]);
                link.has_input = true;
                iface.poll(time, &mut link, &mut set);
                let sock = set.get_mut::<tcp::Socket>(h);
                while sock.can_recv() {
                    bytes += sock
                        .recv(|b| {
                            assert!(b.iter().all(|v| *v == 42));
                            (b.len(), b.len())
                        })
                        .unwrap();
                }
            }
            rounds += 1;
            if let Some(delay) = delay {
                std::thread::sleep(delay);
            }
        }
        println!(
            "{} bytes in {:?}, {} rounds, {:.1} Mbps",
            bytes,
            start.elapsed(),
            rounds,
            bytes as f64 * 8e-6 / start.elapsed().as_secs_f64()
        );
        assert_eq!(bytes, SIZE);
        writer.join().unwrap();
    }
}
