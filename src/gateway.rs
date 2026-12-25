//! IPv4 socket NAT. Only the private side needs Ethernet access.
use crate::{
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
    time::{Duration, Instant},
};
pub type Mac = [u8; 6];
pub const GW: Ip = Ip::new(192, 168, 213, 1);
#[derive(Default)]
struct FxHasher(u64);
impl std::hash::Hasher for FxHasher {
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
            self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(K);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64;
            self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(K);
            bytes = &bytes[4..];
        }
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ b as u64).wrapping_mul(K);
        }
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
const UDP_BUFFER: usize = 1 << 20;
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
#[derive(Clone, Copy)]
pub struct Uplink {
    pub ip: Ip,
    pub index: u32,
}
impl Uplink {
    fn socket(&self, kind: Type) -> io::Result<Socket> {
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
        if kind == Type::STREAM {
            s.set_tcp_nodelay(true)?;
        }
        // Winsock defaults (~64 KiB) stall high-bandwidth flows between polls.
        let _ = s.set_recv_buffer_size(UDP_BUFFER);
        let _ = s.set_send_buffer_size(UDP_BUFFER);
        s.bind(&Addr::new(self.ip, 0).into())?;
        s.set_nonblocking(true)?;
        Ok(s)
    }
}
struct Stream {
    handle: SocketHandle,
    wan: TcpStream,
    connected: bool,
    started: Instant,
    fin: bool,
}
impl Stream {
    fn pump(&mut self, s: &mut tcp::Socket, stats: &mut Stats) -> io::Result<()> {
        if !self.connected {
            if self.started.elapsed() > Duration::from_secs(12) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // Winsock can report the peer before a nonblocking connect finishes.
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawSocket;
                use windows_sys::Win32::Networking::WinSock::*;
                let mut poll = WSAPOLLFD {
                    fd: self.wan.as_raw_socket() as SOCKET,
                    events: POLLWRNORM,
                    revents: 0,
                };
                match unsafe { WSAPoll(&mut poll, 1, 0) } {
                    0 => return Ok(()),
                    SOCKET_ERROR => {
                        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
                    }
                    _ => {}
                }
                if let Some(e) = self.wan.take_error()? {
                    return Err(e);
                }
                if poll.revents & POLLWRNORM == 0 {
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
struct Client {
    mac: Mac,
    name: String,
    expiry: Instant,
    rate: i32,
    credit: f64,
    last: Instant,
    window_rx: u64,
    window_tx: u64,
    rx_bps: u32,
    tx_bps: u32,
    rate_at: Instant,
}
impl Client {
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
    pool: Pool,
    leases: Leases,
    policies: FxHashMap<Mac, i32>,
    clients: FxHashMap<Ip, Client>,
    udp: FxHashMap<Flow, (UdpSocket, Instant)>,
    tcp: FxHashMap<Flow, Stream>,
    iface: Interface,
    link: Link,
    set: SocketSet<'static>,
    start: Instant,
    next_expiry_check: Instant,
    frames: Vec<Vec<u8>>,
    neighbor_requests: Vec<(Mac, Ip)>,
}
#[inline]
fn fill_ethernet(frame: &mut [u8], dst: Mac, src: Mac, kind: u16) {
    frame[0..6].copy_from_slice(&dst);
    frame[6..12].copy_from_slice(&src);
    frame[12..14].copy_from_slice(&kind.to_be_bytes());
}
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
            pool,
            leases: Leases::default(),
            policies: FxHashMap::default(),
            clients: FxHashMap::default(),
            udp: FxHashMap::default(),
            tcp: FxHashMap::default(),
            iface,
            link,
            set: SocketSet::new(vec![]),
            start: Instant::now(),
            next_expiry_check: Instant::now() + Duration::from_secs(1),
            frames: vec![],
            neighbor_requests: vec![],
        }
    }
    pub fn take_neighbor_requests(&mut self) -> Vec<(Mac, Ip)> {
        std::mem::take(&mut self.neighbor_requests)
    }
    pub fn clients(&self) -> impl Iterator<Item = (Mac, Ip, i32)> + '_ {
        self.clients.iter().map(|(ip, c)| (c.mac, *ip, c.rate))
    }
    pub fn client_info(&self) -> impl Iterator<Item = (Mac, Ip, i32, &str, u32, u32)> + '_ {
        self.clients
            .iter()
            .map(|(ip, c)| (c.mac, *ip, c.rate, c.name.as_str(), c.rx_bps, c.tx_bps))
    }
    fn clear(&mut self, ip: Ip) {
        self.udp.retain(|k, _| *k.source.ip() != ip);
        self.tcp.retain(|k, v| {
            if *k.source.ip() == ip {
                self.set.remove(v.handle);
                false
            } else {
                true
            }
        });
        self.frames
            .retain(|b| b.len() < 34 || b[30..34] != ip.octets());
    }
    pub fn policy(&mut self, mac: Mac, ip: Ip, rate: i32) -> bool {
        if !(-1..=1000).contains(&rate) {
            return false;
        }
        let Some(c) = self.clients.get_mut(&ip) else {
            return false;
        };
        if c.mac != mac {
            return false;
        }
        if rate == 0 {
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
        if let Some(c) = self.clients.get_mut(&ip).filter(|c| c.mac == mac) {
            c.expiry = expiry;
            if !name.is_empty() {
                c.name = name;
            }
        } else {
            self.remove(mac);
            self.clear(ip);
            self.clients.insert(
                ip,
                Client {
                    mac,
                    name,
                    expiry,
                    rate: self.policies.get(&mac).copied().unwrap_or(0),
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
        self.forward_dns = self.windows_dhcp;
    }
    pub fn update_endpoints(&mut self, ips: Vec<Ip>) -> Vec<Ip> {
        let mut missing = Vec::new();
        for &ip in &ips {
            if ip.octets()[..3] != self.gateway.octets()[..3]
                || matches!(ip.octets()[3], 0 | 1 | 255)
            {
                continue;
            }
            if let Some(c) = self.clients.get_mut(&ip) {
                c.expiry = Instant::now() + Duration::from_secs(10);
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
            || ip.octets()[..3] != self.gateway.octets()[..3]
            || matches!(ip.octets()[3], 0 | 1 | 255)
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
        let reply = self.leases.reply(b, self.gateway, self.pool);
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
            let expiry = now + Duration::from_secs((self.pool.hours * 3600) as u64);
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
            self.clients.remove(&ip);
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
                    && sender.octets()[..3] == self.gateway.octets()[..3]
                    && !matches!(sender.octets()[3], 0 | 1 | 255)
                    && !self.clients.contains_key(&sender)
                    && self
                        .pending_neighbor
                        .get(&sender)
                        .is_none_or(|t| now.saturating_duration_since(*t) > Duration::from_secs(5))
                {
                    self.pending_neighbor.insert(sender, now);
                    self.neighbor_requests.push((mac, sender));
                }
                let mut a = vec![0, 1, 8, 0, 6, 4, 0, 2];
                a.extend(self.mac);
                a.extend(self.gateway.octets());
                a.extend(&b[22..32]);
                self.stats.arp += 1;
                // Pad short Ethernet frames to the minimum size without the FCS.
                a.resize(46, 0);
                self.frames.push(ethernet(mac, self.mac, 0x806, &a));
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
        let Some(c) = self.clients.get_mut(&src) else {
            return;
        };
        if c.mac != mac
            || c.expiry <= now
            || b[..6] != self.mac
            || !c.allow_at(b.len(), now)
            || ip.hop_limit() == 0
        {
            return;
        }
        c.window_rx += b.len() as u64;
        if dst == self.gateway && ip.next_header() == IpProtocol::Icmp && data.first() == Some(&8) {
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
        if ip.hop_limit() < 2
            || (dst.octets()[..3] == self.gateway.octets()[..3] && !relay_dns)
            || dst.is_multicast()
            || dst.is_broadcast()
            || dst.is_unspecified()
            || dst.is_link_local()
            || (dst == self.wan.ip || dst.is_loopback())
                && !(cfg!(test) && self.wan.ip.is_loopback() && dst.is_loopback())
        {
            return;
        }
        let upstream = |dest: Addr| {
            if relay_dns {
                Addr::new(self.pool.dns, 53)
            } else {
                dest
            }
        };
        let flow = |protocol, a, b| Flow {
            protocol,
            source: Addr::new(src, a),
            destination: Addr::new(dst, b),
        };
        if let Some(u) = udp {
            let k = flow(Protocol::Udp, u.src_port(), u.dst_port());
            if !self.udp.contains_key(&k) && self.udp.len() < 1024 {
                let Ok(s) = self.wan.socket(Type::DGRAM) else {
                    return;
                };
                if s.connect(&upstream(k.destination).into()).is_err() {
                    return;
                }
                self.udp.insert(k, (s.into(), now));
            }
            if let Some((s, t)) = self.udp.get_mut(&k) {
                if s.send(u.payload()).is_ok() {
                    self.stats.udp_sent += 1;
                    *t = now;
                }
            }
        } else if ip.next_header() == IpProtocol::Tcp {
            let Ok(t) = TcpPacket::new_checked(data) else {
                return;
            };
            let k = flow(Protocol::Tcp, t.src_port(), t.dst_port());
            if !self.tcp.contains_key(&k) {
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
                let Ok(s) = self.wan.socket(Type::STREAM) else {
                    return;
                };
                if let Err(e) = s.connect(&upstream(k.destination).into())
                    && !matches!(e.raw_os_error(), Some(10035 | 115 | 36))
                {
                    return;
                }

                let mut local = endpoint();
                if local.listen((dst, t.dst_port())).is_err() {
                    return;
                }
                self.tcp.insert(
                    k,
                    Stream {
                        handle: self.set.add(local),
                        wan: s.into(),
                        started: now,
                        connected: false,
                        fin: false,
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
            for c in self.clients.values_mut() {
                let elapsed = now
                    .saturating_duration_since(c.rate_at)
                    .as_secs_f64()
                    .max(0.001);
                c.rx_bps = ((c.window_rx as f64 / elapsed).min(u32::MAX as f64)) as u32;
                c.tx_bps = ((c.window_tx as f64 / elapsed).min(u32::MAX as f64)) as u32;
                c.window_rx = 0;
                c.window_tx = 0;
                c.rate_at = now;
            }
            while let Some(mac) = self
                .clients
                .values()
                .find(|c| c.expiry <= now)
                .map(|c| c.mac)
            {
                self.remove(mac)
            }
        }
        self.tcp.retain(|_, v| {
            let s = self.set.get_mut::<tcp::Socket>(v.handle);
            if !s.is_open() || s.is_listening() {
                self.set.remove(v.handle);
                return false;
            }
            if v.pump(s, &mut self.stats).is_err() {
                self.stats.tcp_errors += 1;
                s.abort()
            }
            true
        });
        // smoltcp emits at most one segment per socket per egress pass.
        // Drain the ready window without waiting for another ACK or timer tick.
        let time = Tick::from_millis(now.saturating_duration_since(self.start).as_millis() as i64);
        let budget = MAX_FRAMES_PER_TICK.saturating_sub(self.frames.len());
        let tcp_budget = if self.udp.is_empty() {
            budget
        } else {
            budget.saturating_sub(4)
        };
        self.link.tx_limit = Some(tcp_budget);
        while self.link.output.len() < tcp_budget {
            let before = self.link.output.len();
            self.iface.poll_egress(time, &mut self.link, &mut self.set);
            if self.link.output.len() == before {
                break;
            }
        }
        if !self.udp.is_empty() {
            let mut buf = [0; 1473];
            self.udp.retain(|k, (s, t)| {
                for _ in 0..budget.saturating_sub(self.link.output.len()).min(24) {
                    let Ok(n) = s.recv(&mut buf) else { break };
                    if n <= 1472 {
                        self.stats.udp_replies += 1;
                        *t = now;
                        self.link.output.push(datagram_frame(
                            k.destination,
                            k.source,
                            &buf[..n],
                            &mut self.link.pool,
                        ));
                    }
                }
                now.saturating_duration_since(*t) < Duration::from_secs(120)
            });
        }
        for mut frame in self.link.output.drain(..) {
            let dst = Ipv4Packet::new_unchecked(&frame[ETH_HDR..]).dst_addr();
            if let Some(c) = self.clients.get_mut(&dst)
                && c.allow_at(frame.len(), now)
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

    #[test]
    #[ignore = "Requires a real IPv4 uplink and permission to query Cloudflare"]
    fn internet_uplink() {
        let mut g = router();
        g.wan = Uplink {
            ip: std::env::var("HOTSOUL_IP").unwrap().parse().unwrap(),
            index: std::env::var("HOTSOUL_IF").unwrap().parse().unwrap(),
        };
        let remote = Ip::new(1, 1, 1, 1);
        let q=b"\x14\x21\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        g.input(&ethernet(
            AP,
            PHONE,
            0x800,
            &datagram(Addr::new(IP, 54321), Addr::new(remote, 53), q),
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
