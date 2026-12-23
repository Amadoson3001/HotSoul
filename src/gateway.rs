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
struct Link {
    input: Option<Vec<u8>>,
    output: Vec<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, n: usize, f: F) -> R {
        let mut b = vec![0; n];
        let r = f(&mut b);
        self.0.push(b);
        r
    }
}
impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> phy::DeviceCapabilities {
        let mut c = phy::DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1500;
        c
    }
    fn receive(&mut self, _: Tick) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.input.take()?), Tx(&mut self.output)))
    }
    fn transmit(&mut self, _: Tick) -> Option<Tx<'_>> {
        Some(Tx(&mut self.output))
    }
}
fn stack(ip: Ip) -> (Interface, Link) {
    let mut link = Link::default();
    let mut cfg = Config::new(HardwareAddress::Ip);
    use std::hash::{BuildHasher, RandomState};
    cfg.random_seed = RandomState::new().hash_one(ip);
    let mut iface = Interface::new(cfg, &mut link, Tick::ZERO);
    iface.update_ip_addrs(|a| a.push(IpCidr::new(ip.into(), 24)).unwrap());
    iface.routes_mut().add_default_ipv4_route(GW).unwrap();
    iface.set_any_ip(ip == GW);
    (iface, link)
}
fn endpoint() -> tcp::Socket<'static> {
    let mut s = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 32768]),
        tcp::SocketBuffer::new(vec![0; 32768]),
    );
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
    fn pump(&mut self, s: &mut tcp::Socket) -> io::Result<()> {
        if !self.connected {
            if let Some(e) = self.wan.take_error()? {
                return Err(e);
            }
            if self.wan.peer_addr().is_err() {
                if self.started.elapsed() > Duration::from_secs(12) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                return Ok(());
            }
            self.connected = true;
        }
        if s.can_recv() {
            s.recv(|buf| transfer(self.wan.write(buf))).unwrap()?;
        }
        if matches!(s.state(), tcp::State::CloseWait | tcp::State::LastAck)
            && !s.can_recv()
            && !self.fin
        {
            self.wan.shutdown(Shutdown::Write)?;
            self.fin = true;
        }
        if s.can_send() {
            let eof = s
                .send(|buf| {
                    let r = self.wan.read(buf);
                    let eof = matches!(r, Ok(0));
                    let (n, status) = transfer(r);
                    (n, status.map(|_| eof))
                })
                .unwrap()?;
            if eof {
                s.close()
            }
        }
        Ok(())
    }
}
fn transfer(r: io::Result<usize>) -> (usize, io::Result<()>) {
    match r {
        Ok(n) => (n, Ok(())),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => (0, Ok(())),
        Err(e) => (0, Err(e)),
    }
}
struct Client {
    mac: Mac,
    expiry: Instant,
    rate: i32,
    credit: f64,
    last: Instant,
}
impl Client {
    fn allow(&mut self, n: usize) -> bool {
        if self.rate <= 0 {
            return self.rate == 0;
        }
        let speed = self.rate as f64 * 125000.;
        self.credit = (self.credit + self.last.elapsed().as_secs_f64() * speed).min(speed * 0.1);
        self.last = Instant::now();
        if self.credit < n as f64 {
            return false;
        }
        self.credit -= n as f64;
        true
    }
}
pub struct Gateway {
    mac: Mac,
    wan: Uplink,
    pool: Pool,
    leases: Leases,
    policies: HashMap<Mac, i32>,
    clients: HashMap<Ip, Client>,
    udp: HashMap<Flow, (UdpSocket, Instant)>,
    tcp: HashMap<Flow, Stream>,
    iface: Interface,
    link: Link,
    set: SocketSet<'static>,
    start: Instant,
    frames: Vec<Vec<u8>>,
}
fn ethernet(dst: Mac, src: Mac, kind: u16, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(14 + data.len());
    b.extend(dst);
    b.extend(src);
    b.extend(kind.to_be_bytes());
    b.extend(data);
    b
}
fn datagram(src: Addr, dst: Addr, data: &[u8]) -> Vec<u8> {
    let n = 28 + data.len();
    let mut b = vec![0; n];
    b[0] = 0x45;
    let mut ip = Ipv4Packet::new_unchecked(&mut b[..]);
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
    b
}
impl Gateway {
    pub fn new(mac: Mac, wan: Uplink, pool: Pool) -> Self {
        let (iface, link) = stack(GW);
        Self {
            mac,
            wan,
            pool,
            leases: Leases::default(),
            policies: HashMap::new(),
            clients: HashMap::new(),
            udp: HashMap::new(),
            tcp: HashMap::new(),
            iface,
            link,
            set: SocketSet::new(vec![]),
            start: Instant::now(),
            frames: vec![],
        }
    }
    pub fn clients(&self) -> impl Iterator<Item = (Mac, Ip, i32)> + '_ {
        self.clients.iter().map(|(ip, c)| (c.mac, *ip, c.rate))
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
    fn dhcp(&mut self, mac: Mac, b: &[u8]) {
        if b.get(28..34) != Some(&mac[..]) {
            return;
        }
        let reply = self.leases.reply(b, GW, self.pool);
        if !self.leases.contains(mac) {
            self.remove(mac)
        }
        let Some(r) = reply else { return };
        if r[242] == 5 {
            let ip = Ip::new(r[16], r[17], r[18], r[19]);
            let expiry = Instant::now() + Duration::from_secs((self.pool.hours * 3600) as u64);
            if let Some(c) = self.clients.get_mut(&ip).filter(|c| c.mac == mac) {
                c.expiry = expiry
            } else {
                self.remove(mac);
                self.clear(ip);
                self.clients.insert(
                    ip,
                    Client {
                        mac,
                        expiry,
                        rate: self.policies.get(&mac).copied().unwrap_or(0),
                        credit: 0.,
                        last: Instant::now(),
                    },
                );
            }
        }
        self.frames.push(ethernet(
            [255; 6],
            self.mac,
            0x800,
            &datagram(Addr::new(GW, 67), Addr::new(Ip::BROADCAST, 68), &r),
        ));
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
                && b[38..42] == GW.octets()
            {
                let mut a = vec![0, 1, 8, 0, 6, 4, 0, 2];
                a.extend(self.mac);
                a.extend(GW.octets());
                a.extend(&b[22..32]);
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
            if u.src_port() == 68 && u.dst_port() == 67 && (dst == GW || dst.is_broadcast()) {
                self.dhcp(mac, u.payload());
                return;
            }
            Some(u)
        } else {
            None
        };
        let Some(c) = self.clients.get_mut(&src) else {
            return;
        };
        if c.mac != mac
            || c.expiry <= Instant::now()
            || b[..6] != self.mac
            || !c.allow(b.len())
            || ip.hop_limit() < 2
        {
            return;
        }
        if dst.octets()[..3] == GW.octets()[..3]
            || dst.is_multicast()
            || dst.is_broadcast()
            || dst.is_unspecified()
            || dst.is_link_local()
            || (dst == self.wan.ip || dst.is_loopback())
                && !(cfg!(test) && self.wan.ip.is_loopback() && dst.is_loopback())
        {
            return;
        }
        let flow = |protocol, a, b| Flow {
            protocol,
            source: Addr::new(src, a),
            destination: Addr::new(dst, b),
        };
        if let Some(u) = udp {
            let k = flow(Protocol::Udp, u.src_port(), u.dst_port());
            if !self.udp.contains_key(&k) && self.udp.len() < 512 {
                let Ok(s) = self.wan.socket(Type::DGRAM) else {
                    return;
                };
                if s.connect(&k.destination.into()).is_err() {
                    return;
                }
                self.udp.insert(k, (s.into(), Instant::now()));
            }
            if let Some((s, t)) = self.udp.get_mut(&k) {
                if s.send(u.payload()).is_ok() {
                    *t = Instant::now()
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
                    || self.tcp.len() >= 256
                    || !t.verify_checksum(&src.into(), &dst.into())
                {
                    return;
                }
                let Ok(s) = self.wan.socket(Type::STREAM) else {
                    return;
                };
                if let Err(e) = s.connect(&k.destination.into())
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
                        started: Instant::now(),
                        connected: false,
                        fin: false,
                    },
                );
            }
            self.link.input = Some(b[14..14 + ip.total_len() as usize].to_vec());
            self.poll();
        }
    }
    fn poll(&mut self) {
        self.iface.poll(
            Tick::from_millis(self.start.elapsed().as_millis() as i64),
            &mut self.link,
            &mut self.set,
        );
    }
    pub fn busy(&self) -> bool {
        !self.tcp.is_empty() || !self.udp.is_empty()
    }
    pub fn tick(&mut self) -> Vec<Vec<u8>> {
        while let Some(mac) = self
            .clients
            .values()
            .find(|c| c.expiry <= Instant::now())
            .map(|c| c.mac)
        {
            self.remove(mac)
        }
        self.tcp.retain(|_, v| {
            let s = self.set.get_mut::<tcp::Socket>(v.handle);
            if !s.is_open() || s.is_listening() {
                self.set.remove(v.handle);
                return false;
            }
            if v.pump(s).is_err() {
                s.abort()
            }
            true
        });
        self.poll();
        let mut buf = [0; 1473];
        self.udp.retain(|k, (s, t)| {
            for _ in 0..16 {
                let Ok(n) = s.recv(&mut buf) else { break };
                if n <= 1472 {
                    *t = Instant::now();
                    self.link
                        .output
                        .push(datagram(k.destination, k.source, &buf[..n]));
                }
            }
            t.elapsed() < Duration::from_secs(120)
        });
        for pkt in self.link.output.drain(..) {
            let dst = Ipv4Packet::new_unchecked(&pkt[..]).dst_addr();
            if let Some(c) = self.clients.get_mut(&dst)
                && c.allow(pkt.len() + 14)
            {
                self.frames.push(ethernet(c.mac, self.mac, 0x800, &pkt));
            }
        }
        std::mem::take(&mut self.frames)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const AP: Mac = [2, 1, 2, 3, 4, 5];
    const PHONE: Mac = [2, 6, 7, 8, 9, 10];
    const IP: Ip = Ip::new(192, 168, 213, 10);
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
        }
        g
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
        let (mut iface, mut link) = stack(IP);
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
            for p in link.output.drain(..) {
                g.input(&ethernet(AP, PHONE, 0x800, &p))
            }
            for p in g.tick() {
                link.input = Some(p[14..].to_vec());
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
}
