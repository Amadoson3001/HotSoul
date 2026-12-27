//! In-memory IPv4 address and port translation model for offline tests.
//! No adapter, packet capture, OS routes, or network privileges are involved.
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Flow {
    pub protocol: Protocol,
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
}

impl Flow {
    pub fn reversed(self) -> Self {
        Self {
            source: self.destination,
            destination: self.source,
            ..self
        }
    }
}

struct Binding {
    public: SocketAddrV4,
    expires: Instant,
}

/// One table per simulated upstream. Returning traffic must match the peer,
/// translated destination and transport protocol of an existing flow.
pub struct Nat {
    address: Ipv4Addr,
    first: u16,
    last: u16,
    cursor: u16,
    outgoing: HashMap<Flow, Binding>,
    incoming: HashMap<Flow, Flow>,
    next_cleanup: Instant,
}

impl Nat {
    pub fn new(address: Ipv4Addr, first: u16, last: u16) -> Option<Self> {
        if first == 0
            || last < first
            || address.is_unspecified()
            || address.is_multicast()
            || address.is_broadcast()
            || address.is_loopback()
        {
            return None;
        }
        let now = Instant::now();
        Some(Self {
            address,
            first,
            last,
            cursor: first,
            outgoing: HashMap::new(),
            incoming: HashMap::new(),
            next_cleanup: now + Duration::from_secs(1),
        })
    }

    fn timeout(protocol: Protocol) -> Duration {
        Duration::from_secs(match protocol {
            Protocol::Tcp => 7200,
            Protocol::Udp => 120,
        })
    }

    pub fn expire(&mut self, now: Instant) {
        self.outgoing.retain(|flow, binding| {
            if binding.expires > now {
                return true;
            }
            let translated = Flow {
                source: binding.public,
                ..*flow
            };
            self.incoming.remove(&translated.reversed());
            false
        });
        self.next_cleanup = now + Duration::from_secs(1);
    }

    pub fn outbound(&mut self, flow: Flow, now: Instant) -> Option<Flow> {
        if !flow.source.ip().is_private()
            || flow.source.port() == 0
            || flow.destination.port() == 0
            || flow.destination.ip().is_multicast()
            || flow.destination.ip().is_broadcast()
            || flow.destination.ip().is_loopback()
            || flow.destination.ip().is_unspecified()
        {
            return None;
        }
        if now >= self.next_cleanup {
            self.expire(now);
        }
        let expires = now + Self::timeout(flow.protocol);
        if let Some(binding) = self.outgoing.get_mut(&flow) {
            if binding.expires > now {
                binding.expires = expires;
                return Some(Flow {
                    source: binding.public,
                    ..flow
                });
            }
            self.expire(now);
        }
        let capacity = usize::from(self.last - self.first) + 1;
        if self.outgoing.len() >= capacity {
            self.expire(now);
        }
        if self.outgoing.len() >= capacity {
            return None;
        }
        for _ in 0..capacity {
            let public = SocketAddrV4::new(self.address, self.cursor);
            self.cursor = if self.cursor == self.last {
                self.first
            } else {
                self.cursor + 1
            };
            let translated = Flow {
                source: public,
                ..flow
            };
            let reply = translated.reversed();
            if self.incoming.contains_key(&reply) {
                continue;
            }
            self.incoming.insert(reply, flow);
            self.outgoing.insert(flow, Binding { public, expires });
            return Some(translated);
        }
        None
    }

    pub fn inbound(&mut self, reply: Flow, now: Instant) -> Option<Flow> {
        let original = *self.incoming.get(&reply)?;
        let entry = self.outgoing.get_mut(&original)?;
        if entry.expires <= now {
            self.outgoing.remove(&original);
            self.incoming.remove(&reply);
            return None;
        }
        entry.expires = now + Self::timeout(original.protocol);
        Some(original.reversed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example(client: u8, protocol: Protocol) -> Flow {
        Flow {
            source: SocketAddrV4::new(Ipv4Addr::new(192, 168, 50, client), 51515),
            destination: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 443),
            protocol,
        }
    }
    #[test]
    fn two_clients_same_port_and_peer() {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let mut table = Nat::new(Ipv4Addr::new(192, 0, 2, 8), 65534, 65535).unwrap();
            let now = Instant::now();
            let a = example(10, protocol);
            let b = example(11, protocol);
            let x = table.outbound(a, now).unwrap();
            let y = table.outbound(b, now).unwrap();
            assert_ne!(x.source, y.source);
            assert_eq!(table.outbound(a, now), Some(x));
            assert_eq!(table.inbound(y.reversed(), now), Some(b.reversed()));
            assert_eq!(table.inbound(x.reversed(), now), Some(a.reversed()));
            assert!(table.outbound(example(12, protocol), now).is_none());
        }
    }
    #[test]
    fn reject_unmatched_and_expired_replies() {
        let mut table = Nat::new(Ipv4Addr::new(198, 51, 100, 1), 50000, 50000).unwrap();
        let now = Instant::now();
        let reply = table
            .outbound(example(10, Protocol::Udp), now)
            .unwrap()
            .reversed();
        let mut other = reply;
        other.source.set_port(80);
        assert!(table.inbound(other, now).is_none());
        assert!(
            table
                .inbound(
                    Flow {
                        protocol: Protocol::Tcp,
                        ..reply
                    },
                    now
                )
                .is_none()
        );
        let later = now + Duration::from_secs(121);
        assert!(table.inbound(reply, later).is_none());
        assert!(table.outbound(example(11, Protocol::Udp), later).is_some());
    }
}
