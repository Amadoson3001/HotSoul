//! Platform-free HotSoul networking logic. The self-check never opens a socket.
pub mod corporate;
pub mod gateway;
pub mod lease;
pub mod nat;

use lease::{Leases, Pool};
use nat::{Flow, Nat, Protocol};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Instant,
};

/// Exercise the DHCP exchange and translation table entirely in memory.
pub fn self_check() -> Option<&'static str> {
    let mut leases = Leases::default();
    let pool = Pool::parse("40", "60", "2", "192.0.2.53").ok()?;
    let gateway = Ipv4Addr::new(192, 168, 50, 1);
    let mut msg = vec![0; 236];
    msg[..3].copy_from_slice(&[1, 1, 6]);
    msg[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    msg.extend([99, 130, 83, 99, 53, 1, 1, 255]);
    let offer = leases.reply(&msg, gateway, pool)?;
    let addr = <[u8; 4]>::try_from(&offer[16..20]).ok()?;
    msg[242] = 3;
    msg.pop();
    msg.extend([50, 4]);
    msg.extend(addr);
    msg.push(255);
    let ack = leases.reply(&msg, gateway, pool)?;
    if ack[242] != 5 || ack[16..20] != addr {
        return None;
    }

    let mut table = Nat::new(Ipv4Addr::new(198, 51, 100, 5), 50000, 50010)?;
    let now = Instant::now();
    for protocol in [Protocol::Tcp, Protocol::Udp] {
        let client = Flow {
            protocol,
            source: SocketAddrV4::new(addr.into(), 49152),
            destination: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 2), 443),
        };
        let mapped = table.outbound(client, now)?;
        if mapped.source == client.source
            || table.inbound(mapped.reversed(), now)? != client.reversed()
        {
            return None;
        }
    }
    Some(
        "Offline DHCP offer/ack and TCP/UDP translation table checks passed. No live traffic tested.",
    )
}

#[test]
fn offline_exchange() {
    assert!(self_check().is_some());
}
