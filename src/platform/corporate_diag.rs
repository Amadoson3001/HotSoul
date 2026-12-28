//! Active corporate connectivity checks. Only administrator-configured DNS
//! servers and domain controllers are contacted; no network-wide scans.
use super::adapter;
use hotsoul_core::corporate::{CorporateConfig, CorporateDiagnosticReport, dns};
use hotsoul_core::gateway::Uplink;
use std::{
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

fn dns_check(servers: &[Ipv4Addr], source: Uplink, domain: &str) -> (bool, bool) {
    let Some(query) = dns::build_srv_query(domain, 0x4a21) else {
        return (false, false);
    };
    let mut reachable = false;
    let mut discovered = false;
    for &server in servers.iter().take(3) {
        let Ok(socket) = source.bound_socket(socket2::Type::DGRAM) else {
            continue;
        };
        let socket = UdpSocket::from(socket);
        if socket
            .set_read_timeout(Some(Duration::from_millis(450)))
            .is_err()
            || socket
                .set_write_timeout(Some(Duration::from_millis(200)))
                .is_err()
        {
            continue;
        }
        if socket.connect(SocketAddr::from((server, 53))).is_err() {
            continue;
        }
        if socket.send(&query).is_err() {
            continue;
        }
        let mut buf = [0u8; 1024];
        let Ok(n) = socket.recv(&mut buf) else {
            continue;
        };
        let Some(has_srv) = dns::validate_srv_response(&buf[..n], &query) else {
            continue;
        };
        reachable = true;
        if has_srv {
            discovered = true;
            break;
        }
    }
    (reachable, discovered)
}

fn dc_reachable(address: Ipv4Addr, source: Uplink) -> bool {
    // LDAP is the primary directory service; fall back to SMB/SYSVOL when a
    // DC firewall permits only file services on the probe interface.
    [389u16, 445, 88].into_iter().any(|port| {
        let Ok(socket) = source.bound_socket(socket2::Type::STREAM) else {
            return false;
        };
        socket
            .connect_timeout(
                &SocketAddr::from((address, port)).into(),
                Duration::from_millis(220),
            )
            .is_ok()
    })
}

pub fn check(
    config: &CorporateConfig,
    source: &adapter::Source,
    gateway: Option<Ipv4Addr>,
    active: bool,
    enforced: bool,
    counts: (usize, usize, usize),
) -> CorporateDiagnosticReport {
    let config_valid = config.validate().is_ok()
        && gateway.is_none_or(|gateway| config.validate_for_gateway(gateway).is_ok());
    let upstream_ready = source.index != 0
        && adapter::sources().into_iter().any(|live| {
            live.id == source.id && live.ipv4 == source.ipv4 && live.index == source.index
        });
    let uplink = Uplink {
        ip: source.ipv4,
        index: source.index,
    };
    let conflicting_dns_listeners = [adapter::listeners(53), adapter::tcp_listeners(53)]
        .into_iter()
        .any(|result| {
            result
                .map(|listeners| {
                    listeners
                        .iter()
                        .any(|ip| ip.is_unspecified() || gateway == Some(*ip))
                })
                .unwrap_or(false)
        });
    let overlapping_subnets = config.validate().is_err()
        || gateway.is_some_and(|gateway| config.validate_for_gateway(gateway).is_err());
    let (corporate_dns_reachable, domain_discovery) = if config_valid && upstream_ready {
        dns_check(&config.dns_servers, uplink, &config.domain)
    } else {
        (false, false)
    };
    let started = Instant::now();
    let mut domain_controllers_available = 0usize;
    if config_valid && upstream_ready {
        for controller in config.domain_controllers.iter().take(8) {
            if started.elapsed() > Duration::from_secs(3) {
                break;
            }
            if dc_reachable(*controller, uplink) {
                domain_controllers_available += 1;
            }
        }
    }
    CorporateDiagnosticReport {
        config_valid,
        router_running: active,
        upstream_ready,
        conflicting_dns_listeners,
        overlapping_subnets,
        corporate_dns_reachable,
        domain_discovery,
        domain_controllers_available,
        guard_installed: active && enforced,
        corporate_devices: counts.0,
        internet_only_devices: counts.1,
        blocked_devices: counts.2,
    }
}
