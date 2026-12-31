//! Active corporate connectivity checks. Only administrator-configured DNS
//! servers and domain controllers are contacted; no network-wide scans.
use super::adapter;
use hotsoul_core::corporate::{CorporateConfig, CorporateDiagnosticReport, dns};
use hotsoul_core::gateway::Uplink;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

fn dns_io_error(error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "timed out".into(),
        io::ErrorKind::ConnectionRefused => "port 53 unreachable".into(),
        io::ErrorKind::AddrNotAvailable => "no route from selected adapter".into(),
        io::ErrorKind::PermissionDenied => "blocked by Windows".into(),
        io::ErrorKind::ConnectionReset => "connection reset by DNS server".into(),
        _ => format!("network error ({})", error.kind()),
    }
}

fn exchange_query(source: Uplink, server: Ipv4Addr, query: &[u8]) -> Result<Vec<u8>, String> {
    let socket = source
        .bound_socket(socket2::Type::DGRAM)
        .map_err(|e| dns_io_error(&e))?;
    let socket = UdpSocket::from(socket);
    socket
        .set_read_timeout(Some(Duration::from_millis(450)))
        .map_err(|e| dns_io_error(&e))?;
    socket
        .set_write_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| dns_io_error(&e))?;
    socket
        .connect(SocketAddr::from((server, 53)))
        .map_err(|e| dns_io_error(&e))?;
    socket.send(query).map_err(|e| dns_io_error(&e))?;
    let mut buf = [0u8; 1024];
    let n = socket.recv(&mut buf).map_err(|e| dns_io_error(&e))?;
    Ok(buf[..n].to_vec())
}

fn dns_check(servers: &[Ipv4Addr], source: Uplink, domain: &str) -> (bool, bool, String) {
    let Some(query) = dns::build_srv_query(domain, 0x4a21) else {
        return (false, false, "invalid domain name for DNS lookup".into());
    };
    let mut reachable = false;
    let mut discovered = false;
    let mut last_error = String::new();
    for &server in servers.iter().take(3) {
        let response = match exchange_query(source, server, &query) {
            Ok(response) => response,
            Err(error) => {
                last_error = error;
                continue;
            }
        };
        match dns::validate_srv_response(&response, &query) {
            Some(has_srv) => {
                reachable = true;
                if has_srv {
                    discovered = true;
                    last_error.clear();
                    break;
                }
                if let Some(summary) = dns::parse_response_summary(&response)
                    && summary.rcode != 0
                {
                    last_error = dns::rcode_label(summary.rcode).into();
                } else {
                    last_error = "no LDAP SRV record returned".into();
                }
            }
            None => {
                if let Some(summary) = dns::parse_response_summary(&response)
                    && summary.rcode != 0
                {
                    reachable = true;
                    last_error = dns::rcode_label(summary.rcode).into();
                } else {
                    last_error = "invalid or truncated DNS response".into();
                }
            }
        }
    }
    if discovered {
        last_error.clear();
    }
    (reachable, discovered, last_error)
}

fn srv_targets(source: Uplink, servers: &[Ipv4Addr], name: &str) -> Vec<String> {
    let Some(query) = dns::build_query(name, 33, 0x5d11) else {
        return Vec::new();
    };
    for &server in servers.iter().take(3) {
        let Ok(response) = exchange_query(source, server, &query) else {
            continue;
        };
        if let Some(targets) = dns::parse_srv_targets(&response, &query)
            && !targets.is_empty()
        {
            return targets;
        }
    }
    Vec::new()
}

/// Discover domain controller IPv4 addresses from the configured corporate
/// DNS servers using AD SRV records (`_ldap._tcp.dc._msdcs.<domain>`, then
/// `_ldap._tcp.<domain>`) and resolve each target's A record.
pub(crate) fn discover_domain_controllers(
    domain: &str,
    servers: &[Ipv4Addr],
    source: Uplink,
) -> Vec<Ipv4Addr> {
    let domain = domain.trim().trim_matches('.').to_ascii_lowercase();
    if domain.is_empty() || servers.is_empty() {
        return Vec::new();
    }
    let mut targets = Vec::new();
    for name in [
        format!("_ldap._tcp.dc._msdcs.{domain}"),
        format!("_ldap._tcp.{domain}"),
    ] {
        targets = srv_targets(source, servers, &name);
        if !targets.is_empty() {
            break;
        }
    }
    let mut out = Vec::new();
    for (index, target) in targets.into_iter().take(8).enumerate() {
        let Some(query) = dns::build_query(&target, 1, 0x5d20 + index as u16) else {
            continue;
        };
        for &server in servers.iter().take(3) {
            let Ok(response) = exchange_query(source, server, &query) else {
                continue;
            };
            let Some(addresses) = dns::parse_a_addresses(&response, &query) else {
                continue;
            };
            for address in addresses {
                if !address.is_unspecified()
                    && !address.is_loopback()
                    && !address.is_multicast()
                    && !address.is_broadcast()
                    && !address.is_link_local()
                    && !out.contains(&address)
                {
                    out.push(address);
                }
            }
            if !out.is_empty() {
                break;
            }
        }
        if out.len() >= 8 {
            break;
        }
    }
    out.truncate(8);
    out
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
    let effective_gateway = gateway.unwrap_or(hotsoul_core::gateway::GW);
    let config_valid =
        config.validate().is_ok() && config.validate_for_gateway(effective_gateway).is_ok();
    let sources = adapter::sources();
    let upstream_ready = source.index != 0
        && sources.iter().any(|live| {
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
                        .any(|ip| ip.is_unspecified() || *ip == effective_gateway)
                })
                .unwrap_or(false)
        });
    let overlapping_subnets =
        config.has_internal_overlap() || config.has_gateway_overlap(effective_gateway);
    let (corporate_dns_reachable, domain_discovery, dns_error) = if config_valid && upstream_ready {
        dns_check(&config.dns_servers, uplink, &config.domain)
    } else {
        (false, false, String::new())
    };
    let saved_rules_rejected =
        config.validate().is_ok() && super::policies::CorporateRules::load(&config.domain).is_err();
    let ethernet_with_warp = source.kind == adapter::SourceKind::Ethernet
        && sources.iter().any(|s| s.kind == adapter::SourceKind::Warp);
    let route_warning = upstream_ready
        && adapter::verify_uplink_route(source.index, source.ipv4).warning_for(ethernet_with_warp);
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
        dns_error,
        saved_rules_rejected,
        route_warning,
        domain_discovery,
        domain_controllers_available,
        guard_installed: active && enforced,
        corporate_devices: counts.0,
        internet_only_devices: counts.1,
        blocked_devices: counts.2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_io_errors_are_actionable() {
        for (kind, expected) in [
            (io::ErrorKind::TimedOut, "timed out"),
            (io::ErrorKind::WouldBlock, "timed out"),
            (io::ErrorKind::ConnectionRefused, "port 53 unreachable"),
            (
                io::ErrorKind::AddrNotAvailable,
                "no route from selected adapter",
            ),
            (io::ErrorKind::PermissionDenied, "blocked by Windows"),
            (io::ErrorKind::ConnectionReset, "reset"),
        ] {
            let message = dns_io_error(&io::Error::from(kind));
            assert!(message.contains(expected), "{kind:?}: {message}");
        }
        assert!(dns_io_error(&io::Error::from(io::ErrorKind::Other)).contains("network error"));
    }
}
