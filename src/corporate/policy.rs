//! Central destination access policy shared by the forwarding engine.
use super::config::{CorporateAccess, CorporateConfig, Ipv4Network, is_public_unicast};
use crate::nat::Protocol;
use std::net::Ipv4Addr;

/// Blocking remains a separate overriding state in the existing device policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceLevel {
    Blocked,
    InternetOnly,
    Corporate,
}

impl From<(bool, CorporateAccess)> for DeviceLevel {
    fn from((blocked, access): (bool, CorporateAccess)) -> Self {
        match (blocked, access) {
            (true, _) => Self::Blocked,
            (false, CorporateAccess::InternetOnly) => Self::InternetOnly,
            (false, CorporateAccess::Corporate) => Self::Corporate,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyContext {
    pub gateway: Ipv4Addr,
    pub upstream: Ipv4Addr,
    pub hotspot: Ipv4Network,
}

impl PolicyContext {
    pub fn new(gateway: Ipv4Addr, upstream: Ipv4Addr) -> Option<Self> {
        let hotspot = Ipv4Network::new(gateway, 24)?;
        Some(Self {
            gateway,
            upstream,
            hotspot,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    Blocked,
    InvalidDestination,
    HostManagement,
    LinkLocal,
    LocalSubnet,
    ProtectedNetwork,
    PrivateNetwork,
    CorporateResource,
    UnapprovedCorporate,
    DnsPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(DenyReason),
}

fn is_internal(address: Ipv4Addr) -> bool {
    !is_public_unicast(address)
}

fn ad_service_allowed(config: &CorporateConfig, protocol: Protocol, port: u16) -> bool {
    match (port, protocol) {
        (53, Protocol::Tcp | Protocol::Udp)
        | (88, Protocol::Tcp | Protocol::Udp)
        | (123, Protocol::Udp)
        | (135, Protocol::Tcp)
        | (389, Protocol::Tcp | Protocol::Udp)
        | (445, Protocol::Tcp)
        | (464, Protocol::Tcp | Protocol::Udp)
        | (636, Protocol::Tcp)
        | (3268, Protocol::Tcp)
        | (3269, Protocol::Tcp) => true,
        (port, Protocol::Tcp)
            if port >= config.dynamic_rpc_start && port <= config.dynamic_rpc_end =>
        {
            true
        }
        _ => false,
    }
}

fn approved(config: &CorporateConfig, address: Ipv4Addr, port: u16) -> bool {
    config
        .approved_resources
        .iter()
        .any(|resource| resource.network.contains(address) && resource.allows_port(port))
}

fn is_approved_resource_address(config: &CorporateConfig, address: Ipv4Addr) -> bool {
    config
        .approved_resources
        .iter()
        .any(|resource| resource.network.contains(address))
}

fn is_corporate_dns(config: &CorporateConfig, address: Ipv4Addr) -> bool {
    config.dns_servers.contains(&address)
}

fn is_domain_controller(config: &CorporateConfig, address: Ipv4Addr) -> bool {
    config.domain_controllers.contains(&address)
}

/// Evaluate one outbound client packet against the centralized policy.
///
/// The gateway DNS relay is handled before this function (it is the only
/// gateway service clients are allowed to reach). Every other destination,
/// including reused TCP/UDP flow packets, is evaluated here.
pub fn evaluate(
    config: &CorporateConfig,
    context: &PolicyContext,
    level: DeviceLevel,
    protocol: Protocol,
    destination: Ipv4Addr,
    port: u16,
) -> Decision {
    use Decision::{Allow, Deny};
    use DenyReason::*;

    if level == DeviceLevel::Blocked {
        return Deny(Blocked);
    }
    if port == 0
        || destination.is_unspecified()
        || destination.is_multicast()
        || destination.is_broadcast()
    {
        return Deny(InvalidDestination);
    }
    // The hotspot gateway only exposes the controlled DNS relay (and DHCP /
    // gateway ping handled by the engine). Other host services stay closed.
    if destination == context.gateway {
        return Deny(HostManagement);
    }
    if context.hotspot.contains(destination) {
        return Deny(LocalSubnet);
    }
    if destination == context.upstream || destination.is_loopback() {
        return Deny(HostManagement);
    }
    if destination.is_link_local() {
        return Deny(LinkLocal);
    }

    match level {
        DeviceLevel::Blocked => Deny(Blocked),
        DeviceLevel::InternetOnly => {
            if config
                .protected_networks
                .iter()
                .any(|network| network.contains(destination))
            {
                return Deny(ProtectedNetwork);
            }
            if is_corporate_dns(config, destination)
                || is_domain_controller(config, destination)
                || is_approved_resource_address(config, destination)
            {
                return Deny(CorporateResource);
            }
            if is_internal(destination) {
                return Deny(PrivateNetwork);
            }
            Allow
        }
        DeviceLevel::Corporate => {
            // Explicitly approved corporate destinations are allowed before
            // the generic protected/internal denial, but only for their ports.
            if approved(config, destination, port) {
                return Allow;
            }
            if is_corporate_dns(config, destination) && port == 53 {
                return Allow;
            }
            if is_domain_controller(config, destination)
                && ad_service_allowed(config, protocol, port)
            {
                return Allow;
            }
            if is_corporate_dns(config, destination) || is_domain_controller(config, destination) {
                return Deny(CorporateResource);
            }
            if is_approved_resource_address(config, destination)
                || config
                    .protected_networks
                    .iter()
                    .any(|network| network.contains(destination))
            {
                return Deny(UnapprovedCorporate);
            }
            if is_internal(destination) {
                return Deny(UnapprovedCorporate);
            }
            // Ordinary public internet access. Direct DNS is configurable;
            // the gateway relay always uses the corporate DNS servers for
            // corporate devices so internal names stay off public resolvers.
            if port == 53 && !config.corporate_public_dns {
                return Deny(DnsPolicy);
            }
            Allow
        }
    }
}

/// Validate a destination is an allowed corporate DNS endpoint for relay
/// selection (gateway relay bypasses the generic destination check).
pub fn is_approved_corporate_dns(config: &CorporateConfig, address: Ipv4Addr, port: u16) -> bool {
    port == 53 && is_corporate_dns(config, address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corporate::{ApprovedResource, CorporateConfig};
    use std::net::Ipv4Addr;

    fn config() -> CorporateConfig {
        CorporateConfig {
            domain: "corp.example.com".into(),
            dns_servers: vec![Ipv4Addr::new(10, 10, 0, 10)],
            domain_controllers: vec![Ipv4Addr::new(10, 10, 0, 10), Ipv4Addr::new(10, 10, 0, 11)],
            protected_networks: vec![
                "10.10.0.0/16".parse().unwrap(),
                "203.0.113.0/24".parse().unwrap(),
            ],
            internet_dns: vec![Ipv4Addr::new(1, 1, 1, 1)],
            approved_resources: vec![
                ApprovedResource::new("10.10.30.0/24".parse().unwrap(), vec![]),
                ApprovedResource::new("10.10.40.5/32".parse().unwrap(), vec![443]),
            ],
            dynamic_rpc_start: 49152,
            dynamic_rpc_end: 65535,
            default_access: CorporateAccess::InternetOnly,
            default_blocked: false,
            warp_internet: false,
            corporate_public_dns: false,
            protect_internal_networks: true,
            prevent_guest_corporate_dns: true,
            stop_on_enforcement_failure: true,
        }
    }

    fn context() -> PolicyContext {
        PolicyContext::new(
            Ipv4Addr::new(192, 168, 213, 1),
            Ipv4Addr::new(192, 168, 1, 10),
        )
        .unwrap()
    }

    #[test]
    fn internet_only_denies_corporate_and_internal_destinations() {
        let cfg = config();
        let ctx = context();
        for (ip, port, protocol) in [
            (Ipv4Addr::new(10, 10, 0, 10), 53, Protocol::Udp),
            (Ipv4Addr::new(10, 10, 0, 11), 389, Protocol::Tcp),
            (Ipv4Addr::new(10, 10, 30, 5), 445, Protocol::Tcp),
            (Ipv4Addr::new(192, 168, 1, 5), 445, Protocol::Tcp),
            (Ipv4Addr::new(169, 254, 1, 1), 53, Protocol::Udp),
            (Ipv4Addr::new(203, 0, 113, 5), 443, Protocol::Tcp),
            (Ipv4Addr::new(192, 168, 213, 1), 3389, Protocol::Tcp),
            (Ipv4Addr::new(192, 168, 1, 10), 443, Protocol::Tcp),
        ] {
            assert!(
                matches!(
                    evaluate(&cfg, &ctx, DeviceLevel::InternetOnly, protocol, ip, port),
                    Decision::Deny(_)
                ),
                "{ip}:{port}"
            );
        }
        assert_eq!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::InternetOnly,
                Protocol::Tcp,
                Ipv4Addr::new(1, 1, 1, 1),
                443
            ),
            Decision::Allow
        );
        assert_eq!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::InternetOnly,
                Protocol::Udp,
                Ipv4Addr::new(8, 8, 8, 8),
                53
            ),
            Decision::Allow
        );
    }

    #[test]
    fn corporate_access_is_limited_to_ad_and_approved_resources() {
        let cfg = config();
        let ctx = context();
        // Domain controller / DNS ports.
        for (ip, port, protocol) in [
            (Ipv4Addr::new(10, 10, 0, 10), 53, Protocol::Udp),
            (Ipv4Addr::new(10, 10, 0, 11), 88, Protocol::Tcp),
            (Ipv4Addr::new(10, 10, 0, 11), 123, Protocol::Udp),
            (Ipv4Addr::new(10, 10, 0, 11), 135, Protocol::Tcp),
            (Ipv4Addr::new(10, 10, 0, 10), 389, Protocol::Udp),
            (Ipv4Addr::new(10, 10, 0, 11), 445, Protocol::Tcp),
            (Ipv4Addr::new(10, 10, 0, 11), 464, Protocol::Tcp),
            (Ipv4Addr::new(10, 10, 0, 11), 636, Protocol::Tcp),
            (Ipv4Addr::new(10, 10, 0, 10), 3268, Protocol::Tcp),
            (Ipv4Addr::new(10, 10, 0, 11), 3269, Protocol::Tcp),
            (Ipv4Addr::new(10, 10, 0, 11), 50000, Protocol::Tcp),
        ] {
            assert_eq!(
                evaluate(&cfg, &ctx, DeviceLevel::Corporate, protocol, ip, port),
                Decision::Allow,
                "{ip}:{port}"
            );
        }
        // Service matrix protocol restrictions.
        assert!(matches!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::Corporate,
                Protocol::Tcp,
                Ipv4Addr::new(10, 10, 0, 11),
                123
            ),
            Decision::Deny(DenyReason::CorporateResource)
        ));
        assert!(matches!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::Corporate,
                Protocol::Udp,
                Ipv4Addr::new(10, 10, 0, 11),
                49152
            ),
            Decision::Deny(DenyReason::CorporateResource)
        ));
        // Approved networks and port-limited resources.
        assert_eq!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::Corporate,
                Protocol::Tcp,
                Ipv4Addr::new(10, 10, 30, 5),
                445
            ),
            Decision::Allow
        );
        assert_eq!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::Corporate,
                Protocol::Tcp,
                Ipv4Addr::new(10, 10, 40, 5),
                443
            ),
            Decision::Allow
        );
        assert!(matches!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::Corporate,
                Protocol::Tcp,
                Ipv4Addr::new(10, 10, 40, 5),
                445
            ),
            Decision::Deny(_)
        ));
        // Unapproved internal server and corporate LAN are denied.
        for ip in [
            Ipv4Addr::new(10, 10, 50, 5),
            Ipv4Addr::new(10, 11, 0, 1),
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(192, 168, 213, 20),
            Ipv4Addr::new(192, 168, 213, 1),
        ] {
            assert!(
                matches!(
                    evaluate(&cfg, &ctx, DeviceLevel::Corporate, Protocol::Tcp, ip, 445),
                    Decision::Deny(_)
                ),
                "{ip}"
            );
        }
        // Public internet works, direct public DNS is denied by default.
        assert_eq!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::Corporate,
                Protocol::Tcp,
                Ipv4Addr::new(1, 1, 1, 1),
                443
            ),
            Decision::Allow
        );
        assert!(matches!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::Corporate,
                Protocol::Udp,
                Ipv4Addr::new(1, 1, 1, 1),
                53
            ),
            Decision::Deny(DenyReason::DnsPolicy)
        ));
        let mut public_dns = cfg.clone();
        public_dns.corporate_public_dns = true;
        assert_eq!(
            evaluate(
                &public_dns,
                &ctx,
                DeviceLevel::Corporate,
                Protocol::Udp,
                Ipv4Addr::new(1, 1, 1, 1),
                53
            ),
            Decision::Allow
        );
        // Protected network with a publicly routable range is denied for both
        // guests and unapproved corporate devices.
        assert!(matches!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::Corporate,
                Protocol::Tcp,
                Ipv4Addr::new(203, 0, 113, 5),
                443
            ),
            Decision::Deny(DenyReason::UnapprovedCorporate)
        ));
    }

    #[test]
    fn public_approved_resources_are_isolated_by_address_and_port() {
        let mut cfg = config();
        cfg.approved_resources.push(ApprovedResource::new(
            "8.8.4.0/24".parse().unwrap(),
            vec![443],
        ));
        let ctx = context();
        let ip = Ipv4Addr::new(8, 8, 4, 5);
        for port in [443, 80] {
            assert_eq!(
                evaluate(
                    &cfg,
                    &ctx,
                    DeviceLevel::InternetOnly,
                    Protocol::Tcp,
                    ip,
                    port
                ),
                Decision::Deny(DenyReason::CorporateResource)
            );
        }
        assert_eq!(
            evaluate(&cfg, &ctx, DeviceLevel::Corporate, Protocol::Tcp, ip, 443),
            Decision::Allow
        );
        assert_eq!(
            evaluate(&cfg, &ctx, DeviceLevel::Corporate, Protocol::Tcp, ip, 80),
            Decision::Deny(DenyReason::UnapprovedCorporate)
        );
        assert_eq!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::InternetOnly,
                Protocol::Tcp,
                Ipv4Addr::new(8, 8, 5, 5),
                443
            ),
            Decision::Allow
        );
    }

    #[test]
    fn blocked_devices_are_denied_everywhere() {
        let cfg = config();
        let ctx = context();
        assert_eq!(
            evaluate(
                &cfg,
                &ctx,
                DeviceLevel::Blocked,
                Protocol::Tcp,
                Ipv4Addr::new(8, 8, 8, 8),
                443
            ),
            Decision::Deny(DenyReason::Blocked)
        );
    }
}
