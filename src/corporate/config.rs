//! Validated corporate network configuration and its `corporate.ini` format.
use std::{
    fmt, fs,
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    str::FromStr,
};

pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;
pub const DEFAULT_DYNAMIC_RPC_START: u16 = 49152;
pub const DEFAULT_DYNAMIC_RPC_END: u16 = 65535;

/// Explicit per-device corporate permission. Blocking is a separate override
/// handled by the existing device policy (rate `-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CorporateAccess {
    InternetOnly,
    Corporate,
}

impl CorporateAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InternetOnly => "internet_only",
            Self::Corporate => "corporate",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "internet_only" | "internet-only" | "internet" => Some(Self::InternetOnly),
            "corporate" => Some(Self::Corporate),
            _ => None,
        }
    }
}

/// A validated, canonical IPv4 CIDR network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv4Network {
    network: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Network {
    pub fn new(address: Ipv4Addr, prefix: u8) -> Option<Self> {
        if prefix > 32 {
            return None;
        }
        let mask = mask(prefix);
        Some(Self {
            network: Ipv4Addr::from(u32::from(address) & mask),
            prefix,
        })
    }

    pub fn from_host(address: Ipv4Addr, prefix: u8) -> Option<Self> {
        Self::new(address, prefix)
    }

    pub fn network(self) -> Ipv4Addr {
        self.network
    }

    pub fn prefix(self) -> u8 {
        self.prefix
    }

    pub fn contains(self, address: Ipv4Addr) -> bool {
        (u32::from(address) & mask(self.prefix)) == u32::from(self.network)
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }

    pub fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | !mask(self.prefix))
    }
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

impl fmt::Display for Ipv4Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for Ipv4Network {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = value
            .trim()
            .split_once('/')
            .ok_or_else(|| "Use CIDR notation such as 10.10.0.0/16.".to_string())?;
        let address: Ipv4Addr = address
            .parse()
            .map_err(|_| format!("Invalid IPv4 network: {value}"))?;
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("Invalid prefix length: {value}"));
        }
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("Invalid prefix length: {value}"))?;
        Self::new(address, prefix).ok_or_else(|| format!("Invalid IPv4 network: {value}"))
    }
}

/// An explicitly approved corporate destination. Empty `ports` means any port.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ApprovedResource {
    pub network: Ipv4Network,
    pub ports: Vec<u16>,
}

impl ApprovedResource {
    pub fn new(network: Ipv4Network, mut ports: Vec<u16>) -> Self {
        ports.sort_unstable();
        ports.dedup();
        Self { network, ports }
    }

    pub fn allows_port(&self, port: u16) -> bool {
        self.ports.is_empty() || self.ports.contains(&port)
    }
}

impl fmt::Display for ApprovedResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.network)?;
        if !self.ports.is_empty() {
            write!(f, "|")?;
            for (index, port) in self.ports.iter().enumerate() {
                if index > 0 {
                    write!(f, "+")?;
                }
                write!(f, "{port}")?;
            }
        }
        Ok(())
    }
}

impl FromStr for ApprovedResource {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        let (network, ports) = match value.split_once('|') {
            Some((network, ports)) => (network, Some(ports)),
            None => (value, None),
        };
        let network: Ipv4Network = network.parse()?;
        let mut out = Vec::new();
        if let Some(ports) = ports {
            for part in ports.split(['+', ':']) {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let port: u16 = part
                    .parse()
                    .map_err(|_| format!("Invalid port in approved resource: {value}"))?;
                if port == 0 {
                    return Err(format!("Port 0 is not valid in approved resource: {value}"));
                }
                out.push(port);
            }
        }
        Ok(Self::new(network, out))
    }
}

/// Validated corporate configuration. Use [`CorporateConfig::validate`] before
/// activating a configuration; deserialization already validates it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorporateConfig {
    pub domain: String,
    pub dns_servers: Vec<Ipv4Addr>,
    pub domain_controllers: Vec<Ipv4Addr>,
    pub protected_networks: Vec<Ipv4Network>,
    pub internet_dns: Vec<Ipv4Addr>,
    pub approved_resources: Vec<ApprovedResource>,
    pub dynamic_rpc_start: u16,
    pub dynamic_rpc_end: u16,
    pub default_access: CorporateAccess,
    pub default_blocked: bool,
    pub warp_internet: bool,
    pub corporate_public_dns: bool,
    pub protect_internal_networks: bool,
    pub prevent_guest_corporate_dns: bool,
    pub stop_on_enforcement_failure: bool,
}

impl Default for CorporateConfig {
    fn default() -> Self {
        Self {
            domain: String::new(),
            dns_servers: Vec::new(),
            domain_controllers: Vec::new(),
            protected_networks: Vec::new(),
            internet_dns: Vec::new(),
            approved_resources: Vec::new(),
            dynamic_rpc_start: DEFAULT_DYNAMIC_RPC_START,
            dynamic_rpc_end: DEFAULT_DYNAMIC_RPC_END,
            default_access: CorporateAccess::InternetOnly,
            default_blocked: false,
            warp_internet: false,
            corporate_public_dns: false,
            protect_internal_networks: true,
            prevent_guest_corporate_dns: true,
            stop_on_enforcement_failure: true,
        }
    }
}

pub fn normalize_domain(value: &str) -> Result<String, String> {
    let raw = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if raw.is_empty() {
        return Err("Enter the Active Directory domain name.".to_string());
    }
    if raw.len() > 253 || raw.contains("..") || raw.starts_with('.') || raw.ends_with('.') {
        return Err("Enter a valid DNS domain name.".to_string());
    }
    let labels: Vec<&str> = raw.split('.').collect();
    if labels.len() < 2 {
        return Err(
            "Use the full Active Directory DNS domain name (for example corp.example.com)."
                .to_string(),
        );
    }
    for label in labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("Enter a valid DNS domain name.".to_string());
        }
    }
    Ok(raw)
}

fn valid_unicast(address: Ipv4Addr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_broadcast()
        && !address.is_multicast()
        && !address.is_link_local()
}

fn is_cgnat(address: Ipv4Addr) -> bool {
    let value = u32::from(address);
    (value & 0xffff_c000) == 0x6440_0000 // 100.64.0.0/10
}

fn is_special_internal(address: Ipv4Addr) -> bool {
    let value = u32::from(address);
    address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_unspecified()
        || is_cgnat(address)
        || (value >> 24) == 0 // 0.0.0.0/8
        || (value >> 28) == 0x0000_000f // 240.0.0.0/4
        || (value & 0xffff_0000) == 0xc612_0000 // 198.18.0.0/15
}

/// Conservative public-unicast check used to validate internet resolvers and
/// decide which destinations are ordinary internet destinations.
pub fn is_public_unicast(address: Ipv4Addr) -> bool {
    !is_special_internal(address)
}

impl CorporateConfig {
    pub fn validate(&self) -> Result<(), String> {
        let domain = normalize_domain(&self.domain)?;
        if domain != self.domain {
            return Err("Domain name must be normalized lowercase without a trailing dot.".into());
        }
        if self.dns_servers.is_empty() {
            return Err("Add at least one corporate DNS server.".into());
        }
        if self.domain_controllers.is_empty() {
            return Err("Add at least one domain controller.".into());
        }
        if self.internet_dns.is_empty() {
            return Err("Add an internet-only DNS resolver.".into());
        }
        for (label, list) in [
            ("corporate DNS server", &self.dns_servers),
            ("domain controller", &self.domain_controllers),
        ] {
            if list.len() > 32 {
                return Err(format!("Too many {label} entries."));
            }
            for &address in list {
                if !valid_unicast(address) {
                    return Err(format!("Invalid {label} address: {address}"));
                }
            }
        }
        if self.internet_dns.len() > 8 {
            return Err("Too many internet-only DNS resolvers.".into());
        }
        if self.protected_networks.len() > 128 {
            return Err("Too many protected corporate networks.".into());
        }
        if self.approved_resources.len() > 128 {
            return Err("Too many approved corporate resources.".into());
        }
        for address in &self.internet_dns {
            if !is_public_unicast(*address) {
                return Err(format!(
                    "Internet-only DNS must be a public unicast resolver: {address}"
                ));
            }
            if self.address_overlaps_corporate(*address) {
                return Err(format!(
                    "Internet-only DNS overlaps the corporate profile: {address}"
                ));
            }
        }
        for network in &self.protected_networks {
            if network.prefix() == 0 || network.prefix() > 32 || network.network().is_unspecified()
            {
                return Err(format!("Protected network is too broad: {network}"));
            }
        }
        for resource in &self.approved_resources {
            if resource.network.prefix() == 0
                || resource.network.prefix() > 32
                || resource.network.network().is_unspecified()
            {
                return Err(format!(
                    "Approved corporate resource is invalid: {}",
                    resource.network
                ));
            }
            if resource.ports.contains(&0) {
                return Err("Approved corporate resource contains port 0.".into());
            }
        }
        if self.dynamic_rpc_start < 1024
            || self.dynamic_rpc_end < self.dynamic_rpc_start
            || self.dynamic_rpc_start == 0
        {
            return Err("Dynamic RPC port range is invalid.".into());
        }
        if self.default_access == CorporateAccess::Corporate {
            return Err("New devices cannot default to corporate access.".into());
        }
        if self.default_blocked && self.default_access != CorporateAccess::InternetOnly {
            return Err("Blocked new-device default cannot grant corporate access.".into());
        }
        if !self.protect_internal_networks {
            return Err("Internal address protection must stay enabled for Corporate NAT.".into());
        }
        if !self.prevent_guest_corporate_dns {
            return Err(
                "Guest corporate DNS protection must stay enabled for Corporate NAT.".into(),
            );
        }
        if !self.stop_on_enforcement_failure {
            return Err("Fail-closed enforcement must stay enabled for Corporate NAT.".into());
        }
        Ok(())
    }

    fn address_overlaps_corporate(&self, address: Ipv4Addr) -> bool {
        self.dns_servers.contains(&address)
            || self.domain_controllers.contains(&address)
            || self
                .approved_resources
                .iter()
                .any(|resource| resource.network.contains(address))
            || self
                .protected_networks
                .iter()
                .any(|network| network.contains(address))
    }

    /// True if any configured internet-only DNS resolver overlaps the
    /// corporate DNS servers, domain controllers, protected networks, or
    /// approved resources.
    pub fn has_internal_overlap(&self) -> bool {
        self.internet_dns
            .iter()
            .any(|&address| self.address_overlaps_corporate(address))
    }

    /// True if any configured corporate endpoint, internet DNS resolver,
    /// protected network, or approved resource overlaps the hotspot /24.
    pub fn has_gateway_overlap(&self, gateway: Ipv4Addr) -> bool {
        let Some(hotspot) = Ipv4Network::new(gateway, 24) else {
            return true;
        };
        self.dns_servers
            .iter()
            .chain(self.domain_controllers.iter())
            .chain(self.internet_dns.iter())
            .any(|&address| hotspot.contains(address))
            || self
                .protected_networks
                .iter()
                .any(|network| network.overlaps(hotspot))
            || self
                .approved_resources
                .iter()
                .any(|resource| resource.network.overlaps(hotspot))
    }

    /// Validate settings against the hotspot gateway/subnet. Corporate
    /// endpoints and protected networks cannot overlap the hotspot LAN.
    pub fn validate_for_gateway(&self, gateway: Ipv4Addr) -> Result<(), String> {
        self.validate()?;
        let hotspot = Ipv4Network::new(gateway, 24)
            .ok_or_else(|| "Invalid hotspot gateway address.".to_string())?;
        for &address in self
            .dns_servers
            .iter()
            .chain(self.domain_controllers.iter())
            .chain(self.internet_dns.iter())
        {
            if hotspot.contains(address) {
                return Err("Corporate DNS/DC address overlaps the hotspot subnet.".into());
            }
        }
        for network in &self.protected_networks {
            if network.overlaps(hotspot) {
                return Err("Protected corporate network overlaps the hotspot subnet.".into());
            }
        }
        for resource in &self.approved_resources {
            if resource.network.overlaps(hotspot) {
                return Err("Approved corporate resource overlaps the hotspot subnet.".into());
            }
        }
        Ok(())
    }

    pub fn domain_is_protected(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let domain = self.domain.as_str();
        !domain.is_empty()
            && (name == domain
                || (name.len() > domain.len()
                    && name.ends_with(domain)
                    && name.as_bytes()[name.len() - domain.len() - 1] == b'.'))
    }

    pub fn serialize(&self) -> String {
        let mut out = String::with_capacity(256);
        let list = |values: &[String]| values.join(", ");
        // push_line keeps values on a single line even if they contain control
        // characters. Validation is still required before activation.
        let mut line = |key: &str, value: &str| {
            out.push_str(key);
            out.push('=');
            out.extend(
                value
                    .trim()
                    .chars()
                    .filter(|c| !matches!(c, '\r' | '\n' | '\0')),
            );
            out.push('\n');
        };
        line("domain", &self.domain);
        line(
            "dns_servers",
            &list(
                &self
                    .dns_servers
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>(),
            ),
        );
        line(
            "domain_controllers",
            &list(
                &self
                    .domain_controllers
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>(),
            ),
        );
        line(
            "protected_networks",
            &list(
                &self
                    .protected_networks
                    .iter()
                    .map(|network| network.to_string())
                    .collect::<Vec<_>>(),
            ),
        );
        line(
            "internet_dns",
            &list(
                &self
                    .internet_dns
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>(),
            ),
        );
        line(
            "approved_resources",
            &list(
                &self
                    .approved_resources
                    .iter()
                    .map(|resource| resource.to_string())
                    .collect::<Vec<_>>(),
            ),
        );
        line(
            "dynamic_rpc",
            &format!("{}-{}", self.dynamic_rpc_start, self.dynamic_rpc_end),
        );
        line(
            "default_access",
            if self.default_blocked {
                "blocked"
            } else {
                self.default_access.as_str()
            },
        );
        line(
            "warp_internet",
            if self.warp_internet { "true" } else { "false" },
        );
        line(
            "corporate_public_dns",
            if self.corporate_public_dns {
                "true"
            } else {
                "false"
            },
        );
        line(
            "protect_internal_networks",
            if self.protect_internal_networks {
                "true"
            } else {
                "false"
            },
        );
        line(
            "prevent_guest_corporate_dns",
            if self.prevent_guest_corporate_dns {
                "true"
            } else {
                "false"
            },
        );
        line(
            "stop_on_enforcement_failure",
            if self.stop_on_enforcement_failure {
                "true"
            } else {
                "false"
            },
        );
        out
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut cfg = Self::default();
        for (number, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| format!("Invalid line {} in corporate.ini.", number + 1))?;
            let key = key.trim();
            let value = value.trim();
            if value.contains(['\r', '\n', '\0']) {
                return Err(format!("Invalid control character on line {}.", number + 1));
            }
            match key {
                "domain" => cfg.domain = normalize_domain(value)?,
                "dns_servers" => cfg.dns_servers = parse_ip_list(value)?,
                "domain_controllers" => cfg.domain_controllers = parse_ip_list(value)?,
                "protected_networks" => {
                    cfg.protected_networks = parse_list(value, |part| part.parse::<Ipv4Network>())?
                }
                "internet_dns" => cfg.internet_dns = parse_ip_list(value)?,
                "approved_resources" => {
                    cfg.approved_resources =
                        parse_list(value, |part| part.parse::<ApprovedResource>())?
                }
                "dynamic_rpc" => {
                    let (start, end) = value
                        .split_once('-')
                        .ok_or_else(|| "Dynamic RPC range must use START-END.".to_string())?;
                    cfg.dynamic_rpc_start = start
                        .trim()
                        .parse()
                        .map_err(|_| "Invalid dynamic RPC start port.".to_string())?;
                    cfg.dynamic_rpc_end = end
                        .trim()
                        .parse()
                        .map_err(|_| "Invalid dynamic RPC end port.".to_string())?;
                }
                "default_access" => {
                    if value.eq_ignore_ascii_case("corporate") {
                        return Err("New devices cannot default to corporate access.".into());
                    }
                    match value.to_ascii_lowercase().as_str() {
                        "internet_only" | "internet-only" | "internet" => {
                            cfg.default_access = CorporateAccess::InternetOnly;
                            cfg.default_blocked = false;
                        }
                        "blocked" => {
                            cfg.default_access = CorporateAccess::InternetOnly;
                            cfg.default_blocked = true;
                        }
                        _ => return Err("Invalid default access for new devices.".into()),
                    }
                }
                "default_blocked" => cfg.default_blocked = parse_bool(value, number)?,
                "warp_internet" => cfg.warp_internet = parse_bool(value, number)?,
                "corporate_public_dns" => cfg.corporate_public_dns = parse_bool(value, number)?,
                "protect_internal_networks" => {
                    cfg.protect_internal_networks = parse_bool(value, number)?
                }
                "prevent_guest_corporate_dns" => {
                    cfg.prevent_guest_corporate_dns = parse_bool(value, number)?
                }
                "stop_on_enforcement_failure" => {
                    cfg.stop_on_enforcement_failure = parse_bool(value, number)?
                }
                _ => {}
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn path() -> PathBuf {
        crate::corporate::default_directory().join("corporate.ini")
    }

    pub fn load() -> Result<Self, String> {
        let path = Self::path();
        if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_CONFIG_BYTES) {
            return Err("corporate.ini is too large.".into());
        }
        let text =
            fs::read_to_string(&path).map_err(|e| format!("Cannot read corporate.ini: {e}"))?;
        Self::parse(&text)
    }

    pub fn save(&self) -> Result<(), String> {
        self.validate()?;
        let path = Self::path();
        write_atomic(&path, &self.serialize())
            .map_err(|e| format!("Cannot save corporate.ini: {e}"))
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        write_atomic(path, &self.serialize()).map_err(|e| format!("Cannot save corporate.ini: {e}"))
    }
}

fn parse_bool(value: &str, line: usize) -> Result<bool, String> {
    if value.eq_ignore_ascii_case("true") || value == "1" {
        Ok(true)
    } else if value.eq_ignore_ascii_case("false") || value == "0" {
        Ok(false)
    } else {
        Err(format!("Invalid boolean on line {}.", line + 1))
    }
}

fn parse_ip_list(value: &str) -> Result<Vec<Ipv4Addr>, String> {
    parse_list(value, |part| {
        part.parse::<Ipv4Addr>()
            .map_err(|_| format!("Invalid IPv4 address: {part}"))
    })
}

fn parse_list<T>(value: &str, parse: impl Fn(&str) -> Result<T, String>) -> Result<Vec<T>, String> {
    let mut out = Vec::new();
    for part in value.split([',', ';', ' ', '\t']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        out.push(parse(part)?);
    }
    Ok(out)
}

pub fn write_atomic(path: &Path, data: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let written = fs::File::create(&tmp).and_then(|mut file| {
        file.write_all(data.as_bytes())?;
        file.sync_all()
    });
    let result = written.and_then(|_| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CorporateConfig {
        CorporateConfig {
            domain: "corp.example.com".into(),
            dns_servers: vec![Ipv4Addr::new(10, 10, 0, 10), Ipv4Addr::new(10, 10, 0, 11)],
            domain_controllers: vec![Ipv4Addr::new(10, 10, 0, 10), Ipv4Addr::new(10, 10, 0, 11)],
            protected_networks: vec!["10.10.0.0/16".parse().unwrap()],
            internet_dns: vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)],
            approved_resources: vec!["10.10.20.0/24".parse().unwrap()],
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

    #[test]
    fn network_parsing_and_containment() {
        let network: Ipv4Network = "10.10.20.5/16".parse().unwrap();
        assert_eq!(network.to_string(), "10.10.0.0/16");
        assert!(network.contains(Ipv4Addr::new(10, 10, 255, 1)));
        assert!(!network.contains(Ipv4Addr::new(10, 11, 0, 1)));
        assert!(network.overlaps("10.10.128.0/17".parse().unwrap()));
        assert!(!network.overlaps("10.11.0.0/16".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<Ipv4Network>().is_err());
        assert!("10.0.0.0".parse::<Ipv4Network>().is_err());
    }

    #[test]
    fn round_trip_and_validation() {
        let mut config = sample();
        let text = config.serialize();
        assert_eq!(CorporateConfig::parse(&text).unwrap(), config);
        assert!(
            !CorporateConfig::parse(&text.replace("warp_internet=false", ""))
                .unwrap()
                .warp_internet
        );
        config.warp_internet = true;
        assert_eq!(CorporateConfig::parse(&config.serialize()).unwrap(), config);
        config.domain = "corp..example".into();
        assert!(config.validate().is_err());
        config = sample();
        config.default_access = CorporateAccess::Corporate;
        assert!(config.validate().is_err());
        config = sample();
        config.internet_dns = vec![Ipv4Addr::new(10, 10, 0, 10)];
        assert!(config.validate().is_err());
        config = sample();
        config.protected_networks = vec!["203.0.113.0/24".parse().unwrap()];
        config.internet_dns = vec![Ipv4Addr::new(1, 1, 1, 1)];
        config.validate().unwrap();
        config.internet_dns = vec![Ipv4Addr::new(203, 0, 113, 53)];
        assert!(config.validate().is_err());
        config = sample();
        config.stop_on_enforcement_failure = false;
        assert!(config.validate().is_err());
    }

    #[test]
    fn internet_resolvers_cannot_overlap_approved_resources_or_reserved_space() {
        let mut config = sample();
        config
            .approved_resources
            .push("8.8.8.0/24|443".parse().unwrap());
        assert!(config.validate().is_err());
        config.internet_dns = vec![Ipv4Addr::new(8, 8, 7, 8)];
        assert!(config.validate().is_ok());
        for address in [
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(254, 255, 255, 254),
        ] {
            assert!(!is_public_unicast(address));
            config.internet_dns = vec![address];
            assert!(config.validate().is_err());
        }
        assert!(is_public_unicast(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn corrupted_or_corporate_default_is_rejected() {
        let text = sample().serialize();
        assert!(CorporateConfig::parse(&text.replace("dns_servers=", "dns_servers=oops")).is_err());
        assert!(CorporateConfig::parse(&text.replace("internet_only", "corporate")).is_err());
        assert!(CorporateConfig::parse("garbage").is_err());
        assert!(CorporateConfig::parse("domain=corp.example.com").is_err());
    }

    #[test]
    fn gateway_overlap_is_rejected() {
        let mut config = sample();
        assert!(
            config
                .validate_for_gateway(Ipv4Addr::new(192, 168, 213, 1))
                .is_ok()
        );
        config
            .protected_networks
            .push("192.168.0.0/16".parse().unwrap());
        assert!(
            config
                .validate_for_gateway(Ipv4Addr::new(192, 168, 213, 1))
                .is_err()
        );
        config = sample();
        config.dns_servers = vec![Ipv4Addr::new(192, 168, 213, 10)];
        assert!(
            config
                .validate_for_gateway(Ipv4Addr::new(192, 168, 213, 1))
                .is_err()
        );
    }

    #[test]
    fn overlap_helpers_distinguish_overlap_from_other_validation_errors() {
        let gw = Ipv4Addr::new(192, 168, 213, 1);
        let mut config = sample();
        assert!(!config.has_internal_overlap());
        assert!(!config.has_gateway_overlap(gw));

        // Non-overlap validation failure must not report overlap.
        config.domain = "invalid".into();
        assert!(config.validate().is_err());
        assert!(!config.has_internal_overlap());
        assert!(!config.has_gateway_overlap(gw));

        config = sample();
        config.internet_dns = vec![Ipv4Addr::new(10, 10, 0, 10)];
        assert!(config.has_internal_overlap());
        assert!(!config.has_gateway_overlap(gw));

        config = sample();
        config
            .approved_resources
            .push("192.168.213.0/24".parse().unwrap());
        assert!(!config.has_internal_overlap());
        assert!(config.has_gateway_overlap(gw));
    }

    #[test]
    fn protected_domain_matching_requires_label_boundary() {
        let config = sample();
        assert!(config.domain_is_protected("corp.example.com"));
        assert!(config.domain_is_protected("_ldap._tcp.corp.example.com."));
        assert!(!config.domain_is_protected("notcorp.example.com"));
        assert!(!config.domain_is_protected("example.com"));
        assert_eq!(
            ApprovedResource::new("10.10.20.0/24".parse().unwrap(), vec![443, 53, 443]).ports,
            vec![53, 443]
        );
        let resource: ApprovedResource = "10.10.20.0/24|443+445".parse().unwrap();
        assert!(resource.allows_port(443) && !resource.allows_port(80));
        assert_eq!(resource.to_string(), "10.10.20.0/24|443+445");
    }
}
