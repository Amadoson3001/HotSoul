//! Redacted corporate diagnostics. Never includes domain names, server
//! addresses, device identifiers or credentials in copied output.

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorporateDiagnosticReport {
    pub config_valid: bool,
    pub router_running: bool,
    pub upstream_ready: bool,
    pub conflicting_dns_listeners: bool,
    pub overlapping_subnets: bool,
    pub corporate_dns_reachable: bool,
    pub domain_discovery: bool,
    pub domain_controllers_available: usize,
    pub guard_installed: bool,
    pub corporate_devices: usize,
    pub internet_only_devices: usize,
    pub blocked_devices: usize,
}

impl CorporateDiagnosticReport {
    /// Copy-safe diagnostics without corporate domain names, server addresses
    /// or device identifiers.
    pub fn render_redacted(&self) -> String {
        let yes = |value: bool| if value { "yes" } else { "no" };
        format!(
            "Corporate NAT diagnostics\n\
             Configuration valid: {}\n\
             Router running: {}\n\
             Upstream adapter ready: {}\n\
             Conflicting DNS listeners: {}\n\
             Overlapping subnet configuration: {}\n\
             Corporate DNS reachable: {}\n\
             Domain discovery (SRV): {}\n\
             Domain controllers available: {}\n\
             Windows filters installed: {}\n\
             DNS isolation and IPv6 protection: unverified\n\
             Corporate devices: {}\n\
             Internet-only devices: {}\n\
             Blocked devices: {}\n",
            yes(self.config_valid),
            yes(self.router_running),
            yes(self.upstream_ready),
            yes(self.conflicting_dns_listeners),
            yes(self.overlapping_subnets),
            yes(self.corporate_dns_reachable),
            yes(self.domain_discovery),
            self.domain_controllers_available,
            yes(self.guard_installed),
            self.corporate_devices,
            self.internet_only_devices,
            self.blocked_devices,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_output_contains_status_only() {
        let report = CorporateDiagnosticReport {
            config_valid: true,
            router_running: true,
            upstream_ready: true,
            corporate_dns_reachable: true,
            domain_discovery: true,
            domain_controllers_available: 2,
            guard_installed: true,
            corporate_devices: 2,
            internet_only_devices: 4,
            blocked_devices: 1,
            ..Default::default()
        };
        let text = report.render_redacted();
        assert!(text.contains("Windows filters installed: yes"));
        assert!(text.contains("DNS isolation and IPv6 protection: unverified"));
        assert!(text.contains("Domain controllers available: 2"));
        assert!(text.contains("Internet-only devices: 4"));
        assert!(!text.contains("corp."));
        assert!(!text.contains("192.168."));
    }
}
