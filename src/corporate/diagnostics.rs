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
    pub dns_error: String,
    pub saved_rules_rejected: bool,
    pub route_warning: bool,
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
             Corporate DNS error: {}\n\
             Domain discovery (SRV): {}\n\
             Domain controllers available: {}\n\
             Windows filters installed: {}\n\
             Saved corporate rules valid: {}\n\
             Upstream route warning: {}\n\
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
            self.dns_error.as_str(),
            yes(self.domain_discovery),
            self.domain_controllers_available,
            yes(self.guard_installed),
            yes(!self.saved_rules_rejected),
            yes(self.route_warning),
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

    #[test]
    fn redacted_output_reports_warnings_and_mapped_dns_errors() {
        let report = CorporateDiagnosticReport {
            config_valid: true,
            router_running: false,
            upstream_ready: true,
            conflicting_dns_listeners: true,
            overlapping_subnets: false,
            corporate_dns_reachable: false,
            dns_error: "REFUSED (server refused the query)".into(),
            saved_rules_rejected: true,
            route_warning: true,
            domain_discovery: false,
            domain_controllers_available: 0,
            guard_installed: false,
            corporate_devices: 0,
            internet_only_devices: 3,
            blocked_devices: 2,
        };
        let text = report.render_redacted();
        for expected in [
            "Corporate NAT diagnostics",
            "Configuration valid: yes",
            "Router running: no",
            "Upstream adapter ready: yes",
            "Conflicting DNS listeners: yes",
            "Overlapping subnet configuration: no",
            "Corporate DNS reachable: no",
            "Corporate DNS error: REFUSED (server refused the query)",
            "Domain discovery (SRV): no",
            "Domain controllers available: 0",
            "Windows filters installed: no",
            "Saved corporate rules valid: no",
            "Upstream route warning: yes",
            "DNS isolation and IPv6 protection: unverified",
            "Corporate devices: 0",
            "Internet-only devices: 3",
            "Blocked devices: 2",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
        // Redaction must hold even when warning/error fields are populated.
        for forbidden in ["corp.", "example.com", "10.", "172.", "192.168.", "02:00"] {
            assert!(
                !text.contains(forbidden),
                "leaked {forbidden:?} in:\n{text}"
            );
        }
    }
}
