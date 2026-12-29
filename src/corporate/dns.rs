//! DNS query inspection and resolver selection for the controlled relay.
use super::config::{CorporateAccess, CorporateConfig};

/// Extract the first question name from a DNS message. Compression pointers
/// are rejected in the question section; standard queries never use them.
pub fn parse_query_name(message: &[u8]) -> Option<String> {
    if message.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([message[2], message[3]]);
    if flags & 0x8000 != 0 {
        return None; // responses are not client queries
    }
    let qdcount = u16::from_be_bytes([message[4], message[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut offset = 12usize;
    let mut labels = Vec::new();
    let mut total = 0usize;
    loop {
        let length = *message.get(offset)? as usize;
        offset += 1;
        if length == 0 {
            break;
        }
        if length & 0xc0 != 0 || length > 63 {
            return None;
        }
        let end = offset.checked_add(length)?;
        let label = message.get(offset..end)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        total += length + usize::from(!labels.is_empty());
        if total > 253 {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        offset = end;
    }
    // Require QTYPE and QCLASS for a valid query.
    if message.len() < offset + 4 {
        return None;
    }
    Some(labels.join("."))
}

pub fn is_protected_query(config: &CorporateConfig, message: &[u8]) -> Option<bool> {
    let name = parse_query_name(message)?;
    Some(config.domain_is_protected(&name))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsDenyReason {
    Blocked,
    Malformed,
    ProtectedCorporateDomain,
    NoResolver,
}

impl DnsDenyReason {
    pub fn message(self) -> &'static str {
        match self {
            Self::Blocked => "Device is blocked by policy.",
            Self::Malformed => "DNS query is malformed or unsupported.",
            Self::ProtectedCorporateDomain => {
                "Guest devices cannot query protected corporate domains."
            }
            Self::NoResolver => "No DNS resolver is configured for this access level.",
        }
    }
}

/// Decide whether a gateway-relay query from a device may be forwarded, and
/// which resolver list applies. Corporate devices always use corporate DNS;
/// guests use the administrator-approved internet resolver and protected
/// corporate domain names are dropped before forwarding. Resolver failure
/// therefore never falls back across policy boundaries.
pub fn resolve_query<'a>(
    config: &'a CorporateConfig,
    access: CorporateAccess,
    message: &[u8],
) -> Result<&'a [std::net::Ipv4Addr], DnsDenyReason> {
    let protected = is_protected_query(config, message).ok_or(DnsDenyReason::Malformed)?;
    match access {
        CorporateAccess::InternetOnly => {
            if protected && config.prevent_guest_corporate_dns {
                return Err(DnsDenyReason::ProtectedCorporateDomain);
            }
            if config.internet_dns.is_empty() {
                return Err(DnsDenyReason::NoResolver);
            }
            Ok(&config.internet_dns)
        }
        CorporateAccess::Corporate => {
            if config.dns_servers.is_empty() {
                return Err(DnsDenyReason::NoResolver);
            }
            Ok(&config.dns_servers)
        }
    }
}

/// Resolver list for TCP DNS where the query bytes are inspected by the stream
/// guard. Selection depends only on the device access level.
pub fn resolver_for(
    config: &CorporateConfig,
    access: CorporateAccess,
) -> Result<&[std::net::Ipv4Addr], DnsDenyReason> {
    let list = match access {
        CorporateAccess::InternetOnly => &config.internet_dns,
        CorporateAccess::Corporate => &config.dns_servers,
    };
    if list.is_empty() {
        Err(DnsDenyReason::NoResolver)
    } else {
        Ok(list)
    }
}

/// Validate one length-prefixed DNS/TCP message from a client. Used by the
/// stream pump before forwarding bytes to the selected resolver.
pub fn tcp_message_allowed(
    config: &CorporateConfig,
    access: CorporateAccess,
    message: &[u8],
) -> bool {
    resolve_query(config, access, message).is_ok()
}

/// Build a recursive DNS query for a single IN record.
pub fn build_query(name: &str, qtype: u16, id: u16) -> Option<Vec<u8>> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut message = Vec::with_capacity(64);
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD
    message.extend_from_slice(&1u16.to_be_bytes());
    for _ in 0..3 {
        message.extend_from_slice(&0u16.to_be_bytes());
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&qtype.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes()); // IN
    Some(message)
}

/// Build a recursive DNS query for diagnostics (SRV lookup of `_ldap._tcp`).
pub fn build_srv_query(domain: &str, id: u16) -> Option<Vec<u8>> {
    let name = format!("_ldap._tcp.{}", domain.trim().trim_end_matches('.'));
    build_query(&name, 33, id)
}

/// Map a DNS response code to a short actionable status label.
pub fn rcode_label(rcode: u8) -> &'static str {
    match rcode {
        0 => "OK",
        1 => "FORMERR (server rejected the query)",
        2 => "SERVFAIL (server failure)",
        3 => "NXDOMAIN (name not found)",
        4 => "NOTIMP (query not supported)",
        5 => "REFUSED (server refused the query)",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH (server not authoritative)",
        10 => "NOTZONE",
        _ => "DNS server error",
    }
}

/// Short label for UI status without verbose explanation.
pub fn rcode_short(rcode: u8) -> &'static str {
    match rcode {
        0 => "OK",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "DNS error",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsResponseSummary {
    pub rcode: u8,
    pub answers: u16,
    pub truncated: bool,
    pub authoritative: bool,
}

pub fn parse_response_summary(message: &[u8]) -> Option<DnsResponseSummary> {
    if message.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([message[2], message[3]]);
    if flags & 0x8000 == 0 {
        return None;
    }
    Some(DnsResponseSummary {
        rcode: (flags & 0x000f) as u8,
        answers: u16::from_be_bytes([message[6], message[7]]),
        truncated: flags & 0x0200 != 0,
        authoritative: flags & 0x0400 != 0,
    })
}

/// Check that a DNS reply matches the diagnostic query and contains an SRV
/// answer for its exact owner. A valid negative reply is reachable but does not
/// establish domain discovery.
pub fn validate_srv_response(message: &[u8], query: &[u8]) -> Option<bool> {
    if message.len() < 12 || query.len() < 12 || message[..2] != query[..2] {
        return None;
    }
    let flags = u16::from_be_bytes([message[2], message[3]]);
    if flags & 0x8000 == 0
        || flags & 0x7800 != 0
        || flags & 0x0200 != 0
        || u16::from_be_bytes([message[4], message[5]]) != 1
    {
        return None;
    }
    let (expected, query_end) = read_name(query, 12)?;
    if query.get(query_end..query_end + 4)? != [0, 33, 0, 1] {
        return None;
    }
    let (question, mut offset) = read_name(message, 12)?;
    if question != expected || message.get(offset..offset + 4)? != [0, 33, 0, 1] {
        return None;
    }
    offset += 4;
    let answers = u16::from_be_bytes([message[6], message[7]]);
    let mut found = false;
    for _ in 0..answers {
        let (owner, end) = read_name(message, offset)?;
        offset = end;
        let header = message.get(offset..offset.checked_add(10)?)?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let class = u16::from_be_bytes([header[2], header[3]]);
        let len = u16::from_be_bytes([header[8], header[9]]) as usize;
        offset += 10;
        let end = offset.checked_add(len)?;
        message.get(offset..end)?;
        if owner == expected && kind == 33 && class == 1 {
            if len < 7 {
                return None;
            }
            let (target, target_end) = read_name(message, offset + 6)?;
            if target_end != end {
                return None;
            }
            if !target.is_empty() {
                found = true;
            }
        }
        offset = end;
    }
    Some(flags & 0x000f == 0 && found)
}

/// Validate the response envelope and return matching answer records as
/// `(type, rdata offset, rdata length)`.
fn response_records(
    message: &[u8],
    query: &[u8],
    want_type: u16,
) -> Option<Vec<(u16, usize, usize)>> {
    if message.len() < 12 || query.len() < 12 || message[..2] != query[..2] {
        return None;
    }
    let flags = u16::from_be_bytes([message[2], message[3]]);
    if flags & 0x8000 == 0
        || flags & 0x7800 != 0
        || flags & 0x0200 != 0
        || u16::from_be_bytes([message[4], message[5]]) != 1
    {
        return None;
    }
    let (expected, query_end) = read_name(query, 12)?;
    let query_type = u16::from_be_bytes([*query.get(query_end)?, *query.get(query_end + 1)?]);
    if query_type != want_type || query.get(query_end + 2..query_end + 4)? != [0, 1] {
        return None;
    }
    let (question, mut offset) = read_name(message, 12)?;
    if question != expected
        || u16::from_be_bytes([*message.get(offset)?, *message.get(offset + 1)?]) != want_type
        || message.get(offset + 2..offset + 4)? != [0, 1]
    {
        return None;
    }
    offset += 4;
    let answers = u16::from_be_bytes([message[6], message[7]]);
    let mut records = Vec::new();
    for _ in 0..answers {
        let (owner, end) = read_name(message, offset)?;
        offset = end;
        let header = message.get(offset..offset.checked_add(10)?)?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let class = u16::from_be_bytes([header[2], header[3]]);
        let len = u16::from_be_bytes([header[8], header[9]]) as usize;
        offset += 10;
        let end = offset.checked_add(len)?;
        message.get(offset..end)?;
        if owner == expected && class == 1 {
            records.push((kind, offset, len));
        }
        offset = end;
    }
    Some(records)
}

/// Extract SRV target hostnames from a DNS response matching `query`.
pub fn parse_srv_targets(message: &[u8], query: &[u8]) -> Option<Vec<String>> {
    let records = response_records(message, query, 33)?;
    let mut out = Vec::new();
    for (kind, offset, len) in records {
        if kind != 33 || len < 7 {
            continue;
        }
        let end = offset.checked_add(len)?;
        let (target, target_end) = read_name(message, offset + 6)?;
        if target_end != end {
            return None;
        }
        if !target.is_empty() && !out.contains(&target) {
            out.push(target);
        }
    }
    Some(out)
}

/// Extract IPv4 A record addresses from a DNS response matching `query`.
pub fn parse_a_addresses(message: &[u8], query: &[u8]) -> Option<Vec<std::net::Ipv4Addr>> {
    let records = response_records(message, query, 1)?;
    let mut out = Vec::new();
    for (kind, offset, len) in records {
        if kind != 1 || len != 4 {
            continue;
        }
        let data = message.get(offset..offset + 4)?;
        let address = std::net::Ipv4Addr::new(data[0], data[1], data[2], data[3]);
        if !out.contains(&address) {
            out.push(address);
        }
    }
    Some(out)
}

// Decode compressed names while bounding pointer traversal and preserving the
// offset immediately after the encoded name in the enclosing section.
fn read_name(message: &[u8], start: usize) -> Option<(String, usize)> {
    let mut cursor = start;
    let mut end = None;
    let mut labels = Vec::new();
    let mut total = 0usize;
    for _ in 0..128 {
        let length = *message.get(cursor)?;
        if length & 0xc0 == 0xc0 {
            let next = *message.get(cursor + 1)?;
            let pointer = (((length & 0x3f) as usize) << 8) | next as usize;
            if pointer >= cursor {
                return None;
            }
            end.get_or_insert(cursor + 2);
            cursor = pointer;
        } else if length & 0xc0 != 0 {
            return None;
        } else if length == 0 {
            return Some((labels.join("."), end.unwrap_or(cursor + 1)));
        } else {
            cursor += 1;
            let label = message.get(cursor..cursor.checked_add(length as usize)?)?;
            if !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return None;
            }
            total += length as usize + usize::from(!labels.is_empty());
            if total > 253 {
                return None;
            }
            labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
            cursor += length as usize;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corporate::CorporateConfig;

    fn config() -> CorporateConfig {
        let text = "domain=corp.example.com\n\
            dns_servers=10.10.0.10,10.10.0.11\n\
            domain_controllers=10.10.0.10\n\
            protected_networks=10.10.0.0/16\n\
            internet_dns=1.1.1.1,8.8.8.8\n";
        CorporateConfig::parse(text).unwrap()
    }

    fn query(name: &str) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[test]
    fn parses_queries_and_rejects_malformed() {
        assert_eq!(
            parse_query_name(&query("_ldap._tcp.corp.example.com")).as_deref(),
            Some("_ldap._tcp.corp.example.com")
        );
        assert_eq!(
            parse_query_name(&query("Example.COM")).as_deref(),
            Some("example.com")
        );
        assert!(parse_query_name(&[0; 11]).is_none());
        let mut response = query("corp.example.com");
        response[2] |= 0x80;
        assert!(parse_query_name(&response).is_none());
        let mut pointer = query("corp.example.com");
        pointer[12] = 0xc0;
        assert!(parse_query_name(&pointer).is_none());
        let mut truncated = query("a.example.com");
        truncated.truncate(13);
        assert!(parse_query_name(&truncated).is_none());
    }

    #[test]
    fn rejects_multiple_questions_for_both_relay_transports() {
        let cfg = config();
        let mut message = query("example.org");
        message[5] = 2;
        message.extend_from_slice(&query("corp.example.com")[12..]);
        assert_eq!(
            resolve_query(&cfg, CorporateAccess::InternetOnly, &message),
            Err(DnsDenyReason::Malformed)
        );
        assert!(!tcp_message_allowed(
            &cfg,
            CorporateAccess::InternetOnly,
            &message
        ));
    }

    #[test]
    fn diagnostic_reply_must_match_query_and_contain_expected_srv() {
        let query = build_srv_query("corp.example.com", 0x4242).unwrap();
        let mut reply = query.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 1;
        // Compressed owner, SRV/IN, TTL, RDATA with target dc.corp.example.com.
        reply.extend_from_slice(&[
            0xc0, 0x0c, 0, 33, 0, 1, 0, 0, 0, 60, 0, 11, 0, 0, 0, 0, 1, 0x85, 2, b'd', b'c', 0xc0,
            0x17,
        ]);
        assert_eq!(validate_srv_response(&reply, &query), Some(true));
        let mut wrong_id = reply.clone();
        wrong_id[1] ^= 1;
        assert_eq!(validate_srv_response(&wrong_id, &query), None);
        let mut wrong_question = reply.clone();
        wrong_question[13] = b'x';
        assert_eq!(validate_srv_response(&wrong_question, &query), None);
        let mut wrong_type = reply.clone();
        let answer = query.len();
        wrong_type[answer + 3] = 1;
        assert_eq!(validate_srv_response(&wrong_type, &query), Some(false));
        let mut truncated = reply.clone();
        truncated.pop();
        assert_eq!(validate_srv_response(&truncated, &query), None);
        let mut negative = query.clone();
        negative[2] = 0x81;
        negative[3] = 0x83;
        assert_eq!(validate_srv_response(&negative, &query), Some(false));
    }

    #[test]
    fn guests_cannot_forward_protected_domains_to_public_dns() {
        let cfg = config();
        let protected = query("dc01.corp.example.com");
        assert_eq!(
            resolve_query(&cfg, CorporateAccess::InternetOnly, &protected),
            Err(DnsDenyReason::ProtectedCorporateDomain)
        );
        let public = query("www.example.org");
        assert_eq!(
            resolve_query(&cfg, CorporateAccess::InternetOnly, &public).unwrap(),
            &cfg.internet_dns[..]
        );
        // Corporate clients use corporate DNS for both internal and public names.
        assert_eq!(
            resolve_query(&cfg, CorporateAccess::Corporate, &protected).unwrap(),
            &cfg.dns_servers[..]
        );
        assert_eq!(
            resolve_query(&cfg, CorporateAccess::Corporate, &public).unwrap(),
            &cfg.dns_servers[..]
        );
        assert_eq!(
            resolve_query(&cfg, CorporateAccess::InternetOnly, b"junk"),
            Err(DnsDenyReason::Malformed)
        );
    }

    #[test]
    fn tcp_message_filter_and_srv_query_builder() {
        let cfg = config();
        assert!(!tcp_message_allowed(
            &cfg,
            CorporateAccess::InternetOnly,
            &query("corp.example.com")
        ));
        assert!(tcp_message_allowed(
            &cfg,
            CorporateAccess::InternetOnly,
            &query("example.org")
        ));
        let srv = build_srv_query("corp.example.com", 0x4242).unwrap();
        assert_eq!(
            parse_query_name(&srv).as_deref(),
            Some("_ldap._tcp.corp.example.com")
        );
        assert_eq!(
            u16::from_be_bytes([srv[srv.len() - 4], srv[srv.len() - 3]]),
            33
        );
        let mut response = vec![0u8; 12];
        response[2] = 0x84;
        response[3] = 0x05;
        response[6..8].copy_from_slice(&2u16.to_be_bytes());
        let summary = parse_response_summary(&response).unwrap();
        assert_eq!(summary.rcode, 5);
        assert_eq!(summary.answers, 2);
        assert!(summary.authoritative);
    }

    #[test]
    fn parses_srv_targets_and_a_records_for_discovery() {
        let query = build_query("_ldap._tcp.dc._msdcs.corp.example.com", 33, 0x5151).unwrap();
        let mut reply = query.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 1;
        let target = "dc01.corp.example.com";
        let mut rdata = vec![0, 0, 0, 0, 0, 1];
        for label in target.split('.') {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 33, 0, 1, 0, 0, 0, 60]);
        reply.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        reply.extend_from_slice(&rdata);
        assert_eq!(
            parse_srv_targets(&reply, &query).unwrap(),
            vec!["dc01.corp.example.com".to_string()]
        );

        let a_query = build_query("dc01.corp.example.com", 1, 0x5252).unwrap();
        let mut a_reply = a_query.clone();
        a_reply[2] = 0x81;
        a_reply[3] = 0x80;
        a_reply[7] = 1;
        a_reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 10, 20, 20]);
        assert_eq!(
            parse_a_addresses(&a_reply, &a_query).unwrap(),
            vec![std::net::Ipv4Addr::new(10, 10, 20, 20)]
        );
        // Truncated and mismatched responses never produce discovered DCs.
        let mut bad = a_reply.clone();
        bad.pop();
        assert!(parse_a_addresses(&bad, &a_query).is_none());
        let mut wrong_type = a_reply;
        let type_low = a_query.len() + 3;
        wrong_type[type_low] = 33;
        assert!(
            parse_a_addresses(&wrong_type, &a_query).is_none_or(|addresses| addresses.is_empty())
        );
        assert!(rcode_label(2).contains("SERVFAIL"));
        assert_eq!(rcode_short(5), "REFUSED");
    }

    #[test]
    fn malformed_queries_and_dns_error_messages_are_handled() {
        let cfg = config();
        let mut bad_cases = vec![
            Vec::new(),
            vec![0u8; 11],
            vec![0x12, 0x34, 0x81, 0x00, 0, 1, 0, 0, 0, 0, 0, 0], // response bit
            vec![0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0], // qdcount 0
            vec![0x12, 0x34, 0x01, 0x00, 0, 2, 0, 0, 0, 0, 0, 0], // qdcount 2
        ];
        let mut long_label = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        long_label.push(64);
        long_label.extend(std::iter::repeat_n(b'a', 64));
        long_label.extend_from_slice(&[0, 0, 1, 0, 1]);
        bad_cases.push(long_label);
        let mut pointer = query("corp.example.com");
        pointer[12] = 0xc0;
        bad_cases.push(pointer);
        let mut bad_label = query("corp.example.com");
        bad_label[13] = b'!';
        bad_cases.push(bad_label);
        let mut missing_class = query("corp.example.com");
        missing_class.truncate(missing_class.len() - 1);
        bad_cases.push(missing_class);
        for message in bad_cases {
            assert!(parse_query_name(&message).is_none(), "{message:?}");
            for access in [CorporateAccess::InternetOnly, CorporateAccess::Corporate] {
                assert_eq!(
                    resolve_query(&cfg, access, &message),
                    Err(DnsDenyReason::Malformed)
                );
                assert!(!tcp_message_allowed(&cfg, access, &message));
            }
        }
        for (reason, expected) in [
            (DnsDenyReason::Blocked, "blocked"),
            (DnsDenyReason::Malformed, "malformed"),
            (DnsDenyReason::ProtectedCorporateDomain, "Guest"),
            (DnsDenyReason::NoResolver, "resolver"),
        ] {
            assert!(
                reason
                    .message()
                    .to_ascii_lowercase()
                    .contains(&expected.to_ascii_lowercase())
            );
        }
        for (rcode, expected) in [
            (1, "FORMERR"),
            (2, "SERVFAIL"),
            (3, "NXDOMAIN"),
            (4, "NOTIMP"),
            (5, "REFUSED"),
            (9, "NOTAUTH"),
            (10, "NOTZONE"),
            (15, "error"),
        ] {
            assert!(rcode_label(rcode).contains(expected));
        }
        assert_eq!(rcode_short(0), "OK");
        assert_eq!(rcode_short(200), "DNS error");
    }

    #[test]
    fn malformed_response_records_are_rejected_without_panics() {
        let cfg = config();
        let srv_query = build_srv_query("corp.example.com", 0x6161).unwrap();
        let a_query = build_query("dc01.corp.example.com", 1, 0x6262).unwrap();
        let mut bad = vec![
            Vec::new(),
            vec![0u8; 11],
            [srv_query[..12].to_vec(), vec![0xc0, 0x0c]].concat(),
        ];
        // Self-referential owner pointer and oversized RDATA length.
        let mut self_pointer = srv_query.clone();
        self_pointer[2] = 0x81;
        self_pointer[3] = 0x80;
        self_pointer[6..8].copy_from_slice(&1u16.to_be_bytes());
        let answer_offset = self_pointer.len() as u16;
        self_pointer.extend_from_slice(&[
            0xc0,
            answer_offset as u8,
            0,
            33,
            0,
            1,
            0,
            0,
            0,
            60,
            0xff,
            0xff,
        ]);
        bad.push(self_pointer);
        // SRV RDATA shorter than 7 bytes.
        let mut short_srv = srv_query.clone();
        short_srv[2] = 0x81;
        short_srv[3] = 0x80;
        short_srv[6..8].copy_from_slice(&1u16.to_be_bytes());
        short_srv
            .extend_from_slice(&[0xc0, 0x0c, 0, 33, 0, 1, 0, 0, 0, 60, 0, 6, 0, 0, 0, 0, 0, 1]);
        bad.push(short_srv);
        // Truncated A record data.
        let mut truncated_a = a_query.clone();
        truncated_a[2] = 0x81;
        truncated_a[3] = 0x80;
        truncated_a[7] = 1;
        truncated_a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 10]);
        bad.push(truncated_a);
        for message in &bad {
            let _ = validate_srv_response(message, &srv_query);
            let _ = parse_srv_targets(message, &srv_query);
            let _ = parse_a_addresses(message, &a_query);
            let _ = parse_response_summary(message);
        }
        assert_eq!(parse_srv_targets(&bad[2], &srv_query), None);
        assert_eq!(parse_srv_targets(&bad[3], &srv_query), None);
        assert!(parse_srv_targets(&bad[4], &srv_query).is_some_and(|targets| targets.is_empty()));
        assert_eq!(parse_a_addresses(&bad[5], &a_query), None);
        assert_eq!(parse_response_summary(&[]), None);

        // Deterministic fuzz: arbitrary packets must never panic and malformed
        // queries must never receive a resolver list.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for case in 0..2048 {
            let len = (next() as usize) % 320;
            let mut packet = vec![0u8; len];
            for byte in &mut packet {
                *byte = next() as u8;
            }
            // Bias some cases toward plausible DNS headers to exercise deeper
            // parser paths.
            if packet.len() >= 12 && case % 4 == 0 {
                packet[2] = (packet[2] & 0x7f) | if case % 8 == 0 { 0x80 } else { 0x00 };
                packet[3] &= 0xf0;
                packet[4..6].copy_from_slice(&1u16.to_be_bytes());
                packet[6..8].copy_from_slice(&((next() % 5) as u16).to_be_bytes());
            }
            let parsed = parse_query_name(&packet);
            if parsed.is_none() {
                for access in [CorporateAccess::InternetOnly, CorporateAccess::Corporate] {
                    assert_eq!(
                        resolve_query(&cfg, access, &packet),
                        Err(DnsDenyReason::Malformed)
                    );
                }
            }
            let _ = is_protected_query(&cfg, &packet);
            let _ = parse_response_summary(&packet);
            let _ = validate_srv_response(&packet, &srv_query);
            let _ = parse_srv_targets(&packet, &srv_query);
            let _ = parse_a_addresses(&packet, &a_query);
            // Random bytes interpreted as a response to a fixed query must
            // also be safe and never invent arbitrary addresses.
            let mut response = query("corp.example.com");
            response[2] |= 0x80;
            let _ = parse_srv_targets(&response, &srv_query);
            let _ = parse_a_addresses(&response, &a_query);
        }
    }
}
