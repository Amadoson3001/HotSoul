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

/// Build a recursive DNS query for diagnostics (SRV lookup of `_ldap._tcp`).
pub fn build_srv_query(domain: &str, id: u16) -> Option<Vec<u8>> {
    let mut name = String::from("_ldap._tcp.");
    name.push_str(domain.trim_end_matches('.'));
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
    message.extend_from_slice(&33u16.to_be_bytes()); // SRV
    message.extend_from_slice(&1u16.to_be_bytes()); // IN
    Some(message)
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
}
