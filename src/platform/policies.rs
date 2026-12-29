//! Only store hardware identities. Never reuse a saved IPv4 address.
use super::{direct::format_mac, network::Result};
use hotsoul_core::{
    corporate::{CorporateAccess, CorporateConfig, config::normalize_domain},
    gateway::{Limits, Mac},
};
use std::collections::{BTreeMap, HashSet};

pub fn mac(raw: &str) -> Option<Mac> {
    let mut parts = raw.split([':', '-']);
    let mut out = [0; 6];
    for b in &mut out {
        let token = parts.next()?;
        if token.len() != 2 || !token.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        *b = u8::from_str_radix(token, 16).ok()?;
    }
    (parts.next().is_none() && out[0] & 1 == 0 && out != [0; 6]).then_some(out)
}
#[derive(Default, Clone)]
pub struct Rules {
    pub approval: bool,
    pub entries: BTreeMap<Mac, (i32, Limits)>,
}
impl Rules {
    fn path(router: bool) -> std::path::PathBuf {
        crate::config::Config::names_path().with_file_name(if router {
            "router.rules"
        } else {
            "ics.rules"
        })
    }
    pub fn load(router: bool) -> Result<Self> {
        match std::fs::read_to_string(Self::path(router)) {
            Ok(s) => Self::parse(&s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
    fn parse(s: &str) -> Result<Self> {
        let mut out = Self::default();
        for line in s.lines().filter(|s| !s.trim().is_empty()) {
            if line == "approval" {
                out.approval = true;
                continue;
            }
            let parts: Vec<_> = line.split_whitespace().collect();
            let [id, rate, up, down, mb, from, to] = parts.as_slice() else {
                return Err("Invalid device rule.".into());
            };
            let id = mac(id).ok_or("Invalid saved MAC.")?;
            let rate = rate.parse::<i32>()?;
            let limits = Limits {
                up: up.parse()?,
                down: down.parse()?,
                quota_mb: mb.parse()?,
                from_utc: from.parse()?,
                until_utc: to.parse()?,
            };
            if !limits.valid()
                || !(-1..=1000).contains(&rate)
                || out.entries.insert(id, (rate, limits)).is_some()
            {
                return Err("Invalid or duplicate device rule.".into());
            }
        }
        Ok(out)
    }
    fn encode(&self) -> String {
        use std::fmt::Write;
        let mut text = String::new();
        if self.approval {
            text.push_str("approval\n");
        }
        for (id, (rate, l)) in &self.entries {
            writeln!(
                text,
                "{} {rate} {} {} {} {} {}",
                format_mac(*id),
                l.up,
                l.down,
                l.quota_mb,
                l.from_utc,
                l.until_utc
            )
            .unwrap();
        }
        text
    }
    pub fn save(&self, router: bool) -> Result<()> {
        crate::config::save_local(&Self::path(router), &self.encode())?;
        Ok(())
    }
    pub fn remove_saved(router: bool, id: Mac) -> Result<bool> {
        let path = Self::path(router);
        if !path.exists() {
            return Ok(false);
        }
        let mut rules = Self::load(router)?;
        if rules.entries.remove(&id).is_none() {
            return Ok(false);
        }
        rules.save(router)?;
        Ok(true)
    }
}
/// Per-MAC corporate access overrides scoped to one corporate profile
/// (`corporate.rules`). A missing, corrupted or mismatched file never grants
/// corporate access.
#[derive(Default, Clone, Debug)]
pub struct CorporateRules {
    pub profile: String,
    pub entries: BTreeMap<Mac, CorporateAccess>,
}
impl CorporateRules {
    fn path() -> std::path::PathBuf {
        crate::config::Config::names_path().with_file_name("corporate.rules")
    }
    pub fn load(domain: &str) -> Result<Self> {
        let profile =
            normalize_domain(domain).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        match std::fs::read_to_string(Self::path()) {
            Ok(s) => Self::parse(&profile, &s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                profile,
                entries: BTreeMap::new(),
            }),
            Err(e) => Err(e.into()),
        }
    }
    pub fn parse(profile: &str, text: &str) -> Result<Self> {
        let profile =
            normalize_domain(profile).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        let mut lines = text.lines().filter(|line| !line.trim().is_empty());
        let header = lines.next().ok_or("Missing corporate rules profile.")?;
        let Some(header_profile) = header.trim().strip_prefix("profile ") else {
            return Err("Invalid corporate rules header.".into());
        };
        let header_profile = normalize_domain(header_profile)
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        if header_profile != profile {
            // Permissions are scoped to the relevant corporate profile.
            return Ok(Self {
                profile,
                entries: BTreeMap::new(),
            });
        }
        let mut out = Self {
            profile,
            entries: BTreeMap::new(),
        };
        for line in lines {
            let parts: Vec<_> = line.split_whitespace().collect();
            let [id, access] = parts.as_slice() else {
                return Err("Invalid corporate device permission.".into());
            };
            let id = mac(id).ok_or("Invalid saved MAC.")?;
            let access =
                CorporateAccess::parse(access).ok_or("Invalid corporate access permission.")?;
            if out.entries.insert(id, access).is_some() {
                return Err("Duplicate corporate device permission.".into());
            }
        }
        Ok(out)
    }
    pub fn encode(&self) -> String {
        use std::fmt::Write;
        let mut text = format!("profile {}\n", self.profile);
        for (id, access) in &self.entries {
            writeln!(text, "{} {}", format_mac(*id), access.as_str()).unwrap();
        }
        text
    }
    pub fn save(&self) -> Result<()> {
        crate::config::save_local(&Self::path(), &self.encode())?;
        Ok(())
    }
    pub fn set(&mut self, mac: Mac, access: CorporateAccess) {
        self.entries.insert(mac, access);
    }
    pub fn forget_offline(&mut self, online: &HashSet<Mac>) -> Vec<Mac> {
        let offline: Vec<Mac> = self
            .entries
            .keys()
            .copied()
            .filter(|mac| !online.contains(mac))
            .collect();
        for mac in &offline {
            self.entries.remove(mac);
        }
        offline
    }
    pub fn remove_saved(domain: &str, id: Mac) -> Result<bool> {
        let path = Self::path();
        if !path.exists() {
            return Ok(false);
        }
        let mut rules = Self::load(domain)?;
        if rules.entries.remove(&id).is_none() {
            return Ok(false);
        }
        rules.save()?;
        Ok(true)
    }
}

/// Remove every saved rule for one offline MAC across both router and ICS
/// rule files plus any corporate permissions scoped to the loaded profile.
pub fn forget_saved_mac(id: Mac) -> Result<usize> {
    let mut removed = 0usize;
    // Validate/update corporate rules first so a corrupt rules file cannot
    // leave a partially removed device entry.
    if let Ok(config) = CorporateConfig::load()
        && CorporateRules::remove_saved(&config.domain, id)?
    {
        removed += 1;
    }
    if Rules::remove_saved(true, id)? {
        removed += 1;
    }
    if Rules::remove_saved(false, id)? {
        removed += 1;
    }
    Ok(removed)
}

#[test]
fn persistent_rules_validate_before_restore() {
    let text = "approval\n02:00:00:00:00:01 -1 0 10 500 22 6\n";
    assert_eq!(Rules::parse(text).unwrap().encode(), text);
    for invalid in [
        "FF:00:00:00:00:01",
        "02:00:00:00:00",
        "02:00:00:00:00:01:00",
    ] {
        assert!(mac(invalid).is_none());
    }
    assert!(Rules::parse(&text.replace("500 22", "500 24")).is_err());
    assert!(Rules::parse(&text.repeat(2)).is_err());
}

#[test]
fn corporate_rules_are_scoped_and_strict() {
    let mac = "02:00:00:00:00:01";
    let parse_mac = |value| crate::platform::policies::mac(value).unwrap();
    let mut rules =
        CorporateRules::parse("corp.example.com", "profile corp.example.com\n").unwrap();
    rules.set(parse_mac(mac), CorporateAccess::Corporate);
    rules.set(
        parse_mac("02:00:00:00:00:02"),
        CorporateAccess::InternetOnly,
    );
    let encoded = rules.encode();
    assert_eq!(
        CorporateRules::parse("corp.example.com", &encoded)
            .unwrap()
            .encode(),
        encoded
    );
    // A different corporate profile must not inherit permissions.
    let other = CorporateRules::parse("other.example.com", &encoded).unwrap();
    assert!(other.entries.is_empty());
    // Corrupted or profile-less files are rejected, never treated as grants.
    for invalid in [
        "",
        "corporate\n",
        "profile corp.example.com\n02:00:00:00:00:01 maybe\n",
        "profile corp.example.com\n02:00:00:00:00:01 corporate\n02:00:00:00:00:01 corporate\n",
    ] {
        assert!(
            CorporateRules::parse("corp.example.com", invalid).is_err(),
            "{invalid:?}"
        );
    }
    let mut online = HashSet::new();
    online.insert(parse_mac("02:00:00:00:00:01"));
    assert_eq!(
        rules.forget_offline(&online),
        vec![parse_mac("02:00:00:00:00:02")]
    );
    assert_eq!(rules.entries.len(), 1);
}
