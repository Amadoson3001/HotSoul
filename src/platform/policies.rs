//! Only store hardware identities. Never reuse a saved IPv4 address.
use super::{direct::format_mac, network::Result};
use hotsoul_core::gateway::{Limits, Mac};
use std::collections::BTreeMap;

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
