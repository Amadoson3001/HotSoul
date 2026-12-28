//! Persistent user settings stored in `%LOCALAPPDATA%\HotSoul\config.ini`.
use std::{fs, io::Write, net::Ipv4Addr, path::PathBuf};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub choice: String,
    pub theme: i32,
    pub custom: bool,
    pub corporate: bool,
    pub windows_dhcp: bool,
    pub mobile: bool,
    pub target_band: i32,
    pub keep_band: bool,
    pub first: String,
    pub last: String,
    pub hours: String,
    pub dns: String,
    pub prefer_hotspot_graph: bool,
    pub last_ssid: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            choice: "Automatic".to_string(),
            theme: 0,
            custom: false,
            corporate: false,
            windows_dhcp: false,
            mobile: false,
            target_band: 0,
            keep_band: false,
            first: "100".to_string(),
            last: "180".to_string(),
            hours: "12".to_string(),
            dns: "1.1.1.1".to_string(),
            prefer_hotspot_graph: true,
            last_ssid: String::new(),
        }
    }
}

fn sanitize(s: &str) -> String {
    let trimmed = s.trim();
    if !trimmed.contains(['\r', '\n', '\0']) {
        return trimmed.to_string();
    }
    trimmed
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect::<String>()
        .trim()
        .to_string()
}

fn push_line(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push('=');
    let trimmed = value.trim();
    if !trimmed.contains(['\r', '\n', '\0']) {
        out.push_str(trimmed);
    } else {
        let start = out.len();
        for c in trimmed.chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')) {
            out.push(c);
        }
        let cleaned_len = out[start..].trim().len();
        if out[start..].starts_with(char::is_whitespace) {
            let s = out[start..].trim().to_string();
            out.truncate(start);
            out.push_str(&s);
        } else {
            out.truncate(start + cleaned_len);
        }
    }
    out.push('\n');
}

fn parse_bool(v: &str) -> Option<bool> {
    if v.eq_ignore_ascii_case("true") || v == "1" {
        Some(true)
    } else if v.eq_ignore_ascii_case("false") || v == "0" {
        Some(false)
    } else {
        None
    }
}

fn valid_dhcp_host(v: &str) -> Option<u8> {
    let n = v.parse::<u8>().ok()?;
    (2..=254).contains(&n).then_some(n)
}

fn valid_dhcp_hours(v: &str) -> bool {
    v.parse::<u32>().is_ok_and(|h| (1..=168).contains(&h))
}

fn valid_dns_ip(v: &str) -> bool {
    v.parse::<Ipv4Addr>().is_ok_and(|ip| {
        !ip.is_unspecified() && !ip.is_loopback() && !ip.is_broadcast() && !ip.is_multicast()
    })
}

impl Config {
    fn path() -> PathBuf {
        hotsoul_core::corporate::default_directory().join("config.ini")
    }

    pub fn serialize(&self) -> String {
        let mut out = String::with_capacity(200);
        push_line(&mut out, "choice", &self.choice);
        push_line(&mut out, "theme", &self.theme.to_string());
        push_line(
            &mut out,
            "custom",
            if self.custom { "true" } else { "false" },
        );
        push_line(
            &mut out,
            "corporate",
            if self.corporate { "true" } else { "false" },
        );
        push_line(
            &mut out,
            "windows_dhcp",
            if self.windows_dhcp { "true" } else { "false" },
        );
        push_line(
            &mut out,
            "mobile",
            if self.mobile { "true" } else { "false" },
        );
        push_line(
            &mut out,
            "target_band",
            &self.target_band.clamp(0, 3).to_string(),
        );
        push_line(
            &mut out,
            "keep_band",
            if self.keep_band { "true" } else { "false" },
        );
        push_line(&mut out, "first", &self.first);
        push_line(&mut out, "last", &self.last);
        push_line(&mut out, "hours", &self.hours);
        push_line(&mut out, "dns", &self.dns);
        push_line(
            &mut out,
            "prefer_hotspot_graph",
            if self.prefer_hotspot_graph {
                "true"
            } else {
                "false"
            },
        );
        push_line(&mut out, "last_ssid", &self.last_ssid);
        out
    }

    pub fn parse(text: &str) -> Self {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut cfg = Self::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim();
            match k.trim() {
                "theme" => cfg.theme = v.parse().ok().filter(|t| (0..=2).contains(t)).unwrap_or(0),
                "choice" => {
                    let s = sanitize(v);
                    if !s.is_empty() {
                        cfg.choice = s;
                    }
                }
                "custom" => {
                    if let Some(b) = parse_bool(v) {
                        cfg.custom = b;
                    }
                }
                "corporate" => {
                    if let Some(b) = parse_bool(v) {
                        cfg.corporate = b;
                    }
                }
                "windows_dhcp" => {
                    if let Some(b) = parse_bool(v) {
                        cfg.windows_dhcp = b;
                    }
                }
                "mobile" => {
                    if let Some(b) = parse_bool(v) {
                        cfg.mobile = b;
                    }
                }
                "target_band" => {
                    if let Ok(n) = v.parse::<i32>()
                        && (0..=3).contains(&n)
                    {
                        cfg.target_band = n;
                    }
                }
                "keep_band" => {
                    if let Some(b) = parse_bool(v) {
                        cfg.keep_band = b;
                    }
                }
                "first" => {
                    if valid_dhcp_host(v).is_some() {
                        cfg.first = v.to_string();
                    }
                }
                "last" => {
                    if valid_dhcp_host(v).is_some() {
                        cfg.last = v.to_string();
                    }
                }
                "hours" => {
                    if valid_dhcp_hours(v) {
                        cfg.hours = v.to_string();
                    }
                }
                "dns" => {
                    if valid_dns_ip(v) {
                        cfg.dns = v.to_string();
                    }
                }
                "prefer_hotspot_graph" => {
                    if let Some(b) = parse_bool(v) {
                        cfg.prefer_hotspot_graph = b;
                    }
                }
                "last_ssid" => {
                    let s = sanitize(v);
                    if !s.is_empty() && s.len() <= 32 {
                        cfg.last_ssid = s;
                    }
                }
                _ => {}
            }
        }
        if let (Some(first), Some(last)) = (valid_dhcp_host(&cfg.first), valid_dhcp_host(&cfg.last))
            && first > last
        {
            let defaults = Self::default();
            cfg.first = defaults.first;
            cfg.last = defaults.last;
        }
        if cfg.mobile {
            cfg.custom = false;
            cfg.corporate = false;
            if cfg.target_band == 3 {
                cfg.target_band = 0;
            }
        }
        if cfg.corporate {
            cfg.custom = true;
            cfg.windows_dhcp = false;
        }
        cfg
    }

    pub fn load() -> Self {
        let path = Self::path();
        if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_CONFIG_BYTES) {
            return Self::default();
        }
        fs::read_to_string(path)
            .map(|s| Self::parse(&s))
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        save_local(&Self::path(), &self.serialize())
    }

    pub fn names_path() -> PathBuf {
        Self::path().with_file_name("device-names.tsv")
    }
}

pub fn save_local(path: &std::path::Path, data: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    let written = fs::File::create(&tmp).and_then(|mut f| {
        f.write_all(data.as_bytes())?;
        f.sync_all()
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

    #[test]
    fn round_trip_and_sanitization() {
        let cfg = Config {
            choice: "Ethernet\r\nBad".into(),
            theme: 2,
            custom: true,
            corporate: true,
            windows_dhcp: true,
            mobile: false,
            target_band: 2,
            keep_band: true,
            first: "50".into(),
            last: "120".into(),
            hours: "24".into(),
            dns: "8.8.8.8".into(),
            prefer_hotspot_graph: false,
            last_ssid: "MyHotspot".into(),
        };
        let encoded = cfg.serialize();
        let decoded = Config::parse(&encoded);
        assert_eq!(decoded.choice, "EthernetBad");
        assert!(decoded.custom);
        assert!(decoded.corporate);
        assert!(!decoded.windows_dhcp);
        assert!(!decoded.mobile);
        assert_eq!(decoded.target_band, 2);
        assert!(decoded.keep_band);
        assert_eq!(decoded.first, "50");
        assert_eq!(decoded.last, "120");
        assert_eq!(decoded.hours, "24");
        assert_eq!(decoded.dns, "8.8.8.8");
        assert!(!decoded.prefer_hotspot_graph);
        assert_eq!(decoded.last_ssid, "MyHotspot");
    }

    #[test]
    fn invalid_values_fall_back_safely() {
        let raw = "garbage line\ntarget_band=99\ncustom=maybe\nmobile=true\n";
        let cfg = Config::parse(raw);
        assert_eq!(cfg.target_band, 0);
        assert!(!cfg.custom);
        assert!(cfg.mobile);
        assert_eq!(cfg.choice, "Automatic");
        assert_eq!(cfg.dns, "1.1.1.1");
    }

    #[test]
    fn mobile_disables_custom_and_compat_band() {
        let raw = "mobile=true\ncustom=true\ntarget_band=3\n";
        let cfg = Config::parse(raw);
        assert!(cfg.mobile);
        assert!(!cfg.custom);
        assert!(!cfg.corporate);
        assert_eq!(cfg.target_band, 0);
    }

    #[test]
    fn corporate_mode_implies_router_and_custom_dhcp() {
        let raw = "corporate=true\ncustom=false\nwindows_dhcp=true\n";
        let cfg = Config::parse(raw);
        assert!(cfg.corporate);
        assert!(cfg.custom);
        assert!(!cfg.windows_dhcp);
    }

    #[test]
    fn bom_case_insensitive_bool_and_dhcp_validation() {
        let raw =
            "\u{feff}choice=Wi-Fi\ncustom=TRUE\nfirst=200\nlast=100\nhours=999\ndns=0.0.0.0\n";
        let cfg = Config::parse(raw);
        assert_eq!(cfg.choice, "Wi-Fi");
        assert!(cfg.custom);
        assert_eq!(cfg.first, "100");
        assert_eq!(cfg.last, "180");
        assert_eq!(cfg.hours, "12");
        assert_eq!(cfg.dns, "1.1.1.1");
    }

    #[test]
    fn invalid_entries_keep_the_last_valid_dhcp_values() {
        let raw = "first=50\nlast=120\nhours=24\ndns=8.8.8.8\nhours=200\ndns=127.0.0.1\nfirst=1\n";
        let cfg = Config::parse(raw);
        assert_eq!(cfg.first, "50");
        assert_eq!(cfg.last, "120");
        assert_eq!(cfg.hours, "24");
        assert_eq!(cfg.dns, "8.8.8.8");
    }
}
