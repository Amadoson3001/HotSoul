//! Persistent user settings stored in `%LOCALAPPDATA%\HotSoul\config.ini`.
use std::{fs, path::PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub choice: String,
    pub custom: bool,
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
            custom: false,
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
    s.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect::<String>()
        .trim()
        .to_string()
}

fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

impl Config {
    fn path() -> PathBuf {
        let root = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        root.join("HotSoul").join("config.ini")
    }

    pub fn serialize(&self) -> String {
        format!(
            "choice={}\ncustom={}\nmobile={}\ntarget_band={}\nkeep_band={}\nfirst={}\nlast={}\nhours={}\ndns={}\nprefer_hotspot_graph={}\nlast_ssid={}\n",
            sanitize(&self.choice),
            self.custom,
            self.mobile,
            self.target_band.clamp(0, 3),
            self.keep_band,
            sanitize(&self.first),
            sanitize(&self.last),
            sanitize(&self.hours),
            sanitize(&self.dns),
            self.prefer_hotspot_graph,
            sanitize(&self.last_ssid),
        )
    }

    pub fn parse(text: &str) -> Self {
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
                    let s = sanitize(v);
                    if !s.is_empty() {
                        cfg.first = s;
                    }
                }
                "last" => {
                    let s = sanitize(v);
                    if !s.is_empty() {
                        cfg.last = s;
                    }
                }
                "hours" => {
                    let s = sanitize(v);
                    if !s.is_empty() {
                        cfg.hours = s;
                    }
                }
                "dns" => {
                    let s = sanitize(v);
                    if !s.is_empty() {
                        cfg.dns = s;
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
        if cfg.mobile {
            cfg.custom = false;
            if cfg.target_band == 3 {
                cfg.target_band = 0;
            }
        }
        cfg
    }

    pub fn load() -> Self {
        fs::read_to_string(Self::path())
            .map(|s| Self::parse(&s))
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let path = Self::path();
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let tmp = path.with_extension("tmp");
        let data = self.serialize();
        if fs::write(&tmp, &data).is_ok() {
            if fs::rename(&tmp, &path).is_err() {
                let _ = fs::write(&path, &data);
                let _ = fs::remove_file(&tmp);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_sanitization() {
        let cfg = Config {
            choice: "Ethernet\r\nBad".into(),
            custom: true,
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
        assert_eq!(cfg.target_band, 0);
    }
}
