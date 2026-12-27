//! Opt-in scheduling. A manual stop always wins until the next scheduled window.
use super::network::{Command, Device};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Default)]
pub struct Automation {
    hours: Option<(u8, u8)>,
    idle: Option<Duration>,
    was_open: Option<bool>,
    empty_since: Option<Instant>,
    owned: bool,
    history: bool,
    seen: std::collections::BTreeMap<String, u64>,
    last_write: Option<Instant>,
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn hours(value: &str) -> Option<(u8, u8)> {
    let (a, b) = value.split_once('-')?;
    let (a, b) = (a.parse::<u8>().ok()?, b.parse::<u8>().ok()?);
    (a < 24 && b < 24 && a != b).then_some((a, b))
}
fn in_window((a, b): (u8, u8), hour: u8) -> bool {
    if a < b {
        (a..b).contains(&hour)
    } else {
        hour >= a || hour < b
    }
}
impl Automation {
    pub fn load() -> Self {
        let mut s = Self::default();
        for arg in std::env::args() {
            if let Some(value) = arg.strip_prefix("--hours-utc=") {
                s.hours = hours(value);
            }
            if let Some(value) = arg.strip_prefix("--idle-minutes=") {
                s.idle = value
                    .parse::<u64>()
                    .ok()
                    .filter(|m| (1..=1440).contains(m))
                    .map(|m| Duration::from_secs(m * 60));
            }
            if arg == "--history" {
                s.history = true;
            }
        }
        if s.history
            && let Ok(data) = std::fs::read_to_string(Self::path())
        {
            for line in data.lines() {
                if let Some((mac, time)) = line.split_once('\t')
                    && super::policies::mac(mac).is_some()
                    && let Ok(t) = time.parse()
                {
                    s.seen.insert(mac.to_owned(), t);
                }
            }
        }
        s
    }
    fn path() -> std::path::PathBuf {
        crate::config::Config::names_path().with_file_name("last-seen.tsv")
    }
    fn record(&mut self, devices: &[Device]) {
        if !self.history || devices.is_empty() {
            return;
        }
        let time = now();
        let mut changed = false;
        for d in devices {
            if super::policies::mac(&d.mac).is_some() && !self.seen.contains_key(&d.mac) {
                changed = true;
            }
        }
        if !changed
            && self
                .last_write
                .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            return;
        }
        self.last_write = Some(Instant::now());
        self.seen
            .retain(|_, t| time.saturating_sub(*t) < 30 * 86400);
        for d in devices {
            if super::policies::mac(&d.mac).is_some() {
                self.seen.insert(d.mac.clone(), time);
            }
        }
        let text = self
            .seen
            .iter()
            .map(|(id, t)| format!("{id}\t{t}\n"))
            .collect::<String>();
        let _ = crate::config::save_local(&Self::path(), &text);
    }
    pub fn permits_recovery(&self) -> bool {
        self.hours
            .is_none_or(|w| in_window(w, ((now() / 3600) % 24) as u8))
    }
    pub fn tick(&mut self, active: bool, started: bool, devices: &[Device]) -> Option<Command> {
        if started && active {
            self.owned = true;
        }
        if !active {
            self.owned = false;
            self.empty_since = None;
        }
        if active && self.owned {
            self.record(devices);
            if !devices.is_empty() {
                self.empty_since = None;
            } else if let Some(timeout) = self.idle
                && self.empty_since.get_or_insert_with(Instant::now).elapsed() >= timeout
            {
                return Some(Command::Power(false));
            }
        }
        if let Some(window) = self.hours {
            let open = in_window(window, ((now() / 3600) % 24) as u8);
            if self.was_open.replace(open) != Some(open) {
                if open && !active {
                    return Some(Command::Power(true));
                }
                if !open && self.owned {
                    return Some(Command::Power(false));
                }
            }
        }
        None
    }
}
#[test]
fn windows_and_ownership() {
    assert_eq!(hours("23-5"), Some((23, 5)));
    for invalid in ["7-7", "0-24", "-1-1", "extra"] {
        assert_eq!(hours(invalid), None);
    }
    assert!(in_window((23, 5), 0));
    assert!(!in_window((23, 5), 5));
    let mut a = Automation {
        idle: Some(Duration::ZERO),
        ..Default::default()
    };
    assert!(a.tick(true, false, &[]).is_none());
    assert!(matches!(
        a.tick(true, true, &[]),
        Some(Command::Power(false))
    ));
}
