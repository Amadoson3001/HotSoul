//! Local display names only. Policy and routing always use the original MAC.
use crate::{
    Dashboard,
    config::{self, Config},
};
use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

fn device_kind(name: &str) -> i32 {
    let name = name.to_lowercase();
    if ["iphone", "android", "pixel", "galaxy", "phone"]
        .iter()
        .any(|k| name.contains(k))
    {
        1
    } else if ["laptop", "macbook", "notebook"]
        .iter()
        .any(|k| name.contains(k))
    {
        2
    } else {
        0
    }
}

pub fn bind(ui: &Dashboard, demo: bool) {
    ui.on_device_kind(|name| device_kind(&name));
    let path = Config::names_path();
    let data = if demo {
        Ok(String::new())
    } else {
        std::fs::read_to_string(&path)
    };
    let writable = data
        .as_ref()
        .err()
        .is_none_or(|e| e.kind() == std::io::ErrorKind::NotFound);
    let stored: BTreeMap<String, String> = data
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let names = Rc::new(RefCell::new(stored));
    let lookup = names.clone();
    ui.on_alias(move |mac, _revision| {
        lookup
            .borrow()
            .get(mac.as_str())
            .map_or_else(Default::default, |v| v.as_str().into())
    });
    ui.on_rename_device(move |mac, value| {
        let value = value.trim();
        if !writable
            || mac.is_empty()
            || mac.chars().chain(value.chars()).any(char::is_control)
            || value.chars().count() > 40
        {
            return false;
        }
        let mut updated = names.borrow().clone();
        if value.is_empty() {
            updated.remove(mac.as_str());
        } else {
            updated.insert(mac.to_string(), value.to_owned());
        }
        if !demo {
            let data: String = updated.iter().map(|(k, v)| format!("{k}\t{v}\n")).collect();
            if config::save_local(&path, &data).is_err() {
                return false;
            }
        }
        names.replace(updated);
        true
    });
}
