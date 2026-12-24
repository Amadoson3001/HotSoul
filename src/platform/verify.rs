//! Opt-in interactive checks. Never select an arbitrary connected client.
use super::network::{self, Command, Engine, Result};
use std::{
    io::Write,
    net::Ipv4Addr,
    time::{Duration, Instant},
};
use windows_sys::Win32::NetworkManagement::IpHelper::*;

fn count(ip: Ipv4Addr) -> Result<(u32, u64)> {
    unsafe {
        let mut row = MIB_IF_ROW2::default();
        if GetBestInterface(u32::from(ip).to_be(), &mut row.InterfaceIndex) != 0
            || GetIfEntry2(&mut row) != 0
        {
            return Err("No interface counters".into());
        }
        Ok((row.InterfaceIndex, row.OutOctets))
    }
}
fn run(file: &mut std::fs::File, arg: &str) -> Result<()> {
    network::init()?;
    let mut engine = Engine::connect()?;
    let mut s = engine.read()?;
    let admin = unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 };
    writeln!(
        file,
        "admin={admin} initial={} clients={}",
        s.on,
        s.devices.len()
    )?;
    if arg == "--start-check" {
        if !s.on {
            engine.apply(Command::Power(true))?;
        }
        std::thread::sleep(Duration::from_secs(2));
        s = engine.read()?;
        writeln!(file, "active={} clients={}", s.on, s.devices.len())?;
        return Ok(());
    }
    let target = std::env::args()
        .nth(2)
        .ok_or("Provide test client IPv4")?
        .parse::<Ipv4Addr>()?;
    let direct = !s.on;
    if direct {
        s.devices = super::direct::Direct::current_clients();
    }
    if !admin || s.devices.len() != 1 || s.devices[0].ip != target.to_string() {
        return Err("Need administrator and exactly one matching test device".into());
    }
    let dev = s.devices.remove(0);
    for (rate, seconds) in [(0, 10), (1, 14), (0, 8), (-1, 9), (0, 10)] {
        let mut state = engine.read()?;
        if direct {
            state.devices = super::direct::Direct::current_clients();
        }
        if state.devices.len() != 1
            || state.devices[0].mac != dev.mac
            || state.devices[0].ip != dev.ip
        {
            return Err("Test client changed".into());
        }
        let mut _session = None;
        let result = if !direct {
            engine.apply(Command::Policy(dev.mac.clone(), dev.ip.clone(), rate))
        } else if rate == 0 {
            Ok(())
        } else if super::rules::neighbor(&dev.mac) != Some(target) {
            return Err("Address no longer matches".into());
        } else {
            super::rules::Rule::install(target, rate).map(|r| _session = Some(r))
        };
        if let Err(e) = result {
            writeln!(file, "rate={rate} rejected: {e}")?;
            continue;
        }
        writeln!(file, "rate={rate} accepted")?;
        let (idx, mut prev) = count(target)?;
        let mut time = Instant::now();
        for _ in 0..seconds {
            std::thread::sleep(Duration::from_secs(1));
            let mut state = engine.read()?;
            if direct {
                state.devices = super::direct::Direct::current_clients();
            }
            if state.devices.len() != 1
                || state.devices[0].mac != dev.mac
                || state.devices[0].ip != dev.ip
            {
                return Err("Device disconnected or changed".into());
            }
            let (index, total) = count(target)?;
            if index != idx {
                return Err("Route changed".into());
            }
            writeln!(
                file,
                "adapter {index} out {:.3} Mbps",
                total.saturating_sub(prev) as f64 * 8e-6 / time.elapsed().as_secs_f64()
            )?;
            time = Instant::now();
            prev = total;
        }
    }
    writeln!(file, "Finished. Temporary rules released.")?;
    Ok(())
}
pub fn execute(arg: &str) {
    let path = crate::diagnostics::path(if arg == "--client-check" {
        "client-test.log"
    } else {
        "verify.log"
    });
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
    else {
        std::process::exit(2)
    };
    if let Err(e) = run(&mut file, arg) {
        let _ = writeln!(file, "Failure: {e}");
        std::process::exit(1)
    }
}
